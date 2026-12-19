//go:build windows

package keystore

import (
	"crypto"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The TPM key is created with Windows CNG in the Microsoft Platform Crypto
// Provider, which keeps keys in the TPM. Keys there can't be exported: Windows
// signs with them on request, and the private key never leaves the TPM.

const (
	platformProvider = "Microsoft Platform Crypto Provider" // MS_PLATFORM_CRYPTO_PROVIDER
	algECDSAP256     = "ECDSA_P256"                         // BCRYPT_ECDSA_P256_ALGORITHM
	blobECCPublic    = "ECCPUBLICBLOB"                      // BCRYPT_ECCPUBLIC_BLOB

	ncryptSilentFlag       = 0x40       // NCRYPT_SILENT_FLAG: never show UI
	ncryptOverwriteKeyFlag = 0x80       // NCRYPT_OVERWRITE_KEY_FLAG
	nteBadKeyset           = 0x80090016 // NTE_BAD_KEYSET: no such key
)

var (
	ncrypt                        = windows.NewLazySystemDLL("ncrypt.dll")
	procNCryptOpenStorageProvider = ncrypt.NewProc("NCryptOpenStorageProvider")
	procNCryptOpenKey             = ncrypt.NewProc("NCryptOpenKey")
	procNCryptCreatePersistedKey  = ncrypt.NewProc("NCryptCreatePersistedKey")
	procNCryptFinalizeKey         = ncrypt.NewProc("NCryptFinalizeKey")
	procNCryptExportKey           = ncrypt.NewProc("NCryptExportKey")
	procNCryptSignHash            = ncrypt.NewProc("NCryptSignHash")
	procNCryptDeleteKey           = ncrypt.NewProc("NCryptDeleteKey")
	procNCryptFreeObject          = ncrypt.NewProc("NCryptFreeObject")
)

// ncryptError is a CNG SECURITY_STATUS failure.
type ncryptError struct {
	op     string
	status uint32
}

func (e *ncryptError) Error() string {
	return fmt.Sprintf("%s: %v (0x%08X)", e.op, windows.Errno(e.status), e.status)
}

func call(op string, p *windows.LazyProc, args ...uintptr) error {
	if err := p.Find(); err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	r, _, _ := p.Call(args...)
	if status := uint32(r); status != 0 {
		return &ncryptError{op: op, status: status}
	}
	return nil
}

func utf16(s string) *uint16 {
	p, _ := windows.UTF16PtrFromString(s)
	return p
}

func openProvider() (uintptr, error) {
	var prov uintptr
	err := call("NCryptOpenStorageProvider", procNCryptOpenStorageProvider,
		uintptr(unsafe.Pointer(&prov)), uintptr(unsafe.Pointer(utf16(platformProvider))), 0)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrNoTPM, err)
	}
	return prov, nil
}

func freeObject(h uintptr) {
	if h != 0 {
		_, _, _ = procNCryptFreeObject.Call(h)
	}
}

// tpmKey is a crypto.Signer for a persisted TPM key.
type tpmKey struct {
	mu     sync.Mutex
	handle uintptr
	pub    *ecdsa.PublicKey
}

func (k *tpmKey) Public() crypto.PublicKey { return k.pub }

// Sign signs a SHA-256 digest in the TPM. The signature is returned in ASN.1
// DER, as crypto.Signer requires.
func (k *tpmKey) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA256 || len(digest) != 32 {
		return nil, fmt.Errorf("tpm: ECDSA P-256 signs SHA-256 digests, not %v", opts.HashFunc())
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	raw := make([]byte, 2*p256Size)
	var n uint32
	err := call("NCryptSignHash", procNCryptSignHash,
		k.handle, 0, // no padding info for ECDSA
		uintptr(unsafe.Pointer(&digest[0])), uintptr(len(digest)),
		uintptr(unsafe.Pointer(&raw[0])), uintptr(len(raw)),
		uintptr(unsafe.Pointer(&n)), ncryptSilentFlag)
	runtime.KeepAlive(digest)
	if err != nil {
		return nil, fmt.Errorf("tpm: %w", err)
	}
	if int(n) > len(raw) {
		return nil, fmt.Errorf("tpm: NCryptSignHash gave a signature of %d bytes", n)
	}
	return rawToASN1(raw[:n])
}

func exportPublic(handle uintptr) (*ecdsa.PublicKey, error) {
	blobType := utf16(blobECCPublic)
	var n uint32
	if err := call("NCryptExportKey", procNCryptExportKey,
		handle, 0, uintptr(unsafe.Pointer(blobType)), 0, 0, 0, uintptr(unsafe.Pointer(&n)), 0); err != nil {
		return nil, err
	}
	// The TPM can report success with no size: return an error, not crash,
	// so the caller can try again later.
	if n == 0 || n > 1024 {
		return nil, fmt.Errorf("NCryptExportKey: the public key's size is %d", n)
	}
	blob := make([]byte, n)
	if err := call("NCryptExportKey", procNCryptExportKey,
		handle, 0, uintptr(unsafe.Pointer(blobType)), 0,
		uintptr(unsafe.Pointer(&blob[0])), uintptr(len(blob)), uintptr(unsafe.Pointer(&n)), 0); err != nil {
		return nil, err
	}
	if int(n) > len(blob) {
		return nil, fmt.Errorf("NCryptExportKey: the public key's size went from %d to %d", len(blob), n)
	}
	return parseECCPublicBlob(blob[:n])
}

// openTPM opens the persisted TPM key called name. It returns
// fs.ErrNotExist-wrapped ErrKeyNotFound if there is none.
func openTPM(name string) (crypto.Signer, error) {
	prov, err := openProvider()
	if err != nil {
		return nil, err
	}
	defer freeObject(prov)
	var h uintptr
	err = call("NCryptOpenKey", procNCryptOpenKey,
		prov, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(utf16(name))), 0, ncryptSilentFlag)
	var ne *ncryptError
	if errors.As(err, &ne) && ne.status == nteBadKeyset {
		return nil, fmt.Errorf("tpm key %q: %w", name, ErrKeyNotFound)
	} else if err != nil {
		return nil, fmt.Errorf("tpm: %w", err)
	}
	return newTPMKey(h)
}

// createTPM creates a new non-exportable ECDSA P-256 key in the TPM, for the
// current user, replacing any key with the same name.
func createTPM(name string) (crypto.Signer, error) {
	prov, err := openProvider()
	if err != nil {
		return nil, err
	}
	defer freeObject(prov)
	var h uintptr
	if err := call("NCryptCreatePersistedKey", procNCryptCreatePersistedKey,
		prov, uintptr(unsafe.Pointer(&h)),
		uintptr(unsafe.Pointer(utf16(algECDSAP256))), uintptr(unsafe.Pointer(utf16(name))),
		0, ncryptOverwriteKeyFlag); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoTPM, err)
	}
	// The Platform Crypto Provider's default export policy is "none": the
	// private key can never leave the TPM. Nothing is set to change that.
	if err := call("NCryptFinalizeKey", procNCryptFinalizeKey, h, ncryptSilentFlag); err != nil {
		freeObject(h)
		return nil, fmt.Errorf("%w: %v", ErrNoTPM, err)
	}
	return newTPMKey(h)
}

func newTPMKey(h uintptr) (crypto.Signer, error) {
	pub, err := exportPublic(h)
	if err != nil {
		freeObject(h)
		return nil, fmt.Errorf("tpm: %w", err)
	}
	k := &tpmKey{handle: h, pub: pub}
	runtime.SetFinalizer(k, func(k *tpmKey) { freeObject(k.handle) })
	return k, nil
}

// deleteTPM deletes the TPM key called name, if it exists.
func deleteTPM(name string) error {
	prov, err := openProvider()
	if err != nil {
		return err
	}
	defer freeObject(prov)
	var h uintptr
	err = call("NCryptOpenKey", procNCryptOpenKey,
		prov, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(utf16(name))), 0, ncryptSilentFlag)
	var ne *ncryptError
	if errors.As(err, &ne) && ne.status == nteBadKeyset {
		return nil
	} else if err != nil {
		return err
	}
	// NCryptDeleteKey frees the handle as well.
	return call("NCryptDeleteKey", procNCryptDeleteKey, h, ncryptSilentFlag)
}
