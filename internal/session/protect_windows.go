//go:build windows

package session

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ProtectionDPAPI encrypts the refresh token with the Windows Data Protection
// API, for the current user.
const ProtectionDPAPI = "dpapi"

// DefaultProtector is DPAPI on Windows.
func DefaultProtector() Protector { return dpapi{} }

type dpapi struct{}

func (dpapi) Name() string { return ProtectionDPAPI }

// Protect encrypts plaintext for the current user. Only this user, on this
// computer, can decrypt it: not other users, not administrators reading the
// file offline, and not a copy of the file elsewhere. A program running as
// this user can still ask Windows to decrypt it.
func (dpapi) Protect(plaintext []byte) ([]byte, error) {
	var out windows.DataBlob
	err := windows.CryptProtectData(blob(plaintext), nil, blob(entropy), 0, nil,
		windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	if err != nil {
		return nil, fmt.Errorf("DPAPI encrypt: %w", err)
	}
	return takeBlob(&out), nil
}

func (dpapi) Unprotect(ciphertext []byte) ([]byte, error) {
	var out windows.DataBlob
	err := windows.CryptUnprotectData(blob(ciphertext), nil, blob(entropy), 0, nil,
		windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	if err != nil {
		return nil, fmt.Errorf("%w (DPAPI: %v)", ErrCantDecrypt, err)
	}
	return takeBlob(&out), nil
}

func blob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

// takeBlob copies a DPAPI output buffer into Go memory, wipes it and frees it.
func takeBlob(b *windows.DataBlob) []byte {
	if b.Data == nil {
		return nil
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(b.Data)))
	src := unsafe.Slice(b.Data, b.Size)
	out := make([]byte, len(src))
	copy(out, src)
	clear(src)
	return out
}
