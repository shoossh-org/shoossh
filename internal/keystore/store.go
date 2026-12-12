package keystore

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Store is where the key lives.
type Store string

const (
	// StoreTPM is a non-exportable key in the TPM, through Windows CNG.
	StoreTPM Store = "tpm"
	// StoreSoftware is a key in a file readable only by the user.
	StoreSoftware Store = "software"
	// StoreAuto chooses the TPM when there is one, and software otherwise.
	StoreAuto Store = "auto"
)

// ParseStore parses a --key-store value.
func ParseStore(s string) (Store, error) {
	switch Store(s) {
	case StoreTPM, StoreSoftware, StoreAuto:
		return Store(s), nil
	}
	return "", fmt.Errorf("unknown key store %q (want auto, tpm or software)", s)
}

var (
	// ErrNoTPM means a TPM key can't be used here: not Windows, no TPM, or
	// the TPM isn't ready.
	ErrNoTPM = errors.New("no usable TPM")
	// ErrKeyNotFound means no key has been created yet.
	ErrKeyNotFound = fs.ErrNotExist
)

// Key is the shoossh key and where it lives.
type Key struct {
	crypto.Signer
	Store   Store
	tpmName string // the TPM key's name, as recorded in key.json
}

// Describe returns a user-facing description of the key's store.
func (k *Key) Describe() string {
	if k.Store == StoreTPM {
		return "in the TPM (non-exportable)"
	}
	return "software key in a file"
}

// keyInfo is key.json: which store the key is in.
type keyInfo struct {
	Store Store  `json:"store"`
	Name  string `json:"name,omitempty"` // the TPM key's name
}

// The TPM functions are variables so the selection logic can be tested with
// a fake TPM.
var (
	tpmOpen   = openTPM
	tpmCreate = createTPM
	tpmDelete = deleteTPM
)

func infoPath(dir string) string     { return filepath.Join(dir, "key.json") }
func softwarePath(dir string) string { return filepath.Join(dir, "pop-key.pem") }

// tpmKeyName names the TPM key after the shoossh directory, so separate
// directories (such as tests) don't share a key.
func tpmKeyName(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = dir
	}
	sum := sha256.Sum256([]byte(abs))
	return "shoossh-pop-" + hex.EncodeToString(sum[:6])
}

// Open returns the existing key in dir. It returns an error wrapping
// ErrKeyNotFound if there is none.
func Open(dir string) (*Key, error) {
	info, err := readInfo(dir)
	if errors.Is(err, fs.ErrNotExist) {
		// Before key.json existed, the key was always a software key file.
		info, err = &keyInfo{Store: StoreSoftware}, nil
	}
	if err != nil {
		return nil, err
	}
	switch info.Store {
	case StoreSoftware:
		s, err := Load(softwarePath(dir))
		if err != nil {
			return nil, err
		}
		return &Key{Signer: s, Store: StoreSoftware}, nil
	case StoreTPM:
		s, err := tpmOpen(info.Name)
		if err != nil {
			return nil, err
		}
		return &Key{Signer: s, Store: StoreTPM, tpmName: info.Name}, nil
	}
	return nil, fmt.Errorf("%s: unknown key store %q", infoPath(dir), info.Store)
}

// OpenOrCreate returns the key in dir from the wanted store, creating it if
// needed. With StoreAuto it uses the TPM when there is one: an existing
// software key is replaced by a TPM key once a TPM is available. When the
// store changes, the old key is deleted. note explains a fallback or a
// change, for the user.
func OpenOrCreate(dir string, want Store) (key *Key, created bool, note string, err error) {
	existing, err := Open(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, ErrNoTPM) {
		return nil, false, "", err
	}

	switch {
	case existing != nil && (existing.Store == want || (want == StoreAuto && existing.Store == StoreTPM)):
		return existing, false, "", nil

	case want == StoreTPM || want == StoreAuto:
		signer, tpmErr := tpmCreate(tpmKeyName(dir))
		if tpmErr == nil {
			if err := writeInfo(dir, keyInfo{Store: StoreTPM, Name: tpmKeyName(dir)}); err != nil {
				return nil, false, "", err
			}
			if existing != nil && existing.Store == StoreSoftware {
				_ = os.Remove(softwarePath(dir))
				note = "replaced the software key with a TPM key"
			}
			return &Key{Signer: signer, Store: StoreTPM}, true, note, nil
		}
		if want == StoreTPM {
			return nil, false, "", tpmErr
		}
		// auto without a TPM: keep or create a software key.
		note = fmt.Sprintf("using a software key: %v", tpmErr)
		if existing != nil {
			return existing, false, note, nil
		}
	}

	// A software key: wanted, or auto's fallback.
	if existing != nil && existing.Store == StoreTPM {
		// Delete by the recorded name: the folder, and so the name a new
		// key would get, may have moved since it was created.
		_ = tpmDelete(existing.tpmName)
		if note == "" {
			note = "replaced the TPM key with a software key"
		}
	}
	_ = os.Remove(softwarePath(dir))
	s, _, err := LoadOrCreate(softwarePath(dir))
	if err != nil {
		return nil, false, "", err
	}
	if err := writeInfo(dir, keyInfo{Store: StoreSoftware}); err != nil {
		return nil, false, "", err
	}
	return &Key{Signer: s, Store: StoreSoftware}, true, note, nil
}

func readInfo(dir string) (*keyInfo, error) {
	data, err := os.ReadFile(infoPath(dir))
	if err != nil {
		return nil, err
	}
	var info keyInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return nil, fmt.Errorf("%s: %w", infoPath(dir), err)
	}
	return &info, nil
}

func writeInfo(dir string, info keyInfo) error {
	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(infoPath(dir), append(data, '\n'), 0o600)
}
