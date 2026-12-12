package session

import "errors"

// Protector encrypts the refresh token for storage.
type Protector interface {
	// Name is stored in the session file and shown by 'shoossh status'.
	Name() string
	Protect(plaintext []byte) ([]byte, error)
	Unprotect(ciphertext []byte) ([]byte, error)
}

// ProtectionNone stores the refresh token in plain text, protected only by
// the session file's permissions.
const ProtectionNone = "none"

// ErrCantDecrypt means the stored refresh token can't be decrypted here, for
// example because the session file was copied from another account or
// computer. The user must sign in again.
var ErrCantDecrypt = errors.New("the saved refresh token can't be decrypted by this account on this computer; run 'shoossh login'")

// entropy is DPAPI's optional extra secret. It means a program that asks
// Windows to decrypt the blob must also know it was made by shoossh.
var entropy = []byte("shoossh refresh token v1")

// Describe returns a user-facing description of a protection name.
func Describe(protection string) string {
	switch protection {
	case ProtectionDPAPI:
		return "encrypted with Windows DPAPI for this account"
	case ProtectionNone, "":
		return "plain text, protected only by file permissions"
	}
	return protection
}
