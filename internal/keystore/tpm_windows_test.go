//go:build windows

package keystore

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
)

// TestRealTPM creates, uses and deletes a key in this computer's TPM. It is
// skipped where there is no usable TPM.
func TestRealTPM(t *testing.T) {
	name := "shoossh-test-" + t.Name()
	_ = deleteTPM(name)
	k, err := createTPM(name)
	if errors.Is(err, ErrNoTPM) {
		t.Skipf("no usable TPM: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = deleteTPM(name) })

	digest := sha256.Sum256([]byte("ssh login"))
	sig, err := k.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	pub := k.Public().(*ecdsa.PublicKey)
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		t.Fatal("TPM signature doesn't verify")
	}

	again, err := openTPM(name)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if !again.Public().(*ecdsa.PublicKey).Equal(pub) {
		t.Error("reopened key has a different public key")
	}

	if err := deleteTPM(name); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := openTPM(name); !errors.Is(err, ErrKeyNotFound) {
		t.Errorf("after delete: err = %v, want ErrKeyNotFound", err)
	}
}
