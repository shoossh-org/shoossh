//go:build windows

package session

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
)

func TestDPAPIRoundTrip(t *testing.T) {
	p := DefaultProtector()
	if p.Name() != ProtectionDPAPI {
		t.Fatalf("default protector on Windows = %q", p.Name())
	}
	plain := []byte(secretRT)
	blob, err := p.Protect(plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, plain) {
		t.Fatal("DPAPI blob contains the plaintext")
	}
	got, err := p.Unprotect(blob)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("Unprotect = %q, %v", got, err)
	}

	blob[len(blob)/2] ^= 0xff
	if _, err := p.Unprotect(blob); !errors.Is(err, ErrCantDecrypt) {
		t.Errorf("tampered blob: err = %v, want ErrCantDecrypt", err)
	}
}

func TestDPAPISessionFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.json")
	if err := sample().Save(path); err != nil {
		t.Fatal(err)
	}
	s, err := Load(path)
	if err != nil || s.RefreshToken != secretRT || s.Protection != ProtectionDPAPI {
		t.Fatalf("Load = %+v, %v", s, err)
	}
}
