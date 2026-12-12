package session

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const secretRT = "0.AAAA-secret-refresh-token"

// fakeProtector stands in for DPAPI: reversible, and recognisably not plain.
type fakeProtector struct{ fail bool }

func (fakeProtector) Name() string { return "fake" }
func (fakeProtector) Protect(p []byte) ([]byte, error) {
	return append([]byte("enc:"), reverse(p)...), nil
}
func (f fakeProtector) Unprotect(c []byte) ([]byte, error) {
	if f.fail || !bytes.HasPrefix(c, []byte("enc:")) {
		return nil, errors.New("decryption failed")
	}
	return reverse(c[4:]), nil
}

func reverse(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		out[len(b)-1-i] = c
	}
	return out
}

func sample() *Session {
	return &Session{
		TenantID: "tenant", ClientID: "client", Scheme: "shr", KeyThumbprint: "thumb",
		APIScopes: []string{"api://x/ssh.login"}, RefreshToken: secretRT,
		Username: "user@example.com", SignedInAt: time.Now().UTC().Truncate(time.Second),
	}
}

func TestProtectedRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.json")
	if err := sample().SaveWith(path, fakeProtector{}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), secretRT) {
		t.Fatal("the refresh token is in the file in plain text")
	}
	if !strings.Contains(string(raw), `"refresh_token_protection": "fake"`) || strings.Contains(string(raw), `"refresh_token":`) {
		t.Errorf("unexpected file contents:\n%s", raw)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", info.Mode().Perm())
	}

	s, err := LoadWith(path, fakeProtector{})
	if err != nil {
		t.Fatal(err)
	}
	want := sample()
	if s.RefreshToken != secretRT || s.Protection != "fake" || s.TenantID != want.TenantID ||
		s.Username != want.Username || s.APIScopes[0] != want.APIScopes[0] || !s.SignedInAt.Equal(want.SignedInAt) {
		t.Errorf("loaded %+v", s)
	}
}

// A session saved before protection existed is read, then protected on the
// next save, with no new sign-in.
func TestPlainSessionIsUpgraded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.json")
	old := `{"tenant_id":"tenant","client_id":"client","scheme":"shr","refresh_token":"` + secretRT + `"}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := LoadWith(path, fakeProtector{})
	if err != nil || s.RefreshToken != secretRT || s.Protection != ProtectionNone {
		t.Fatalf("load old session: %+v, %v", s, err)
	}
	if err := s.SaveWith(path, fakeProtector{}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), secretRT) {
		t.Error("refresh token still in plain text after saving")
	}
	if s.Protection != "fake" {
		t.Errorf("Protection = %q after save", s.Protection)
	}
}

func TestCantDecrypt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.json")
	if err := sample().SaveWith(path, fakeProtector{}); err != nil {
		t.Fatal(err)
	}
	// Copied to another account or computer: decryption fails.
	if _, err := LoadWith(path, fakeProtector{fail: true}); !errors.Is(err, ErrCantDecrypt) {
		t.Errorf("err = %v, want ErrCantDecrypt", err)
	}
	// Protected with a scheme this platform doesn't have (DPAPI on Linux).
	if _, err := LoadWith(path, DefaultProtectorForTest(ProtectionNone)); !errors.Is(err, ErrCantDecrypt) {
		t.Errorf("err = %v, want ErrCantDecrypt", err)
	}
}

func TestPlainStorage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.json")
	p := DefaultProtectorForTest(ProtectionNone)
	if err := sample().SaveWith(path, p); err != nil {
		t.Fatal(err)
	}
	s, err := LoadWith(path, p)
	if err != nil || s.RefreshToken != secretRT || s.Protection != ProtectionNone {
		t.Errorf("plain round trip: %+v, %v", s, err)
	}
}

// DefaultProtectorForTest returns the no-protection protector on any platform.
func DefaultProtectorForTest(string) Protector { return noProtection{} }

type noProtection struct{}

func (noProtection) Name() string                       { return ProtectionNone }
func (noProtection) Protect(p []byte) ([]byte, error)   { return p, nil }
func (noProtection) Unprotect(c []byte) ([]byte, error) { return c, nil }
