package session

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const secretRT = "0.AAAA-secret-refresh-token"

func TestRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.json")
	want := &Session{TenantID: "tenant", ClientID: "client", Scheme: "shr", KeyThumbprint: "thumb",
		APIScopes: []string{"api://x/ssh.login"}, Username: "user@example.com",
		SignedInAt: time.Now().UTC().Truncate(time.Second)}
	if err := want.Save(path); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", info.Mode().Perm())
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.TenantID != want.TenantID || got.Username != want.Username || got.APIScopes[0] != want.APIScopes[0] ||
		!got.SignedInAt.Equal(want.SignedInAt) {
		t.Errorf("loaded %+v", got)
	}
}

// A session file from an earlier version, holding the refresh token in plain
// text or DPAPI-protected, is rewritten without it on first load.
func TestLegacyRefreshTokenIsRemoved(t *testing.T) {
	for _, legacy := range []string{
		`"refresh_token":"` + secretRT + `"`,
		`"refresh_token_protected":"AQAAANCMnd8BFdERjHoAwE","refresh_token_protection":"dpapi"`,
	} {
		path := filepath.Join(t.TempDir(), "session.json")
		old := `{"tenant_id":"tenant","client_id":"client","scheme":"shr",` + legacy + `}`
		if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := Load(path)
		if err != nil || s.TenantID != "tenant" {
			t.Fatalf("load: %+v, %v", s, err)
		}
		raw, _ := os.ReadFile(path)
		if strings.Contains(string(raw), "refresh_token") {
			t.Errorf("refresh token still in the file:\n%s", raw)
		}
	}
}
