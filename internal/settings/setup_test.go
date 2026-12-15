package settings

import (
	"strings"
	"testing"
	"unicode/utf16"
)

const (
	tid   = "11111111-2222-3333-4444-555555555555"
	cid   = "66666666-7777-8888-9999-aaaaaaaaaaaa"
	scope = "api://66666666-7777-8888-9999-aaaaaaaaaaaa/ssh.login"
)

func TestParseSetup(t *testing.T) {
	good := `{"tenant_id": "` + tid + `", "client_id": "` + cid + `", "api_scope": "` + scope + `"}`
	s, err := ParseSetup([]byte(good))
	if err != nil || s.Tenant != tid || s.ClientID != cid || s.APIScope != scope {
		t.Fatalf("good file: %+v %v", s, err)
	}

	// Notepad's encodings: UTF-8 with a BOM, and "Unicode" (UTF-16 LE with a BOM).
	if s, err := ParseSetup(append([]byte{0xEF, 0xBB, 0xBF}, good...)); err != nil || s.Tenant != tid {
		t.Fatalf("UTF-8 BOM: %v", err)
	}
	u := utf16.Encode([]rune(good))
	le := []byte{0xFF, 0xFE}
	for _, c := range u {
		le = append(le, byte(c), byte(c>>8))
	}
	if s, err := ParseSetup(le); err != nil || s.APIScope != scope {
		t.Fatalf("UTF-16: %v", err)
	}

	// Optional settings, and a partial file.
	s, err = ParseSetup([]byte(`{"tenant_id":"` + strings.ToUpper(tid) + `","confirm_logins":"all","privileged_requests":"deny"}`))
	if err != nil || s.Tenant != tid || s.ConfirmLogins != "all" || s.PrivilegedRequests != "deny" || s.ClientID != "" {
		t.Fatalf("partial: %+v %v", s, err)
	}

	for _, c := range []struct{ in, want string }{
		{`tenant=` + tid, "isn't a shoossh setup file"},
		{`{"tenant_id": "` + tid + `"`, "isn't a shoossh setup file"},
		{`{"tenant": "` + tid + `"}`, `"tenant", which shoossh doesn't know`},
		{`{"tenant_id": 5}`, "tenant_id should be text"},
		{`{}`, "sets none of"},
		{`{"tenant_id": "not-a-guid"}`, "tenant ID"},
		{`{"api_scope": "api://x/ssh.login extra"}`, "API scope"},
		{`{"confirm_logins": "sometimes"}`, ""},
		{`{"tenant_id": "` + tid + `"} {"client_id": "` + cid + `"}`, "more after"},
		{string([]byte{0xff, 0xfe, 0x00}), "isn't text"},
		{strings.Repeat(" ", SetupMax+1), "a few lines"},
	} {
		_, err := ParseSetup([]byte(c.in))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%.40q: got %v, want %q", c.in, err, c.want)
		}
	}
}

func TestLooksLikeSetup(t *testing.T) {
	for v, want := range map[string]bool{`{"tenant_id":""}`: true, "  \n{": true, "\ufeff{": true, tid: false, "": false, "api://x": false} {
		if LooksLikeSetup(v) != want {
			t.Errorf("%q: want %v", v, want)
		}
	}
}
