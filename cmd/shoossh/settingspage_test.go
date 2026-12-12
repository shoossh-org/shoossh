//go:build linux

package main

import (
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/shoossh-org/shoossh/internal/settings"
)

const (
	pageTenant = "aaaaaaaa-1111-4111-8111-111111111111"
	pageClient = "bbbbbbbb-2222-4222-8222-222222222222"
)

func newPage(t *testing.T, policy string) (*settingsPage, string, string) {
	t.Helper()
	for _, n := range []string{"SHOOSSH_TENANT", "SHOOSSH_CLIENT_ID", "SHOOSSH_API_SCOPE", "SHOOSSH_PRINCIPALS", "SHOOSSH_REDIRECT_PORT"} {
		t.Setenv(n, "")
	}
	dir := t.TempDir()
	old := settings.PolicyFile
	settings.PolicyFile = filepath.Join(dir, "policy.json")
	t.Cleanup(func() { settings.PolicyFile = old })
	if policy != "" {
		os.WriteFile(settings.PolicyFile, []byte(policy), 0o644)
	}
	var opened string
	oldOpen := openURL
	openURL = func(u string) error { opened = u; return nil }
	t.Cleanup(func() { openURL = oldOpen })
	tr := &trayApp{g: &globalFlags{dir: dir}, logger: log.New(io.Discard, "", 0), changed: make(chan struct{}, 1)}
	p := &settingsPage{t: tr}
	tr.settings = p
	p.open()
	t.Cleanup(p.close)
	if !strings.HasPrefix(opened, "http://127.0.0.1:") || !strings.Contains(opened, "/settings/") {
		t.Fatalf("opened %q", opened)
	}
	return p, opened, dir
}

func get(t *testing.T, u string) (int, string) {
	t.Helper()
	resp, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func post(t *testing.T, u string, form url.Values, origin string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, u, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestSettingsPage(t *testing.T) {
	_, u, dir := newPage(t, "")
	pu, _ := url.Parse(u)
	origin := "http://" + pu.Host

	code, body := get(t, u)
	if code != 200 || !strings.Contains(body, "Directory (tenant) ID") || !strings.Contains(body, "<form") {
		t.Fatalf("GET: %d", code)
	}
	if resp, err := http.Get(u); err != nil || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Errorf("no CSP: %v", err)
	} else {
		resp.Body.Close()
	}
	if code, _ := get(t, "http://"+pu.Host+"/settings/wrong"); code != 404 {
		t.Errorf("wrong path: %d", code)
	}
	// A rebinding attack arrives with another host name.
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	req.Host = "evil.example:" + pu.Port()
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("wrong host: %v %v", resp, err)
	}
	good := url.Values{"tenant": {pageTenant}, "client_id": {pageClient}, "api_scope": {"api://" + pageClient + "/ssh.login"},
		"principals": {"root claude"}, "action": {"save"}}
	if code, _ := post(t, u, good, "http://evil.example"); code != http.StatusForbidden {
		t.Errorf("cross-site post: %d", code)
	}
	for _, bad := range []string{"null", ""} {
		if code, _ := post(t, u, good, bad); code != http.StatusForbidden {
			t.Errorf("post with Origin %q: %d", bad, code)
		}
	}
	// What a browser sends from the page itself.
	req, _ = http.NewRequest(http.MethodPost, u, strings.NewReader(url.Values{"action": {"save"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Origin", origin)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("Sec-Fetch-Site cross-site: %v %v", resp, err)
	}
	if _, err := os.Stat(filepath.Join(dir, settings.FileName)); err == nil {
		t.Fatal("cross-site post saved")
	}

	// A bad value: nothing saved, the typed values come back, with the error.
	bad := url.Values{"tenant": {"contoso.com"}, "client_id": {pageClient}, "action": {"save"}}
	code, body = post(t, u, bad, origin)
	if code != 200 || !strings.Contains(body, "isn&#39;t a GUID") || !strings.Contains(body, `value="contoso.com"`) {
		t.Errorf("bad tenant: %d\n%s", code, body)
	}
	if _, err := os.Stat(filepath.Join(dir, settings.FileName)); err == nil {
		t.Fatal("saved despite an error")
	}

	if resp, err := http.Get(u); err != nil || resp.Header.Get("Referrer-Policy") != "same-origin" {
		t.Errorf("Referrer-Policy: %v", err)
	} else {
		resp.Body.Close()
	}
	code, body = post(t, u, good, origin)
	if code != 200 || !strings.Contains(body, "Saved.") {
		t.Fatalf("save: %d\n%s", code, body)
	}
	r, _ := settings.Load(dir)
	if r.Tenant != pageTenant || r.ClientID != pageClient || strings.Join(r.Principals, " ") != "root claude" || !r.Complete() {
		t.Errorf("saved %+v", r)
	}
}

// Policy values are shown read-only and can't be overwritten.
func TestSettingsPagePolicy(t *testing.T) {
	_, u, dir := newPage(t, `{"tenant_id":"`+pageTenant+`"}`)
	pu, _ := url.Parse(u)
	_, body := get(t, u)
	if !strings.Contains(body, "Set by your organisation") || !strings.Contains(body, `value="`+pageTenant+`"`) {
		t.Errorf("locked field not shown")
	}
	post(t, u, url.Values{"tenant": {pageClient}, "action": {"save"}}, "http://"+pu.Host)
	if r, _ := settings.Load(dir); r.Tenant != pageTenant {
		t.Errorf("policy overridden: %s", r.Tenant)
	}
	if s, _ := settings.ReadUser(dir); s.Tenant != "" {
		t.Errorf("locked value saved to the user's file: %s", s.Tenant)
	}
}

// Values from a lower source show as what an empty box means.
func TestSettingsPageInherited(t *testing.T) {
	_, u, _ := newPage(t, "")
	t.Setenv("SHOOSSH_CLIENT_ID", pageClient)
	_, body := get(t, u)
	if !strings.Contains(body, `placeholder="`+pageClient+`"`) || !strings.Contains(body, "from an environment variable") {
		t.Errorf("inherited value not shown")
	}
}

// Where accounts are required, Save and sign in asks for them first.
func TestSettingsPageRequiresAccounts(t *testing.T) {
	old := requireAccounts
	requireAccounts = true
	t.Cleanup(func() { requireAccounts = old })
	p, u, _ := newPage(t, "")
	pu, _ := url.Parse(u)
	_, body := get(t, u)
	if !strings.Contains(body, "Required: your Windows user name") {
		t.Error("accounts not marked required")
	}
	form := url.Values{"tenant": {pageTenant}, "client_id": {pageClient}, "api_scope": {"api://" + pageClient + "/ssh.login"}, "action": {"save-sign-in"}}
	_, body = post(t, u, form, "http://"+pu.Host)
	if !strings.Contains(body, "Enter at least one account") || strings.Contains(body, "Signing in") {
		t.Errorf("signed in without accounts:\n%s", body)
	}
	if _, err := p.t.signInOptions(); !errors.Is(err, errNoSettings) {
		t.Errorf("signInOptions without accounts: %v", err)
	}
	form.Set("principals", "claude root")
	form.Set("action", "save")
	post(t, u, form, "http://"+pu.Host)
	if p.t.accountsMissing() {
		t.Error("still missing after saving accounts")
	}
}

// The page shows what's installed and where its files are.
func TestSettingsPageAbout(t *testing.T) {
	old := version
	version = "0.1.99"
	t.Cleanup(func() { version = old })
	_, u, _ := newPage(t, "")
	_, body := get(t, u)
	for _, want := range []string{"<dt>Version</dt><dd>0.1.99</dd>", "<dt>Settings</dt>", "settings.json", "tray.log", runtime.Version()} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
}
