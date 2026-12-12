package verify

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/shoossh-org/shoossh/internal/dpop"
	"github.com/shoossh-org/shoossh/internal/sshcert"
	"golang.org/x/crypto/ssh"
)

const (
	tenant   = "9258c57c-a883-43a3-92b5-fc7759c2d910"
	apiURI   = "api://d0da34b4-4394-4570-a2e8-d9b32a55786e"
	apiID    = "d0da34b4-4394-4570-a2e8-d9b32a55786e"
	clientID = "d0da34b4-4394-4570-a2e8-d9b32a55786e"
	userOID  = "b4fb2217-022d-46c5-8f73-bdad82fdf344"
	userUPN  = "David.Cureton@example.com"
)

type fixture struct {
	t        *testing.T
	entraKey *rsa.PrivateKey
	jwks     *httptest.Server
	fetches  atomic.Int32
	userKey  *ecdsa.PrivateKey
	v        *Verifier
}

func newFixture(t *testing.T, extraConfig string) *fixture {
	t.Helper()
	f := &fixture{t: t}
	var err error
	if f.entraKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	if f.userKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	f.jwks = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.fetches.Add(1)
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &f.entraKey.PublicKey, KeyID: "entra-kid", Use: "sig", Algorithm: "RS256"},
		}})
	}))
	t.Cleanup(f.jwks.Close)

	cfg, err := ParseConfig(strings.NewReader(`
tenant   ` + tenant + `
audience ` + apiURI + `   # v1 tokens
audience ` + apiID + `    # v2 tokens
allow    root   ` + userUPN + `
allow    claude oid:` + userOID + `
jwks_uri ` + f.jwks.URL + `
cache    ` + t.TempDir() + `
` + extraConfig))
	if err != nil {
		t.Fatal(err)
	}
	f.v = New(cfg)
	return f
}

// v1Claims are shaped like the real token Entra issued in testing.
func (f *fixture) v1Claims() map[string]any {
	thumb, _ := dpop.Thumbprint(&jose.JSONWebKey{Key: &f.userKey.PublicKey})
	now := time.Now()
	return map[string]any{
		"aud": apiURI, "iss": "https://sts.windows.net/" + tenant + "/",
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"scp": "ssh.login", "ver": "1.0", "tid": tenant, "oid": userOID,
		"upn": "david.cureton@example.com", "appid": clientID,
		"cnf": map[string]string{"kid": thumb, "xms_ksl": "sw"},
	}
}

func (f *fixture) sign(claims map[string]any, key *rsa.PrivateKey) string {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "entra-kid"}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		f.t.Fatal(err)
	}
	payload, _ := json.Marshal(claims)
	jws, err := signer.Sign(payload)
	if err != nil {
		f.t.Fatal(err)
	}
	s, _ := jws.CompactSerialize()
	return s
}

// offer returns sshd's %k and %t for a certificate carrying token.
func (f *fixture) offer(token string, principals ...string) (keyB64, keyType string) {
	cert, err := sshcert.New(f.userKey, sshcert.Options{
		AccessToken: token, KeyID: "test", Principals: principals, ValidBefore: time.Now().Add(time.Hour),
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(cert.Marshal()), cert.Type()
}

func (f *fixture) check(user string, claims map[string]any) (*Result, error) {
	k, typ := f.offer(f.sign(claims, f.entraKey), user)
	return f.v.Check(context.Background(), user, typ, k)
}

func TestAllowsV1TokenAsRootByUPN(t *testing.T) {
	f := newFixture(t, "")
	res, err := f.check("root", f.v1Claims())
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	// The line sshd gets: trust the certificate's own key, for this user only.
	want := `cert-authority,principals="root" ` + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(mustSSHKey(t, f.userKey))))
	if res.Line != want {
		t.Errorf("line =\n%s\nwant\n%s", res.Line, want)
	}
	if res.OID != userOID {
		t.Errorf("oid = %q", res.OID)
	}
}

func TestAllowsV2TokenByOID(t *testing.T) {
	f := newFixture(t, "")
	c := f.v1Claims()
	c["iss"] = "https://login.microsoftonline.com/" + tenant + "/v2.0"
	c["aud"] = apiID
	c["ver"] = "2.0"
	delete(c, "upn")
	delete(c, "appid")
	c["azp"] = clientID
	c["preferred_username"] = "someone@example.com"
	if _, err := f.check("claude", c); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

func TestDenials(t *testing.T) {
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	strangerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	strangerThumb, _ := dpop.Thumbprint(&jose.JSONWebKey{Key: &strangerKey.PublicKey})

	cases := []struct {
		name   string
		user   string
		mutate func(map[string]any)
		signer *rsa.PrivateKey
		config string
		want   string
	}{
		{name: "user not in policy", user: "bob", want: "policy does not allow"},
		{name: "upn allowed only for root", user: "claude", mutate: func(c map[string]any) { c["oid"] = "00000000-0000-0000-0000-000000000000" }, want: "policy does not allow"},
		{name: "token bound to another key", user: "root", mutate: func(c map[string]any) { c["cnf"] = map[string]string{"kid": strangerThumb} }, want: "cnf mismatch"},
		{name: "unbound bearer token", user: "root", mutate: func(c map[string]any) { delete(c, "cnf") }, want: "cnf mismatch"},
		{name: "forged signature", user: "root", signer: otherKey, want: "signature"},
		{name: "wrong audience", user: "root", mutate: func(c map[string]any) { c["aud"] = "api://something-else" }, want: "audience"},
		{name: "wrong tenant", user: "root", mutate: func(c map[string]any) { c["tid"] = "11111111-1111-1111-1111-111111111111" }, want: "tenant"},
		{name: "untrusted issuer", user: "root", mutate: func(c map[string]any) { c["iss"] = "https://evil.example.com/" }, want: "issuer"},
		{name: "expired", user: "root", mutate: func(c map[string]any) { c["exp"] = time.Now().Add(-10 * time.Minute).Unix() }, want: "expired"},
		{name: "missing scope", user: "root", mutate: func(c map[string]any) { c["scp"] = "User.Read" }, want: "scope"},
		{name: "client not allowed", user: "root", config: "client 22222222-2222-2222-2222-222222222222", want: "client"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, tc.config)
			c := f.v1Claims()
			if tc.mutate != nil {
				tc.mutate(c)
			}
			signer := f.entraKey
			if tc.signer != nil {
				signer = tc.signer
			}
			k, typ := f.offer(f.sign(c, signer), tc.user)
			_, err := f.v.Check(context.Background(), tc.user, typ, k)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestIgnoresKeysThatAreNotShoossh(t *testing.T) {
	f := newFixture(t, "")

	// A plain public key: sshd should fall through to authorized_keys.
	plain := mustSSHKey(t, f.userKey)
	_, err := f.v.Check(context.Background(), "root", plain.Type(), base64.StdEncoding.EncodeToString(plain.Marshal()))
	if !errors.Is(err, ErrNotShoossh) {
		t.Errorf("plain key: err = %v", err)
	}

	// A certificate from a real CA, not self-signed.
	cert, _ := sshcert.New(f.userKey, sshcert.Options{AccessToken: "x", Principals: []string{"root"}, ValidBefore: time.Now().Add(time.Hour)})
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca, _ := ssh.NewSignerFromSigner(caKey)
	_ = cert.SignCert(rand.Reader, ca)
	_, err = f.v.Check(context.Background(), "root", cert.Type(), base64.StdEncoding.EncodeToString(cert.Marshal()))
	if !errors.Is(err, ErrNotShoossh) {
		t.Errorf("CA-signed cert: err = %v", err)
	}
}

func TestRejectsUnsafeUserName(t *testing.T) {
	f := newFixture(t, "")
	k, typ := f.offer(f.sign(f.v1Claims(), f.entraKey), "root")
	if _, err := f.v.Check(context.Background(), `root" evil`, typ, k); err == nil {
		t.Error("expected an error for a user name that could break the output line")
	}
}

func TestSigningKeysAreCached(t *testing.T) {
	f := newFixture(t, "")
	for i := 0; i < 3; i++ {
		if _, err := f.check("root", f.v1Claims()); err != nil {
			t.Fatalf("check %d: %v", i, err)
		}
	}
	if n := f.fetches.Load(); n != 1 {
		t.Errorf("JWKS fetched %d times, want 1", n)
	}
	// Entra unreachable: the cached keys still work.
	f.jwks.Close()
	if _, err := f.check("root", f.v1Claims()); err != nil {
		t.Errorf("with JWKS endpoint down: %v", err)
	}
}

func TestConfigErrors(t *testing.T) {
	for _, bad := range []string{
		"audience api://x",                                   // no tenant
		"tenant not-a-guid\naudience api://x",                // bad tenant
		"tenant " + tenant,                                   // no audience
		"tenant " + tenant + "\naudience a\nallow root",      // allow needs two values
		"tenant " + tenant + "\naudience a\nallow r\"x a@b",  // unsafe principal
		"tenant " + tenant + "\naudience a\nbogus directive", // unknown directive
	} {
		if _, err := ParseConfig(strings.NewReader(bad)); err == nil {
			t.Errorf("config %q: expected an error", bad)
		}
	}
}

func mustSSHKey(t *testing.T, k *ecdsa.PrivateKey) ssh.PublicKey {
	t.Helper()
	p, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// An allow rule can name an app role instead of a user.
func TestAllowByRole(t *testing.T) {
	f := newFixture(t, "allow deploy role:SSH.Deploy\n")
	c := f.v1Claims()
	c["upn"], c["oid"] = "someone.else@example.com", "00000000-0000-0000-0000-000000000001"

	if _, err := f.check("deploy", c); err == nil || !strings.Contains(err.Error(), "token roles: none") {
		t.Errorf("without the role: err = %v", err)
	}
	c["roles"] = []string{"SSH.Other", "SSH.Deploy"}
	res, err := f.check("deploy", c)
	if err != nil {
		t.Fatalf("with the role: %v", err)
	}
	if res.Rule != "role:SSH.Deploy" {
		t.Errorf("rule = %q", res.Rule)
	}
	// Role values are case-sensitive, as Entra issues them.
	c["roles"] = []string{"ssh.deploy"}
	if _, err := f.check("deploy", c); err == nil {
		t.Error("matched a role in the wrong case")
	}
	// The role lets its holders in as that account only.
	c["roles"] = []string{"SSH.Deploy"}
	if _, err := f.check("root", c); err == nil {
		t.Error("the deploy role let someone in as root")
	}
}

// Root can be granted by role, like any account.
func TestRootByRole(t *testing.T) {
	f := newFixture(t, "allow root role:SSH.Admin\n")
	c := f.v1Claims()
	c["upn"], c["oid"] = "admin@example.com", "00000000-0000-0000-0000-000000000002"
	c["roles"] = []string{"SSH.Admin"}
	if res, err := f.check("root", c); err != nil || res.User != "root" {
		t.Fatalf("root by role: %v, %v", res, err)
	}
}

// require_role gates the whole host, on top of the allow rules.
func TestRequireRole(t *testing.T) {
	f := newFixture(t, "require_role SSH.Prod\nrequire_role SSH.Breakglass\n")
	c := f.v1Claims() // allowed as root by UPN, but has no roles

	_, err := f.check("root", c)
	if err == nil || !strings.Contains(err.Error(), "SSH.Prod or SSH.Breakglass") {
		t.Fatalf("no role: err = %v", err)
	}
	c["roles"] = []string{"SSH.Breakglass"} // any one of them is enough
	if _, err := f.check("root", c); err != nil {
		t.Errorf("with one required role: %v", err)
	}
	// The required role doesn't stand in for an allow rule.
	if _, err := f.check("nobody", c); err == nil {
		t.Error("require_role alone let the user in as an account with no allow rule")
	}
}

// v2 tokens carry roles in the same claim.
func TestRoleInV2Token(t *testing.T) {
	f := newFixture(t, "allow ops role:SSH.Ops\n")
	c := f.v1Claims()
	delete(c, "upn")
	c["iss"] = "https://login.microsoftonline.com/" + tenant + "/v2.0"
	c["aud"], c["ver"], c["azp"] = apiID, "2.0", clientID
	delete(c, "appid")
	c["roles"] = []string{"SSH.Ops"}
	if _, err := f.check("ops", c); err != nil {
		t.Errorf("v2 token with role: %v", err)
	}
}

func TestRoleConfigErrors(t *testing.T) {
	_, err := ParseConfig(strings.NewReader("tenant " + tenant + "\naudience " + apiURI + "\nallow root role:\n"))
	if err == nil || !strings.Contains(err.Error(), "role:") {
		t.Errorf("empty role: err = %v", err)
	}
	_, err = ParseConfig(strings.NewReader("tenant " + tenant + "\naudience " + apiURI + "\nrequire_role\n"))
	if err == nil {
		t.Error("require_role without a value was accepted")
	}
}
