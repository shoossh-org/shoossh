package entra

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// idTokenServer serves a discovery document and key set, and signs ID
// tokens, for verifyIDToken's checks.
type idTokenServer struct {
	t    *testing.T
	srv  *httptest.Server
	key  *rsa.PrivateKey
	doc  map[string]any
	keys []jose.JSONWebKey
}

func newIDTokenServer(t *testing.T) *idTokenServer {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s := &idTokenServer{t: t, key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("/t/v2.0/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, s.doc)
	})
	mux.HandleFunc("/t/keys", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, jose.JSONWebKeySet{Keys: s.keys})
	})
	s.srv = httptest.NewServer(mux)
	t.Cleanup(s.srv.Close)
	s.doc = map[string]any{
		"issuer":                                s.issuer(),
		"authorization_endpoint":                s.srv.URL + "/t/authorize",
		"token_endpoint":                        s.srv.URL + "/t/token",
		"jwks_uri":                              s.srv.URL + "/t/keys",
		"id_token_signing_alg_values_supported": []string{"RS256"},
	}
	s.keys = []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}
	return s
}

func (s *idTokenServer) issuer() string { return s.srv.URL + "/t/v2.0" }

func (s *idTokenServer) claims() map[string]any {
	now := time.Now()
	return map[string]any{
		"iss": s.issuer(), "aud": "client-1", "sub": "user-sub", "nonce": "n1",
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"name": "Test User", "preferred_username": "u@example.com", "tid": "t", "oid": "o",
	}
}

func (s *idTokenServer) sign(c map[string]any, alg jose.SignatureAlgorithm, key any, kid string) string {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: jose.JSONWebKey{Key: key, KeyID: kid}}, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	payload, _ := json.Marshal(c)
	jws, err := signer.Sign(payload)
	if err != nil {
		s.t.Fatal(err)
	}
	out, _ := jws.CompactSerialize()
	return out
}

func (s *idTokenServer) verify(token, accessToken string) (*IDClaims, error) {
	ctx := context.Background()
	p, err := discover(ctx, http.DefaultClient, s.issuer())
	if err != nil {
		return nil, err
	}
	return verifyIDToken(ctx, http.DefaultClient, p, "client-1", "n1", token, accessToken, time.Now())
}

func TestVerifyIDToken(t *testing.T) {
	s := newIDTokenServer(t)
	good, err := s.verify(s.sign(s.claims(), jose.RS256, s.key, "k1"), "")
	if err != nil {
		t.Fatalf("good token: %v", err)
	}
	if good.Subject != "user-sub" || good.PreferredUsername != "u@example.com" || good.Name != "Test User" || good.TenantID != "t" || good.ObjectID != "o" {
		t.Errorf("claims %+v", good)
	}

	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	cases := []struct {
		name   string
		change func(map[string]any)
		alg    jose.SignatureAlgorithm
		key    any
		kid    string
		want   string
	}{
		{"wrong nonce", func(c map[string]any) { c["nonce"] = "other" }, "", nil, "", "nonce"},
		{"no nonce", func(c map[string]any) { delete(c, "nonce") }, "", nil, "", "nonce"},
		{"other audience", func(c map[string]any) { c["aud"] = "client-2" }, "", nil, "", "aud"},
		{"other issuer", func(c map[string]any) { c["iss"] = "https://evil.example/v2.0" }, "", nil, "", "iss"},
		{"expired", func(c map[string]any) { c["exp"] = now.Add(-2 * time.Minute).Unix() }, "", nil, "", "exp"},
		{"issued in the future", func(c map[string]any) { c["iat"] = now.Add(5 * time.Minute).Unix() }, "", nil, "", "future"},
		{"no exp", func(c map[string]any) { delete(c, "exp") }, "", nil, "", "exp"},
		{"no subject", func(c map[string]any) { delete(c, "sub") }, "", nil, "", "subject"},
		{"several audiences, no azp", func(c map[string]any) { c["aud"] = []string{"client-1", "client-2"} }, "", nil, "", "azp"},
		{"azp for another client", func(c map[string]any) { c["azp"] = "client-2" }, "", nil, "", "issued to"},
		{"unknown key ID", nil, jose.RS256, s.key, "k9", "doesn't list"},
		{"signed by another key", nil, jose.RS256, other, "k1", "signature"},
		{"HMAC", nil, jose.HS256, []byte("01234567890123456789012345678901"), "k1", "algorithm"},
		{"algorithm not offered", nil, jose.ES256, ec, "k1", "algorithm"},
	}
	for _, tc := range cases {
		c := s.claims()
		if tc.change != nil {
			tc.change(c)
		}
		alg, key, kid := tc.alg, tc.key, tc.kid
		if alg == "" {
			alg, key, kid = jose.RS256, s.key, "k1"
		}
		_, err := s.verify(s.sign(c, alg, key, kid), "")
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}

	// Several audiences with azp for this client is fine.
	c := s.claims()
	c["aud"], c["azp"] = []string{"client-1", "client-2"}, "client-1"
	if _, err := s.verify(s.sign(c, jose.RS256, s.key, "k1"), ""); err != nil {
		t.Errorf("azp for this client: %v", err)
	}
}

func TestVerifyIDTokenAtHash(t *testing.T) {
	s := newIDTokenServer(t)
	h, _ := tokenHash("the-access-token", jose.RS256)
	c := s.claims()
	c["at_hash"] = h
	tok := s.sign(c, jose.RS256, s.key, "k1")
	if _, err := s.verify(tok, "the-access-token"); err != nil {
		t.Errorf("matching at_hash: %v", err)
	}
	if _, err := s.verify(tok, "another-access-token"); err == nil || !strings.Contains(err.Error(), "at_hash") {
		t.Errorf("mismatched at_hash: %v", err)
	}
}

// RFC-style check of at_hash: the left half of SHA-256, base64url.
func TestTokenHash(t *testing.T) {
	// From the OpenID Connect Core spec's example (appendix A.3).
	got, err := tokenHash("jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y", jose.RS256)
	if err != nil || got != "77QmUPtjPfzWtF2AnpK9RQ" {
		t.Errorf("tokenHash = %q, %v", got, err)
	}
	if _, err := tokenHash("x", "none"); err == nil {
		t.Error("hashed for alg none")
	}
}

func TestDiscover(t *testing.T) {
	s := newIDTokenServer(t)
	ctx := context.Background()
	if _, err := discover(ctx, http.DefaultClient, s.issuer()); err != nil {
		t.Fatalf("good document: %v", err)
	}
	for name, change := range map[string]func(){
		"issuer mismatch":     func() { s.doc["issuer"] = "https://login.example/other/v2.0" },
		"token endpoint away": func() { s.doc["token_endpoint"] = "https://evil.example/token" },
		"keys away":           func() { s.doc["jwks_uri"] = "https://evil.example/keys" },
		"authorize away":      func() { s.doc["authorization_endpoint"] = "https://evil.example/authorize" },
		"no token endpoint":   func() { delete(s.doc, "token_endpoint") },
	} {
		saved := map[string]any{}
		for k, v := range s.doc {
			saved[k] = v
		}
		change()
		if _, err := discover(ctx, http.DefaultClient, s.issuer()); err == nil {
			t.Errorf("%s: accepted", name)
		}
		s.doc = saved
	}
	// No algorithms listed: RS256, OpenID Connect's default.
	p := &provider{}
	if a := p.signingAlgs(); len(a) != 1 || a[0] != jose.RS256 {
		t.Errorf("default algs %v", a)
	}
	p.IDTokenAlgs = []string{"none", "HS256"}
	if a := p.signingAlgs(); len(a) != 0 {
		t.Errorf("accepted %v", a)
	}
}

// RFC 7636, appendix B.
func TestPKCEChallenge(t *testing.T) {
	if got := pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"); got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Errorf("pkceChallenge = %s", got)
	}
}
