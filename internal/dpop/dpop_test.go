package dpop

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
)

func testProver(t *testing.T) *Prover {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewProver(key)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func parseProof(t *testing.T, proof string) (Claims, *jose.JSONWebKey) {
	t.Helper()
	jws, err := jose.ParseSigned(proof, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	h := jws.Signatures[0].Header
	if typ := h.ExtraHeaders[jose.HeaderType]; typ != ProofType {
		t.Errorf("typ = %v", typ)
	}
	if h.JSONWebKey == nil || !h.JSONWebKey.IsPublic() {
		t.Fatal("proof must embed a public JWK")
	}
	payload, err := jws.Verify(h.JSONWebKey)
	if err != nil {
		t.Fatalf("proof signature: %v", err)
	}
	var c Claims
	if err := json.Unmarshal(payload, &c); err != nil {
		t.Fatal(err)
	}
	return c, h.JSONWebKey
}

func TestProofClaims(t *testing.T) {
	p := testProver(t)
	proof, err := p.Proof("post", "https://login.example.com/t/oauth2/v2.0/token?x=1#frag", "n1", "the-token")
	if err != nil {
		t.Fatal(err)
	}
	c, jwk := parseProof(t, proof)
	if c.HTM != "POST" || c.HTU != "https://login.example.com/t/oauth2/v2.0/token" || c.Nonce != "n1" || c.JTI == "" || c.IAT == 0 {
		t.Errorf("claims = %+v", c)
	}
	sum := sha256.Sum256([]byte("the-token"))
	if c.ATH != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Errorf("ath = %q", c.ATH)
	}
	if got, _ := Thumbprint(jwk); got != p.Thumbprint() {
		t.Errorf("embedded key thumbprint %q != prover thumbprint %q", got, p.Thumbprint())
	}

	again, _ := p.Proof("POST", "https://login.example.com/t", "", "")
	c2, _ := parseProof(t, again)
	if c2.JTI == c.JTI {
		t.Error("jti must be unique per proof")
	}
	if c2.ATH != "" || c2.Nonce != "" {
		t.Error("ath and nonce must be omitted when not given")
	}
}

func TestTransportOnlySignsTokenEndpointPOSTs(t *testing.T) {
	var gotProof []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotProof = append(gotProof, r.Method+" "+r.URL.Path+" "+r.Header.Get(Header))
	}))
	defer srv.Close()

	tr := &Transport{Prover: testProver(t)}
	if err := tr.SetTokenEndpoint(srv.URL + "/token"); err != nil {
		t.Fatal(err)
	}
	c := tr.Client()
	_, _ = c.Get(srv.URL + "/token")
	_, _ = c.Post(srv.URL+"/other", "text/plain", strings.NewReader("x"))
	_, _ = c.Post(srv.URL+"/token", "text/plain", strings.NewReader("x"))

	if len(gotProof) != 3 {
		t.Fatalf("requests = %v", gotProof)
	}
	for i, want := range []bool{false, false, true} {
		has := !strings.HasSuffix(gotProof[i], " ")
		if has != want {
			t.Errorf("request %d (%s): proof present = %v, want %v", i, gotProof[i], has, want)
		}
	}
}

func TestTransportNonceRetry(t *testing.T) {
	var nonces []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proof := r.Header.Get(Header)
		jws, _ := jose.ParseSigned(proof, []jose.SignatureAlgorithm{jose.ES256})
		var c Claims
		_ = json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &c)
		nonces = append(nonces, c.Nonce)
		body := make([]byte, 64)
		n, _ := r.Body.Read(body)
		if string(body[:n]) != "grant_type=x" {
			t.Errorf("retried body = %q", body[:n])
		}
		if c.Nonce != "abc" {
			w.Header().Set(NonceHeader, "abc")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"use_dpop_nonce"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	tr := &Transport{Prover: testProver(t)}
	_ = tr.SetTokenEndpoint(srv.URL + "/token")
	resp, err := tr.Client().Post(srv.URL+"/token", "application/x-www-form-urlencoded", strings.NewReader("grant_type=x"))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d after retry", resp.StatusCode)
	}
	if len(nonces) != 2 || nonces[0] != "" || nonces[1] != "abc" {
		t.Errorf("nonces sent = %q", nonces)
	}
}

func TestTransportRefusesTokenEndpointRedirect(t *testing.T) {
	var reachedOther bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reachedOther = true }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	tr := &Transport{Prover: testProver(t)}
	_ = tr.SetTokenEndpoint(srv.URL + "/token")
	_, err := tr.Client().Post(srv.URL+"/token", "text/plain", strings.NewReader("refresh_token=secret"))
	if !errors.Is(err, ErrEndpointRedirect) {
		t.Errorf("err = %v, want ErrEndpointRedirect", err)
	}
	if reachedOther {
		t.Error("request body was forwarded to the redirect target")
	}
}

func TestSameEndpointNormalization(t *testing.T) {
	a, _ := url.Parse("HTTPS://Login.Example.com:443/t/token")
	b, _ := url.Parse("https://login.example.com/t/token?q=1")
	c, _ := url.Parse("https://login.example.com/t/token2")
	if !sameEndpoint(a, b) {
		t.Error("expected equal after normalization")
	}
	if sameEndpoint(a, c) {
		t.Error("different paths must differ")
	}
}
