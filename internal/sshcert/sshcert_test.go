package sshcert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestCertificateCarriesTokenAndChecksOut(t *testing.T) {
	key := newKey(t)
	exp := time.Now().Add(time.Hour).Truncate(time.Second)
	cert, err := New(key, Options{
		AccessToken: "header.payload.sig",
		KeyID:       "user@example.com",
		ValidBefore: exp,
	})
	if err != nil {
		t.Fatal(err)
	}

	if cert.Key.Type() != ssh.KeyAlgoECDSA256 {
		t.Errorf("key type %s", cert.Key.Type())
	}
	if time.Unix(int64(cert.ValidBefore), 0) != exp {
		t.Errorf("ValidBefore = %v, want token expiry %v", time.Unix(int64(cert.ValidBefore), 0), exp)
	}
	tok, err := Token(cert)
	if err != nil || tok != "header.payload.sig" {
		t.Fatalf("Token() = %q, %v", tok, err)
	}

	// What sshd does after the verifier answers
	// cert-authority,principals="shoossh" <cert key>: trust the cert's own
	// key as CA, then check the principal, validity and signature.
	checker := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			return string(auth.Marshal()) == string(cert.Key.Marshal())
		},
	}
	if len(cert.ValidPrincipals) != 1 || cert.ValidPrincipals[0] != Principal {
		t.Errorf("principals %v, want only %q", cert.ValidPrincipals, Principal)
	}
	if err := checker.CheckCert(Principal, cert); err != nil {
		t.Errorf("CheckCert(%s): %v", Principal, err)
	}

	// The certificate survives the authorized_keys / -cert.pub text format.
	line := ssh.MarshalAuthorizedKey(cert)
	parsed, _, _, _, err := ssh.ParseAuthorizedKey(line)
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := Token(parsed.(*ssh.Certificate)); err != nil || tok != "header.payload.sig" {
		t.Errorf("after round trip: %q, %v", tok, err)
	}
	if !strings.HasPrefix(string(line), "ecdsa-sha2-nistp256-cert-v01@openssh.com ") {
		t.Errorf("cert line starts %q", string(line)[:40])
	}
}

func TestTokenRejectsCertificateSignedByAnotherKey(t *testing.T) {
	userKey, caKey := newKey(t), newKey(t)
	cert, err := New(userKey, Options{AccessToken: "t", ValidBefore: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := ssh.NewSignerFromSigner(caKey)
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	if _, err := Token(cert); err == nil {
		t.Error("expected an error for a certificate signed by a different key")
	}
}

func TestExpiredTokenRefused(t *testing.T) {
	_, err := New(newKey(t), Options{AccessToken: "t", ValidBefore: time.Now().Add(-time.Minute)})
	if err == nil {
		t.Error("expected an error for an expired token")
	}
}
