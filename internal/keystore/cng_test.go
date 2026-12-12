package keystore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

// eccPublicBlob builds the BCRYPT_ECCPUBLIC_BLOB Windows would export.
func eccPublicBlob(t *testing.T, pub *ecdsa.PublicKey) []byte {
	t.Helper()
	point, err := pub.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatal(err)
	}
	blob := make([]byte, 8)
	binary.LittleEndian.PutUint32(blob[0:], bcryptECDSAPublicP256Magic)
	binary.LittleEndian.PutUint32(blob[4:], p256Size)
	return append(blob, point[1:]...)
}

func TestParseECCPublicBlob(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	got, err := parseECCPublicBlob(eccPublicBlob(t, &k.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(&k.PublicKey) {
		t.Error("parsed key differs from the original")
	}

	bad := eccPublicBlob(t, &k.PublicKey)
	binary.LittleEndian.PutUint32(bad[0:], 0x32534345) // ECS2: P-256 private
	if _, err := parseECCPublicBlob(bad); err == nil {
		t.Error("accepted the wrong magic")
	}
	if _, err := parseECCPublicBlob(eccPublicBlob(t, &k.PublicKey)[:40]); err == nil {
		t.Error("accepted a truncated blob")
	}
	offCurve := eccPublicBlob(t, &k.PublicKey)
	offCurve[len(offCurve)-1] ^= 1
	if _, err := parseECCPublicBlob(offCurve); err == nil {
		t.Error("accepted a point that isn't on the curve")
	}
}

// A CNG-format signature, converted, verifies with Go's ECDSA.
func TestRawToASN1(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	digest := sha256.Sum256([]byte("login request"))
	for i := 0; i < 50; i++ { // r and s often have leading zero bytes
		der, err := ecdsa.SignASN1(rand.Reader, k, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		raw := asn1ToRaw(t, der)
		back, err := rawToASN1(raw)
		if err != nil {
			t.Fatal(err)
		}
		if !ecdsa.VerifyASN1(&k.PublicKey, digest[:], back) {
			t.Fatalf("converted signature doesn't verify (raw %x)", raw)
		}
	}
	if _, err := rawToASN1(make([]byte, 64)); err == nil {
		t.Error("accepted r = s = 0")
	}
	if _, err := rawToASN1(make([]byte, 63)); err == nil {
		t.Error("accepted an odd-length signature")
	}
}

// asn1ToRaw produces what NCryptSignHash returns: r || s, 32 bytes each.
func asn1ToRaw(t *testing.T, der []byte) []byte {
	t.Helper()
	var sig struct{ R, S []byte }
	// Minimal DER walk: SEQUENCE { INTEGER r, INTEGER s }.
	p := der[2:]
	for _, dst := range []*[]byte{&sig.R, &sig.S} {
		n := int(p[1])
		v := p[2 : 2+n]
		for len(v) > 0 && v[0] == 0 {
			v = v[1:]
		}
		*dst = v
		p = p[2+n:]
	}
	raw := make([]byte, 64)
	copy(raw[32-len(sig.R):32], sig.R)
	copy(raw[64-len(sig.S):], sig.S)
	return raw
}
