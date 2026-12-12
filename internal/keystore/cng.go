package keystore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

// Conversions between Windows CNG formats and Go's. They are kept free of
// Windows calls so they can be tested on any platform.

const (
	// bcryptECDSAPublicP256Magic is BCRYPT_ECDSA_PUBLIC_P256_MAGIC ("ECS1").
	bcryptECDSAPublicP256Magic = 0x31534345
	p256Size                   = 32
)

// parseECCPublicBlob parses a BCRYPT_ECCPUBLIC_BLOB for a P-256 key: a
// BCRYPT_ECCKEY_BLOB header (magic, key size, little-endian) followed by X and
// Y, big-endian.
func parseECCPublicBlob(blob []byte) (*ecdsa.PublicKey, error) {
	if len(blob) < 8 {
		return nil, errors.New("cng: public key blob too short")
	}
	magic := binary.LittleEndian.Uint32(blob[0:4])
	size := binary.LittleEndian.Uint32(blob[4:8])
	if magic != bcryptECDSAPublicP256Magic {
		return nil, fmt.Errorf("cng: public key blob magic %#x is not ECDSA P-256", magic)
	}
	if size != p256Size || len(blob) != 8+2*p256Size {
		return nil, fmt.Errorf("cng: public key blob has key size %d and length %d", size, len(blob))
	}
	// Uncompressed point: 0x04 || X || Y. ParseUncompressedPublicKey checks
	// the point is on the curve.
	point := append([]byte{4}, blob[8:]...)
	return ecdsa.ParseUncompressedPublicKey(ellipticP256(), point)
}

// rawToASN1 converts a CNG ECDSA signature, r || s with each half big-endian
// and the size of the curve, into the ASN.1 DER SEQUENCE { r, s } that
// crypto.Signer callers expect.
func rawToASN1(raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw)%2 != 0 {
		return nil, fmt.Errorf("cng: ECDSA signature has odd length %d", len(raw))
	}
	half := len(raw) / 2
	r := new(big.Int).SetBytes(raw[:half])
	s := new(big.Int).SetBytes(raw[half:])
	if r.Sign() == 0 || s.Sign() == 0 {
		return nil, errors.New("cng: ECDSA signature has a zero component")
	}
	var b cryptobyte.Builder
	b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1BigInt(r)
		b.AddASN1BigInt(s)
	})
	return b.Bytes()
}

func ellipticP256() elliptic.Curve { return elliptic.P256() }
