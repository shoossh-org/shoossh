package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"testing"

	sshagent "golang.org/x/crypto/ssh/agent"
)

// serveOne answers one length-prefixed request, as Pageant clients send.
func TestServeOne(t *testing.T) {
	a, err := New(newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	// SSH_AGENTC_REQUEST_IDENTITIES (11), with no certificate yet.
	reply := serveOne(a, []byte{0, 0, 0, 1, 11})
	if len(reply) < 9 || int(binary.BigEndian.Uint32(reply)) != len(reply)-4 || reply[4] != 12 {
		t.Fatalf("reply % x", reply)
	}
	if !bytes.Equal(reply[5:9], []byte{0, 0, 0, 0}) {
		t.Errorf("listed keys before there's a certificate: % x", reply)
	}
	var _ sshagent.ExtendedAgent = a
}

// obfuscate frames the padded string as PuTTY's capi_obfuscate_string
// does; with protect left out, the hash is of the plain padded bytes.
func TestObfuscate(t *testing.T) {
	var seen []byte
	got, err := obfuscate("Pageant", func(b []byte) error { seen = append([]byte(nil), b...); return nil })
	if err != nil {
		t.Fatal(err)
	}
	want := append([]byte("Pageant"), make([]byte, 9)...) // NUL-padded to 16
	if !bytes.Equal(seen, want) {
		t.Errorf("protected % x, want % x", seen, want)
	}
	h := sha256.Sum256(append([]byte{0, 0, 0, 16}, want...))
	if got != hex.EncodeToString(h[:]) {
		t.Errorf("got %s", got)
	}
	// Exactly 16 bytes with the NUL needs a second block.
	obfuscate("0123456789abcdef", func(b []byte) error { seen = b; return nil })
	if len(seen) != 32 {
		t.Errorf("16-byte string padded to %d", len(seen))
	}
}
