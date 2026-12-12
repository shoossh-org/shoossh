package agent

import (
	"bytes"
	"encoding/binary"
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
