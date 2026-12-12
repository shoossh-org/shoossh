package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"

	sshagent "golang.org/x/crypto/ssh/agent"
)

// serveOne runs one agent request, length prefix included, through the
// same code that serves the pipe, and returns the reply with its prefix.
//
// Each request is a connection of its own: a Pageant window message comes
// from any program, so nothing one says about forwarding may carry over to
// the next.
func serveOne(a sshagent.Agent, req []byte) []byte {
	if ag, ok := a.(*Agent); ok {
		a = ag.Conn()
	}
	var out bytes.Buffer
	_ = sshagent.ServeAgent(a, &oneShot{r: bytes.NewReader(req), w: &out})
	return out.Bytes()
}

type oneShot struct {
	r io.Reader
	w io.Writer
}

func (o *oneShot) Read(p []byte) (int, error)  { return o.r.Read(p) }
func (o *oneShot) Write(p []byte) (int, error) { return o.w.Write(p) }

// obfuscate is PuTTY's capi_obfuscate_string, with protect standing in
// for CryptProtectMemory: s, NUL-terminated and zero-padded to a 16-byte
// block, protected in place, then hashed with SHA-256 as an SSH string
// (4-byte big-endian length, then the bytes), as lower-case hex.
func obfuscate(s string, protect func([]byte) error) (string, error) {
	const block = 16 // CRYPTPROTECTMEMORY_BLOCK_SIZE
	n := (len(s) + 1 + block - 1) / block * block
	b := make([]byte, n)
	copy(b, s)
	if err := protect(b); err != nil {
		return "", err
	}
	h := sha256.New()
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(n))
	h.Write(l[:])
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil)), nil
}
