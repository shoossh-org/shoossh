package agent

import (
	"bytes"
	"io"

	sshagent "golang.org/x/crypto/ssh/agent"
)

// serveOne runs one agent request, length prefix included, through the
// same code that serves the pipe, and returns the reply with its prefix.
func serveOne(a sshagent.Agent, req []byte) []byte {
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
