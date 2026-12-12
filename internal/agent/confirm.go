package agent

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// ConfirmMode says which signing requests the user is asked about first.
type ConfirmMode string

const (
	// ConfirmNone signs without asking, as before.
	ConfirmNone ConfirmMode = "none"
	// ConfirmForwarded asks about requests the client says are forwarded
	// from a server.
	ConfirmForwarded ConfirmMode = "forwarded"
	// ConfirmForwardedOrUnspecified also asks about requests whose client
	// doesn't specify whether they're forwarded: PuTTY, OpenSSH before 8.9,
	// and other SSH libraries.
	ConfirmForwardedOrUnspecified ConfirmMode = "forwarded-or-unspecified"
	// ConfirmAll asks about every request.
	ConfirmAll ConfirmMode = "all"
)

// DefaultConfirmMode applies when the confirm_logins setting isn't set:
// ask about requests forwarded from a server.
const DefaultConfirmMode = ConfirmForwarded

// ParseConfirmMode parses a value; "" gives ConfirmNone, the least strict,
// for a flag that only ever makes the setting stricter.
func ParseConfirmMode(s string) (ConfirmMode, error) {
	switch m := ConfirmMode(strings.ToLower(strings.TrimSpace(s))); m {
	case "":
		return ConfirmNone, nil
	case ConfirmNone, ConfirmForwarded, ConfirmForwardedOrUnspecified, ConfirmAll:
		return m, nil
	}
	return "", fmt.Errorf("%q: confirming logins is all, forwarded-or-unspecified, forwarded or none", s)
}

// SignRequest describes a request to sign, for the user to approve.
type SignRequest struct {
	// User is the account the login is for, if the data is an SSH login.
	User string
	// Login is false when the data isn't an SSH login request, such as a
	// request to sign a file.
	Login bool
	// Forwarded: the client said it is forwarding this request from a
	// server. Bound: the client said anything at all; when false, whether
	// it's forwarded is unknown.
	Forwarded, Bound bool
	// Host is the host key of the server being logged in to, and Via that
	// of the server a forwarded request comes from; nil if not known.
	Host, Via ssh.PublicKey
}

// ConfirmFunc asks the user whether to sign. It must return false if it
// can't ask, and should give up, returning false, after a while.
type ConfirmFunc func(SignRequest) bool

// ErrDenied is returned when the user refused, or wasn't asked in time.
var ErrDenied = errors.New("agent: the user didn't approve this signature")

// SetConfirm sets which requests need the user's approval, and how to ask.
// It can be changed while the agent runs, such as when settings change.
func (a *Agent) SetConfirm(mode ConfirmMode, ask ConfirmFunc) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.confirmMode, a.ask = mode, ask
}

// needsConfirm reports whether r must be approved under mode.
func needsConfirm(mode ConfirmMode, r SignRequest) bool {
	switch mode {
	case ConfirmAll:
		return true
	case ConfirmForwardedOrUnspecified:
		return r.Forwarded || !r.Bound
	case ConfirmForwarded:
		return r.Forwarded
	}
	return false
}

// Conn returns the agent as one client connection sees it. Whether a
// request is forwarded is told per connection, by the session-bind
// extension, so each connection needs its own.
func (a *Agent) Conn() sshagent.ExtendedAgent { return &conn{Agent: a} }

// conn is one client connection to the agent.
type conn struct {
	*Agent
	mu    sync.Mutex
	binds []sessionBind
}

type sessionBind struct {
	hostKey    ssh.PublicKey
	forwarding bool
}

// sessionBindExt is OpenSSH's session-bind@openssh.com: from OpenSSH 8.9,
// ssh tells the agent which server each connection is for, proved by that
// server's signature, and whether it is forwarding requests from it.
const sessionBindExt = "session-bind@openssh.com"

// Extension handles session-bind itself, and passes on the rest.
func (c *conn) Extension(name string, contents []byte) ([]byte, error) {
	if name != sessionBindExt {
		return c.Agent.Extension(name, contents)
	}
	var msg struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}
	if err := ssh.Unmarshal(contents, &msg); err != nil {
		return nil, fmt.Errorf("agent: session-bind: %w", err)
	}
	key, err := ssh.ParsePublicKey(msg.HostKey)
	if err != nil {
		return nil, fmt.Errorf("agent: session-bind host key: %w", err)
	}
	sig := new(ssh.Signature)
	if err := ssh.Unmarshal(msg.Signature, sig); err != nil {
		return nil, fmt.Errorf("agent: session-bind signature: %w", err)
	}
	if err := key.Verify(msg.SessionID, sig); err != nil {
		return nil, fmt.Errorf("agent: session-bind signature doesn't verify: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.binds) >= 16 {
		return nil, errors.New("agent: too many session-binds on one connection")
	}
	c.binds = append(c.binds, sessionBind{key, msg.Forwarding})
	return []byte{agentSuccess}, nil
}

// Sign implements agent.Agent.
func (c *conn) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return c.SignWithFlags(key, data, 0)
}

// SignWithFlags asks the user first, if the mode says so.
func (c *conn) SignWithFlags(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	c.Agent.mu.RLock()
	mode, ask := c.Agent.confirmMode, c.Agent.ask
	c.Agent.mu.RUnlock()
	if mode != "" && mode != ConfirmNone {
		r := c.request(data)
		if needsConfirm(mode, r) {
			if c.Certificate() == nil {
				// Nothing to sign with: don't ask for nothing.
				return c.Agent.SignWithFlags(key, data, flags)
			}
			if ask == nil || !c.Agent.approve(ask, r) {
				return nil, ErrDenied
			}
		}
	}
	return c.Agent.SignWithFlags(key, data, flags)
}

// approve asks one question at a time, so several logins at once queue up
// rather than stacking pop-ups.
func (a *Agent) approve(ask ConfirmFunc, r SignRequest) bool {
	a.askMu.Lock()
	defer a.askMu.Unlock()
	return ask(r)
}

// request describes data for the user, from what this connection was told.
func (c *conn) request(data []byte) SignRequest {
	var r SignRequest
	r.User, r.Login = loginUser(data)
	c.mu.Lock()
	defer c.mu.Unlock()
	r.Bound = len(c.binds) > 0
	for _, b := range c.binds {
		if b.forwarding {
			r.Forwarded = true
			if r.Via == nil {
				r.Via = b.hostKey // the server the request comes from
			}
		}
	}
	if n := len(c.binds); n > 0 && !c.binds[n-1].forwarding {
		r.Host = c.binds[n-1].hostKey // the server being logged in to
	}
	return r
}

// loginUser reads the account from an SSH publickey login request
// (RFC 4252 section 7), the data ssh asks an agent to sign. OpenSSH 8.9 and
// later use publickey-hostbound-v00@openssh.com, which adds the server's
// host key at the end.
func loginUser(data []byte) (user string, ok bool) {
	var req struct {
		SessionID []byte
		Type      byte
		User      string
		Service   string
		Method    string
		HasSig    bool
		Algo      string
		PubKey    []byte
		Rest      []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(data, &req); err != nil || req.Type != 50 || !req.HasSig {
		return "", false
	}
	switch req.Method {
	case "publickey":
	case "publickey-hostbound-v00@openssh.com":
	default:
		return "", false
	}
	return req.User, true
}
