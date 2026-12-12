// Package agent is the shoossh SSH agent: it holds the current shoossh
// certificate, signs SSH logins with the key, and renews the certificate
// before it expires.
package agent

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// ErrReadOnly is returned for requests that would change the agent's keys.
// The agent only ever holds the shoossh certificate.
var ErrReadOnly = errors.New("the shoossh agent is read-only")

// Agent is an ssh-agent that offers one identity: the current shoossh
// certificate. The private key is used only through a crypto.Signer, so a
// TPM-backed key works unchanged and never leaves the agent.
type Agent struct {
	now func() time.Time

	mu     sync.RWMutex
	signer ssh.Signer
	cert   *ssh.Certificate
}

var _ sshagent.ExtendedAgent = (*Agent)(nil)

// New returns an agent that signs with key. It offers nothing until
// SetCertificate is called.
func New(key crypto.Signer) (*Agent, error) {
	signer, err := ssh.NewSignerFromSigner(key)
	if err != nil {
		return nil, err
	}
	return &Agent{signer: signer, now: time.Now}, nil
}

// SetCertificate replaces the certificate the agent offers. The certificate
// must be for the agent's key.
func (a *Agent) SetCertificate(cert *ssh.Certificate) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !bytes.Equal(cert.Key.Marshal(), a.signer.PublicKey().Marshal()) {
		return errors.New("agent: certificate is for a different key")
	}
	a.cert = cert
	return nil
}

// SetIdentity replaces both the key and the certificate, for when signing in
// again created a new key (such as moving from a software key to the TPM).
// The certificate must be for key.
func (a *Agent) SetIdentity(key crypto.Signer, cert *ssh.Certificate) error {
	signer, err := ssh.NewSignerFromSigner(key)
	if err != nil {
		return err
	}
	if !bytes.Equal(cert.Key.Marshal(), signer.PublicKey().Marshal()) {
		return errors.New("agent: certificate is for a different key")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.signer, a.cert = signer, cert
	return nil
}

// identity returns the current certificate, if it hasn't expired, and the
// key it is for.
func (a *Agent) identity() (ssh.Signer, *ssh.Certificate) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.cert == nil || a.now().Unix() >= int64(a.cert.ValidBefore) {
		return a.signer, nil
	}
	return a.signer, a.cert
}

// Certificate returns the current certificate, or nil if there is none or it
// has expired.
func (a *Agent) Certificate() *ssh.Certificate {
	_, cert := a.identity()
	return cert
}

// List implements agent.Agent. It offers only a current certificate; an
// expired one is withdrawn rather than offered to be refused.
func (a *Agent) List() ([]*sshagent.Key, error) {
	cert := a.Certificate()
	if cert == nil {
		return nil, nil
	}
	return []*sshagent.Key{{
		Format:  cert.Type(),
		Blob:    cert.Marshal(),
		Comment: "shoossh " + cert.KeyId,
	}}, nil
}

// Sign implements agent.Agent.
func (a *Agent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

// SignWithFlags implements agent.ExtendedAgent. It signs only for the current
// certificate or its key.
func (a *Agent) SignWithFlags(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	signer, cert := a.identity()
	if cert == nil {
		return nil, errors.New("agent: no current shoossh certificate")
	}
	blob := key.Marshal()
	if !bytes.Equal(blob, cert.Marshal()) && !bytes.Equal(blob, signer.PublicKey().Marshal()) {
		return nil, errors.New("agent: unknown key")
	}
	if flags&(sshagent.SignatureFlagRsaSha256|sshagent.SignatureFlagRsaSha512) != 0 {
		return nil, fmt.Errorf("agent: RSA signature flags requested for a %s key", signer.PublicKey().Type())
	}
	return signer.Sign(rand.Reader, data)
}

// Signers implements agent.Agent. The agent never hands out its key.
func (a *Agent) Signers() ([]ssh.Signer, error) { return nil, ErrReadOnly }

// Add implements agent.Agent.
func (a *Agent) Add(sshagent.AddedKey) error { return ErrReadOnly }

// Remove implements agent.Agent.
func (a *Agent) Remove(ssh.PublicKey) error { return ErrReadOnly }

// RemoveAll implements agent.Agent.
func (a *Agent) RemoveAll() error { return ErrReadOnly }

// Lock implements agent.Agent.
func (a *Agent) Lock([]byte) error { return ErrReadOnly }

// Unlock implements agent.Agent.
func (a *Agent) Unlock([]byte) error { return ErrReadOnly }

// Extension implements agent.ExtendedAgent.
func (a *Agent) Extension(string, []byte) ([]byte, error) {
	return nil, sshagent.ErrExtensionUnsupported
}
