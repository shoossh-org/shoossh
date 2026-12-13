package verify

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/shoossh-org/shoossh/internal/sshcert"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// DefaultSudoRole is the app role sudo needs when the configuration has no
// privileged_role.
const DefaultSudoRole = "SSH.Privileged"

// SudoAgent is the part of an SSH agent CheckSudo uses.
type SudoAgent interface {
	List() ([]*sshagent.Key, error)
	Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error)
}

// CheckSudo decides whether the shoossh agent at the other end of a lets
// user run sudo on host without a password. A certificate from the agent
// must pass every check an SSH login as user would, and also:
//
//   - list the privileged principal (privileged_principal, or
//     shoossh-privileged): it's the privileged certificate;
//   - carry a token holding a privileged role (privileged_role, or
//     SSH.Privileged);
//   - have its key sign a fresh challenge now, so a certificate copied or
//     recorded earlier is no use.
func (v *Verifier) CheckSudo(ctx context.Context, user, host string, a SudoAgent) (*Result, error) {
	keys, err := a.List()
	if err != nil {
		return nil, fmt.Errorf("the SSH agent: %w", err)
	}
	var firstErr error
	for _, k := range keys {
		pub, err := ssh.ParsePublicKey(k.Blob)
		if err != nil {
			continue
		}
		cert, ok := pub.(*ssh.Certificate)
		if !ok {
			continue
		}
		if _, err := sshcert.Token(cert); err != nil {
			continue // not a shoossh certificate
		}
		res, err := v.checkSudoCert(ctx, user, host, cert, a)
		if err == nil {
			return res, nil
		}
		// The ordinary certificate's refusal says least: keep the
		// privileged one's reason if there is one.
		if firstErr == nil || errors.Is(firstErr, ErrPrivilegedCertificate) {
			firstErr = err
		}
	}
	if firstErr == nil {
		firstErr = errors.New("the SSH agent offers no shoossh certificate")
	}
	return nil, firstErr
}

func (v *Verifier) checkSudoCert(ctx context.Context, user, host string, cert *ssh.Certificate, a SudoAgent) (*Result, error) {
	res, err := v.Check(ctx, user, cert.Type(), base64.StdEncoding.EncodeToString(cert.Marshal()))
	if err != nil {
		return nil, err
	}
	principal := v.Config.PrivilegedPrincipal
	if principal == "" {
		principal = sshcert.PrivilegedPrincipal
	}
	if !slices.Contains(cert.ValidPrincipals, principal) {
		return nil, fmt.Errorf("%w: the certificate doesn't list %s", ErrPrivilegedCertificate, principal)
	}
	roles := v.Config.PrivilegedRoles
	if len(roles) == 0 {
		roles = []string{DefaultSudoRole}
	}
	if !slices.ContainsFunc(roles, func(r string) bool { return slices.Contains(res.Roles, r) }) {
		return nil, fmt.Errorf("sudo needs the %s role, which the token doesn't hold (token roles: %s)",
			strings.Join(roles, " or "), describeRoles(res.Roles))
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	data := sshcert.SudoChallenge{Host: host, User: user, Nonce: nonce}.Marshal()
	sig, err := a.Sign(cert, data)
	if err != nil {
		return nil, fmt.Errorf("the agent didn't sign the challenge (%v); it may have been refused at the pop-up", err)
	}
	if err := cert.Key.Verify(data, sig); err != nil {
		return nil, errors.New("the challenge's signature doesn't verify with the certificate's key")
	}
	return res, nil
}
