package verify

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shoossh-org/shoossh/internal/agent"
	"github.com/shoossh-org/shoossh/internal/sshcert"
)

// sudoAgent is a real shoossh agent holding a certificate for claims,
// listing the privileged principal if privileged.
func (f *fixture) sudoAgent(claims map[string]any, privileged bool) *agent.Agent {
	f.t.Helper()
	a, err := agent.New(f.userKey)
	if err != nil {
		f.t.Fatal(err)
	}
	cert, err := sshcert.New(f.userKey, sshcert.Options{
		AccessToken: f.sign(claims, f.entraKey), KeyID: "test", ValidBefore: time.Now().Add(time.Hour), Privileged: privileged,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	if err := a.SetCertificate(cert); err != nil {
		f.t.Fatal(err)
	}
	return a
}

func TestCheckSudo(t *testing.T) {
	f := newFixture(t, "")
	ctx := context.Background()
	c := f.v1Claims()
	c["roles"] = []string{"SSH.Privileged"}

	res, err := f.v.CheckSudo(ctx, "claude", "web1", f.sudoAgent(c, true))
	if err != nil || res.Identity.Object != userOID {
		t.Fatalf("role and privileged access: %+v, %v", res, err)
	}

	if _, err := f.v.CheckSudo(ctx, "claude", "web1", f.sudoAgent(c, false)); !errors.Is(err, ErrPrivilegedCertificate) {
		t.Errorf("no privileged certificate: %v", err)
	}
	noRole := f.v1Claims()
	if _, err := f.v.CheckSudo(ctx, "claude", "web1", f.sudoAgent(noRole, true)); err == nil || !strings.Contains(err.Error(), "SSH.Privileged role") {
		t.Errorf("no role: %v", err)
	}
	// The same checks as a login: no grant for this account, no sudo.
	if _, err := f.v.CheckSudo(ctx, "bob", "web1", f.sudoAgent(c, true)); err == nil || !strings.Contains(err.Error(), "no grant") {
		t.Errorf("no grant: %v", err)
	}
	// A refusal at the pop-up refuses sudo.
	a := f.sudoAgent(c, true)
	var asked []agent.SignRequest
	a.SetConfirm(agent.ConfirmAll, func(r agent.SignRequest) agent.Answer { asked = append(asked, r); return agent.Denied })
	if _, err := f.v.CheckSudo(ctx, "claude", "web1", a.Conn()); err == nil || !strings.Contains(err.Error(), "didn't sign") {
		t.Errorf("refused at the pop-up: %v", err)
	}
	if len(asked) != 1 || !asked[0].Sudo || asked[0].Host != nil || asked[0].SudoHost != "web1" || asked[0].User != "claude" {
		t.Errorf("the pop-up was told: %+v", asked)
	}

	// The host's privileged_role and privileged_principal replace the
	// defaults.
	f2 := newFixture(t, "privileged_role SSH.Root\nprivileged_principal shoossh-privileged\n")
	f2.v.Account = &Account{Name: "claude", UID: 1001, Groups: []string{"claude"}}
	c2 := f2.v1Claims()
	c2["roles"] = []string{"SSH.Privileged"}
	if _, err := f2.v.CheckSudo(ctx, "claude", "web1", f2.sudoAgent(c2, true)); err == nil || !strings.Contains(err.Error(), "SSH.Root") {
		t.Errorf("configured role: %v", err)
	}

	// An agent whose key doesn't match the certificate it offers can't
	// answer the challenge.
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	impostor, _ := agent.New(other)
	cert, _ := sshcert.New(f.userKey, sshcert.Options{AccessToken: f.sign(c, f.entraKey), KeyID: "x", ValidBefore: time.Now().Add(time.Hour), Privileged: true})
	if err := impostor.SetCertificate(cert); err == nil {
		if _, err := f.v.CheckSudo(ctx, "claude", "web1", impostor); err == nil {
			t.Error("an agent without the key passed")
		}
	}

	if _, err := f.v.CheckSudo(ctx, "claude", "web1", &agent.Agent{}); err == nil {
		t.Error("an empty agent passed")
	}
}
