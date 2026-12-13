package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/shoossh-org/shoossh/internal/agent"
	"golang.org/x/crypto/ssh"
)

func testHostKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestConfirmText(t *testing.T) {
	web, jump := testHostKey(t), testHostKey(t)
	names := func(k ssh.PublicKey) string {
		if string(k.Marshal()) == string(web.Marshal()) {
			return "web1"
		}
		return ""
	}
	key := &agent.AddedKeyInfo{Comment: "alice@laptop", Type: "ssh-ed25519", Fingerprint: "SHA256:abc"}
	added := confirmText(agent.SignRequest{User: "git", Login: true, Bound: true, Host: web, Key: key}, names)
	if !strings.HasPrefix(added, "Log in as git on web1 (SHA256:") ||
		!strings.Contains(added, "with your key alice@laptop (ssh-ed25519 SHA256:abc)") {
		t.Errorf("added key:\n%s", added)
	}
	local := confirmText(agent.SignRequest{User: "root", Login: true, Bound: true, Host: web}, names)
	if !strings.HasPrefix(local, "Log in as root on web1 (SHA256:") || strings.Contains(local, "forwarded") {
		t.Errorf("local:\n%s", local)
	}
	fwd := confirmText(agent.SignRequest{User: "deploy", Login: true, Bound: true, Forwarded: true, Host: web, Via: jump}, names)
	if !strings.Contains(fwd, "Log in as deploy on web1") ||
		!strings.Contains(fwd, "forwarded from the server with host key "+ssh.FingerprintSHA256(jump)) {
		t.Errorf("forwarded:\n%s", fwd)
	}
	putty := confirmText(agent.SignRequest{User: "root", Login: true}, names)
	if !strings.Contains(putty, "a server the SSH client didn't name") || !strings.Contains(putty, "didn't say whether") {
		t.Errorf("unbound:\n%s", putty)
	}
	sudo := confirmText(agent.SignRequest{Sudo: true, User: "alice", SudoHost: "web1", Bound: true, Forwarded: true, Via: jump}, names)
	if !strings.HasPrefix(sudo, "Run sudo as alice on web1, without a password.") || !strings.Contains(sudo, "started this sudo yourself") {
		t.Errorf("sudo:\n%s", sudo)
	}
	priv := confirmText(agent.SignRequest{Login: true, Privileged: true, User: "root", Bound: true, Host: web}, names)
	if !strings.Contains(priv, "Log in as root on web1") || !strings.Contains(priv, "with privileged access") {
		t.Errorf("privileged login:\n%s", priv)
	}
	other := confirmText(agent.SignRequest{Bound: true}, names)
	if !strings.Contains(other, "isn't an SSH login") {
		t.Errorf("not a login:\n%s", other)
	}
}

func TestKnownHostNames(t *testing.T) {
	web, other := testHostKey(t), testHostKey(t)
	line := func(hosts string, k ssh.PublicKey) string {
		return hosts + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + "\n"
	}
	file := "# comment\n" +
		line("web1,192.0.2.10", web) +
		line("|1|aGFzaA==|aGFzaA==", web) + // hashed: can't be named
		line("db1", other) +
		line("[web1.example.com]:2222", web) +
		"@revoked " + line("evil", web) +
		"garbage line\n"
	if got := namesIn(strings.NewReader(file), web); got != "web1, 192.0.2.10, [web1.example.com]:2222" {
		t.Errorf("names = %q", got)
	}
	if got := namesIn(strings.NewReader(file), testHostKey(t)); got != "" {
		t.Errorf("unknown key named %q", got)
	}
}

func TestStricter(t *testing.T) {
	for _, tc := range [][3]agent.ConfirmMode{
		{agent.ConfirmNone, agent.ConfirmNone, agent.ConfirmNone},
		{agent.ConfirmNone, agent.ConfirmForwarded, agent.ConfirmForwarded},
		{agent.ConfirmAll, agent.ConfirmNone, agent.ConfirmAll},
		{agent.ConfirmForwarded, agent.ConfirmAll, agent.ConfirmAll},
		{agent.ConfirmForwarded, agent.ConfirmForwardedOrUnspecified, agent.ConfirmForwardedOrUnspecified},
		{agent.ConfirmForwardedOrUnspecified, agent.ConfirmForwarded, agent.ConfirmForwardedOrUnspecified},
	} {
		if got := stricter(tc[0], tc[1]); got != tc[2] {
			t.Errorf("stricter(%s, %s) = %s", tc[0], tc[1], got)
		}
	}
}

func TestConfirmChoices(t *testing.T) {
	c := confirmList.choices("", "forwarded")
	if len(c) != 5 || c[0].Label != "Default: only for requests forwarded from a server" || !c[0].Selected {
		t.Errorf("choices = %+v", c)
	}
	c = confirmList.choices("all", "")
	if c[0].Label != "Default: only for requests forwarded from a server" || !c[4].Selected || c[0].Selected {
		t.Errorf("choices = %+v", c)
	}
}
