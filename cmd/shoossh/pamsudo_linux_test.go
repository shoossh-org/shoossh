//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/shoossh-org/shoossh/internal/verify"
)

func TestEnvValue(t *testing.T) {
	env := []byte("HOME=/home/a\x00SSH_AUTH_SOCK=/tmp/ssh-x/agent.1\x00X=a=b\x00")
	if got := envValue(env, "SSH_AUTH_SOCK"); got != "/tmp/ssh-x/agent.1" {
		t.Errorf("got %q", got)
	}
	if got := envValue(env, "SSH_AUTH"); got != "" {
		t.Errorf("prefix matched: %q", got)
	}
	if got := envValue(env, "X"); got != "a=b" {
		t.Errorf("got %q", got)
	}
}

func TestRealUID(t *testing.T) {
	if uid, ok := realUID([]byte("Name:\tsudo\nUid:\t1001\t0\t0\t0\nGid:\t1001\n")); !ok || uid != 1001 {
		t.Errorf("got %d %v", uid, ok)
	}
}

// Only sudo, started by the right user, is asked.
func TestSudoAgentSocketChecksTheProcess(t *testing.T) {
	// This test process isn't sudo.
	if _, err := sudoAgentSocket(os.Getpid(), os.Getuid()); err == nil {
		t.Error("accepted a process that isn't sudo")
	}
}

func TestSudoReason(t *testing.T) {
	for err, want := range map[error]string{
		fmt.Errorf("%w: …", verify.ErrPrivilegedCertificate):      "shoossh didn't offer a privileged certificate: you need the SSH.Privileged role, and privileged requests not refused in its Settings",
		errors.New("sudo needs the SSH.Privileged role, which …"): "sudo without a password needs the SSH.Privileged role",
		errors.New("no grant lets x log in as y"):                 "",
	} {
		if got := sudoReason(err); got != want {
			t.Errorf("%q: %q", err, got)
		}
	}
}

func TestPAMSudoRefusesOutsidePAM(t *testing.T) {
	t.Setenv("PAM_TYPE", "")
	if _, err := pamSudo(t.Context(), "/nonexistent"); err == nil {
		t.Error("ran outside PAM")
	}
	t.Setenv("PAM_TYPE", "auth")
	t.Setenv("PAM_USER", os.Getenv("USER"))
	if os.Geteuid() != 0 {
		if _, err := pamSudo(t.Context(), "/nonexistent"); err == nil {
			t.Error("ran without root")
		}
	}
}
