//go:build !windows

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/shoossh-org/shoossh/internal/agent"
)

func TestZenityArgs(t *testing.T) {
	m := confirmText(agent.SignRequest{Sudo: true, User: "alice", SudoHost: "db1", Bound: true}, nil)
	args := strings.Join(zenityArgs("shoossh: allow this?", m, 30*time.Second), " ")
	for _, want := range []string{"--question", "--default-cancel", "--timeout=30", "--text=Run sudo as <b>alice</b> on <b>db1</b>"} {
		if !strings.Contains(args, want) {
			t.Errorf("zenity args lack %q: %s", want, args)
		}
	}
}
