//go:build !windows

package agent

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	sshagent "golang.org/x/crypto/ssh/agent"
)

func TestUnixSocket(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "shoossh")
	addr := DefaultAddress(dir)

	l, err := Listen(addr)
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(addr); info.Mode().Perm() != 0o600 {
		t.Errorf("socket mode = %v, want 0600", info.Mode().Perm())
	}
	if _, err := Listen(addr); err == nil {
		t.Error("a second agent must not take over a live socket")
	}

	key := newKey(t)
	a, _ := New(key)
	_ = a.SetCertificate(newCert(t, key, time.Hour))
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _ = sshagent.ServeAgent(a, c) }()
		}
	}()
	conn, err := net.Dial("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := sshagent.NewClient(conn).List()
	if err != nil || len(keys) != 1 {
		t.Errorf("List over the socket = %v, %v", keys, err)
	}
	conn.Close()
	l.Close()

	// A stale socket file from a crashed agent is replaced.
	_ = os.WriteFile(addr, nil, 0o600)
	l2, err := Listen(addr)
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	l2.Close()
}
