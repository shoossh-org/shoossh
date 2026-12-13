//go:build unix

package agent

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shoossh-org/shoossh/internal/sshcert"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// TestOpenSSHForwarding logs in with the real ssh, through a throwaway sshd
// on this machine, to check what OpenSSH tells the agent: a direct login is
// bound and not forwarded, and a login made on the server through ssh -A is
// forwarded. Skipped without ssh and sshd, or with -short.
func TestOpenSSHForwarding(t *testing.T) {
	if testing.Short() {
		t.Skip("-short")
	}
	sshPath, err1 := exec.LookPath("ssh")
	sshdPath, err2 := exec.LookPath("sshd")
	if err2 != nil {
		sshdPath, err2 = "/usr/sbin/sshd", nil
		if _, err := os.Stat(sshdPath); err != nil {
			err2 = err
		}
	}
	keygen, err3 := exec.LookPath("ssh-keygen")
	if err1 != nil || err2 != nil || err3 != nil {
		t.Skip("needs ssh, sshd and ssh-keygen")
	}
	dir, err := os.MkdirTemp("", "shoossh-openssh-") // short: socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	os.Chmod(dir, 0o700)

	// The agent, with a certificate signed by its own key, as shoossh's are.
	key := newKey(t)
	a, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := newCert(t, key, time.Hour)
	if err := a.SetCertificate(cert); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var asked []SignRequest
	a.SetConfirm(ConfirmAll, func(r SignRequest) bool {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, r)
		return true
	})
	sock := filepath.Join(dir, "agent.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _ = sshagent.ServeAgent(a.Conn(), c) }()
		}
	}()

	// A throwaway sshd that trusts the agent's key as a CA, for this user.
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	hostKey := filepath.Join(dir, "host_key")
	if out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", hostKey).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	pub, _ := ssh.NewPublicKey(&key.PublicKey)
	ca := write("ca.pub", string(ssh.MarshalAuthorizedKey(pub)))
	principals := write("principals", "shoossh\n")
	pl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pl.Addr().(*net.TCPAddr).Port
	pl.Close()
	conf := write("sshd_config", fmt.Sprintf(`Port %d
ListenAddress 127.0.0.1
HostKey %s
PidFile none
UsePAM no
StrictModes no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthorizedKeysFile none
TrustedUserCAKeys %s
AuthorizedPrincipalsFile %s
AllowAgentForwarding yes
`, port, hostKey, ca, principals))
	sshd := exec.Command(sshdPath, "-D", "-e", "-f", conf)
	var sshdLog strings.Builder
	sshd.Stderr = &sshdLog
	if err := sshd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sshd.Process.Kill(); sshd.Wait() })
	time.Sleep(300 * time.Millisecond)

	opts := fmt.Sprintf("-p %d -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=no -F /dev/null", port)
	run := func(remote string, forward bool) {
		t.Helper()
		args := strings.Fields(opts)
		if forward {
			args = append(args, "-A")
		}
		args = append(args, "127.0.0.1", remote)
		cmd := exec.Command(sshPath, args...)
		cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("couldn't log in to the throwaway sshd (%v); output:\n%s\nsshd:\n%s", err, out, sshdLog.String())
		}
	}

	run("true", false)
	mu.Lock()
	direct := asked
	asked = nil
	mu.Unlock()
	if len(direct) != 1 {
		t.Fatalf("direct login: asked %d times", len(direct))
	}
	if r := direct[0]; !r.Bound {
		t.Skip("this ssh doesn't send session-bind (OpenSSH before 8.9)")
	} else if r.Forwarded || !r.Login || r.User != os.Getenv("USER") && os.Getenv("USER") != "" || r.Host == nil {
		t.Errorf("direct login: %+v", r)
	}

	// On the server, ssh again with the forwarded agent.
	run(sshPath+" "+opts+" 127.0.0.1 true", true)
	mu.Lock()
	if len(asked) != 2 {
		mu.Unlock()
		t.Fatalf("forwarded: asked %d times, want 2 (the first hop, then the forwarded one)", len(asked))
	}
	if asked[0].Forwarded {
		t.Errorf("the first hop counted as forwarded: %+v", asked[0])
	}
	if r := asked[1]; !r.Forwarded || r.Via == nil || r.Host == nil {
		t.Errorf("the second hop wasn't seen as forwarded: %+v", r)
	}
	mu.Unlock()

	// A host that requires privilege: it accepts only certificates listing
	// shoossh-privileged. ssh must go on from the ordinary certificate to
	// the privileged one, and the agent must see a privileged request.
	priv, err := sshcert.New(key, sshcert.Options{AccessToken: "tok", KeyID: "user@example.com",
		ValidBefore: time.Now().Add(time.Hour), Privileged: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetPrivilegedCertificate(priv); err != nil {
		t.Fatal(err)
	}
	a.SetConfirm(ConfirmNone, a.ask)
	a.SetPrivileged(PrivilegedAsk, func() bool { return false })
	write("principals", sshcert.PrivilegedPrincipal+"\n")
	mu.Lock()
	asked = nil
	mu.Unlock()
	run("true", false)
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 1 || !asked[0].Privileged || !asked[0].Login {
		t.Fatalf("privileged login: asked %+v", asked)
	}
}
