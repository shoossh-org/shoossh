//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shoossh-org/shoossh/internal/authid"
	"github.com/shoossh-org/shoossh/internal/verify"
	"github.com/spf13/cobra"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// pamSudoTimeout bounds the whole check, a pop-up on the user's computer
// included, so sudo never hangs on it.
const pamSudoTimeout = 45 * time.Second

func newPAMSudoCmd() *cobra.Command {
	var configPath string
	cmd := &cobra.Command{
		Use:   "pam-sudo",
		Short: "Let sudo accept a shoossh pass instead of a password (run by pam_exec)",
		Long: `Check, for sudo, the shoossh pass of the person running it. The
shoossh-sudo package adds this to /etc/pam.d/sudo:

    auth sufficient pam_exec.so quiet seteuid stdout /usr/bin/shoossh pam-sudo

It finds the SSH agent sudo's user is using (SSH_AUTH_SOCK, forwarded with
ssh -A or local), and checks a shoossh certificate from it as an SSH login
to the same account would be checked, using verifier.conf. On top of that it
must be the privileged certificate (listing privileged_principal, or
shoossh-privileged), the token must hold a privileged role (privileged_role,
or SSH.Privileged), and the agent must sign a fresh challenge with the
certificate's key, which it does as the person's privileged_requests setting
says.

It exits 0 if all of that passes, so sudo goes ahead without a password,
and 1 otherwise, so PAM asks for the password as usual. It reads sudo's
environment as root, connects to the agent as the user, and checks the
token as the shoossh user, like 'shoossh verify'.`,
		Args: cobra.NoArgs,
		// Its own messages are its output; usage text would only confuse.
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), pamSudoTimeout)
			defer cancel()
			msg, err := pamSudo(ctx, configPath)
			if msg != "" {
				fmt.Fprintln(cmd.OutOrStdout(), "shoossh: "+msg)
			}
			if err != nil {
				os.Exit(1)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&configPath, "config", verify.DefaultConfigPath, "verifier configuration file")
	return cmd
}

// pamSudo does the check, returning a line for the user, if any, and
// whether sudo may go ahead (err == nil).
func pamSudo(ctx context.Context, configPath string) (msg string, err error) {
	if t := os.Getenv("PAM_TYPE"); t != "auth" {
		return "", fmt.Errorf("PAM_TYPE is %q; pam-sudo only answers auth", t)
	}
	name := os.Getenv("PAM_USER")
	if !authid.ValidUser(name) {
		return "", fmt.Errorf("PAM_USER %q isn't a user name", name)
	}
	if os.Geteuid() != 0 {
		return "", errors.New("pam-sudo needs root: give pam_exec the seteuid option")
	}
	u, err := user.Lookup(name)
	if err != nil {
		return "", err
	}
	uid, _ := strconv.Atoi(u.Uid)

	// 1. As root: which agent is the user's sudo using?
	sock, err := sudoAgentSocket(os.Getppid(), uid)
	if err != nil || sock == "" {
		return "", fmt.Errorf("no SSH agent: %v", err) // nothing to say: the password prompt follows
	}

	// 2. As the user: connect. The socket's path is the user's choice, so
	// root mustn't open it for them.
	if err := syscall.Setresuid(-1, uid, -1); err != nil {
		return "", err
	}
	conn, dialErr := net.DialTimeout("unix", sock, 2*time.Second)
	if err := syscall.Setresuid(-1, 0, -1); err != nil {
		return "", err
	}
	if dialErr != nil {
		return "", dialErr
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		conn.SetDeadline(d)
	}

	// 3. As the shoossh user, for good: check, as the verifier does.
	if err := dropTo("shoossh"); err != nil {
		return "", err
	}
	cfg, err := verify.LoadConfig(configPath)
	if err != nil {
		return "", err
	}
	logger := verifyLogger(io.Discard, cfg.LogPath)
	who := "user=" + name
	host, _ := os.Hostname()
	res, err := newVerifier(cfg, logger, who).CheckSudo(ctx, name, host, sshagent.NewClient(conn))
	if err != nil {
		logger.Printf("SUDO DENY %s: %v", who, err)
		return sudoReason(err), err
	}
	logger.Printf("SUDO ALLOW %s tid=%s oid=%s upn=%s roles=%q rule=%q token_expires=%s",
		who, res.Identity.Tenant, res.Identity.Object, res.Name, strings.Join(res.Roles, " "), res.Rule,
		res.Expires.UTC().Format(time.RFC3339))
	return "sudo approved for " + res.Name, nil
}

// sudoReason is what to tell the user when shoossh can't approve sudo,
// before PAM asks for the password: only the cases they can act on.
func sudoReason(err error) string {
	s := err.Error()
	switch {
	case errors.Is(err, verify.ErrPrivilegedCertificate):
		return "shoossh didn't offer a privileged certificate: you need the SSH.Privileged role, and privileged requests not refused in its Settings"
	case strings.Contains(s, "role"):
		return "sudo without a password needs the SSH.Privileged role"
	case strings.Contains(s, "didn't sign"):
		return "sudo wasn't approved in shoossh"
	}
	return ""
}

// sudoAgentSocket returns SSH_AUTH_SOCK from the environment of sudo, the
// process that ran pam_exec, which ran this. pam_exec passes only PAM's
// environment, so it's read from /proc, which needs root, as sudo is
// setuid. It checks the process is sudo, started by uid.
func sudoAgentSocket(pid, uid int) (string, error) {
	proc := "/proc/" + strconv.Itoa(pid)
	exe, err := os.Readlink(proc + "/exe")
	if err != nil {
		return "", err
	}
	if b := filepath.Base(exe); b != "sudo" && b != "sudo-rs" {
		return "", fmt.Errorf("run by %s, not sudo", exe)
	}
	status, err := os.ReadFile(proc + "/status")
	if err != nil {
		return "", err
	}
	if ruid, ok := realUID(status); !ok || ruid != uid {
		return "", errors.New("sudo wasn't started by PAM_USER")
	}
	env, err := os.ReadFile(proc + "/environ")
	if err != nil {
		return "", err
	}
	return envValue(env, "SSH_AUTH_SOCK"), nil
}

// realUID reads the real uid from /proc/<pid>/status.
func realUID(status []byte) (int, bool) {
	for _, line := range bytes.Split(status, []byte("\n")) {
		if f := strings.Fields(string(line)); len(f) >= 2 && f[0] == "Uid:" {
			uid, err := strconv.Atoi(f[1])
			return uid, err == nil
		}
	}
	return 0, false
}

// envValue finds name in a NUL-separated environment.
func envValue(env []byte, name string) string {
	for _, kv := range bytes.Split(env, []byte{0}) {
		if k, v, ok := bytes.Cut(kv, []byte("=")); ok && string(k) == name {
			return string(v)
		}
	}
	return ""
}

// dropTo makes the process run as account, with no way back to root.
func dropTo(account string) error {
	u, err := user.Lookup(account)
	if err != nil {
		return fmt.Errorf("the %s user: %w", account, err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return err
	}
	if err := syscall.Setresgid(gid, gid, gid); err != nil {
		return err
	}
	if err := syscall.Setresuid(uid, uid, uid); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		return errors.New("still root after dropping privileges")
	}
	return nil
}
