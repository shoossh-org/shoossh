package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/shoossh-org/shoossh/internal/agent"
	"github.com/shoossh-org/shoossh/internal/settings"
	"golang.org/x/crypto/ssh"
)

// confirmTimeout is how long a pop-up waits for an answer before it counts
// as a refusal.
const confirmTimeout = 30 * time.Second

const confirmTitle = "shoossh: allow this?"

// confirmRecheck is how often the agent re-reads the confirm_logins
// setting, so a change in Settings or in policy applies without a restart.
const confirmRecheck = 5 * time.Second

// keepConfirmMode sets the agent's confirm mode to the stricter of floor
// (--confirm) and the confirm_logins setting, and its privileged mode to
// the privileged_requests setting, with priv as the switch. It does so
// before returning, so they apply from the first request; then keeps them
// up to date until ctx is done.
func keepConfirmMode(ctx context.Context, g *globalFlags, a *agent.Agent, floor agent.ConfirmMode, priv *privilege, logger *log.Logger) {
	ask := confirmer(logger)
	var current agent.ConfirmMode
	var currentPriv agent.PrivilegedMode
	on := func() bool { return !priv.active(time.Now()).IsZero() }
	apply := func() {
		r, _ := settings.Load(g.dir) // invalid values are dropped, with warnings logged elsewhere
		pm, _ := agent.ParsePrivilegedMode(r.PrivilegedRequests)
		if pm != currentPriv {
			a.SetPrivileged(pm, on)
			if currentPriv != "" || pm != agent.DefaultPrivilegedMode {
				logger.Printf("privileged requests: %s", describePrivileged(pm))
			}
			currentPriv = pm
		}
		set, _ := agent.ParseConfirmMode(r.ConfirmLogins)
		if r.ConfirmLogins == "" {
			set = agent.DefaultConfirmMode
		}
		mode := stricter(floor, set)
		if mode != current {
			a.SetConfirm(mode, ask)
			if current != "" || mode != agent.ConfirmNone {
				logger.Printf("asking before signing: %s", describeConfirm(mode))
			}
			current = mode
		}
	}
	apply()
	go func() {
		t := time.NewTicker(confirmRecheck)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				apply()
			}
		}
	}()
}

func stricter(a, b agent.ConfirmMode) agent.ConfirmMode {
	rank := map[agent.ConfirmMode]int{agent.ConfirmNone: 0, agent.ConfirmForwarded: 1, agent.ConfirmForwardedOrUnspecified: 2, agent.ConfirmAll: 3}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

func describePrivileged(m agent.PrivilegedMode) string {
	switch m {
	case agent.PrivilegedAsk:
		return "always asked about"
	case agent.PrivilegedDeny:
		return "refused"
	}
	return "asked about unless privileged access is switched on"
}

func describeConfirm(m agent.ConfirmMode) string {
	switch m {
	case agent.ConfirmAll:
		return "every login"
	case agent.ConfirmForwardedOrUnspecified:
		return "forwarded or unspecified requests"
	case agent.ConfirmForwarded:
		return "forwarded requests"
	}
	return "never"
}

// confirmer asks the user, with a pop-up, whether the agent may sign, and
// logs the answer.
func confirmer(logger *log.Logger) agent.ConfirmFunc {
	return func(r agent.SignRequest) bool {
		text := confirmText(r, knownHostNames)
		ok, err := askUser(confirmTitle, text, confirmTimeout)
		what := "a signature"
		switch {
		case r.Key != nil && r.Login:
			what = "a login as " + r.User + " with the added key " + r.Key.Describe()
		case r.Key != nil:
			what = "a signature with the added key " + r.Key.Describe()
		case r.Sudo:
			what = "sudo as " + r.User + " on " + r.SudoHost
		case r.Login:
			what = "a login as " + r.User
		}
		switch {
		case err != nil:
			logger.Printf("refused %s: couldn't ask: %v", what, err)
		case ok:
			logger.Printf("allowed %s", what)
		default:
			logger.Printf("refused %s: not approved", what)
		}
		return err == nil && ok
	}
}

// confirmText is the pop-up's message. names finds what known_hosts calls a
// host key, or "".
func confirmText(r agent.SignRequest, names func(ssh.PublicKey) string) string {
	server := func(k ssh.PublicKey) string {
		if k == nil {
			return "a server the SSH client didn't name"
		}
		fp := ssh.FingerprintSHA256(k)
		if n := names(k); n != "" {
			return n + " (" + fp + ")"
		}
		return "the server with host key " + fp
	}
	var b strings.Builder
	if r.Key != nil {
		// A key added with ssh-add, not the shoossh certificate.
		if r.Login {
			fmt.Fprintf(&b, "Log in as %s on %s, with your key %s.\n\n", r.User, server(r.Host), r.Key.Describe())
		} else {
			fmt.Fprintf(&b, "A program asked shoossh to sign something that isn't an SSH login, with your key %s.\n\n", r.Key.Describe())
		}
	} else if r.Sudo {
		// The host names itself; with a forwarded agent, Via says which
		// server really asked.
		fmt.Fprintf(&b, "Run sudo as %s on %s, without a password.\n\n", r.User, r.SudoHost)
	} else if r.Login && r.Privileged {
		fmt.Fprintf(&b, "Log in as %s on %s, with privileged access: the server requires it for this account.\n\n", r.User, server(r.Host))
	} else if r.Login {
		fmt.Fprintf(&b, "Log in as %s on %s.\n\n", r.User, server(r.Host))
	} else {
		b.WriteString("A program asked shoossh to sign something that isn't an SSH login.\n\n")
	}
	switch {
	case r.Forwarded:
		what := "login"
		if r.Sudo {
			what = "sudo"
		}
		fmt.Fprintf(&b, "This request is forwarded from %s, where you're logged in with agent forwarding. Allow it only if you started this %s yourself.\n\n", server(r.Via), what)
	case !r.Bound:
		b.WriteString("The SSH client didn't say whether this request is forwarded from another server.\n\n")
	}
	b.WriteString("Allow it?")
	return b.String()
}

// knownHostNames returns the names known_hosts gives a host key, such as
// "web1, 192.0.2.10", or "". Hashed entries (HashKnownHosts) can't be named.
func knownHostNames(key ssh.PublicKey) string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	f, err := os.Open(filepath.Join(home, ".ssh", "known_hosts"))
	if err != nil {
		return ""
	}
	defer f.Close()
	return namesIn(io.LimitReader(f, 4<<20), key)
}

func namesIn(r io.Reader, key ssh.PublicKey) string {
	want := key.Marshal()
	var names []string
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 64<<10)
	for sc.Scan() {
		marker, hosts, k, _, _, err := ssh.ParseKnownHosts(sc.Bytes())
		if err != nil || marker != "" || !bytes.Equal(k.Marshal(), want) {
			continue
		}
		for _, h := range hosts {
			if !strings.HasPrefix(h, "|") && !strings.HasPrefix(h, "@") && len(names) < 4 {
				names = append(names, h)
			}
		}
	}
	return strings.Join(names, ", ")
}
