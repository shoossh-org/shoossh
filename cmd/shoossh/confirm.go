package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"html"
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

// confirmer asks the user, with a pop-up, whether the agent may sign. The
// sign log records the answer; this logs only a pop-up that couldn't open.
func confirmer(logger *log.Logger) agent.ConfirmFunc {
	return func(r agent.SignRequest) agent.Answer {
		answer, err := askUser(confirmTitle, confirmText(r, knownHostNames), confirmTimeout)
		if err != nil {
			logger.Printf("couldn't ask about %s: %v", describeRequest(r, knownHostNames), err)
			return agent.NotShown
		}
		return answer
	}
}

// signLogger logs every request to sign: what it was for, and whether the
// agent signed, which is the answer to the server's challenge.
func signLogger(logger *log.Logger) func(agent.SignEvent) {
	return func(ev agent.SignEvent) {
		logger.Printf("%s: %s", describeRequest(ev.Request, knownHostNames), signOutcome(ev))
	}
}

// describeRequest says what a request to sign is for, in one line.
func describeRequest(r agent.SignRequest, names func(ssh.PublicKey) string) string {
	host := func(k ssh.PublicKey) string {
		if k == nil {
			return "an unnamed server"
		}
		fp := ssh.FingerprintSHA256(k)
		if n := names(k); n != "" {
			return n + " (" + fp + ")"
		}
		return fp
	}
	var b strings.Builder
	switch {
	case r.Sudo:
		fmt.Fprintf(&b, "sudo as %s on %s", r.User, r.SudoHost)
	case r.Login:
		fmt.Fprintf(&b, "login as %s on %s", r.User, host(r.Host))
	default:
		b.WriteString("a signature that isn't a login")
	}
	if r.Key != nil {
		b.WriteString(" with the added key " + r.Key.Describe())
	} else if r.Privileged {
		b.WriteString(", privileged")
	}
	switch {
	case r.Forwarded:
		b.WriteString(", forwarded from " + host(r.Via))
	case !r.Bound:
		b.WriteString(", forwarding unknown")
	}
	return b.String()
}

// signOutcome says what the agent did with a request.
func signOutcome(ev agent.SignEvent) string {
	switch {
	case ev.Err == nil && ev.Asked:
		return "signed, approved in the pop-up"
	case ev.Err == nil:
		return "signed"
	case ev.Asked && ev.Answer == agent.Approved:
		return "approved in the pop-up, but not signed: " + ev.Err.Error()
	case ev.Asked && ev.Answer == agent.Denied:
		return "refused, denied in the pop-up"
	case ev.Asked && ev.Answer == agent.NoAnswer:
		return "refused, no answer in the pop-up in time"
	case ev.Asked:
		return "refused, the pop-up couldn't be shown"
	case ev.Refused != "":
		return "refused: " + ev.Refused
	}
	return "not signed: " + ev.Err.Error()
}

// span is part of a pop-up's text; bold for names, such as the account and
// the host. message is the whole text, as spans.
type span struct {
	text string
	bold bool
}

type message []span

func (m *message) add(s string)            { *m = append(*m, span{s, false}) }
func (m *message) name(s string)           { *m = append(*m, span{s, true}) }
func (m *message) addf(f string, a ...any) { m.add(fmt.Sprintf(f, a...)) }

// plain is the text without formatting, for ssh-askpass.
func (m message) plain() string {
	var b strings.Builder
	for _, s := range m {
		b.WriteString(s.text)
	}
	return b.String()
}

// pango is the text in Pango markup, for zenity. Every piece is escaped:
// names can come from the server.
func (m message) pango() string {
	var b strings.Builder
	for _, s := range m {
		t := html.EscapeString(s.text)
		if s.bold {
			t = "<b>" + t + "</b>"
		}
		b.WriteString(t)
	}
	return b.String()
}

// confirmText is the pop-up's message, with the account and the hosts in
// bold. names finds what known_hosts calls a host key, or "".
func confirmText(r agent.SignRequest, names func(ssh.PublicKey) string) message {
	var m message
	server := func(k ssh.PublicKey) {
		if k == nil {
			m.add("a server the SSH client didn't name")
			return
		}
		fp := ssh.FingerprintSHA256(k)
		if n := names(k); n != "" {
			m.name(n)
			m.add(" (" + fp + ")")
			return
		}
		m.add("the server with host key ")
		m.name(fp)
	}
	switch {
	case r.Key != nil && r.Login:
		// A key added with ssh-add, not the shoossh certificate.
		m.add("Log in as ")
		m.name(r.User)
		m.add(" on ")
		server(r.Host)
		m.addf(", with your key %s.\n\n", r.Key.Describe())
	case r.Key != nil:
		m.addf("A program asked shoossh to sign something that isn't an SSH login, with your key %s.\n\n", r.Key.Describe())
	case r.Sudo:
		// The host names itself; with a forwarded agent, Via says which
		// server really asked.
		m.add("Run sudo as ")
		m.name(r.User)
		m.add(" on ")
		m.name(r.SudoHost)
		m.add(", without a password.\n\n")
	case r.Login:
		m.add("Log in as ")
		m.name(r.User)
		m.add(" on ")
		server(r.Host)
		if r.Privileged {
			m.add(", with privileged access: the server requires it for this account.\n\n")
		} else {
			m.add(".\n\n")
		}
	default:
		m.add("A program asked shoossh to sign something that isn't an SSH login.\n\n")
	}
	switch {
	case r.Forwarded:
		what := "login"
		if r.Sudo {
			what = "sudo"
		}
		m.add("This request is forwarded from ")
		server(r.Via)
		m.addf(", where you're logged in with agent forwarding. Allow it only if you started this %s yourself.\n\n", what)
	case !r.Bound:
		m.add("The SSH client didn't say whether this request is forwarded from another server.\n\n")
	}
	m.add("Allow it?")
	return m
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
