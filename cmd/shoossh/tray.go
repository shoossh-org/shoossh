//go:build windows || linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"fyne.io/systray"
	"github.com/shoossh-org/shoossh/internal/agent"
	"github.com/shoossh-org/shoossh/internal/entra"
	"github.com/shoossh-org/shoossh/internal/keystore"
	"github.com/shoossh-org/shoossh/internal/session"
	"github.com/shoossh-org/shoossh/internal/tray"
	"github.com/spf13/cobra"
)

const (
	trayRefresh      = 5 * time.Second
	trayRestartAfter = 30 * time.Second // between attempts to start the agent
	traySignInLimit  = 5 * time.Minute
	trayLogMax       = 1 << 20
)

func newTrayCmd(g *globalFlags) *cobra.Command {
	var opts agentOptions
	cmd := &cobra.Command{
		Use:   "tray",
		Short: "Show shoossh in the notification area, running the agent",
		Long: `Show an icon in the notification area (system tray) with the agent's state,
and a menu to sign in again or renew now.

The tray runs the shoossh agent itself, so it's the only thing to start at
logon. If an agent is already running, the tray shows its state instead, and
starts its own if that one stops.

Logs go to tray.log in the shoossh directory. On Windows, build it without a
console window:
  go build -ldflags -H=windowsgui -o shoossh-tray.exe ./cmd/shoossh
A binary called shoossh-tray runs the tray when started without a command.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			logger, closeLog, err := openTrayLog(g, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			defer closeLog()
			ctx, cancel := context.WithCancel(cmd.Context())
			defer cancel()
			t := &trayApp{g: g, opts: opts, logger: logger, ctx: ctx, cancel: cancel,
				changed: make(chan struct{}, 1)}
			logger.Printf("tray starting")
			systray.Run(t.onReady, t.onExit)
			t.wg.Wait()
			logger.Printf("tray stopped")
			return nil
		},
	}
	addAgentFlags(cmd, &opts)
	return cmd
}

// trayApp is the running tray. Menu clicks and status changes arrive on
// other goroutines; mu guards the fields they share.
type trayApp struct {
	g      *globalFlags
	opts   agentOptions
	logger *log.Logger
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	headline, detail, note *systray.MenuItem
	signOut                *systray.MenuItem
	// headlineDot and detailDot are the dots shown, set only on a change:
	// on Windows each SetIcon writes a file and rebuilds the item.
	headlineDot, detailDot tray.Dot
	dotsSet                bool
	signIn, renew          *systray.MenuItem
	changed                chan struct{}

	mu          sync.Mutex
	renewer     *agent.Renewer // set while this process runs the agent
	agentErr    error          // why this process's agent stopped or didn't start
	lastStart   time.Time
	signingIn   bool
	signInError string
	// autoSignInDone: the tray has already signed in once by itself.
	autoSignInDone bool
}

func (t *trayApp) onReady() {
	systray.SetTitle("shoossh")
	t.headline = systray.AddMenuItem("shoossh", "")
	t.headline.Disable()
	t.detail = systray.AddMenuItem("", "")
	t.detail.Disable()
	t.note = systray.AddMenuItem("", "")
	t.note.Disable()
	t.note.Hide()
	systray.AddSeparator()
	t.signIn = systray.AddMenuItem("Sign in…", "Sign in to Entra again in your browser")
	t.signOut = systray.AddMenuItem("Sign out", "Forget the sign-in: SSH logins need a new sign-in")
	t.renew = systray.AddMenuItem("Renew now", "Get a new certificate now")
	systray.AddSeparator()
	openLog := systray.AddMenuItem("Open log", "Open tray.log")
	quit := systray.AddMenuItem("Quit", "Stop the tray and its agent")

	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		tick := time.NewTicker(trayRefresh)
		defer tick.Stop()
		for {
			t.superviseAgent()
			t.refresh()
			select {
			case <-t.ctx.Done():
				systray.Quit()
				return
			case <-tick.C:
			case <-t.changed:
			case <-t.signIn.ClickedCh:
				t.startSignIn()
			case <-t.signOut.ClickedCh:
				t.mu.Lock()
				t.autoSignInDone = true // stay signed out until asked
				t.mu.Unlock()
				if err := signOutOfAgent(t.g); err != nil {
					t.logger.Printf("sign out: %v", err)
				} else {
					t.logger.Printf("signed out")
				}
			case <-t.renew.ClickedCh:
				t.mu.Lock()
				if t.renewer != nil {
					t.renewer.Kick()
				}
				t.mu.Unlock()
			case <-openLog.ClickedCh:
				if err := openFile(t.g.trayLogPath()); err != nil {
					t.logger.Printf("open log: %v", err)
				}
			case <-quit.ClickedCh:
				t.logger.Printf("quit chosen")
				t.cancel()
			}
		}
	}()
}

func (t *trayApp) onExit() { t.cancel() }

func (t *trayApp) poke() {
	select {
	case t.changed <- struct{}{}:
	default:
	}
}

// superviseAgent starts the agent in this process when no agent is
// answering, at most every trayRestartAfter.
func (t *trayApp) superviseAgent() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.renewer != nil || time.Since(t.lastStart) < trayRestartAfter || t.ctx.Err() != nil {
		return
	}
	if agent.Ping(t.agentAddress()) == nil {
		return // another agent is serving; show its state
	}
	t.lastStart = time.Now()
	started := make(chan struct{})
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		err := runAgent(t.ctx, t.g, t.opts, t.logger, func(_ string, r *agent.Renewer) {
			t.mu.Lock()
			t.renewer, t.agentErr = r, nil
			t.mu.Unlock()
			close(started)
		}, func(agent.Status) { t.poke() })
		t.mu.Lock()
		t.renewer = nil
		if err != nil && t.ctx.Err() == nil {
			t.agentErr = err
			t.logger.Printf("agent: %v", err)
		}
		t.mu.Unlock()
		t.poke()
	}()
	// Wait briefly so the first refresh sees the agent, without holding up
	// the menu if it fails slowly.
	t.mu.Unlock()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
	}
	t.mu.Lock()
}

func (t *trayApp) agentAddress() string {
	if t.opts.address != "" {
		return t.opts.address
	}
	return agent.DefaultAddress(t.g.dir)
}

// refresh redraws the icon and menu from the agent's status file.
func (t *trayApp) refresh() {
	running := agent.Ping(t.agentAddress()) == nil
	st, err := agent.ReadStatus(t.g.agentStatusPath())
	if err != nil {
		st = nil
	}
	v := tray.Describe(st, running, time.Now())

	t.mu.Lock()
	inProcess, agentErr := t.renewer != nil, t.agentErr
	signingIn, signInErr := t.signingIn, t.signInError
	t.mu.Unlock()

	note := ""
	switch {
	case signingIn:
		note = "Signing in: finish in your browser"
	case signInErr != "":
		note = "Sign-in failed: " + signInErr
	case !running && agentErr != nil:
		note = shorten(agentErr.Error())
		if errors.Is(agentErr, fs.ErrNotExist) {
			v.SignInNeeded = true
		}
	}

	// The refresh token is only ever in memory, so a newly started agent
	// needs a sign-in: start one by itself, once, instead of waiting for a
	// click.
	if v.SignInNeeded && !v.SignedOut && running && !signingIn && !t.autoSignInDone {
		if _, err := t.signInOptions(); err == nil {
			t.autoSignInDone = true
			t.logger.Printf("signing in automatically, as the agent holds no refresh token")
			t.startSignIn()
		}
	}

	systray.SetIcon(trayIcon(v.Kind))
	systray.SetTooltip(v.Tooltip)
	t.headline.SetTitle(v.Headline)
	t.detail.SetTitle(v.Detail)
	t.setDot(t.headline, &t.headlineDot, v.HeadlineDot)
	t.setDot(t.detail, &t.detailDot, v.DetailDot)
	if note != "" {
		t.note.SetTitle(note)
		t.note.Show()
	} else {
		t.note.Hide()
	}

	if signingIn {
		t.signIn.SetTitle("Signing in…")
		t.signIn.Disable()
	} else if _, err := t.signInOptions(); err != nil {
		// Say what's wrong; clicking again can't help until it's fixed.
		if err.Error() == "no saved sign-in settings" {
			t.signIn.SetTitle("Sign in… (set SHOOSSH_TENANT, SHOOSSH_CLIENT_ID and SHOOSSH_API_SCOPE)")
		} else {
			t.signIn.SetTitle("Sign in… (" + shorten(err.Error()) + ")")
		}
		t.signIn.Disable()
	} else {
		title := "Sign in again…"
		if v.SignInNeeded {
			title = "Sign in…"
		}
		t.signIn.SetTitle(title)
		t.signIn.Enable()
	}
	if v.SignedIn && running && !signingIn {
		t.signOut.Show()
		t.signOut.Enable()
	} else {
		t.signOut.Hide()
	}
	if inProcess && v.Kind != tray.KindStopped && !v.SignInNeeded {
		t.renew.Show()
		t.renew.Enable()
	} else {
		t.renew.Hide() // another process's agent renews by itself; or it can't help
	}
}

// signInOptions reuses the saved sign-in's tenant, app, scheme and API
// scopes, and keeps the key where it is.
func (t *trayApp) signInOptions() (signInOptions, error) {
	s, err := session.Load(t.g.sessionPath())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return signInOptions{}, err
	}
	if s == nil {
		// Never signed in here: fall back to the environment.
		s = &session.Session{TenantID: getenv("SHOOSSH_TENANT"), ClientID: getenv("SHOOSSH_CLIENT_ID"),
			Scheme: envOr("SHOOSSH_SCHEME", "shr")}
		if scope := getenv("SHOOSSH_API_SCOPE"); scope != "" {
			s.APIScopes = []string{scope}
		}
	}
	if s.TenantID == "" || s.ClientID == "" || len(s.APIScopes) == 0 {
		return signInOptions{}, errors.New("no saved sign-in settings")
	}
	// Settings typed or pasted into the environment can be wrong in ways
	// that only show up inside a URL: check them before the browser opens.
	if s.TenantID, err = checkGUID("SHOOSSH_TENANT", s.TenantID); err != nil {
		return signInOptions{}, err
	}
	if s.ClientID, err = checkGUID("SHOOSSH_CLIENT_ID", s.ClientID); err != nil {
		return signInOptions{}, err
	}
	for i, scope := range s.APIScopes {
		if s.APIScopes[i], err = checkScope(scope); err != nil {
			return signInOptions{}, err
		}
	}
	scheme, err := entra.ParseScheme(s.Scheme)
	if err != nil {
		return signInOptions{}, err
	}
	store := keystore.StoreAuto
	if k, err := keystore.Open(t.g.dir); err == nil {
		store = k.Store
	}
	return signInOptions{
		// No forced account picker: the browser's existing Entra session can
		// sign the user straight back in, as happens after every restart.
		tenant: s.TenantID, clientID: s.ClientID, scheme: scheme, prompt: t.prompt(),
		store: store, apiScopes: s.APIScopes, browser: true, out: t.logger.Writer(),
		redirectPort: envPort(),
	}, nil
}

func (t *trayApp) startSignIn() {
	opts, err := t.signInOptions()
	t.mu.Lock()
	if t.signingIn {
		t.mu.Unlock()
		return
	}
	if err != nil {
		t.signInError = err.Error()
		t.mu.Unlock()
		return
	}
	t.signingIn, t.signInError = true, ""
	t.mu.Unlock()
	t.logger.Printf("signing in")

	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		ctx, cancel := context.WithTimeout(t.ctx, traySignInLimit)
		defer cancel()
		_, _, rt, err := signIn(ctx, t.g, opts)
		if err == nil {
			// The agent, in this process or another, keeps the refresh
			// token in memory; nothing writes it to disk.
			err = handToAgent(t.g, rt)
		}
		t.mu.Lock()
		t.signingIn = false
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				err = errors.New("timed out waiting for the browser")
			}
			t.signInError = shorten(err.Error())
			t.logger.Printf("sign-in failed: %v", err)
		} else {
			t.agentErr = nil
		}
		t.mu.Unlock()
		t.poke()
	}()
}

func shorten(s string) string {
	const max = 80
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut] + "…"
}

func (g *globalFlags) trayLogPath() string { return filepath.Join(g.dir, "tray.log") }

// openTrayLog logs to tray.log, and to stderr when there is one. The log is
// started afresh when it passes trayLogMax, keeping one old copy.
func openTrayLog(g *globalFlags, stderr io.Writer) (*log.Logger, func(), error) {
	if err := os.MkdirAll(g.dir, 0o700); err != nil {
		return nil, nil, err
	}
	path := g.trayLogPath()
	if info, err := os.Stat(path); err == nil && info.Size() > trayLogMax {
		_ = os.Rename(path, path+".old")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("open log: %w", err)
	}
	return log.New(bestEffort{f, stderr}, "shoossh tray: ", log.LstdFlags), func() { _ = f.Close() }, nil
}

// bestEffort writes to every writer, ignoring failures: a GUI build on
// Windows has no usable stderr.
type bestEffort []io.Writer

func (w bestEffort) Write(p []byte) (int, error) {
	for _, x := range w {
		_, _ = x.Write(p)
	}
	return len(p), nil
}

// setDot shows d beside item, if it changed.
func (t *trayApp) setDot(item *systray.MenuItem, shown *tray.Dot, d tray.Dot) {
	if *shown == d && t.dotsSet {
		return
	}
	*shown = d
	item.SetIcon(dotIcon(d))
	t.dotsSet = true
}

// prompt is the sign-in's OIDC prompt: none normally, so the browser's
// Microsoft session signs the user straight back in; but after signing
// out, ask which account to use, or signing out would be undone silently.
func (t *trayApp) prompt() string {
	if st, err := agent.ReadStatus(t.g.agentStatusPath()); err == nil && st.State == agent.StateSignedOut {
		return "select_account"
	}
	return entra.PromptAuto
}
