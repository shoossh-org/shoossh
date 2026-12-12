//go:build windows || linux

package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shoossh-org/shoossh/internal/settings"
)

//go:embed settings.html
var settingsHTML string

var settingsTemplate = template.Must(template.New("settings").Parse(settingsHTML))

// settingsIdle closes the Settings page's server when it's been unused.
const settingsIdle = 15 * time.Minute

// openURL opens a URL in the default browser; a variable for tests.
var openURL = openBrowser

// settingsPage is the tray's Settings page: a form served on the loopback
// interface while it's open. Its URL carries a fresh secret, so another
// program or user on the computer can't change the settings through it,
// for example to point the next sign-in at a different tenant.
type settingsPage struct {
	t *trayApp

	mu     sync.Mutex
	server *http.Server
	url    string
	idle   *time.Timer
}

// open shows the page, starting its server if it isn't running.
func (p *settingsPage) open() {
	p.mu.Lock()
	if p.server == nil {
		if err := p.start(); err != nil {
			p.mu.Unlock()
			p.t.logger.Printf("settings: %v", err)
			return
		}
	}
	p.touch()
	url := p.url
	p.mu.Unlock()
	p.t.logger.Printf("settings page opened")
	if err := openURL(url); err != nil {
		p.t.logger.Printf("settings: couldn't open a browser (%v); open %s yourself", err, url)
	}
}

// start listens and serves; p.mu must be held.
func (p *settingsPage) start() error {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	path := "/settings/" + base64.RawURLEncoding.EncodeToString(b)
	// Port 0 picks a free one; SHOOSSH_REDIRECT_PORT, when set, is the one
	// forwarded to the browser's computer.
	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(envPort())))
	if err != nil {
		return err
	}
	host := l.Addr().String()
	mux := http.NewServeMux()
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) { p.serve(w, r, host, path) })
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10}
	p.server, p.url = srv, "http://"+host+path
	go func() {
		if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.t.logger.Printf("settings: %v", err)
		}
	}()
	return nil
}

// touch restarts the idle timer; p.mu must be held.
func (p *settingsPage) touch() {
	if p.idle != nil {
		p.idle.Stop()
	}
	p.idle = time.AfterFunc(settingsIdle, p.close)
}

// close stops the page's server, waiting for it to let go of the port.
func (p *settingsPage) close() {
	p.mu.Lock()
	srv := p.server
	p.server, p.url = nil, ""
	if p.idle != nil {
		p.idle.Stop()
	}
	p.mu.Unlock()
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
}

type settingsField struct {
	Name, Label, Value, Placeholder, Hint, Error string
	Locked                                       bool
	// Choices makes the field a drop-down list instead of a text box.
	Choices []settingsChoice
}

type settingsChoice struct {
	Value, Label string
	Selected     bool
}

// confirmChoices are the choices for confirm_logins; "" means the default
// from elsewhere (the installer or environment), or none.
func confirmChoices(selected, inherited string) []settingsChoice {
	labelOf := map[string]string{
		settings.ConfirmNone:      "Never",
		settings.ConfirmForwarded: "Only for requests forwarded from a server",
		settings.ConfirmAll:       "For every login",
	}
	def := "Default: never"
	if inherited != "" {
		def = "Default: " + strings.ToLower(labelOf[inherited][:1]) + labelOf[inherited][1:]
	}
	choices := []settingsChoice{{Value: "", Label: def}}
	for _, v := range []string{settings.ConfirmNone, settings.ConfirmForwarded, settings.ConfirmAll} {
		choices = append(choices, settingsChoice{Value: v, Label: labelOf[v]})
	}
	for i := range choices {
		choices[i].Selected = choices[i].Value == selected
	}
	return choices
}

type settingsView struct {
	Action   string
	Fields   []settingsField
	Saved    string
	Problems []string
	Done     bool
	About    []aboutLine
}

type aboutLine struct{ Label, Value string }

// about is the page's About box: what's installed and where its files are.
func (p *settingsPage) about() []aboutLine {
	b := currentBuild()
	lines := []aboutLine{{"Version", b.Version}}
	if b.Commit != "" {
		lines = append(lines, aboutLine{"Commit", b.Commit})
	}
	if b.Built != "" {
		lines = append(lines, aboutLine{"Built from", b.Built})
	}
	lines = append(lines, aboutLine{"Go", b.Go + ", " + b.Platform})
	if exe, err := os.Executable(); err == nil {
		lines = append(lines, aboutLine{"Program", exe})
	}
	lines = append(lines,
		aboutLine{"Settings", filepath.Join(p.t.g.dir, settings.FileName)},
		aboutLine{"Log", p.t.g.trayLogPath()})
	return lines
}

func (p *settingsPage) serve(w http.ResponseWriter, r *http.Request, host, path string) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	h.Set("X-Frame-Options", "DENY")
	// same-origin, not no-referrer: the secret address still never goes to
	// another site, but under no-referrer browsers must send "Origin: null"
	// with the form, which the check below rightly refuses.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	// A page elsewhere can't know the secret path, but check the request
	// is really addressed to this page too: the Host header stops DNS
	// rebinding, and Origin a form posted from another site.
	if r.Host != host {
		http.Error(w, "wrong host", http.StatusMisdirectedRequest)
		return
	}
	p.mu.Lock()
	p.touch()
	p.mu.Unlock()

	user, _ := settings.ReadUser(p.t.g.dir)
	view := settingsView{Action: path, About: p.about()}
	errs := map[string]string{}
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		if !sameOrigin(r, host) {
			http.Error(w, "wrong origin", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		user, errs = p.save(r)
		if len(errs) == 0 {
			view.Saved = "Saved."
			if r.PostForm.Get("action") == "save-sign-in" {
				view.Saved = "Saved. Signing in: the Microsoft sign-in page opens next."
				view.Done = true
				go func() {
					p.close() // frees the port, if the sign-in needs the same one
					p.t.startSignIn()
				}()
			}
		}
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	resolved, warnings := settings.Load(p.t.g.dir)
	for _, w := range warnings {
		view.Problems = append(view.Problems, w.Error())
	}
	field := func(name, label, own, hint string) settingsField {
		f := settingsField{Name: name, Label: label, Value: own, Hint: hint, Error: errs[name]}
		value := resolvedValue(resolved, name)
		switch from := resolved.From[name]; {
		case resolved.Locked(name):
			f.Locked, f.Value = true, value
			f.Hint = "Set by your organisation; it can't be changed here."
		case from != settings.FromUser && from != settings.FromNowhere:
			f.Placeholder = value
			f.Hint += " Leave empty to use " + value + ", from " + string(from) + "."
		}
		return f
	}
	view.Fields = []settingsField{
		field(settings.Tenant, "Directory (tenant) ID", user.Tenant,
			"Your Microsoft Entra tenant: a GUID, from your administrator."),
		field(settings.ClientID, "Application (client) ID", user.ClientID,
			"The shoossh app registration's ID, a GUID."),
		field(settings.APIScope, "API scope", user.APIScope,
			"Such as api://<app-id>/ssh.login."),
	}
	const confirmHint = "A pop-up asks you to allow each login before shoossh signs it. Forwarded requests come from a server you're logged in to with agent forwarding (ssh -A)."
	confirm := field(settings.ConfirmLogins, "Ask before each SSH login", user.ConfirmLogins, confirmHint)
	inherited := ""
	if from := resolved.From[settings.ConfirmLogins]; from != settings.FromUser {
		inherited = resolved.ConfirmLogins
	}
	if confirm.Locked {
		confirm.Choices = confirmChoices(resolved.ConfirmLogins, "")
	} else {
		confirm.Choices = confirmChoices(user.ConfirmLogins, inherited)
		confirm.Hint = confirmHint // the text box's "leave empty" advice doesn't apply
	}
	view.Fields = append(view.Fields, confirm)
	h.Set("Content-Type", "text/html; charset=utf-8")
	if err := settingsTemplate.Execute(w, view); err != nil {
		p.t.logger.Printf("settings: %v", err)
	}
}

// save writes the user's settings from the form, checking each field on
// its own so one mistake doesn't lose the rest. Fields the organisation's
// policy sets are ignored. On any error nothing is saved, and the form
// comes back with what was typed.
func (p *settingsPage) save(r *http.Request) (settings.Settings, map[string]string) {
	resolved, _ := settings.Load(p.t.g.dir)
	in := func(name string) string {
		if resolved.Locked(name) {
			return ""
		}
		return settings.Clean(r.PostForm.Get(name))
	}
	s := settings.Settings{Tenant: in(settings.Tenant), ClientID: in(settings.ClientID), APIScope: in(settings.APIScope),
		ConfirmLogins: in(settings.ConfirmLogins)}
	errs := map[string]string{}
	var err error
	if s.Tenant != "" {
		if s.Tenant, err = settings.CheckGUID("The tenant ID", s.Tenant); err != nil {
			errs[settings.Tenant] = err.Error()
		}
	}
	if s.ClientID != "" {
		if s.ClientID, err = settings.CheckGUID("The client ID", s.ClientID); err != nil {
			errs[settings.ClientID] = err.Error()
		}
	}
	if s.APIScope != "" {
		if s.APIScope, err = settings.CheckScope(s.APIScope); err != nil {
			errs[settings.APIScope] = err.Error()
		}
	}
	if s.ConfirmLogins != "" {
		if s.ConfirmLogins, err = settings.CheckConfirm(s.ConfirmLogins); err != nil {
			errs[settings.ConfirmLogins] = err.Error()
		}
	}
	for k, v := range errs {
		errs[k] = sentence(v)
	}
	typed := settings.Settings{Tenant: r.PostForm.Get(settings.Tenant), ClientID: r.PostForm.Get(settings.ClientID),
		APIScope: r.PostForm.Get(settings.APIScope), ConfirmLogins: r.PostForm.Get(settings.ConfirmLogins)}
	if len(errs) > 0 {
		return typed, errs
	}
	if err := settings.SaveUser(p.t.g.dir, s); err != nil {
		errs[settings.Tenant] = fmt.Sprintf("Couldn't save: %v", err)
		return typed, errs
	}
	p.t.logger.Printf("settings saved")
	p.t.settingsChanged()
	return s, map[string]string{}
}

func resolvedValue(r settings.Resolved, name string) string {
	switch name {
	case settings.Tenant:
		return r.Tenant
	case settings.ClientID:
		return r.ClientID
	case settings.APIScope:
		return r.APIScope
	case settings.ConfirmLogins:
		return r.ConfirmLogins
	}
	return ""
}

// sentence starts s with a capital letter, for messages shown on their own.
func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// sameOrigin reports whether a form post came from this page. Browsers
// send Origin with every POST; "null" (a sandboxed frame, or a page with no
// referrer) is refused. A browser's Sec-Fetch-Site, when sent, must agree.
func sameOrigin(r *http.Request, host string) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	o := r.Header.Get("Origin")
	return o == "http://"+host || (o == "" && r.Header.Get("Sec-Fetch-Site") == "same-origin")
}
