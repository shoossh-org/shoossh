// Package settings finds the sign-in settings: the Entra tenant, the client
// app, the API scope and the Unix accounts to log in as. They can come from
// several places; the most authoritative wins, field by field:
//
//  1. the organisation's policy, which the user can't change (Windows:
//     HKLM\SOFTWARE\Policies\shoossh; elsewhere /etc/shoossh/client.json);
//  2. the user's own settings file, written by the tray's Settings page;
//  3. defaults written by the installer (Windows: HKCU\SOFTWARE\shoossh);
//  4. environment variables (SHOOSSH_TENANT, SHOOSSH_CLIENT_ID,
//     SHOOSSH_API_SCOPE, SHOOSSH_PRINCIPALS).
package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/shoossh-org/shoossh/internal/authid"
)

// Settings are the values one source gives; empty means not set there.
type Settings struct {
	Tenant     string   `json:"tenant_id,omitempty"`
	ClientID   string   `json:"client_id,omitempty"`
	APIScope   string   `json:"api_scope,omitempty"`
	Principals []string `json:"principals,omitempty"`
}

// Source says where a value came from.
type Source string

const (
	FromPolicy      Source = "your organisation's policy"
	FromUser        Source = "your settings"
	FromInstall     Source = "the installer"
	FromEnvironment Source = "an environment variable"
	FromNowhere     Source = ""
)

// Field names, for Resolved.From and Locked.
const (
	Tenant     = "tenant"
	ClientID   = "client_id"
	APIScope   = "api_scope"
	Principals = "principals"
)

// Resolved is the settings in effect, and where each came from.
type Resolved struct {
	Settings
	From map[string]Source
}

// Locked reports whether the organisation's policy sets field, so the user
// can't change it.
func (r Resolved) Locked(field string) bool { return r.From[field] == FromPolicy }

// Complete reports whether there's enough to sign in.
func (r Resolved) Complete() bool {
	return r.Tenant != "" && r.ClientID != "" && r.APIScope != ""
}

// FileName is the user's settings file, in the shoossh directory.
const FileName = "settings.json"

// Load resolves the settings for the shoossh directory dir. Problems with
// a source (an unreadable file, a value that isn't valid) are returned as
// warnings, and that value is skipped; they never stop the others.
func Load(dir string) (Resolved, []error) {
	var warnings []error
	type layer struct {
		from Source
		s    Settings
		err  error
	}
	policy, perr := policySettings()
	user, uerr := readFile(filepath.Join(dir, FileName))
	install, ierr := installSettings()
	layers := []layer{
		{FromPolicy, policy, perr},
		{FromUser, user, uerr},
		{FromInstall, install, ierr},
		{FromEnvironment, envSettings(), nil},
	}
	r := Resolved{From: map[string]Source{}}
	for _, l := range layers {
		if l.err != nil {
			warnings = append(warnings, fmt.Errorf("%s: %w", l.from, l.err))
		}
		clean, errs := l.s.Clean()
		for _, err := range errs {
			warnings = append(warnings, fmt.Errorf("%s: %w", l.from, err))
		}
		if r.Tenant == "" && clean.Tenant != "" {
			r.Tenant, r.From[Tenant] = clean.Tenant, l.from
		}
		if r.ClientID == "" && clean.ClientID != "" {
			r.ClientID, r.From[ClientID] = clean.ClientID, l.from
		}
		if r.APIScope == "" && clean.APIScope != "" {
			r.APIScope, r.From[APIScope] = clean.APIScope, l.from
		}
		if len(r.Principals) == 0 && len(clean.Principals) > 0 {
			r.Principals, r.From[Principals] = clean.Principals, l.from
		}
	}
	return r, warnings
}

// Clean tidies each value (removing what pasting brings along) and checks
// it. An invalid value is dropped, with an error saying why.
func (s Settings) Clean() (Settings, []error) {
	var out Settings
	var errs []error
	if s.Tenant != "" {
		if v, err := CheckGUID("the tenant ID", s.Tenant); err != nil {
			errs = append(errs, err)
		} else {
			out.Tenant = v
		}
	}
	if s.ClientID != "" {
		if v, err := CheckGUID("the client ID", s.ClientID); err != nil {
			errs = append(errs, err)
		} else {
			out.ClientID = v
		}
	}
	if s.APIScope != "" {
		if v, err := CheckScope(s.APIScope); err != nil {
			errs = append(errs, err)
		} else {
			out.APIScope = v
		}
	}
	if len(s.Principals) > 0 {
		if v, err := CheckPrincipals(s.Principals); err != nil {
			errs = append(errs, err)
		} else {
			out.Principals = v
		}
	}
	return out, errs
}

// SaveUser writes the user's settings file, replacing it whole.
func SaveUser(dir string, s Settings) error {
	clean, errs := s.Clean()
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	data, err := json.MarshalIndent(clean, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".settings-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, FileName))
}

// ReadUser returns the user's own settings, as saved.
func ReadUser(dir string) (Settings, error) {
	return readFile(filepath.Join(dir, FileName))
}

func readFile(path string) (Settings, error) {
	var s Settings
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	} else if err != nil {
		return s, err
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return Settings{}, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

func envSettings() Settings {
	return Settings{
		Tenant:     getenv("SHOOSSH_TENANT"),
		ClientID:   getenv("SHOOSSH_CLIENT_ID"),
		APIScope:   getenv("SHOOSSH_API_SCOPE"),
		Principals: SplitList(getenv("SHOOSSH_PRINCIPALS")),
	}
}

// getenv also reads the older SHOOSH_ names.
func getenv(name string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return os.Getenv(strings.Replace(name, "SHOOSSH_", "SHOOSH_", 1))
}

// SplitList splits a list of names separated by spaces or commas.
func SplitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
}

// Clean removes what copying and pasting a value tends to bring along:
// surrounding spaces, control characters and invisible Unicode format
// characters (zero-width spaces, byte order marks). Values are still
// checked afterwards, so this can't turn a wrong value into an accepted one.
func Clean(v string) string {
	v = strings.Map(func(r rune) rune {
		if r == ' ' || (r >= 0x20 && r != 0x7f && !unicode.Is(unicode.Cf, r)) {
			return r
		}
		return -1
	}, v)
	return strings.TrimSpace(v)
}

// CheckGUID cleans an Entra ID and checks that it's a GUID.
func CheckGUID(what, v string) (string, error) {
	v = Clean(v)
	if authid.IsGUID(v) {
		return strings.ToLower(v), nil
	}
	return "", fmt.Errorf("%s is %q, which isn't a GUID like 00000000-0000-0000-0000-000000000000", what, v)
}

// CheckScope cleans an API scope and checks it.
func CheckScope(v string) (string, error) {
	v = Clean(v)
	if v == "" || strings.Contains(v, " ") {
		return "", fmt.Errorf("the API scope is %q, which isn't a scope like api://<app-id>/ssh.login", v)
	}
	return v, nil
}

// CheckPrincipals cleans Unix account names and checks each.
func CheckPrincipals(names []string) ([]string, error) {
	var out []string
	for _, n := range names {
		for _, n := range SplitList(Clean(n)) {
			if !authid.ValidUser(n) {
				return nil, fmt.Errorf("%q isn't a valid Unix account name", n)
			}
			out = append(out, n)
		}
	}
	return out, nil
}
