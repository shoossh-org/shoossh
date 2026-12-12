//go:build windows || linux

package main

import (
	"fmt"
	"strings"

	"github.com/shoossh-org/shoossh/internal/settings"
)

// The Settings form's fields and checks, shared by the web page (Linux)
// and the Windows dialog, so both show and save settings the same way.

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

// confirmChoices are the choices for confirm_logins; "" means the default:
// inherited from elsewhere (the installer or environment), or forwarded.
func confirmChoices(selected, inherited string) []settingsChoice {
	labelOf := map[string]string{
		settings.ConfirmNone:        "Never",
		settings.ConfirmForwarded:   "Only for requests forwarded from a server",
		settings.ConfirmUnspecified: "For forwarded or unspecified requests (PuTTY, WinSCP, older ssh don't specify)",
		settings.ConfirmAll:         "For every login",
	}
	if inherited == "" {
		inherited = settings.ConfirmDefault
	}
	def := "Default: " + strings.ToLower(labelOf[inherited][:1]) + labelOf[inherited][1:]
	choices := []settingsChoice{{Value: "", Label: def}}
	for _, v := range []string{settings.ConfirmNone, settings.ConfirmForwarded, settings.ConfirmUnspecified, settings.ConfirmAll} {
		choices = append(choices, settingsChoice{Value: v, Label: labelOf[v]})
	}
	for i := range choices {
		choices[i].Selected = choices[i].Value == selected
	}
	return choices
}

const confirmHint = "A pop-up asks you to allow a login before shoossh signs it. Forwarded requests come from a server you're logged in to with agent forwarding (ssh -A). PuTTY, WinSCP and ssh before OpenSSH 8.9 don't say whether a request is forwarded."

// settingsFields describes the form: user is the user's own settings (or
// what they typed), errs any errors to show beside fields.
func settingsFields(user settings.Settings, resolved settings.Resolved, errs map[string]string) []settingsField {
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
	fields := []settingsField{
		field(settings.Tenant, "Directory (tenant) ID", user.Tenant,
			"Your Microsoft Entra tenant: a GUID, from your administrator."),
		field(settings.ClientID, "Application (client) ID", user.ClientID,
			"The shoossh app registration's ID, a GUID."),
		field(settings.APIScope, "API scope", user.APIScope,
			"Such as api://<app-id>/ssh.login."),
	}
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
	return append(fields, confirm)
}

// saveSettings checks the form's values, read with get, and saves them as
// the user's settings. Each field is checked on its own, so one mistake
// doesn't lose the rest. Fields the organisation's policy sets are
// ignored. On any error nothing is saved, and it returns what was typed,
// with the errors by field.
func (t *trayApp) saveSettings(get func(name string) string) (settings.Settings, map[string]string) {
	resolved, _ := settings.Load(t.g.dir)
	in := func(name string) string {
		if resolved.Locked(name) {
			return ""
		}
		return settings.Clean(get(name))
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
	typed := settings.Settings{Tenant: get(settings.Tenant), ClientID: get(settings.ClientID),
		APIScope: get(settings.APIScope), ConfirmLogins: get(settings.ConfirmLogins)}
	if len(errs) > 0 {
		return typed, errs
	}
	if err := settings.SaveUser(t.g.dir, s); err != nil {
		errs[settings.Tenant] = fmt.Sprintf("Couldn't save: %v", err)
		return typed, errs
	}
	t.logger.Printf("settings saved")
	t.settingsChanged()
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
