//go:build linux

package main

import (
	"log"
	"os/exec"

	"github.com/shoossh-org/shoossh/internal/tray"
)

// Linux trays (StatusNotifierItem over D-Bus) take PNG.
func trayIcon(k tray.Kind) []byte { return tray.PNG(k, 64) }

func openFile(path string) error { return exec.Command("xdg-open", path).Start() }

func dotIcon(d tray.Dot) []byte { return tray.DotPNG(d, 16) }

// pointSSHAtAgent: on Linux the agent's socket is per user already, and
// SSH_AUTH_SOCK is set in the shell; nothing to do.
func pointSSHAtAgent(*log.Logger, string) {}

// newSettingsUI: Linux uses the Settings page in the browser.
func newSettingsUI(t *trayApp) settingsUI { return &settingsPage{t: t} }

// singleInstance: a Linux desktop session starts the tray once, from its
// autostart entry.
func singleInstance() (release func(), first bool) { return func() {}, true }
