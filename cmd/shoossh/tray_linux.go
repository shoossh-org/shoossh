//go:build linux

package main

import (
	"os/exec"

	"github.com/shoossh-org/shoosh/internal/tray"
)

// Linux trays (StatusNotifierItem over D-Bus) take PNG.
func trayIcon(k tray.Kind) []byte { return tray.PNG(k, 64) }

func openFile(path string) error { return exec.Command("xdg-open", path).Start() }
