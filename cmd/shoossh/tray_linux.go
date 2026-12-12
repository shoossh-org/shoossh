//go:build linux

package main

import (
	"os/exec"

	"github.com/shoossh-org/shoossh/internal/tray"
)

// Linux trays (StatusNotifierItem over D-Bus) take PNG.
func trayIcon(k tray.Kind) []byte { return tray.PNG(k, 64) }

func openFile(path string) error { return exec.Command("xdg-open", path).Start() }

func dotIcon(d tray.Dot) []byte { return tray.DotPNG(d, 16) }
