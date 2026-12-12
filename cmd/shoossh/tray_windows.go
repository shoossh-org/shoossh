//go:build windows

package main

import (
	"os/exec"

	"github.com/shoossh-org/shoossh/internal/tray"
)

// Windows' notification area wants .ico data.
func trayIcon(k tray.Kind) []byte { return tray.ICO(k) }

func openFile(path string) error { return exec.Command("notepad.exe", path).Start() }

func dotIcon(d tray.Dot) []byte { return tray.DotICO(d) }
