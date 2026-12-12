//go:build windows

package main

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// openBrowser opens an http(s) URL in the default browser with
// ShellExecute, as Explorer does. The library's launcher runs PowerShell,
// which from the windowless tray pops up a console window.
func openBrowser(raw string) error {
	if err := checkWebURL(raw); err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("open")
	file, err := windows.UTF16PtrFromString(raw)
	if err != nil {
		return err
	}
	if err := windows.ShellExecute(0, verb, file, nil, nil, windows.SW_SHOWNORMAL); err != nil {
		return fmt.Errorf("open %s: %w", raw, err)
	}
	return nil
}
