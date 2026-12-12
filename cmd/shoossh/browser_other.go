//go:build !windows

package main

import (
	"os/exec"
	"runtime"
)

// openBrowser opens an http(s) URL in the default browser: open on macOS,
// xdg-open elsewhere. checkWebURL means the URL can't be read as an option.
func openBrowser(raw string) error {
	if err := checkWebURL(raw); err != nil {
		return err
	}
	opener := "xdg-open"
	if runtime.GOOS == "darwin" {
		opener = "open"
	}
	return exec.Command(opener, raw).Start()
}
