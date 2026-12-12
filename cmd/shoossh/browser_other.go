//go:build !windows

package main

import "github.com/openpubkey/openpubkey/util"

// openBrowser opens an http(s) URL in the default browser.
func openBrowser(raw string) error {
	if err := checkWebURL(raw); err != nil {
		return err
	}
	return util.OpenUrl(raw)
}
