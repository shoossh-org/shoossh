//go:build !windows

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"time"
)

// askpassPaths are where distributions install an ssh-askpass, tried when
// SSH_ASKPASS isn't set.
var askpassPaths = []string{
	"/usr/bin/ssh-askpass",
	"/usr/lib/ssh/ssh-askpass",
	"/usr/libexec/openssh/ssh-askpass",
	"/usr/lib/openssh/gnome-ssh-askpass",
	"/usr/libexec/openssh/gnome-ssh-askpass",
	"/usr/bin/ksshaskpass",
}

// askUser asks through ssh-askpass, as ssh-add -c does: with
// SSH_ASKPASS_PROMPT=confirm it shows the text with OK and Cancel, and
// exits 0 for OK. No answer within timeout counts as no.
func askUser(title, text string, timeout time.Duration) (bool, error) {
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return false, errors.New("no desktop to show a pop-up on (DISPLAY isn't set)")
	}
	prog := os.Getenv("SSH_ASKPASS")
	if prog == "" {
		for _, p := range askpassPaths {
			if fileExists(p) {
				prog = p
				break
			}
		}
	}
	if prog == "" {
		return false, errors.New("no ssh-askpass program to show a pop-up with; install ssh-askpass, or set SSH_ASKPASS")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, prog, title+"\n\n"+text)
	cmd.Env = append(os.Environ(), "SSH_ASKPASS_PROMPT=confirm")
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return true, nil
	case ctx.Err() != nil:
		return false, nil // no answer in time
	case errors.As(err, &exit):
		return false, nil // Cancel
	default:
		return false, err
	}
}
