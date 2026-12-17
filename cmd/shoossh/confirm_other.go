//go:build !windows

package main

import (
	"context"
	"errors"
	"fmt"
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

// zenityPaths are where distributions install zenity, which can show the
// account and host in bold.
var zenityPaths = []string{"/usr/bin/zenity", "/usr/local/bin/zenity"}

// askUser asks with a pop-up: zenity, with names in bold, if it's
// installed and SSH_ASKPASS doesn't name a program; otherwise ssh-askpass,
// in plain text. No answer within timeout counts as no.
func askUser(title string, m message, timeout time.Duration) (bool, error) {
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return false, errors.New("no desktop to show a pop-up on (DISPLAY isn't set)")
	}
	if os.Getenv("SSH_ASKPASS") == "" {
		for _, p := range zenityPaths {
			if fileExists(p) {
				if ok, err := askZenity(p, title, m, timeout); err == nil {
					return ok, nil
				}
				break // it couldn't show the question: try ssh-askpass
			}
		}
	}
	return askAskpass(title, m.plain(), timeout)
}

// zenityArgs asks a Yes/No question, No by default so a stray Enter
// refuses.
func zenityArgs(title string, m message, timeout time.Duration) []string {
	return []string{"--question", "--title=" + title, "--text=" + m.pango(),
		"--default-cancel", "--width=480", fmt.Sprintf("--timeout=%d", int(timeout.Seconds()))}
}

// askZenity returns an error only when zenity couldn't ask.
func askZenity(prog, title string, m message, timeout time.Duration) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout+5*time.Second)
	defer cancel()
	err := exec.CommandContext(ctx, prog, zenityArgs(title, m, timeout)...).Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return true, nil
	case ctx.Err() != nil:
		return false, nil // no answer in time
	case errors.As(err, &exit) && (exit.ExitCode() == 1 || exit.ExitCode() == 5):
		return false, nil // No, or zenity's own time limit
	}
	return false, err
}

// askAskpass asks through ssh-askpass, as ssh-add -c does: with
// SSH_ASKPASS_PROMPT=confirm it shows the text with OK and Cancel, and
// exits 0 for OK.
func askAskpass(title, text string, timeout time.Duration) (bool, error) {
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
