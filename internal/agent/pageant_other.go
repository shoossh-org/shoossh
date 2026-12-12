//go:build !windows

package agent

import (
	"context"
	"errors"

	sshagent "golang.org/x/crypto/ssh/agent"
)

// ErrPageantRunning means a real Pageant already has the window.
var ErrPageantRunning = errors.New("Pageant is already running")

// ServePageantWindow is Windows only; elsewhere there's no Pageant.
func ServePageantWindow(ctx context.Context, a sshagent.Agent) error { return nil }

// PageantPipeNames is Windows only.
func PageantPipeNames() ([]string, error) { return nil, nil }
