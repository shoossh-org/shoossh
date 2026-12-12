//go:build !windows

package agent

import (
	"context"
	"errors"

	sshagent "golang.org/x/crypto/ssh/agent"
)

// ErrPageantRunning means a real Pageant already has the window.
var ErrPageantRunning = errors.New("Pageant is already running")

// ServePageant is Windows only; elsewhere there's no Pageant to stand in for.
func ServePageant(ctx context.Context, a sshagent.Agent) error { return nil }
