//go:build windows

package agent

import (
	"fmt"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// DefaultAddress is the agent's named pipe. It isn't OpenSSH's own
// \\.\pipe\openssh-ssh-agent, so it works alongside the Windows ssh-agent
// service. Point ssh at it with SSH_AUTH_SOCK or IdentityAgent.
func DefaultAddress(string) string { return `\\.\pipe\shoossh-agent` }

// Listen creates the agent's named pipe. Only the current user, and SYSTEM,
// can connect: the pipe's DACL grants nobody else access.
func Listen(address string) (net.Listener, error) {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("agent: current user: %w", err)
	}
	sid := user.User.Sid.String()
	// P: protected (no inherited entries). GA: generic all. SY: SYSTEM.
	sddl := fmt.Sprintf("D:P(A;;GA;;;%s)(A;;GA;;;SY)", sid)
	l, err := winio.ListenPipe(address, &winio.PipeConfig{SecurityDescriptor: sddl})
	if err != nil {
		return nil, fmt.Errorf("agent: listen on %s (is another shoossh agent running?): %w", address, err)
	}
	return l, nil
}

// Ping reports whether an agent is answering at address.
func Ping(address string) error {
	c, err := Dial(address)
	if err != nil {
		return err
	}
	return c.Close()
}

// Dial connects to the agent's named pipe.
func Dial(address string) (net.Conn, error) {
	timeout := time.Second
	return winio.DialPipe(address, &timeout)
}
