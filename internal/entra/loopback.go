package entra

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"syscall"

	"github.com/openpubkey/openpubkey/providers"
)

// RedirectPath is the path of the loopback redirect URI. Register
// http://localhost/login-callback in the app registration: Entra ignores the
// port of a localhost redirect URI for public clients (RFC 8252, section
// 7.3), so that one entry covers whatever port the sign-in uses.
const RedirectPath = "/login-callback"

// listenLoopback opens the sign-in's callback listener. With no redirect URIs
// configured, it lets the system pick any free port, and listens on it on
// both 127.0.0.1 and ::1, so the browser reaches it whichever address it
// tries first for "localhost". Configured redirect URIs are tried in order
// instead, for app registrations that list fixed ports.
func listenLoopback(redirectURIs []string) (*url.URL, []net.Listener, error) {
	if len(redirectURIs) > 0 {
		u, ln, err := providers.FindAvailablePort(redirectURIs)
		if err != nil {
			return nil, nil, err
		}
		return u, []net.Listener{ln}, nil
	}
	var lastErr error
	for range 10 {
		v4, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, nil, fmt.Errorf("listen for the sign-in callback: %w", err)
		}
		port := v4.Addr().(*net.TCPAddr).Port
		lns := []net.Listener{v4}
		v6, err := net.Listen("tcp6", net.JoinHostPort("::1", strconv.Itoa(port)))
		switch {
		case err == nil:
			lns = append(lns, v6)
		case errors.Is(err, syscall.EADDRINUSE):
			// Something else has this port on ::1: a browser trying ::1
			// would reach it, so pick another port.
			v4.Close()
			lastErr = err
			continue
		}
		// Any other ::1 error means no IPv6 loopback; browsers then use
		// 127.0.0.1 alone.
		u := &url.URL{Scheme: "http", Host: net.JoinHostPort("localhost", strconv.Itoa(port)), Path: RedirectPath}
		return u, lns, nil
	}
	return nil, nil, fmt.Errorf("listen for the sign-in callback: no port free on both 127.0.0.1 and ::1: %w", lastErr)
}
