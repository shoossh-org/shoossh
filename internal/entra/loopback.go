package entra

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"syscall"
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
// instead, for app registrations that list fixed ports. A nonzero port is
// used as it is, on both addresses, for a port forwarded over SSH.
func listenLoopback(redirectURIs []string, port int) (*url.URL, []net.Listener, error) {
	if len(redirectURIs) > 0 {
		u, ln, err := listenFixed(redirectURIs)
		if err != nil {
			return nil, nil, err
		}
		return u, []net.Listener{ln}, nil
	}
	if port != 0 {
		return listenPort(port)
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

// listenPort listens on port on 127.0.0.1, and on ::1 if the system has an
// IPv6 loopback. ssh -L binds both, so the forwarded port works either way.
func listenPort(port int) (*url.URL, []net.Listener, error) {
	if port < 1 || port > 65535 {
		return nil, nil, fmt.Errorf("redirect port %d is not between 1 and 65535", port)
	}
	v4, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, nil, fmt.Errorf("listen for the sign-in callback on port %d: %w", port, err)
	}
	lns := []net.Listener{v4}
	v6, err := net.Listen("tcp6", net.JoinHostPort("::1", strconv.Itoa(port)))
	switch {
	case err == nil:
		lns = append(lns, v6)
	case errors.Is(err, syscall.EADDRINUSE):
		v4.Close()
		return nil, nil, fmt.Errorf("listen for the sign-in callback on port %d: something else is listening on [::1]:%d", port, port)
	}
	u := &url.URL{Scheme: "http", Host: net.JoinHostPort("localhost", strconv.Itoa(port)), Path: RedirectPath}
	return u, lns, nil
}

// listenFixed listens on the first of the configured redirect URIs whose
// address is free. Each must be http on localhost or a loopback IP,
// compared exactly: a prefix match would let a name like
// localhost.example.com, which DNS can point anywhere, take the callback
// off this machine. The URI's own host is bound, so an IP literal pins one
// address family, and the browser is sent to the same address.
func listenFixed(redirectURIs []string) (*url.URL, net.Listener, error) {
	var lastErr error
	for _, raw := range redirectURIs {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "http" || u.Port() == "" {
			return nil, nil, fmt.Errorf("redirect URI %q: want http://localhost:<port>/... or a loopback IP", raw)
		}
		if host := u.Hostname(); host != "localhost" && !isLoopbackIP(host) {
			return nil, nil, fmt.Errorf("redirect URI %q is not on localhost", raw)
		}
		ln, err := net.Listen("tcp", u.Host)
		if err == nil {
			return u, ln, nil
		}
		lastErr = err
	}
	return nil, nil, fmt.Errorf("listen for the sign-in callback: none of the redirect URIs is free: %w", lastErr)
}

func isLoopbackIP(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
