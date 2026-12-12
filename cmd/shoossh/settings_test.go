package main

import (
	"strings"
	"testing"
)

func TestCheckGUID(t *testing.T) {
	const id = "aaaaaaaa-1111-4111-8111-111111111111"
	// Spaces and what pasting brings along are removed: the \x01 that broke
	// the first Windows sign-in, a zero-width space, a byte order mark.
	for _, ok := range []string{id, " " + id + "\r\n", strings.ToUpper(id), id + "\x01", id[:8] + "\u200b" + id[8:], "\xef\xbb\xbf" + id} {
		if got, err := checkGUID("SHOOSSH_TENANT", ok); err != nil || got != id {
			t.Errorf("%q: %q, %v", ok, got, err)
		}
	}
	for _, bad := range []string{"contoso.onmicrosoft.com", id[:35], "{" + id + "}", id + "0"} {
		if _, err := checkGUID("SHOOSSH_TENANT", bad); err == nil || !strings.Contains(err.Error(), "isn't a GUID") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestCheckScope(t *testing.T) {
	for _, in := range []string{" api://x/ssh.login\n", "api://x/ssh.login\x01", "\u200bapi://x/ssh.login"} {
		if got, err := checkScope(in); err != nil || got != "api://x/ssh.login" {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "\x01", "api://x/a b"} {
		if _, err := checkScope(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestClientAddress(t *testing.T) {
	for in, want := range map[string]string{
		"192.168.2.150 2222 192.168.2.20 51515": "192.168.2.20:51515",
		"::1 22 2001:db8::7 40000":              "[2001:db8::7]:40000",
		"127.0.0.1 2225 127.0.0.1 40636":        "127.0.0.1:40636",
		"10.0.0.1 22 not-an-ip 1":               `"10.0.0.1 22 not-an-ip 1"`,
		"10.0.0.1 22 10.0.0.2 99999":            `"10.0.0.1 22 10.0.0.2 99999"`,
		"x\ny":                                  `"x\ny"`,
	} {
		if got := clientAddress(in); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
}
