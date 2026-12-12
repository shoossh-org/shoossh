package entra

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
)

// By default the callback gets a system-chosen port on localhost, served on
// every loopback address the system has, so a browser reaches it whether
// "localhost" means 127.0.0.1 or ::1 to it.
func TestListenLoopbackAnyPort(t *testing.T) {
	u, lns, err := listenLoopback(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, ln := range lns {
			ln.Close()
		}
	}()
	if u.Hostname() != "localhost" || u.Path != RedirectPath || u.Port() == "" || u.Port() == "0" {
		t.Fatalf("redirect URI = %s", u)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") })}
	defer server.Close()
	for _, ln := range lns {
		go server.Serve(ln)
		if p := fmt.Sprint(ln.Addr().(*net.TCPAddr).Port); p != u.Port() {
			t.Errorf("listener on port %s, redirect URI says %s", p, u.Port())
		}
	}
	for _, ln := range lns {
		resp, err := http.Get("http://" + ln.Addr().String() + RedirectPath)
		if err != nil {
			t.Fatalf("%s: %v", ln.Addr(), err)
		}
		resp.Body.Close()
	}
	t.Logf("listening on %d address(es) at %s", len(lns), u)

	// Two sign-ins at once get different ports.
	u2, lns2, err := listenLoopback(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, ln := range lns2 {
		ln.Close()
	}
	if u2.Port() == u.Port() {
		t.Error("a second sign-in got the same port")
	}
}

func TestListenLoopbackRejectsNonLoopback(t *testing.T) {
	_, _, err := listenLoopback([]string{"http://example.com:3000/login-callback"})
	if err == nil || !strings.Contains(err.Error(), "localhost") {
		t.Errorf("err = %v", err)
	}
}
