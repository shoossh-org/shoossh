package main

import (
	"testing"
)

// After signing out the holder has no refresh token, says it was a sign-out,
// and a new sign-in clears that.
func TestHolderSignOut(t *testing.T) {
	signedOut := 0
	h := &tokenHolder{g: &globalFlags{dir: t.TempDir()}, onSignOut: func() { signedOut++ }}
	if err := h.set([]byte("rt")); err != nil {
		t.Fatal(err)
	}
	h.signOut()
	if h.has() || signedOut != 1 {
		t.Fatalf("has %v, onSignOut called %d times", h.has(), signedOut)
	}
	h.mu.Lock()
	out := h.signedOut
	h.mu.Unlock()
	if !out {
		t.Error("not marked signed out")
	}
	if err := h.set([]byte("rt2")); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	out = h.signedOut
	h.mu.Unlock()
	if out || !h.has() {
		t.Error("signing in again didn't clear the sign-out")
	}
}
