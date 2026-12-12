//go:build windows || linux

package main

import (
	"errors"
	"fmt"
	"testing"
)

func TestAutoStart(t *testing.T) {
	other := errors.New("the key store has changed")
	cases := []struct {
		name  string
		err   error
		quiet bool
		want  autoAction
	}{
		{"set up", nil, false, autoSignIn},
		{"set up, quiet", nil, true, autoSignIn},
		{"nothing set up", errNoSettings, false, autoOpenSettings},
		{"nothing set up, quiet", errNoSettings, true, autoWait},
		{"nothing set up, wrapped, quiet", fmt.Errorf("sign in: %w", errNoSettings), true, autoWait},
		{"unusable settings", other, false, autoNothing},
		{"unusable settings, quiet", other, true, autoNothing},
	}
	for _, c := range cases {
		if got := autoStart(c.err, c.quiet); got != c.want {
			t.Errorf("%s: autoStart = %d, want %d", c.name, got, c.want)
		}
	}
}
