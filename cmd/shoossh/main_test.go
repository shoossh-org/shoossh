package main

import (
	"slices"
	"testing"

	"github.com/shoossh-org/shoossh/internal/session"
)

// A plain 'shoossh login' keeps the API scope from the last sign-in to the
// same tenant and app, so the agent can still get tokens.
func TestKeepScopes(t *testing.T) {
	g := &globalFlags{dir: t.TempDir()}
	old := []string{"api://api/ssh.login"}
	if err := (&session.Session{TenantID: "T", ClientID: "C", APIScopes: old}).Save(g.sessionPath()); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		o    signInOptions
		want []string
	}{
		{"same app, no scope", signInOptions{tenant: "t", clientID: "c"}, old},
		{"scope given", signInOptions{tenant: "T", clientID: "C", apiScopes: []string{"api://new/x"}}, []string{"api://new/x"}},
		{"other tenant", signInOptions{tenant: "U", clientID: "C"}, nil},
		{"other app", signInOptions{tenant: "T", clientID: "D"}, nil},
	} {
		if got := keepScopes(g, c.o); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if got := keepScopes(&globalFlags{dir: t.TempDir()}, signInOptions{tenant: "T", clientID: "C"}); got != nil {
		t.Errorf("no session: %v", got)
	}
}
