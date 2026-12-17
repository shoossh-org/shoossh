package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/shoossh-org/shoossh/internal/authid"
	"github.com/shoossh-org/shoossh/internal/verify"
)

func TestGECOSRuleLookup(t *testing.T) {
	const tid, oid = "aaaaaaaa-1111-4111-8111-111111111111", "bbbbbbbb-2222-4222-8222-222222222222"
	cfg := &verify.Config{Tenant: tid, GECOSIdentities: true}
	gecos := ""
	var lookupErr error
	saved := lookupPasswd
	t.Cleanup(func() { lookupPasswd = saved })
	lookupPasswd = func(name string) (authid.Entry, error) {
		return authid.Entry{Home: "/home/" + name, UID: 1001, GECOS: gecos}, lookupErr
	}

	gecos = "Alice,,,,tid=" + tid + " oid=" + oid + " upn=alice@example.com"
	rule, note := gecosRule(cfg, "alice")
	if rule == nil || note != "" || rule.Identity.Object != oid || rule.UPN != "alice@example.com" {
		t.Fatalf("got %+v, note %q", rule, note)
	}

	for name, c := range map[string]struct {
		gecos string
		err   error
		note  string
	}{
		"no mapping":   {"Alice,,,", nil, ""},
		"incomplete":   {",,,,tid=" + tid + " oid=" + oid, nil, "no upn="},
		"other tenant": {",,,,tid=cccccccc-3333-4333-8333-333333333333 oid=" + oid + " upn=a@example.com", nil, "only accepts"},
		"no account":   {"", authid.ErrNoUser, "no such user"},
		"getent fails": {"", errors.New("getent passwd alice: timeout"), "timeout"},
	} {
		gecos, lookupErr = c.gecos, c.err
		rule, note := gecosRule(cfg, "alice")
		if rule != nil {
			t.Errorf("%s: granted %+v", name, rule)
		}
		if c.note == "" && note != "" || c.note != "" && !strings.Contains(note, c.note) {
			t.Errorf("%s: note %q, want %q", name, note, c.note)
		}
	}
}
