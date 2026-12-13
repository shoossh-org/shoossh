package sshcert

import "testing"

func TestSudoChallenge(t *testing.T) {
	c := SudoChallenge{Host: "web1", User: "alice", Nonce: make([]byte, 32)}
	got, ok := ParseSudoChallenge(c.Marshal())
	if !ok || got.Host != "web1" || got.User != "alice" || len(got.Nonce) != 32 {
		t.Errorf("round trip: %+v, %v", got, ok)
	}
	for name, bad := range map[string]SudoChallenge{
		"short nonce":     {Host: "web1", User: "alice", Nonce: make([]byte, 8)},
		"control in host": {Host: "web1\nAllow", User: "alice", Nonce: make([]byte, 32)},
		"space in user":   {Host: "web1", User: "alice bob", Nonce: make([]byte, 32)},
		"empty host":      {User: "alice", Nonce: make([]byte, 32)},
	} {
		if _, ok := ParseSudoChallenge(bad.Marshal()); ok {
			t.Errorf("%s accepted", name)
		}
	}
	if _, ok := ParseSudoChallenge([]byte("not a challenge")); ok {
		t.Error("other data accepted")
	}
}
