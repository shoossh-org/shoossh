package tray

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/shoossh-org/shoossh/internal/sshcert"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func TestAddedKeys(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	shoossh, err := sshcert.New(priv, sshcert.Options{AccessToken: "tok", KeyID: "a@example.com", ValidBefore: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _ := ssh.NewPublicKey(other)
	keys := []*sshagent.Key{
		{Format: shoossh.Type(), Blob: shoossh.Marshal(), Comment: "shoossh a@example.com"},
		{Format: otherPub.Type(), Blob: otherPub.Marshal(), Comment: "alice@laptop"},
		{Format: otherPub.Type(), Blob: otherPub.Marshal()},
	}
	got := AddedKeys(keys)
	if len(got) != 2 {
		t.Fatalf("AddedKeys = %d, want 2 (the shoossh certificate left out)", len(got))
	}
	if !strings.HasPrefix(got[0].Title, "Remove alice@laptop (ED25519 SHA256:") || !strings.HasSuffix(got[0].Title, "…)") {
		t.Errorf("title = %q", got[0].Title)
	}
	if !strings.Contains(got[0].Tooltip, ssh.FingerprintSHA256(otherPub)) {
		t.Errorf("tooltip = %q", got[0].Tooltip)
	}
	if !strings.HasPrefix(got[1].Title, "Remove no comment (") {
		t.Errorf("title = %q", got[1].Title)
	}
}
