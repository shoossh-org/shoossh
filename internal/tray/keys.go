package tray

import (
	"fmt"
	"strings"

	"github.com/shoossh-org/shoossh/internal/sshcert"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// AddedKey is a key added to the agent with ssh-add, as the tray's Added
// keys menu shows it.
type AddedKey struct {
	Title   string // such as "Remove alice@laptop (ED25519 SHA256:abcd1234…)"
	Tooltip string // the whole fingerprint
	Key     ssh.PublicKey
}

// AddedKeys picks the keys added with ssh-add from what the agent lists,
// leaving out the shoossh certificates.
func AddedKeys(keys []*sshagent.Key) []AddedKey {
	var out []AddedKey
	for _, k := range keys {
		pub, err := ssh.ParsePublicKey(k.Blob)
		if err != nil {
			continue
		}
		base, kind := pub, ""
		if cert, ok := pub.(*ssh.Certificate); ok {
			if _, err := sshcert.Token(cert); err == nil {
				continue // shoossh's own
			}
			base, kind = cert.Key, " certificate"
		}
		fp := ssh.FingerprintSHA256(base)
		kind = keyKind(base.Type()) + kind
		name := k.Comment
		if name == "" {
			name = "no comment"
		}
		short := fp
		if len(short) > len("SHA256:")+8 {
			short = short[:len("SHA256:")+8] + "…"
		}
		out = append(out, AddedKey{
			Title:   fmt.Sprintf("Remove %s (%s %s)", truncate(name, 40), kind, short),
			Tooltip: fmt.Sprintf("Remove this %s key from the agent: %s", kind, fp),
			Key:     pub,
		})
	}
	return out
}

func keyKind(t string) string {
	switch {
	case t == ssh.KeyAlgoED25519:
		return "ED25519"
	case t == ssh.KeyAlgoRSA:
		return "RSA"
	case strings.HasPrefix(t, "ecdsa-"):
		return "ECDSA"
	}
	return t
}
