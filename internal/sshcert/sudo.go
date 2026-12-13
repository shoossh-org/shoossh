package sshcert

import (
	"strings"
	"unicode"

	"golang.org/x/crypto/ssh"
)

// SudoChallengeType starts the data a host asks the agent to sign when
// sudo checks a shoossh pass. It can't be mistaken for an SSH login
// request, whose data starts with a session ID.
const SudoChallengeType = "sudo-challenge-v1@shoossh.org"

// SudoChallenge is what the agent signs to prove, for one sudo, that the
// key is present now: a fresh nonce, with the host and account for the
// pop-up that may ask the user first.
type SudoChallenge struct {
	Host  string
	User  string
	Nonce []byte
}

type sudoChallengeWire struct {
	Type  string
	Host  string
	User  string
	Nonce []byte
}

// Marshal returns the data to sign.
func (c SudoChallenge) Marshal() []byte {
	return ssh.Marshal(sudoChallengeWire{SudoChallengeType, c.Host, c.User, c.Nonce})
}

// ParseSudoChallenge reads data as a SudoChallenge. Host and User come
// from the host, so they're returned only if they're short and printable.
func ParseSudoChallenge(data []byte) (SudoChallenge, bool) {
	var w sudoChallengeWire
	if err := ssh.Unmarshal(data, &w); err != nil || w.Type != SudoChallengeType ||
		len(w.Nonce) < 16 || !printable(w.Host) || !printable(w.User) {
		return SudoChallenge{}, false
	}
	return SudoChallenge{Host: w.Host, User: w.User, Nonce: w.Nonce}, true
}

func printable(s string) bool {
	return s != "" && len(s) <= 255 && strings.IndexFunc(s, func(r rune) bool {
		return !unicode.IsPrint(r) || unicode.IsSpace(r)
	}) < 0
}
