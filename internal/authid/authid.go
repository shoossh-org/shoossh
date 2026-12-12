// Package authid reads users' authorized_identities files: the Entra
// identities, by tenant ID and object ID, allowed to log in as that user.
//
// It is the only code the shoossh-read-identities helper runs as root, so it
// is kept small and imports nothing beyond the standard library and
// golang.org/x/sys.
package authid

import (
	"fmt"
	"strings"
)

// DefaultPath is the file, relative to the user's home directory.
const DefaultPath = ".shoossh/authorized_identities"

// Identity is an Entra user, named by directory (tenant) ID and object ID:
// together the only identifiers that are unique and never reassigned. Names
// (UPNs, email addresses) can be changed or reused, and a B2B guest's token
// carries the host tenant's tid, so names and tid alone don't identify
// anyone safely.
type Identity struct {
	Tenant string // lower case
	Object string // lower case
}

// Parse parses <tenant-id>:<object-id>.
func Parse(s string) (Identity, error) {
	t, o, ok := strings.Cut(s, ":")
	if !ok || !IsGUID(t) || !IsGUID(o) {
		return Identity{}, fmt.Errorf("%q is not <tenant-id>:<object-id>, two GUIDs joined by a colon", s)
	}
	return Identity{Tenant: strings.ToLower(t), Object: strings.ToLower(o)}, nil
}

func (id Identity) String() string { return id.Tenant + ":" + id.Object }

// IsGUID reports whether s is a GUID such as aaaaaaaa-1111-4111-8111-111111111111.
func IsGUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
				return false
			}
		}
	}
	return true
}

// Rule is a line of an authorized_identities file:
//
//	<tenant-id>:<object-id> <upn> [comment]
//
// The identity is the grant. The UPN is a second check: a login also needs
// the token's UPN to match, so a renamed account stops working until its
// grants are updated (or a configured app role relaxes the check).
type Rule struct {
	Identity Identity
	UPN      string
	Source   string // file:line, for the log
}

// ValidUPN reports whether s looks like a user principal name: user@domain,
// with no spaces or control characters, so it fits in one field.
func ValidUPN(s string) bool {
	at := strings.IndexByte(s, '@')
	if at < 1 || at == len(s)-1 || len(s) > 256 {
		return false
	}
	for _, c := range s {
		if c <= ' ' || c == 0x7f || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// ValidUser reports whether name is a plausible Unix user name: letters,
// digits, '_', '.', '-', not starting with '-' or '.', at most 32 bytes.
func ValidUser(name string) bool {
	if name == "" || len(name) > 32 || name[0] == '-' || name[0] == '.' {
		return false
	}
	for i, c := range name {
		ok := 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '_' || c == '.' || c == '-' ||
			c == '$' && i == len(name)-1
		if !ok {
			return false
		}
	}
	return true
}
