package verify

import (
	"strings"

	"github.com/shoossh-org/shoossh/internal/authid"
)

// Identity is an Entra user, by tenant ID and object ID. See authid.Identity.
type Identity = authid.Identity

// UserRule is a line from a user's authorized_identities file.
type UserRule = authid.Rule

// ParseIdentity parses <tenant-id>:<object-id>.
func ParseIdentity(s string) (Identity, error) { return authid.Parse(s) }

// identityOf returns the token's identity.
func identityOf(c *Claims) Identity {
	return Identity{Tenant: strings.ToLower(c.TenantID), Object: strings.ToLower(c.ObjectID)}
}
