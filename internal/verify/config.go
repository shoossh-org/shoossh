package verify

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/shoossh-org/shoossh/internal/authid"
)

// DefaultConfigPath is where sshd's AuthorizedKeysCommand looks by default.
const DefaultConfigPath = "/etc/shoossh/verifier.conf"

// Config is the verifier's configuration. The file format is one directive
// per line, with # comments:
//
//	tenant    <directory tenant ID>
//	audience  <API Application ID URI or application ID>   (repeatable)
//	client    <client application ID>                      (optional, repeatable)
//	scope     ssh.login                                    (default ssh.login)
//	allow     <unix-user> <tenant-id>:<object-id> <upn>    (repeatable)
//	authorized_identities yes                              (default; or no)
//	identities_helper /usr/libexec/shoossh/read-identities (default)
//	require_role <app role>                                (optional, repeatable)
//	upn_change_role <app role>                             (optional, repeatable)
//	log       /var/log/shoossh.log                         (optional)
//	cache     /var/cache/shoossh                           (optional)
//
// Every grant is explicit: an Entra user, named by tenant ID and object ID,
// may log in as a Unix account. There are no grants by name, which can be
// reassigned, or by role. The tenant line limits which tenant's tokens are
// accepted at all, and an allow line must name that tenant.
//
// Each grant also names the user's UPN, and the token's UPN must match it:
// a second check, so a renamed account stops working until its grants are
// updated. A token holding one of the upn_change_role app roles may log in
// even if its UPN doesn't match, as long as the object ID does: a way to
// let renamed users in, from Entra, while their grants are fixed.
//
// A user may also list identities allowed to log in as them, one
// <tenant-id>:<object-id> per line, in ~/.shoossh/authorized_identities,
// like authorized_keys. As with sshd's StrictModes, the file and every
// directory from the home directory down must be owned by the user or root
// and not writable by group or others, and none may be a symlink, or the
// file is ignored.
//
// The verifier never runs as root. Home directories are often private, so
// it reads that file through identities_helper, a separate small program
// that sudo lets the shoossh user run as root, and which does nothing else.
// Without it, the verifier reads the file itself, which works where the
// shoossh user can.
//
// With require_role, a token must also hold at least one of the listed app
// roles (from the roles claim, matched exactly) to log in at all: a gate on
// top of the grants, such as keeping production hosts to a production role.
//
// issuer and jwks_uri override the Entra defaults derived from the tenant,
// for tests and sovereign clouds.
type Config struct {
	Tenant    string
	Audiences []string
	Clients   []string
	Scope     string
	Allow     []Rule
	// AuthorizedIdentities turns per-user authorized_identities files on.
	AuthorizedIdentities bool
	// IdentitiesHelper reads a user's file as root, through sudo.
	IdentitiesHelper string
	// RequireRoles: if set, the token must hold at least one of these app
	// roles.
	RequireRoles []string
	// UPNChangeRoles: a token holding one of these app roles may log in
	// with a UPN that doesn't match its grant's.
	UPNChangeRoles []string
	Issuers        []string
	JWKSURI        string
	LogPath        string
	CacheDir       string
}

// Rule allows an identity to log in as a Unix user.
type Rule struct {
	Principal string
	Identity  Identity
	UPN       string
}

// DefaultIdentitiesHelper is where the packages install the helper.
const DefaultIdentitiesHelper = "/usr/libexec/shoossh/read-identities"

var tenantRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// LoadConfig reads a configuration file.
func LoadConfig(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	c, err := ParseConfig(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// ParseConfig parses a configuration and applies defaults.
func ParseConfig(r io.Reader) (*Config, error) {
	c := &Config{AuthorizedIdentities: true, IdentitiesHelper: DefaultIdentitiesHelper}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		want := 2
		if f[0] == "allow" {
			want = 4
		}
		if len(f) != want {
			if f[0] == "allow" {
				return nil, fmt.Errorf("line %d: allow takes <unix-user> <tenant-id>:<object-id> <upn>", n)
			}
			return nil, fmt.Errorf("line %d: %q takes %d value(s)", n, f[0], want-1)
		}
		switch f[0] {
		case "tenant":
			c.Tenant = f[1]
		case "audience":
			c.Audiences = append(c.Audiences, f[1])
		case "client":
			c.Clients = append(c.Clients, f[1])
		case "scope":
			c.Scope = f[1]
		case "allow":
			if !validPrincipal(f[1]) {
				return nil, fmt.Errorf("line %d: %q is not a valid Unix user name", n, f[1])
			}
			id, err := ParseIdentity(f[2])
			if err != nil {
				return nil, fmt.Errorf("line %d: %v. Grants name an Entra user by tenant ID and object ID; names and roles can't grant a login. 'shoossh status' shows yours", n, err)
			}
			if !authid.ValidUPN(f[3]) {
				return nil, fmt.Errorf("line %d: %q is not a UPN, such as alice@example.com", n, f[3])
			}
			c.Allow = append(c.Allow, Rule{Principal: f[1], Identity: id, UPN: f[3]})
		case "authorized_identities":
			switch f[1] {
			case "yes":
				c.AuthorizedIdentities = true
			case "no":
				c.AuthorizedIdentities = false
			default:
				return nil, fmt.Errorf("line %d: authorized_identities is yes or no", n)
			}
		case "identities_helper":
			if !strings.HasPrefix(f[1], "/") {
				return nil, fmt.Errorf("line %d: identities_helper must be an absolute path", n)
			}
			c.IdentitiesHelper = f[1]
		case "require_role":
			c.RequireRoles = append(c.RequireRoles, f[1])
		case "upn_change_role":
			c.UPNChangeRoles = append(c.UPNChangeRoles, f[1])
		case "issuer":
			c.Issuers = append(c.Issuers, f[1])
		case "jwks_uri":
			c.JWKSURI = f[1]
		case "log":
			c.LogPath = f[1]
		case "cache":
			c.CacheDir = f[1]
		default:
			return nil, fmt.Errorf("line %d: unknown directive %q", n, f[0])
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}

	if !tenantRE.MatchString(c.Tenant) {
		return nil, fmt.Errorf("tenant must be the directory (tenant) ID, a GUID; got %q", c.Tenant)
	}
	c.Tenant = strings.ToLower(c.Tenant)
	for _, r := range c.Allow {
		if r.Identity.Tenant != c.Tenant {
			return nil, fmt.Errorf("allow %s %s: that identity is in tenant %s, but this verifier only accepts tenant %s", r.Principal, r.Identity, r.Identity.Tenant, c.Tenant)
		}
	}
	if len(c.Audiences) == 0 {
		return nil, fmt.Errorf("at least one audience is required")
	}
	if c.Scope == "" {
		c.Scope = "ssh.login"
	}
	if len(c.Issuers) == 0 {
		c.Issuers = []string{
			"https://login.microsoftonline.com/" + c.Tenant + "/v2.0", // v2 access tokens
			"https://sts.windows.net/" + c.Tenant + "/",               // v1 access tokens
		}
	}
	if c.JWKSURI == "" {
		c.JWKSURI = "https://login.microsoftonline.com/" + c.Tenant + "/discovery/v2.0/keys"
	}
	return c, nil
}

// principalRE accepts the usual Unix user names, including root. It keeps
// quotes and commas out of the authorized_keys line the verifier prints.
var principalRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,31}\$?$`)

func validPrincipal(p string) bool { return principalRE.MatchString(p) }
