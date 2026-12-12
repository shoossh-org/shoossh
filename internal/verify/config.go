package verify

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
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
//	allow     <unix-user> <identity>                       (repeatable)
//	require_role <app role>                                (optional, repeatable)
//	log       /var/log/shoossh.log                         (optional)
//	cache     /var/cache/shoossh                           (optional)
//
// An identity is oid:<object-id>, a user name such as alice@example.com
// matched case-insensitively against the token's upn, preferred_username or
// unique_name, or role:<app role>, matching anyone the token says holds that
// role. The object ID is stable; names can be reassigned.
//
// App roles are defined on the API's app registration and assigned to users
// or groups in Entra; they arrive in the access token's roles claim. Role
// names are matched exactly, as Entra issues them. With require_role, a token
// must hold at least one of the listed roles to log in at all, whatever the
// allow lines say: a way to keep, say, production hosts to a production
// role.
//
// issuer and jwks_uri override the Entra defaults derived from the tenant,
// for tests and sovereign clouds.
type Config struct {
	Tenant    string
	Audiences []string
	Clients   []string
	Scope     string
	Allow     []Rule
	// RequireRoles: if set, the token must hold at least one of these app
	// roles.
	RequireRoles []string
	Issuers      []string
	JWKSURI      string
	LogPath      string
	CacheDir     string
}

// Rule allows an identity to log in as a Unix user.
type Rule struct {
	Principal string
	Identity  string
}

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
	c := &Config{}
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
			want = 3
		}
		if len(f) != want {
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
			if role, ok := strings.CutPrefix(f[2], "role:"); ok && role == "" {
				return nil, fmt.Errorf("line %d: role: needs the app role's value, e.g. role:SSH.Admin", n)
			}
			c.Allow = append(c.Allow, Rule{Principal: f[1], Identity: f[2]})
		case "require_role":
			c.RequireRoles = append(c.RequireRoles, f[1])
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
