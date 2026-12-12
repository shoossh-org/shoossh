package verify

import (
	"fmt"
	"slices"
	"strings"
)

// Account is what the verifier knows about the Unix account being logged
// in as, looked up by the caller.
type Account struct {
	Name   string
	UID    int
	Groups []string // every group, primary included
}

// DefaultPrivilegedGroups are groups whose members can become root or read
// what only root should: sudo and its equivalents, groups that grant root
// through a daemon or device (docker, lxd, libvirt, disk), the password
// hashes (shadow), every log (adm), and /usr/local, which root's PATH
// searches first (staff, on Debian).
var DefaultPrivilegedGroups = []string{"root", "sudo", "wheel", "admin", "adm", "docker", "lxd", "libvirt", "disk", "shadow", "staff"}

// DefaultUIDMin is the first ordinary user's uid where /etc/login.defs
// doesn't say.
const DefaultUIDMin = 1000

// NeedsAccount reports whether a login needs the account looked up.
func (c *Config) NeedsAccount() bool {
	return len(c.LoginGroups) > 0 || len(c.PrivilegedRoles) > 0
}

// privileged says why an account is privileged, or "" if it isn't: uid 0,
// a system account (uid below UIDMin), a member of a privileged group, or
// listed as a privileged user.
func (c *Config) privileged(a *Account) string {
	uidMin := c.UIDMin
	if uidMin == 0 {
		uidMin = DefaultUIDMin
	}
	switch {
	case a.UID == 0:
		return "uid 0"
	case a.UID < uidMin:
		return fmt.Sprintf("system account, uid %d below %d", a.UID, uidMin)
	case slices.Contains(c.PrivilegedUsers, a.Name):
		return "listed as a privileged_user"
	}
	groups := c.PrivilegedGroups
	if groups == nil {
		groups = DefaultPrivilegedGroups
	}
	for _, g := range a.Groups {
		if slices.Contains(groups, g) {
			return "member of " + g
		}
	}
	return ""
}

// checkAccount applies the host's restrictions on which accounts shoossh
// may log in to: login_group, and privileged_role for privileged accounts.
func (v *Verifier) checkAccount(user, identity string, c *Claims) (privileged string, err error) {
	cfg := v.Config
	if !cfg.NeedsAccount() {
		return "", nil
	}
	a := v.Account
	if a == nil || a.Name != user {
		return "", fmt.Errorf("couldn't look up the account %s, which this host's login restrictions need", user)
	}
	if len(cfg.LoginGroups) > 0 && !slices.ContainsFunc(a.Groups, func(g string) bool { return slices.Contains(cfg.LoginGroups, g) }) {
		return "", fmt.Errorf("%s isn't in the group %s, so shoossh may not log in to it", user, strings.Join(cfg.LoginGroups, " or "))
	}
	privileged = cfg.privileged(a)
	if privileged != "" && len(cfg.PrivilegedRoles) > 0 {
		if _, ok := heldRole(c, cfg.PrivilegedRoles); !ok {
			return "", fmt.Errorf("%s is a privileged account (%s); logging in to it needs the %s role, which %s doesn't hold (token roles: %s)",
				user, privileged, strings.Join(cfg.PrivilegedRoles, " or "), identity, describeRoles(c.Roles))
		}
	}
	return privileged, nil
}
