package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"github.com/shoossh-org/shoossh/internal/authid"
	"github.com/shoossh-org/shoossh/internal/verify"
	"github.com/spf13/cobra"
)

func newVerifyCmd() *cobra.Command {
	var (
		configPath  string
		checkConfig bool
	)
	cmd := &cobra.Command{
		Use:   "verify <user> <key> <key-type>",
		Short: "Check a shoossh SSH certificate (run by sshd as AuthorizedKeysCommand)",
		Long: `Check a shoossh SSH certificate offered for a login. sshd runs this as its
AuthorizedKeysCommand; add to sshd_config:

    AuthorizedKeysCommand /usr/bin/shoossh verify %u %k %t
    AuthorizedKeysCommandUser shoossh

For a certificate whose Entra token is valid, bound to the certificate's key
and granted a login as <user>, it prints a cert-authority line for sshd.

Grants name an Entra user by tenant ID and object ID: allow lines in the
configuration, and the user's own ~/.shoossh/authorized_identities. The
verifier never runs as root; it reads private home directories through the
small shoossh-read-identities helper, which sudo lets the shoossh user run. Otherwise it prints nothing. Decisions are logged to stderr and to
the log file named in the configuration.

With --check-config, it only reads the configuration and reports any error.`,
		Args: func(cmd *cobra.Command, args []string) error {
			if checkConfig {
				return cobra.NoArgs(cmd, args)
			}
			return cobra.ExactArgs(3)(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := verify.LoadConfig(configPath)
			if err != nil {
				return err
			}
			if checkConfig {
				printConfigSummary(cmd.OutOrStdout(), configPath, cfg)
				return nil
			}
			user, keyB64, keyType := args[0], args[1], args[2]
			if !strings.HasSuffix(keyType, "-cert-v01@openssh.com") {
				return nil // not a shoossh certificate: let sshd try its other key sources
			}
			logger := verifyLogger(cmd.ErrOrStderr(), cfg.LogPath)
			if os.Geteuid() == 0 {
				// Nothing here needs root; reading private home
				// directories is the helper's job.
				logger.Printf("DENY user=%s: the verifier must not run as root; set AuthorizedKeysCommandUser shoossh", user)
				return errors.New("denied")
			}

			v := verify.New(cfg)
			var notes []string
			v.UserRules, notes = userRules(cmd.Context(), cfg, user)
			if cfg.NeedsAccount() {
				var err error
				if v.Account, err = lookupAccount(cfg, user); err != nil {
					notes = append(notes, "account lookup: "+err.Error())
				}
			}
			for _, n := range notes {
				logger.Printf("user=%s %s", user, n)
			}
			res, err := v.Check(cmd.Context(), user, keyType, keyB64)
			switch {
			case errors.Is(err, verify.ErrNotShoossh):
				return nil // not ours: let sshd try its other key sources
			case err != nil:
				logger.Printf("DENY user=%s: %v", user, err)
				return errors.New("denied")
			}
			if res.Note != "" {
				logger.Printf("NOTE user=%s tid=%s oid=%s: %s", res.User, res.Identity.Tenant, res.Identity.Object, res.Note)
			}
			privileged := ""
			if res.Privileged != "" {
				privileged = fmt.Sprintf(" privileged=%q", res.Privileged)
			}
			logger.Printf("ALLOW user=%s tid=%s oid=%s upn=%s roles=%q rule=%q%s token_expires=%s",
				res.User, res.Identity.Tenant, res.Identity.Object, res.Name,
				strings.Join(res.Roles, " "), res.Rule, privileged, res.Expires.UTC().Format(time.RFC3339))
			_, err = fmt.Fprintln(cmd.OutOrStdout(), res.Line)
			return err
		},
	}
	cmd.Flags().StringVar(&configPath, "config", verify.DefaultConfigPath, "verifier configuration file")
	cmd.Flags().BoolVar(&checkConfig, "check-config", false, "check the configuration file and exit")
	return cmd
}

func printConfigSummary(out io.Writer, path string, c *verify.Config) {
	fmt.Fprintf(out, "%s is valid.\n", path)
	fmt.Fprintf(out, "  tenant:     %s\n", c.Tenant)
	fmt.Fprintf(out, "  audiences:  %s\n", strings.Join(c.Audiences, ", "))
	if len(c.Clients) > 0 {
		fmt.Fprintf(out, "  clients:    %s\n", strings.Join(c.Clients, ", "))
	}
	fmt.Fprintf(out, "  scope:      %s\n", c.Scope)
	if len(c.RequireRoles) > 0 {
		fmt.Fprintf(out, "  requires one of the roles: %s\n", strings.Join(c.RequireRoles, ", "))
	}
	if len(c.Allow) == 0 {
		fmt.Fprintln(out, "  allow:      none in this file")
	}
	for _, r := range c.Allow {
		fmt.Fprintf(out, "  allow:      %s (%s) as %s\n", r.Identity, r.UPN, r.Principal)
	}
	if len(c.LoginGroups) > 0 {
		fmt.Fprintf(out, "  accounts:   only members of %s\n", strings.Join(c.LoginGroups, " or "))
	}
	if len(c.PrivilegedRoles) > 0 {
		groups := c.PrivilegedGroups
		if groups == nil {
			groups = verify.DefaultPrivilegedGroups
		}
		uidMin := c.UIDMin
		if uidMin == 0 {
			uidMin, _ = authid.UIDMin(loginDefs)
		}
		if uidMin == 0 {
			uidMin = verify.DefaultUIDMin
		}
		fmt.Fprintf(out, "  privileged: need the role %s; privileged means uid 0, uid below %d, groups %s",
			strings.Join(c.PrivilegedRoles, " or "), uidMin, strings.Join(groups, " "))
		if len(c.PrivilegedUsers) > 0 {
			fmt.Fprintf(out, ", or %s", strings.Join(c.PrivilegedUsers, " "))
		}
		fmt.Fprintln(out)
	}
	if len(c.UPNChangeRoles) > 0 {
		fmt.Fprintf(out, "  UPN check:  on; tokens with the role %s may log in with a changed UPN\n", strings.Join(c.UPNChangeRoles, " or "))
	} else {
		fmt.Fprintln(out, "  UPN check:  on, with no upn_change_role to relax it")
	}
	if c.AuthorizedIdentities {
		fmt.Fprintf(out, "  per-user:   ~/.shoossh/authorized_identities, read through sudo %s\n", c.IdentitiesHelper)
	} else {
		fmt.Fprintln(out, "  per-user:   off")
	}
}

func verifyLogger(stderr io.Writer, path string) *log.Logger {
	w := stderr
	if path != "" {
		if f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640); err == nil {
			w = io.MultiWriter(stderr, f) // closed when the process exits
		} else {
			fmt.Fprintf(stderr, "shoossh verify: can't open log %s: %v\n", path, err)
		}
	}
	return log.New(w, "shoossh verify: ", log.LstdFlags)
}

// loginDefs is where UID_MIN comes from; a variable for tests.
var loginDefs = "/etc/login.defs"

// lookupAccount finds the uid and groups of the account being logged in
// as, for login_group and privileged_role, and fills in UID_MIN.
func lookupAccount(cfg *verify.Config, user string) (*verify.Account, error) {
	if cfg.UIDMin == 0 {
		if uid, ok := authid.UIDMin(loginDefs); ok {
			cfg.UIDMin = uid
		}
	}
	_, uid, err := authid.Lookup(user)
	if err != nil {
		return nil, err
	}
	groups, err := authid.Groups(user)
	if err != nil {
		return nil, err
	}
	return &verify.Account{Name: user, UID: uid, Groups: groups}, nil
}
