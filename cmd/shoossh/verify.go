package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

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

    AuthorizedKeysCommand /usr/local/bin/shoossh verify %u %k %t
    AuthorizedKeysCommandUser shoossh

For a certificate whose Entra token is valid, bound to the certificate's key
and allowed by the policy to log in as <user>, it prints a cert-authority line
for sshd. Otherwise it prints nothing. Decisions are logged to stderr and to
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
			logger := verifyLogger(cmd.ErrOrStderr(), cfg.LogPath)

			res, err := verify.New(cfg).Check(cmd.Context(), user, keyType, keyB64)
			switch {
			case errors.Is(err, verify.ErrNotShoossh):
				return nil // not ours: let sshd try its other key sources
			case err != nil:
				logger.Printf("DENY user=%s: %v", user, err)
				return errors.New("denied")
			}
			logger.Printf("ALLOW user=%s identity=%s oid=%s rule=%s token_expires=%s",
				res.User, res.Identity, res.OID, res.Rule, res.Expires.UTC().Format(time.RFC3339))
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
		fmt.Fprintln(out, "  allow:      none yet, so nobody can log in with shoossh")
	}
	for _, r := range c.Allow {
		fmt.Fprintf(out, "  allow:      %s as %s\n", r.Identity, r.Principal)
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
