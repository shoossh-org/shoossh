package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"time"

	"github.com/shoossh-org/shoosh/internal/verify"
	"github.com/spf13/cobra"
)

func newVerifyCmd() *cobra.Command {
	var configPath string
	cmd := &cobra.Command{
		Use:   "verify <user> <key> <key-type>",
		Short: "Check a shoossh SSH certificate (run by sshd as AuthorizedKeysCommand)",
		Long: `Check a shoossh SSH certificate offered for a login. sshd runs this as its
AuthorizedKeysCommand; add to sshd_config:

    AuthorizedKeysCommand /usr/local/bin/shoossh verify %u %k %t
    AuthorizedKeysCommandUser nobody

For a certificate whose Entra token is valid, bound to the certificate's key
and allowed by the policy to log in as <user>, it prints a cert-authority line
for sshd. Otherwise it prints nothing. Decisions are logged to stderr and to
the log file named in the configuration.`,
		Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			user, keyB64, keyType := args[0], args[1], args[2]
			cfg, err := verify.LoadConfig(configPath)
			if err != nil {
				return err
			}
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
	return cmd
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
