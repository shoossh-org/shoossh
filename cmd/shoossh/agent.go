package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/shoossh-org/shoossh/internal/agent"
	"github.com/shoossh-org/shoossh/internal/entra"
	"github.com/shoossh-org/shoossh/internal/sshcert"
	"github.com/spf13/cobra"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func (g *globalFlags) agentStatusPath() string { return filepath.Join(g.dir, "agent-status.json") }

func newAgentCmd(g *globalFlags) *cobra.Command {
	var opts agentOptions
	cmd := &cobra.Command{
		Use:   "agent",
		Short: "Run the shoossh SSH agent, renewing the certificate automatically",
		Long: `Run an SSH agent that offers a shoossh certificate and renews it before it
expires. Sign in once with 'shoossh login'; the agent then gets a fresh PoP
access token and certificate shortly before each one expires, for as long as
the refresh token lasts. If the refresh token stops working, the agent waits
for a new 'shoossh login' and carries on without a restart.

The key never leaves the agent: ssh asks the agent to sign each login.

Point ssh at the agent:
  Windows:  set SSH_AUTH_SOCK=\\.\pipe\shoossh-agent
            (or IdentityAgent \\.\pipe\shoossh-agent in ~/.ssh/config)
  Linux:    export SSH_AUTH_SOCK=<socket shown at startup>`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			logger := log.New(cmd.ErrOrStderr(), "shoossh agent: ", log.LstdFlags)
			return runAgent(cmd.Context(), g, opts, logger, func(address string, _ *agent.Renewer) {
				fmt.Fprintf(cmd.OutOrStdout(), "SSH_AUTH_SOCK=%s\n", address)
			}, nil)
		},
	}
	addAgentFlags(cmd, &opts)
	return cmd
}

type agentOptions struct {
	principals []string
	address    string
	margin     time.Duration
}

func addAgentFlags(cmd *cobra.Command, o *agentOptions) {
	f := cmd.Flags()
	f.StringSliceVar(&o.principals, "principal", nil, "Unix account name(s) the certificate may log in as (default: the current user)")
	f.StringVar(&o.address, "socket", "", `agent address: a named pipe on Windows (default \\.\pipe\shoossh-agent), a Unix socket elsewhere`)
	f.DurationVar(&o.margin, "renew-before", 15*time.Minute, "how long before the certificate expires to renew it")
}

// runAgent serves the agent and renews its certificate until ctx is
// cancelled. ready is called once it is listening; onStatus, if set, after
// every renewal attempt.
func runAgent(ctx context.Context, g *globalFlags, o agentOptions, logger *log.Logger,
	ready func(address string, r *agent.Renewer), onStatus func(agent.Status)) error {
	principals, err := defaultPrincipals(o.principals)
	if err != nil {
		return err
	}
	key, err := openKey(g)
	if err != nil {
		return fmt.Errorf("load key (run 'shoossh login' first): %w", err)
	}
	a, err := agent.New(key)
	if err != nil {
		return err
	}
	address := o.address
	if address == "" {
		address = agent.DefaultAddress(g.dir)
	}
	l, err := agent.Listen(address)
	if err != nil {
		return err
	}
	defer l.Close()
	go serve(ctx, l, a, logger)

	logger.Printf("listening on %s; certificates for %s", address, strings.Join(principals, ", "))

	pid := os.Getpid()
	last := agent.State("")
	r := &agent.Renewer{
		Issue:  issuer(g, principals),
		Agent:  a,
		Margin: o.margin,
		OnStatus: func(s agent.Status) {
			s.Socket, s.PID = address, pid
			if err := agent.WriteStatus(g.agentStatusPath(), s); err != nil {
				logger.Printf("write status: %v", err)
			}
			logStatus(logger, s, last)
			last = s.State
			if onStatus != nil {
				onStatus(s)
			}
		},
	}
	if ready != nil {
		ready(address, r)
	}
	r.Run(ctx)
	logger.Printf("stopping")
	return nil
}

func serve(ctx context.Context, l net.Listener, a *agent.Agent, logger *log.Logger) {
	go func() { <-ctx.Done(); _ = l.Close() }()
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				logger.Printf("accept: %v", err)
			}
			return
		}
		go func() {
			defer conn.Close()
			if err := sshagent.ServeAgent(a, conn); err != nil && !errors.Is(err, io.EOF) {
				logger.Printf("client: %v", err)
			}
		}()
	}
}

func logStatus(logger *log.Logger, s agent.Status, last agent.State) {
	switch s.State {
	case agent.StateOK:
		logger.Printf("certificate for %s renewed, valid until %s; next renewal %s",
			s.Identity, s.CertExpires.Local().Format(time.Kitchen), s.NextAttempt.Local().Format(time.Kitchen))
	case agent.StateSignInRequired:
		if last != s.State { // once, not every minute
			logger.Printf("%s. Run 'shoossh login'; the agent will pick it up.", s.LastError)
		}
	default:
		logger.Printf("%s: %s; retrying at %s", s.State, s.LastError, s.NextAttempt.Local().Format(time.Kitchen))
	}
}

// issuer returns the agent's way of getting a new certificate. It reloads the
// session each time, so a new 'shoossh login' is picked up without a restart.
func issuer(g *globalFlags, principals []string) func(context.Context) (*agent.Issued, error) {
	var deadRefreshToken string // the refresh token Entra last refused
	return func(ctx context.Context) (*agent.Issued, error) {
		s, key, prover, err := loadSignedIn(g)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", agent.ErrSignInRequired, err)
		}
		if s.RefreshToken == deadRefreshToken {
			// Don't ask Entra again until the user signs in.
			return nil, fmt.Errorf("%w: Entra refused the refresh token", agent.ErrSignInRequired)
		}
		tok, err := fetchToken(ctx, io.Discard, g, s, prover, nil, false)
		var te *entra.TokenError
		if errors.As(err, &te) && (te.Code == "invalid_grant" || te.Code == "interaction_required") {
			deadRefreshToken = s.RefreshToken
			return nil, fmt.Errorf("%w: %v", agent.ErrSignInRequired, err)
		}
		if err != nil {
			return nil, err
		}
		cert, err := sshcert.New(key, sshcert.Options{
			AccessToken: tok.AccessToken,
			KeyID:       certKeyID(s),
			Principals:  principals,
			ValidBefore: tok.ExpiresAt,
		})
		if err != nil {
			return nil, err
		}
		return &agent.Issued{Key: key, Cert: cert, Identity: certKeyID(s), Expires: tok.ExpiresAt}, nil
	}
}
