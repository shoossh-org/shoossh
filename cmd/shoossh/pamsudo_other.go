//go:build !linux

package main

import (
	"errors"

	"github.com/shoossh-org/shoossh/internal/cli"
)

func newPAMSudoCmd() *cli.Command {
	return &cli.Command{
		Use:    "pam-sudo",
		Short:  "Let sudo accept a shoossh pass (Linux only)",
		Hidden: true,
		RunE:   func(*cli.Command, []string) error { return errors.New("pam-sudo is only for Linux hosts") },
	}
}
