//go:build !linux

package main

import (
	"errors"

	"github.com/spf13/cobra"
)

func newPAMSudoCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "pam-sudo",
		Short:  "Let sudo accept a shoossh pass (Linux only)",
		Hidden: true,
		RunE:   func(*cobra.Command, []string) error { return errors.New("pam-sudo is only for Linux hosts") },
	}
}
