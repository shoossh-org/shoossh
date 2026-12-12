//go:build !windows && !linux

package main

import (
	"errors"

	"github.com/spf13/cobra"
)

func newTrayCmd(*globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:    "tray",
		Short:  "Show shoossh in the notification area (Windows and Linux only)",
		Hidden: true,
		RunE: func(*cobra.Command, []string) error {
			return errors.New("the tray app runs on Windows and Linux; use 'shoossh agent' and 'shoossh status' here")
		},
	}
}
