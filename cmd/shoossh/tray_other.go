//go:build !windows && !linux

package main

import (
	"errors"

	"github.com/shoossh-org/shoossh/internal/cli"
)

func newTrayCmd(*globalFlags) *cli.Command {
	return &cli.Command{
		Use:    "tray",
		Short:  "Show shoossh in the notification area (Windows and Linux only)",
		Hidden: true,
		RunE: func(*cli.Command, []string) error {
			return errors.New("the tray app runs on Windows and Linux; use 'shoossh agent' and 'shoossh status' here")
		},
	}
}
