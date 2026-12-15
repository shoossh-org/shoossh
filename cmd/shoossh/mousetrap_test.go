package main

import (
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
)

// Started from Explorer (double-click, Start menu, logon), the tray must
// not hit cobra's "this is a command line tool" exit; shoossh.exe keeps it.
func TestAllowExplorerStart(t *testing.T) {
	saved := cobra.MousetrapHelpText
	defer func() { cobra.MousetrapHelpText = saved }()

	cobra.MousetrapHelpText = "This is a command line tool."
	allowExplorerStart(filepath.Join("Programs", "shoossh", "shoossh.exe"))
	if cobra.MousetrapHelpText == "" {
		t.Fatal("shoossh.exe should still explain itself when double-clicked")
	}
	for _, exe := range []string{filepath.Join("Programs", "shoossh", "shoossh-tray.exe"), filepath.Join("x", "SHOOSSH-TRAY.EXE"), "shoossh-tray"} {
		cobra.MousetrapHelpText = "This is a command line tool."
		allowExplorerStart(exe)
		if cobra.MousetrapHelpText != "" {
			t.Fatalf("%s would exit when started from Explorer", exe)
		}
	}
}
