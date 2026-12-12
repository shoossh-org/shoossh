// shoossh-read-identities prints the identities in a user's
// ~/.shoossh/authorized_identities file, for the shoossh verifier.
//
//	shoossh-read-identities <user>
//
// Home directories are often private, so the verifier, which runs as the
// unprivileged shoossh user, runs this as root through sudo. It is a
// separate program so that as little code as possible runs as root: it
// takes only a user name, looks the user up, reads that one file with the
// same checks as sshd's StrictModes, and prints each valid line as
// [options] <tenant-id>:<object-id> <upn> <file>:<line>, the options only if
// the line has any, checked and rewritten. It never prints anything else from the file, so even a file
// swapped for another can't leak that file's contents. It doesn't touch
// tokens, keys or the network.
//
// Exit status: 0 with the identities (none if there's no file), 3 if the
// user doesn't exist or the file is unsafe, with the reason on stderr, and
// 2 for a usage error. sudo uses 1 for its own failures.
package main

import (
	"fmt"
	"os"

	"github.com/shoossh-org/shoossh/internal/authid"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: shoossh-read-identities <user>")
		os.Exit(2)
	}
	rules, warnings, err := authid.ReadUser(os.Args[1])
	for _, w := range warnings {
		fmt.Fprintln(os.Stderr, w)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(3)
	}
	for _, r := range rules {
		// Options go first, so a verifier too old to know them can't read
		// the line as an identity, and drops it rather than the option.
		if o := r.Options.String(); o != "" {
			fmt.Printf("%s ", o)
		}
		fmt.Printf("%s %s %s\n", r.Identity, r.UPN, r.Source)
	}
}
