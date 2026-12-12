package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/shoossh-org/shoossh/internal/settings"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/shoossh-org/shoossh/internal/session"
	"github.com/shoossh-org/shoossh/internal/sshcert"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
)

func newSSHCertCmd(g *globalFlags) *cobra.Command {
	var (
		apiScopes  []string
		principals []string
		out        string
	)
	cmd := &cobra.Command{
		Use:   "ssh-cert",
		Short: "Write an SSH certificate carrying a fresh PoP access token",
		Long: `Ask the running shoossh agent, which holds the refresh token, for a fresh
proof-of-possession access token for the API, and put it in an SSH user
certificate for the shoossh key. The certificate is signed by that
key and expires when the token does.

Writes three files: the private key (<out>), the public key (<out>.pub) and
the certificate (<out>-cert.pub). ssh picks up the certificate automatically:

    ssh -i ~/.ssh/id_shoossh user@host

Run it again for a new certificate when the token expires.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, key, _, err := loadSignedIn(g)
			if err != nil {
				return err
			}
			if _, ok := key.(*ecdsa.PrivateKey); !ok {
				return errors.New("the key is in the TPM and can't be written to a file; run 'shoossh agent' instead, which signs SSH logins with it")
			}
			principals, err = defaultPrincipals(g, principals)
			if err != nil {
				return err
			}
			tok, err := tokenFromAgent(g, apiScopes, false)
			if err != nil {
				return err
			}
			if tok.ExpiresAt.IsZero() {
				return errors.New("Entra didn't say when the access token expires")
			}

			keyID := certKeyID(s)
			cert, err := sshcert.New(key, sshcert.Options{
				AccessToken: tok.AccessToken,
				KeyID:       keyID,
				Principals:  principals,
				ValidBefore: tok.ExpiresAt,
			})
			if err != nil {
				return err
			}

			out = expandHome(out)
			if err := writeSSHKey(out, key); err != nil {
				return err
			}
			if err := writeFileAtomic(out+".pub", authorizedKeyLine(cert.Key, keyID), 0o644); err != nil {
				return err
			}
			if err := writeFileAtomic(out+"-cert.pub", authorizedKeyLine(cert, keyID), 0o644); err != nil {
				return err
			}

			stderr := cmd.ErrOrStderr()
			fmt.Fprintf(stderr, "Wrote SSH certificate %s\n", out+"-cert.pub")
			fmt.Fprintf(stderr, "  for:        %s\n", keyID)
			fmt.Fprintf(stderr, "  principals: %s\n", strings.Join(principals, ", "))
			fmt.Fprintf(stderr, "  valid until %s (when the access token expires)\n", tok.ExpiresAt.Local().Format(time.RFC1123))
			fmt.Fprintf(stderr, "Connect with: ssh -i %s %s@<host>\n", out, principals[0])
			return nil
		},
	}
	f := cmd.Flags()
	f.StringSliceVar(&apiScopes, "api-scope", splitEnv("SHOOSSH_API_SCOPE"), "API scope to request (defaults to the last one used)")
	f.StringSliceVar(&principals, "principal", nil, "Unix account name(s) the certificate may log in as (default: the current user)")
	f.StringVar(&out, "out", "~/.ssh/id_shoossh", "path of the SSH private key; the certificate is written next to it")
	return cmd
}

// writeSSHKey writes key in OpenSSH format, unless the file already holds the
// same key. ssh needs the private key file next to the certificate.
func writeSSHKey(path string, key crypto.Signer) error {
	if existing, err := os.ReadFile(path); err == nil {
		if raw, err := ssh.ParseRawPrivateKey(existing); err == nil {
			if same, ok := raw.(interface{ Equal(crypto.PrivateKey) bool }); ok && same.Equal(key) {
				return nil
			}
		}
		return fmt.Errorf("%s already exists and holds a different key; move it away or use --out", path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	block, err := ssh.MarshalPrivateKey(key, "shoossh")
	if err != nil {
		return fmt.Errorf("this key can't be written to a file (%v); it will need the shoossh agent", err)
	}
	return writeFileAtomic(path, pem.EncodeToMemory(block), 0o600)
}

func authorizedKeyLine(k ssh.PublicKey, comment string) []byte {
	line := bytes.TrimSuffix(ssh.MarshalAuthorizedKey(k), []byte("\n"))
	if comment != "" {
		line = append(append(line, ' '), comment...)
	}
	return append(line, '\n')
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(p, "~"))
		}
	}
	return p
}

// defaultPrincipals returns principals, else the accounts in the settings,
// else the current user's name if none
// are given. On Windows the name is the part after DOMAIN\.
func defaultPrincipals(g *globalFlags, principals []string) ([]string, error) {
	if len(principals) > 0 {
		return principals, nil
	}
	if r, _ := settings.Load(g.dir); len(r.Principals) > 0 {
		return r.Principals, nil
	}
	u, err := user.Current()
	if err != nil {
		return nil, fmt.Errorf("no --principal given and the current user is unknown: %w", err)
	}
	name := u.Username
	if i := strings.LastIndexByte(name, '\\'); i >= 0 {
		name = name[i+1:]
	}
	return []string{name}, nil
}

// certKeyID is the certificate's Key ID, shown in sshd's logs.
func certKeyID(s *session.Session) string {
	if s.Username != "" {
		return s.Username
	}
	return s.Subject
}
