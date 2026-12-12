//go:build !unix

package authid

import "errors"

// ReadAuthorizedIdentities is only supported where sshd runs the verifier.
func ReadAuthorizedIdentities(home string, uid int, rel string) ([]Rule, []string, error) {
	return nil, nil, errors.New("authorized_identities files are only supported on Unix")
}
