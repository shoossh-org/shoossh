package authid

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"time"
)

// ErrNoUser means there is no such user.
var ErrNoUser = errors.New("no such user")

// Lookup returns a user's home directory and uid. It asks getent, so users
// from LDAP, SSSD and other NSS sources are found even though shoossh is
// built without cgo, and falls back to /etc/passwd where there's no getent.
// getent runs with an empty environment.
func Lookup(name string) (home string, uid int, err error) {
	if !ValidUser(name) {
		return "", 0, fmt.Errorf("invalid user name %q", name)
	}
	for _, getent := range []string{"/usr/bin/getent", "/bin/getent"} {
		if _, err := os.Stat(getent); err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, getent, "passwd", name)
		cmd.Env = []string{}
		out, err := cmd.Output()
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 2 {
			return "", 0, ErrNoUser
		}
		if err != nil {
			return "", 0, fmt.Errorf("getent passwd %s: %w", name, err)
		}
		// name:password:uid:gid:gecos:home:shell
		f := strings.Split(string(bytes.TrimSpace(out)), ":")
		if len(f) != 7 || f[0] != name {
			return "", 0, fmt.Errorf("getent passwd %s: unexpected output", name)
		}
		uid, err := strconv.Atoi(f[2])
		if err != nil {
			return "", 0, fmt.Errorf("getent passwd %s: bad uid", name)
		}
		return f[5], uid, nil
	}
	u, err := user.Lookup(name)
	var unknown user.UnknownUserError
	if errors.As(err, &unknown) {
		return "", 0, ErrNoUser
	}
	if err != nil {
		return "", 0, err
	}
	uid, err = strconv.Atoi(u.Uid)
	return u.HomeDir, uid, err
}

// ReadUser reads name's authorized_identities file.
func ReadUser(name string) (rules []Rule, warnings []string, err error) {
	home, uid, err := Lookup(name)
	if err != nil {
		return nil, nil, err
	}
	return ReadAuthorizedIdentities(home, uid, DefaultPath)
}
