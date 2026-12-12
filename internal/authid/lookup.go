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

// Groups returns the names of every group name belongs to, primary group
// included. It asks id(1), which uses NSS, so LDAP and SSSD groups count;
// no root is needed.
func Groups(name string) ([]string, error) {
	if !ValidUser(name) {
		return nil, fmt.Errorf("invalid user name %q", name)
	}
	for _, id := range []string{"/usr/bin/id", "/bin/id"} {
		if _, err := os.Stat(id); err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, id, "-Gn", "--", name)
		cmd.Env = []string{}
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("id -Gn %s: %w", name, err)
		}
		return strings.Fields(string(out)), nil
	}
	return nil, errors.New("no id command to look up groups")
}

// UIDMin reads UID_MIN from a login.defs file: the first ordinary user's
// uid. ok is false if the file or the setting is missing.
func UIDMin(loginDefs string) (uid int, ok bool) {
	data, err := os.ReadFile(loginDefs)
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "UID_MIN" {
			if n, err := strconv.Atoi(f[1]); err == nil && n > 0 {
				return n, true
			}
		}
	}
	return 0, false
}
