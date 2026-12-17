#!/bin/sh
# Build the shoossh Debian packages:
#   shoossh            the shoossh program, /usr/bin/shoossh (one per architecture)
#   shoossh-verifier   sets up an SSH host to accept shoossh logins (architecture all)
#   shoossh-sudo       lets sudo accept a shoossh pass instead of a password (all)
#   shoossh-sshd-test  a second, shoossh-only sshd on port 2222, for testing (all)
#
# Usage: packaging/debian/build.sh [architecture...]   (default: this machine's)
# Needs Go and dpkg-deb; no root. Packages are written to dist/.
# VERSION overrides the version, which otherwise comes from git.
# The files it packages live in debian/, which dpkg-buildpackage -us -uc
# also builds from; this script stays for cross-builds and git-based versions.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../.." && pwd)
deb=$top/debian  # the files shared with dpkg-buildpackage
dist=$top/dist
cd "$top"

if [ -z "${VERSION:-}" ]; then
	if tag=$(git describe --tags --exact-match 2>/dev/null); then
		VERSION=${tag#v}
		# Changes not yet committed on top of a release: sorts after it,
		# so it can't be mistaken for the release itself.
		if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
			VERSION="$VERSION+dirty"
		fi
	else
		# Before the first release: 0.1.0~git<date>.<commit>, sorting before 0.1.0.
		VERSION="0.1.0~git$(git log -1 --format=%cd --date=format:%Y%m%d).$(git rev-parse --short=7 HEAD)"
		if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
			VERSION="$VERSION.dirty"
		fi
	fi
fi
[ $# -gt 0 ] || set -- "$(dpkg --print-architecture)"

maintainer="$(git log -1 --format='%an <%ae>')"
date=$(date -R)
mkdir -p "$dist"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# docs PACKAGE ROOT: the copyright file and changelog Debian requires.
docs() {
	d=$2/usr/share/doc/$1
	install -d -m 755 "$d"
	install -m 644 "$deb/copyright" "$d/copyright"
	printf '%s (%s) unstable; urgency=medium\n\n  * Built from %s.\n\n -- %s  %s\n' \
		"$1" "$VERSION" "$(git rev-parse --short=12 HEAD)" "$maintainer" "$date" |
		gzip -9n > "$d/changelog.Debian.gz"
	chmod 644 "$d/changelog.Debian.gz"
}

for arch in "$@"; do
	case "$arch" in
	amd64|arm64|riscv64|ppc64el|s390x) goarch=$arch ;;
	armhf) goarch=arm; export GOARM=7 ;;
	i386) goarch=386 ;;
	*) echo "build.sh: unsupported architecture $arch" >&2; exit 1 ;;
	esac

	root=$work/shoossh_$arch
	install -d -m 755 "$root/DEBIAN" "$root/usr/bin" "$root/usr/libexec/shoossh"
	echo "Building shoossh $VERSION for $arch..." >&2
	CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -trimpath \
		-ldflags "-s -w -buildid= -X main.version=$VERSION" -o "$root/usr/bin/shoossh" ./cmd/shoossh
	# The helper the verifier runs as root through sudo: a separate, small
	# program, so that as little code as possible runs as root.
	CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -trimpath \
		-ldflags "-s -w -buildid=" -o "$root/usr/libexec/shoossh/read-identities" ./cmd/shoossh-read-identities
	chmod 755 "$root/usr/bin/shoossh" "$root/usr/libexec/shoossh/read-identities"
	# Starts the tray when someone logs in to a Linux desktop. TryExec skips
	# it once the program is removed, as the conffile itself stays.
	install -d -m 755 "$root/etc/xdg/autostart"
	install -m 644 "$deb/shoossh-tray.desktop" "$root/etc/xdg/autostart/shoossh-tray.desktop"
	echo /etc/xdg/autostart/shoossh-tray.desktop > "$root/DEBIAN/conffiles"
	chmod 644 "$root/DEBIAN/conffiles"
	docs shoossh "$root"
	size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
	cat > "$root/DEBIAN/control" <<EOF
Package: shoossh
Version: $VERSION
Architecture: $arch
Maintainer: $maintainer
Installed-Size: $size
Section: net
Priority: optional
Homepage: https://github.com/shoossh-org/shoossh
Description: SSH sign-in with proof-of-possession tokens from Microsoft Entra ID
 shoossh signs you in to Microsoft Entra ID once, keeps short-lived access
 tokens bound to your key, and presents them to SSH hosts inside SSH
 certificates, through an SSH agent that renews them automatically. Client
 and server keep stock OpenSSH.
 .
 This package contains the shoossh program, both the client (sign-in,
 agent, tray) and the host's token verifier. To set up an SSH host to
 accept shoossh logins, install shoossh-verifier.
EOF
	dpkg-deb --root-owner-group -Zxz --build "$root" "$dist/shoossh_${VERSION}_$arch.deb" >/dev/null
	echo "$dist/shoossh_${VERSION}_$arch.deb"
done

root=$work/shoossh-verifier
install -d -m 755 "$root/DEBIAN" "$root/etc/logrotate.d" "$root/etc/sudoers.d"
install -m 644 "$deb/shoossh-verifier.logrotate" "$root/etc/logrotate.d/shoossh-verifier"
install -m 440 "$deb/sudoers.d/shoossh" "$root/etc/sudoers.d/shoossh"
install -d -m 755 "$root/etc/shoossh"
install -m 644 "$deb/sshd-banner" "$root/etc/shoossh/sshd-banner"
for visudo in visudo /usr/sbin/visudo; do
	if command -v "$visudo" >/dev/null; then
		"$visudo" -cqf "$root/etc/sudoers.d/shoossh"
		break
	fi
done
docs shoossh-verifier "$root"
for f in config postinst prerm postrm; do
	install -m 755 "$deb/shoossh-verifier.$f" "$root/DEBIAN/$f"
done
install -m 644 "$deb/shoossh-verifier.templates" "$root/DEBIAN/templates"
printf '%s\n' /etc/logrotate.d/shoossh-verifier /etc/sudoers.d/shoossh /etc/shoossh/sshd-banner > "$root/DEBIAN/conffiles"
chmod 644 "$root/DEBIAN/conffiles"
size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
cat > "$root/DEBIAN/control" <<EOF
Package: shoossh-verifier
Version: $VERSION
Architecture: all
Maintainer: $maintainer
Installed-Size: $size
Depends: shoossh (= $VERSION), debconf (>= 0.5) | debconf-2.0, ucf, adduser
Recommends: openssh-server, sudo
Section: net
Priority: optional
Homepage: https://github.com/shoossh-org/shoossh
Description: SSH host setup for shoossh token logins
 Sets up an SSH host to accept shoossh logins: SSH certificates carrying
 Microsoft Entra ID access tokens bound to the user's key. It asks for the
 Entra tenant, the API, and who may log in as which account (each Entra
 user named by tenant ID and object ID), writes /etc/shoossh/verifier.conf,
 creates the shoossh system user, and points sshd's AuthorizedKeysCommand
 at 'shoossh verify'. Users can also list who may log in as them in
 ~/.shoossh/authorized_identities, read through a small helper that sudo
 lets the verifier run as root.
EOF
dpkg-deb --root-owner-group -Zxz --build "$root" "$dist/shoossh-verifier_${VERSION}_all.deb" >/dev/null
echo "$dist/shoossh-verifier_${VERSION}_all.deb"

# shoossh-sudo: sudo accepts a shoossh pass, with privileged access switched
# on, instead of a password.
root=$work/shoossh-sudo
install -d -m 755 "$root/DEBIAN"
docs shoossh-sudo "$root"
for f in postinst prerm; do
	install -m 755 "$deb/shoossh-sudo.$f" "$root/DEBIAN/$f"
done
size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
cat > "$root/DEBIAN/control" <<EOF
Package: shoossh-sudo
Version: $VERSION
Architecture: all
Maintainer: $maintainer
Installed-Size: $size
Depends: shoossh-verifier (= $VERSION), sudo, libpam-modules
Section: admin
Priority: optional
Homepage: https://github.com/shoossh-org/shoossh
Description: sudo without a password, using a shoossh pass
 Lets sudo accept a shoossh pass instead of the account's password. When
 someone runs sudo, shoossh asks their SSH agent (forwarded with ssh -A,
 or local) for its shoossh certificate and checks it as it checks an SSH
 login to the same account. It must also list the privileged principal,
 meaning privileged access is switched on in the tray, and its Entra token
 must hold the privileged role (SSH.Privileged unless the host sets
 privileged_role). The agent then signs a fresh challenge, and can ask the
 person with a pop-up first.
 .
 It adds one line to /etc/pam.d/sudo, marked "sufficient": when shoossh
 can't approve, sudo asks for the password as before. Who may use sudo
 still comes from sudoers.
EOF
dpkg-deb --root-owner-group -Zxz --build "$root" "$dist/shoossh-sudo_${VERSION}_all.deb" >/dev/null
echo "$dist/shoossh-sudo_${VERSION}_all.deb"

# shoossh-sshd-test: a second, shoossh-only sshd on port 2222, for testing
# without risking the main sshd.
root=$work/shoossh-sshd-test
t=$deb/sshd-test
install -d -m 755 "$root/DEBIAN" "$root/etc/shoossh" "$root/usr/lib/systemd/system"
install -m 644 "$t/sshd-test.conf" "$root/etc/shoossh/sshd-test.conf"
install -m 644 "$t/shoossh-sshd-test.service" "$root/usr/lib/systemd/system/shoossh-sshd-test.service"
docs shoossh-sshd-test "$root"
for f in postinst prerm postrm; do
	install -m 755 "$deb/shoossh-sshd-test.$f" "$root/DEBIAN/$f"
done
echo /etc/shoossh/sshd-test.conf > "$root/DEBIAN/conffiles"
chmod 644 "$root/DEBIAN/conffiles"
size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
cat > "$root/DEBIAN/control" <<EOF
Package: shoossh-sshd-test
Version: $VERSION
Architecture: all
Maintainer: $maintainer
Installed-Size: $size
Depends: shoossh-verifier (= $VERSION), openssh-server, init-system-helpers
Section: net
Priority: optional
Homepage: https://github.com/shoossh-org/shoossh
Description: shoossh-only SSH server on port 2222, for testing
 Runs a second sshd, as the shoossh-sshd-test service, on port 2222. It
 accepts only shoossh logins: no authorized_keys and no passwords. The
 main sshd on port 22 is left untouched, so testing shoossh can't lock you
 out of the host. Remove this package when you're done testing.
EOF
dpkg-deb --root-owner-group -Zxz --build "$root" "$dist/shoossh-sshd-test_${VERSION}_all.deb" >/dev/null
echo "$dist/shoossh-sshd-test_${VERSION}_all.deb"
