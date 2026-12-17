#!/bin/sh
# Build everything shoossh ships, as the release workflow does:
#   - go vet (Linux and Windows) and the tests
#   - the Debian packages (packaging/debian/build.sh)
#   - the Windows installer (packaging/windows/build.sh)
#   - plain Linux binaries, dist/shoossh-<version>-linux-<arch>
#   - dist/SHA256SUMS over all of them
#
# Usage: ./build.sh [--no-tests] [architecture...]
#   architectures are Debian names, default: amd64 arm64
# Needs Go, dpkg-deb and wixl (Debian: apt install dpkg-dev wixl); no root.
# VERSION overrides the version for every part. Without it, a clean
# checkout of a release tag (v1.2.3) gives every part the tag's version, as
# the release workflow does; otherwise the Debian packages and Linux binaries
# take theirs from git and the MSI uses packaging/windows/build.sh's default
# (Windows wants three numbers).
# SHA256SUMS lists only what this run built, not older files left in dist/.
set -eu
cd "$(dirname "$0")"

tests=yes
if [ "${1:-}" = --no-tests ]; then
	tests=no
	shift
fi
[ $# -gt 0 ] || set -- amd64 arm64

missing=
for tool in go dpkg-deb "${WIXL:-wixl}"; do
	command -v "$tool" >/dev/null || missing="$missing $tool"
done
if [ -n "$missing" ]; then
	echo "build.sh: missing:$missing (Debian: apt install golang dpkg-dev wixl)" >&2
	exit 1
fi

if [ "$tests" = yes ]; then
	echo "Vetting and testing..." >&2
	go vet ./...
	GOOS=windows go vet ./...
	go test -count=1 ./...
fi

if [ -z "${VERSION:-}" ] && tag=$(git describe --tags --exact-match 2>/dev/null) &&
	echo "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' &&
	[ -z "$(git status --porcelain --untracked-files=no)" ]; then
	export VERSION=${tag#v}
fi

mkdir -p dist
built=$(mktemp)
trap 'rm -f "$built" "$built.msi"' EXIT
# No pipes here: plain sh would miss a build failing before a pipe.
packaging/debian/build.sh "$@" >> "$built"
cat "$built"
packaging/windows/build.sh 2> "$built.msi" || { cat "$built.msi" >&2; exit 1; }
cat "$built.msi" >&2
grep '\.msi$' "$built.msi" | tail -n 1 >> "$built"

# The Linux binaries carry the Debian packages' version unless one was given.
if [ -z "${VERSION:-}" ]; then
	VERSION=$(dpkg-deb -f "$(grep "/shoossh_.*_$1\.deb\$" "$built")" Version)
fi
for arch in "$@"; do
	case "$arch" in
	armhf) goarch=arm; export GOARM=7 ;;
	i386) goarch=386 ;;
	*) goarch=$arch ;;
	esac
	CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -trimpath \
		-ldflags "-s -w -buildid= -X main.version=$VERSION" \
		-o "dist/shoossh-$VERSION-linux-$arch" ./cmd/shoossh
	echo "dist/shoossh-$VERSION-linux-$arch" | tee -a "$built"
done

(cd dist && xargs -n 1 basename < "$built" | xargs sha256sum -- > SHA256SUMS)
echo "dist/SHA256SUMS" >&2
