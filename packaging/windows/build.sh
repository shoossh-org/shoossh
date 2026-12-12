#!/bin/sh
# Build the Windows installer, dist/shoossh-<version>-x64.msi, with wixl
# from msitools (Debian: apt install wixl). WIXL names another wixl.
# VERSION overrides the version: three numbers, as Windows Installer wants
# (default 0.1.<commit count>, which rises with every commit, so each MSI
# upgrades the one before).
set -eu
cd "$(dirname "$0")/../.."
VERSION=${VERSION:-0.1.$(git rev-list --count HEAD)}
WIXL=${WIXL:-wixl}
out=dist/windows
mkdir -p "$out"
echo "Building shoossh $VERSION for Windows x64..." >&2
ldflags="-s -w -X main.version=$VERSION"
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$ldflags" -o "$out/shoossh.exe" ./cmd/shoossh
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$ldflags -H=windowsgui" -o "$out/shoossh-tray.exe" ./cmd/shoossh
"$WIXL" -a x64 -D Version="$VERSION" -D Bin="$out" -o "dist/shoossh-$VERSION-x64.msi" packaging/windows/shoossh.wxs
echo "dist/shoossh-$VERSION-x64.msi" >&2
