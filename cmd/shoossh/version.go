package main

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"time"
)

// version is set at build time by the packaging scripts:
// -ldflags "-X main.version=0.1.35".
var version string

// buildInfo describes this binary: the packaged version, and the commit
// and build details Go records from git.
type buildInfo struct {
	Version  string // "0.1.35", or "development build"
	Commit   string // short commit, "+ local changes" if modified
	Built    string // the commit's time
	Go       string
	Platform string
}

func currentBuild() buildInfo {
	b := buildInfo{Version: version, Go: runtime.Version(), Platform: runtime.GOOS + "/" + runtime.GOARCH}
	if b.Version == "" {
		b.Version = "development build"
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		var modified bool
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				b.Commit = s.Value
				if len(b.Commit) > 12 {
					b.Commit = b.Commit[:12]
				}
			case "vcs.time":
				if t, err := time.Parse(time.RFC3339, s.Value); err == nil {
					b.Built = t.Local().Format("2 Jan 2006 15:04")
				}
			case "vcs.modified":
				modified = s.Value == "true"
			}
		}
		if b.Commit != "" && modified {
			b.Commit += " + local changes"
		}
	}
	return b
}

// String is the one line --version prints.
// short is the version for people: "0.2.0" for a release, or
// "development build (fd390a3)" with the commit.
func (b buildInfo) short() string {
	if version == "" && b.Commit != "" {
		return b.Version + " (" + b.Commit + ")"
	}
	return b.Version
}

func (b buildInfo) String() string {
	s := b.Version
	if b.Commit != "" {
		s += " (" + b.Commit + ")"
	}
	return fmt.Sprintf("%s, %s, %s", s, b.Go, b.Platform)
}
