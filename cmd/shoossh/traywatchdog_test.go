//go:build windows || linux

package main

import (
	"bytes"
	"errors"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fakeTray plays back exit codes, with a clock that moves gap per run.
type fakeTray struct {
	codes  []int
	runs   int
	sleeps []time.Duration
	clock  time.Time
	gap    time.Duration
}

func (f *fakeTray) run() (int, error) {
	code := f.codes[f.runs]
	f.runs++
	f.clock = f.clock.Add(f.gap)
	return code, nil
}
func (f *fakeTray) sleep(d time.Duration) { f.sleeps = append(f.sleeps, d) }
func (f *fakeTray) now() time.Time        { return f.clock }

func TestWatchTray(t *testing.T) {
	var out bytes.Buffer
	logger := log.New(&out, "", 0)

	// Quit (or logging off) ends it at once.
	f := &fakeTray{codes: []int{0}, gap: time.Minute}
	if err := watchTray(logger, f.run, f.sleep, f.now); err != nil || f.runs != 1 || len(f.sleeps) != 0 {
		t.Fatalf("clean exit: err=%v runs=%d sleeps=%v", err, f.runs, f.sleeps)
	}

	// A crash is followed by a restart, after the delay; then Quit.
	f = &fakeTray{codes: []int{2, 2, 0}, gap: time.Minute}
	if err := watchTray(logger, f.run, f.sleep, f.now); err != nil || f.runs != 3 {
		t.Fatalf("restart: err=%v runs=%d", err, f.runs)
	}
	if len(f.sleeps) != 2 || f.sleeps[0] != trayRestartDelay {
		t.Fatalf("restart delay: %v", f.sleeps)
	}
	if !strings.Contains(out.String(), "stopped unexpectedly (exit code 2); starting it again") {
		t.Fatalf("log: %q", out.String())
	}

	// Crashing again and again within the window: it gives up.
	out.Reset()
	f = &fakeTray{codes: []int{2, 2, 2, 2, 2, 2, 2}, gap: time.Minute}
	if err := watchTray(logger, f.run, f.sleep, f.now); !errors.Is(err, errTrayCrashing) || f.runs != trayCrashesAllowed {
		t.Fatalf("give up: err=%v runs=%d", err, f.runs)
	}
	if !strings.Contains(out.String(), "not starting it again") {
		t.Fatalf("log: %q", out.String())
	}

	// Occasional crashes, further apart than the window allows: it keeps going.
	codes := append(make([]int, 0, 21), 0)
	for i := 0; i < 20; i++ {
		codes = append([]int{1}, codes...)
	}
	f = &fakeTray{codes: codes, gap: trayCrashWindow / 3}
	if err := watchTray(logger, f.run, f.sleep, f.now); err != nil || f.runs != 21 {
		t.Fatalf("spaced crashes: err=%v runs=%d", err, f.runs)
	}

	// A tray that can't be started at all is an error, not a loop.
	if err := watchTray(logger, func() (int, error) { return 0, errors.New("no such file") }, f.sleep, f.now); err == nil {
		t.Fatal("start failure: no error")
	}
}

func TestIsTrayChild(t *testing.T) {
	t.Setenv(trayChildEnv, "1")
	if !isTrayChild() {
		t.Fatal("the marker wasn't seen")
	}
	if _, set := os.LookupEnv(trayChildEnv); set {
		t.Fatal("the marker would be inherited by what the tray starts")
	}
	if isTrayChild() {
		t.Fatal("not a child without the marker")
	}
}

// TestRecordCrashes runs this test binary again as a "tray" that records
// crashes and then panics, and looks for Go's report in tray.log.
func TestRecordCrashes(t *testing.T) {
	if dir := os.Getenv("SHOOSSH_TEST_CRASH_DIR"); dir != "" {
		g := &globalFlags{dir: dir}
		recordCrashes(g, log.New(io.Discard, "", 0))
		var m map[string]int
		m["boom"] = 1 // panics: assignment to entry in nil map
		return
	}
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestRecordCrashes$")
	cmd.Env = append(os.Environ(), "SHOOSSH_TEST_CRASH_DIR="+dir)
	err := cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 {
		t.Fatalf("the crashing child should exit with code 2: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "tray.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "panic: assignment to entry in nil map") ||
		!strings.Contains(string(got), "goroutine ") {
		t.Fatalf("tray.log has no crash report:\n%s", got)
	}
}

// TestRunTrayChild has runTrayChild start this test binary again, as the
// watchdog would start the tray: same program, same arguments, the marker
// set. The child reports the marker through its exit code.
func TestRunTrayChild(t *testing.T) {
	if os.Getenv("SHOOSSH_TEST_TRAY_CHILD") == "1" {
		if os.Getenv(trayChildEnv) == "1" {
			os.Exit(3)
		}
		os.Exit(4)
	}
	t.Setenv("SHOOSSH_TEST_TRAY_CHILD", "1")
	saved := os.Args
	os.Args = []string{saved[0], "-test.run=^TestRunTrayChild$"}
	defer func() { os.Args = saved }()
	code, err := runTrayChild(os.Stderr)
	if err != nil || code != 3 {
		t.Fatalf("runTrayChild = %d, %v; want exit code 3 (child saw %s=1)", code, err, trayChildEnv)
	}
}

func TestTrayLogEcho(t *testing.T) {
	var stderr bytes.Buffer
	if trayLogEcho(false, &stderr) != io.Writer(&stderr) {
		t.Fatal("the watchdog, or a tray started by hand, should echo its log to stderr")
	}
	child := trayLogEcho(true, &stderr)
	if runtime.GOOS == "windows" {
		if child != io.Discard {
			t.Fatal("a Windows tray under the watchdog would log every line twice")
		}
	} else if child != io.Writer(&stderr) {
		t.Fatal("elsewhere the tray's stderr is the terminal, not the log")
	}
}
