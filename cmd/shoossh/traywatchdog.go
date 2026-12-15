//go:build windows || linux

package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"time"
)

// The tray started at logon is a small watchdog: it runs the real tray as a
// child process, and starts it again if it stops unexpectedly. Nothing else
// would: the logon Run entry starts it once.
const (
	trayRestartDelay   = 5 * time.Second // longer than taskkill /F /IM takes to stop the watchdog too
	trayCrashWindow    = 10 * time.Minute
	trayCrashesAllowed = 5 // within trayCrashWindow; then it gives up
)

// errTrayCrashing is returned once the tray has stopped too often to keep
// starting it.
var errTrayCrashing = errors.New("the tray keeps stopping unexpectedly; not starting it again (see tray.log)")

// watchTray runs the tray with run until it exits cleanly (code 0: Quit,
// or the session ending). After an unexpected exit it waits, then runs it
// again, unless it has done that trayCrashesAllowed times within
// trayCrashWindow.
func watchTray(logger *log.Logger, run func() (int, error), sleep func(time.Duration), now func() time.Time) error {
	var crashes []time.Time
	for {
		code, err := run()
		if err != nil {
			return fmt.Errorf("start the tray: %w", err)
		}
		if code == 0 {
			return nil
		}
		t := now()
		recent := crashes[:0]
		for _, c := range crashes {
			if t.Sub(c) < trayCrashWindow {
				recent = append(recent, c)
			}
		}
		crashes = append(recent, t)
		if len(crashes) >= trayCrashesAllowed {
			logger.Printf("the tray stopped unexpectedly (exit code %d), %d times in %s: not starting it again",
				code, len(crashes), trayCrashWindow)
			return errTrayCrashing
		}
		logger.Printf("the tray stopped unexpectedly (exit code %d); starting it again in %s", code, trayRestartDelay)
		sleep(trayRestartDelay)
	}
}

// runTrayChild starts this program again, with the same arguments, as the
// watched tray, and waits for it. It returns the exit code. What the tray
// writes to stderr, such as why it couldn't start, goes to errOut.
func runTrayChild(errOut io.Writer) (int, error) {
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	cmd := exec.Command(exe, os.Args[1:]...)
	cmd.Env = append(os.Environ(), trayChildEnv+"=1")
	cmd.Stderr = errOut
	if runtime.GOOS != "windows" {
		cmd.Stdout = os.Stdout
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	err = cmd.Wait()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), nil
	}
	return 0, err
}

// trayChildErrors is where the tray's stderr goes: on Windows, a GUI
// program, the watchdog's log, as nothing else would show it; elsewhere the
// watchdog's own stderr, as the tray logs to tray.log itself.
func trayChildErrors(logger *log.Logger) io.Writer {
	if runtime.GOOS == "windows" {
		return logger.Writer()
	}
	return os.Stderr
}

// trayLogEcho is where the tray copies its log lines besides tray.log: its
// stderr, except in a Windows tray the watchdog started, whose stderr goes
// to tray.log already (see trayChildErrors), so each line would be there
// twice.
func trayLogEcho(child bool, stderr io.Writer) io.Writer {
	if child && runtime.GOOS == "windows" {
		return io.Discard
	}
	return stderr
}

// isTrayChild says whether this process is the tray a watchdog started, and
// clears the marker so nothing the tray starts inherits it.
func isTrayChild() bool {
	child := os.Getenv(trayChildEnv) == "1"
	os.Unsetenv(trayChildEnv)
	return child
}

// recordCrashes sends Go's report of a fatal error (a panic, a deadlock) to
// the end of tray.log. Otherwise a Windows tray would vanish without a
// trace: it's a GUI program, so the report would go to a stderr no one sees.
func recordCrashes(g *globalFlags, logger *log.Logger) {
	f, err := os.OpenFile(g.trayLogPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		logger.Printf("can't record crashes in the log: %v", err)
		return
	}
	defer f.Close() // SetCrashOutput keeps its own copy
	if err := debug.SetCrashOutput(f, debug.CrashOptions{}); err != nil {
		logger.Printf("can't record crashes in the log: %v", err)
	}
}
