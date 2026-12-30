package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The files under state's log folder, by name.
func testUrDaemonLogs(t *testing.T, state string) map[string]string {
	t.Helper()
	logs := map[string]string{}
	entries, err := os.ReadDir(filepath.Join(state, urDaemonLogDirectoryName))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	for _, entry := range entries {
		contents, err := os.ReadFile(filepath.Join(state, urDaemonLogDirectoryName, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		logs[entry.Name()] = string(contents)
	}
	return logs
}

// The time every test line here carries.
func testUrDaemonLogNow() time.Time {
	return time.Date(2026, 12, 24, 21, 30, 0, 0, time.UTC)
}

// What a daemon says stands in <state>/log with its time, beside stderr: what it said before it held its lock first,
// and why it ended last, each credential covered in both.
func TestUrDaemonLogHoldsWhatStderrGets(t *testing.T) {
	state := t.TempDir()
	stderr := &bytes.Buffer{}
	file := newUrDaemonLogFile(defaultUrDaemonLogSettings(), testUrDaemonLogNow)
	log := newUrDaemonLogger(stderr, file)
	// made up
	key := "ur-authkey-" + strings.Repeat("a", 64)
	log.Warningf("[ur]no key store: %s", "synthetic")
	file.at(state)
	if logs := testUrDaemonLogs(t, state); len(logs) != 0 {
		t.Fatalf("a daemon without its lock wrote %v", logs)
	}
	file.start()
	log.Infof("[ur]joining with %s", key)
	_, invite, _ := newTestUrTeamInvite(t)
	log.Infof("[ur]invited by %s", invite)
	log.Errorf("[ur]two\nlines")
	file.end(errors.New("synthetic end"), sidecar.SupportLogStopReasonFailed)
	log.Infof("[ur]after the end")

	want := []string{"W [ur]no key store: synthetic", "I [ur]joining with ", "I [ur]invited by ", "E [ur]two", "  lines", "E [ur]the daemon ended: synthetic end"}
	lines := strings.Split(strings.TrimSpace(testUrDaemonLogs(t, state)[urDaemonLogFileName]), "\n")
	if len(lines) != len(want) {
		t.Fatalf("the log: %q", lines)
	}
	for index, line := range lines {
		if stamped := "2026-12-24T21:30:00.000Z " + want[index]; !strings.HasPrefix(line, stamped) && line != want[index] {
			t.Errorf("line %d: %q, want %q", index, line, stamped)
		}
	}
	if said := stderr.String() + strings.Join(lines, "\n"); strings.Contains(said, strings.Repeat("a", 64)) || strings.Contains(said, invite) {
		t.Fatalf("a key or an invite reached the log: %s", said)
	}
	if runtime.GOOS != "windows" {
		for path, mode := range map[string]fs.FileMode{urDaemonLogDirectoryName: 0o700, filepath.Join(urDaemonLogDirectoryName, urDaemonLogFileName): 0o600} {
			if info, err := os.Stat(filepath.Join(state, path)); err != nil || info.Mode().Perm() != mode {
				t.Errorf("%s: %v %v, want %v", path, info.Mode(), err, mode)
			}
		}
	}
}

// However much a daemon says, over however many starts, its folder holds the newest lines within the bound.
func TestUrDaemonLogIsBounded(t *testing.T) {
	state := t.TempDir()
	settings := &urDaemonLogSettings{FileMaxByteCount: 200, FileMaxCount: 3, PendingMaxCount: 2}
	for start := range 4 {
		file := newUrDaemonLogFile(settings, testUrDaemonLogNow)
		file.at(state)
		file.start()
		for index := range 50 {
			file.write(fmt.Sprintf("I line %d of start %d", index, start))
		}
		file.write("I " + strings.Repeat("x", 1000))
		file.write(fmt.Sprintf("I last of start %d", start))
		file.end(nil, sidecar.SupportLogStopReasonClosed)
		logs := testUrDaemonLogs(t, state)
		if len(logs) != settings.FileMaxCount {
			t.Fatalf("start %d keeps %d files: %v", start, len(logs), logs)
		}
		for name, contents := range logs {
			if settings.FileMaxByteCount < len(contents) || !strings.HasSuffix(contents, "\n") {
				t.Fatalf("start %d: %s holds %d bytes: %q", start, name, len(contents), contents)
			}
		}
		if !strings.HasSuffix(logs[urDaemonLogFileName], fmt.Sprintf("I last of start %d\n2026-12-24T21:30:00.000Z I [ur]the daemon ended: it was closed\n", start)) || !strings.Contains(logs[urDaemonLogFileName+".1"], "xxx") ||
			!strings.Contains(logs[urDaemonLogFileName+".2"], fmt.Sprintf("I line 49 of start %d", start)) {
			t.Fatalf("start %d: the newest lines are not the ones kept: %v", start, logs)
		}
	}
}

// A daemon that finds another running, and one that keeps its state in memory, write nothing. One that ends before it
// held its lock writes what it had said and why it ended.
func TestUrDaemonLogBeforeTheLock(t *testing.T) {
	settings := &urDaemonLogSettings{FileMaxByteCount: 1000, FileMaxCount: 2, PendingMaxCount: 2}
	second, state := newUrDaemonLogFile(settings, testUrDaemonLogNow), t.TempDir()
	second.at(state)
	second.write("I synthetic")
	second.drop()
	second.write("I synthetic")
	second.end(errors.New("a daemon already runs"), sidecar.SupportLogStopReasonFailed)
	if logs := testUrDaemonLogs(t, state); len(logs) != 0 {
		t.Fatalf("a second daemon wrote %v", logs)
	}

	failed := newUrDaemonLogFile(settings, testUrDaemonLogNow)
	failed.at(state)
	for index := range 5 {
		failed.write(fmt.Sprintf("I line %d", index))
	}
	failed.end(errors.New("no state"), sidecar.SupportLogStopReasonFailed)
	contents := testUrDaemonLogs(t, state)[urDaemonLogFileName]
	if strings.Count(contents, "\n") != 3 || !strings.Contains(contents, "I line 0") || !strings.Contains(contents, "I line 1") ||
		!strings.HasSuffix(contents, "E [ur]the daemon ended: no state\n") {
		t.Fatalf("a daemon that never held its lock wrote %q", contents)
	}
}

// Each daemon that ends says so and why, so a log whose last line is no end is one of a daemon that crashed or was
// killed. One that was asked to stop before it held its lock leaves nothing.
func TestUrDaemonLogSaysWhyTheDaemonEnded(t *testing.T) {
	for reason, want := range map[sidecar.SupportLogStopReason]string{
		sidecar.SupportLogStopReasonIdle:   "nothing used it",
		sidecar.SupportLogStopReasonSignal: "a signal stopped it",
		sidecar.SupportLogStopReasonClosed: "it was closed",
	} {
		state := t.TempDir()
		file := newUrDaemonLogFile(defaultUrDaemonLogSettings(), testUrDaemonLogNow)
		file.at(state)
		file.start()
		file.end(nil, reason)
		if contents := testUrDaemonLogs(t, state)[urDaemonLogFileName]; !strings.HasPrefix(contents, "2026-12-24T21:30:00.000Z I [ur]the daemon ended: "+want) ||
			strings.Count(contents, "\n") != 1 {
			t.Errorf("a daemon that ended for %d leaves %q", reason, contents)
		}
	}
	// a daemon that nothing used has stopped what it serves on before its log ends, which is no signal's stop
	stopping, signal := context.WithCancel(t.Context())
	defer signal()
	_, stopServing := urDaemonServingContext(stopping, func(ctx context.Context) {})
	stopServing()
	if reason := urSupportStopReason(stopping, nil, true); reason != sidecar.SupportLogStopReasonIdle {
		t.Errorf("a daemon that nothing used ended for %d", reason)
	}
	state := t.TempDir()
	early := newUrDaemonLogFile(defaultUrDaemonLogSettings(), testUrDaemonLogNow)
	early.at(state)
	early.write("I synthetic")
	early.end(nil, sidecar.SupportLogStopReasonSignal)
	if logs := testUrDaemonLogs(t, state); len(logs) != 0 {
		t.Errorf("a daemon that never held its lock wrote %v", logs)
	}
}

// A daemon that panics as it runs leaves no word of an end that it did not have, and crashes all the same.
func TestUrDaemonLogTellsACrashFromAnEnd(t *testing.T) {
	for _, crashes := range []bool{true, false} {
		state := t.TempDir()
		file := newUrDaemonLogFile(defaultUrDaemonLogSettings(), testUrDaemonLogNow)
		file.at(state)
		file.start()
		panicked := func() (panicked any) {
			defer func() { panicked = recover() }()
			defer file.endDeferred(func() (error, sidecar.SupportLogStopReason) {
				return nil, sidecar.SupportLogStopReasonIdle
			})
			if crashes {
				panic("synthetic")
			}
			return nil
		}()
		want := "I [ur]the daemon ended: nothing used it, and the next ur starts it again"
		if crashes {
			want = "E [ur]the daemon ended: it crashed: synthetic"
		}
		if contents := testUrDaemonLogs(t, state)[urDaemonLogFileName]; contents != "2026-12-24T21:30:00.000Z "+want+"\n" {
			t.Errorf("crashes %t: the log %q", crashes, contents)
		}
		if (panicked != nil) != crashes {
			t.Errorf("crashes %t: the panic went on as %v", crashes, panicked)
		}
	}
}

// A folder that cannot be made loses lines and nothing else, and the log goes on once it can be.
func TestUrDaemonLogGoesOnWhenItsFolderIsBack(t *testing.T) {
	state := t.TempDir()
	blocked := filepath.Join(state, urDaemonLogDirectoryName)
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	file := newUrDaemonLogFile(defaultUrDaemonLogSettings(), testUrDaemonLogNow)
	file.at(state)
	file.start()
	file.write("I lost")
	if _, written := urDaemonLogPath(state); written {
		t.Fatal("a log that was never written is named")
	}
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	file.write("I kept")
	file.drop()
	if contents := testUrDaemonLogs(t, state)[urDaemonLogFileName]; contents != "2026-12-24T21:30:00.000Z I kept\n" {
		t.Fatalf("the log: %q", contents)
	}
	if path, written := urDaemonLogPath(state); !written || path != filepath.Join(blocked, urDaemonLogFileName) {
		t.Fatalf("the log's place: %s %t", path, written)
	}
}

// However often a daemon crashes, its folder holds the newest crashes within the bound, each one's first words kept, and a
// daemon that was killed or that ends in order adds none. No process crashes here: the test writes what the runtime would.
func TestUrDaemonCrashFilesAreBounded(t *testing.T) {
	state := t.TempDir()
	settings := &urDaemonLogSettings{CrashFileMaxByteCount: 20, CrashFileMaxCount: 3}
	path := func(index int) string { return urDaemonCrashPath(state, index) }
	start := func() (*urDaemonCrashFile, bool) {
		file := newUrDaemonCrashFile(settings)
		crashed, err := file.start(state)
		if err != nil {
			t.Fatal(err)
		}
		return file, crashed
	}
	for index := range 5 {
		if _, crashed := start(); crashed != (0 < index) {
			t.Fatalf("daemon %d says of the one before it: crashed %t", index, crashed)
		}
		if err := os.WriteFile(path(0), []byte(fmt.Sprintf("panic: crash %d %s", index, strings.Repeat("x", 100))), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	killed, crashed := start()
	if !crashed {
		t.Fatal("the last crash is not told")
	}
	if crashes := urDaemonCrashes(state, settings); len(crashes) != 2 || crashes[0].path != path(1) || crashes[1].path != path(2) {
		t.Fatalf("the crashes kept: %+v", crashes)
	}
	want := map[string]string{urDaemonCrashFileName: "", urDaemonCrashFileName + ".1": "panic: crash 4 xxxxx", urDaemonCrashFileName + ".2": "panic: crash 3 xxxxx"}
	if logs := testUrDaemonLogs(t, state); !maps.Equal(logs, want) {
		t.Fatalf("the folder holds %v", logs)
	}
	// killed: its empty file is the next one's
	last, crashed := start()
	if crashed || killed.path != path(0) {
		t.Fatal("a daemon that was killed is told as one that crashed")
	}
	last.end()
	delete(want, urDaemonCrashFileName)
	if logs := testUrDaemonLogs(t, state); !maps.Equal(logs, want) {
		t.Fatalf("after an orderly end the folder holds %v", logs)
	}
}
