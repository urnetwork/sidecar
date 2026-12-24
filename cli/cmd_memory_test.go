// ur memory against a fake store (cmd_memory.go): what it shows of a note an agent wrote, and that each change names
// what the person was shown, after a yes alone.

package main

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The daemon's harness.memory over memory: an edit of another version than the one held is refused, as the core's is.
type testUrMemory struct {
	stateLock sync.Mutex
	memory    sidecar.HarnessMemory
	edits     []*sidecar.HarnessMemoryEdit
	// what each read below a version answers, the last of them for every one after it
	older []sidecar.HarnessMemory
	below []uint64
}

func (self *testUrMemory) method() *sidecar.DaemonMethod {
	return &sidecar.DaemonMethod{Name: sidecar.HarnessDaemonMethodMemory, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
		params := &sidecar.HarnessMemoryParams{}
		if err := decodeUrParams(call, params); err != nil {
			return nil, err
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if params.Below != 0 {
			older := self.older[min(len(self.below), len(self.older)-1)]
			self.below = append(self.below, params.Below)
			return &older, nil
		}
		if edit := params.Edit; edit != nil {
			if edit.Vault != self.memory.Vault || edit.Version != self.memory.Version {
				return nil, sidecar.ErrHarnessConfigRefused
			}
			self.edits = append(self.edits, edit)
			self.memory.Version += 1
			if edit.Entry != (sidecar.Id{}) {
				self.memory.Entries = slices.DeleteFunc(self.memory.Entries, func(note sidecar.HarnessMemoryEntry) bool { return note.Id == edit.Entry })
			}
		}
		memory := self.memory
		memory.Entries = slices.Clone(memory.Entries)
		return &memory, nil
	}}
}

// The list shows no control of a note's text. Delete, clear and off each change just that at the version shown, a no
// changes nothing, and a note that isn't there asks nothing.
func TestUrMemoryListsAndDeletes(t *testing.T) {
	first, second := sidecar.Id{0x61}, sidecar.Id{0x62}
	store := &testUrMemory{memory: sidecar.HarnessMemory{Vault: sidecar.Id{0x51}, Version: 4, Entries: []sidecar.HarnessMemoryEntry{
		{Id: first, Kind: "preference", Text: testUrMailHostile, TimeMillis: 1794312000000},
		{Id: second, Kind: "success", Text: "the tests run with go test ./...", TimeMillis: 1794311000000},
	}}}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(store.method()); err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"n", "y", "y", "y"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	run := func(want int, args ...string) string {
		t.Helper()
		stdout.Reset()
		stderr.Reset()
		if code := testUrRun(cli, append([]string{"memory"}, args...)...); code != want {
			t.Fatalf("%v: exit %d: %s", args, code, stderr.String())
		}
		return stdout.String()
	}

	shown := run(urExitOk, "ls")
	if !strings.Contains(shown, first.String()) || !strings.Contains(shown, testUrMailHostileShown) || strings.Contains(shown, "\x1b") {
		t.Errorf("ls printed %q", shown)
	}
	asJson := run(urExitOk, "ls", "--json")
	memory := &sidecar.HarnessMemory{}
	if err := json.Unmarshal([]byte(asJson), memory); err != nil || len(memory.Entries) != 2 || memory.Entries[0].Text != testUrMailHostile || strings.Contains(asJson, "\x1b") {
		t.Errorf("ls --json printed %q, %v", asJson, err)
	}
	run(urExitFailed, "delete", sidecar.Id{0x63}.String())
	run(urExitFailed, "delete", "first")
	if tty.written.Len() != 0 {
		t.Errorf("a note that isn't there asked %q", tty.written.String())
	}
	if got := run(urExitOk, "delete", first.String()); got != "nothing changed\n" || len(store.edits) != 0 {
		t.Fatalf("a no printed %q and made %d changes", got, len(store.edits))
	}
	if question := tty.written.String(); !strings.Contains(question, testUrMailHostileShown) || strings.Contains(question, "\x1b") {
		t.Errorf("the question %q", question)
	}
	run(urExitOk, "delete", first.String())
	run(urExitOk, "clear")
	run(urExitOk, "off")
	if len(store.edits) != 3 {
		t.Fatalf("%d changes", len(store.edits))
	}
	deleted, cleared, off := store.edits[0], store.edits[1], store.edits[2]
	if deleted.Entry != first || deleted.Version != 4 || deleted.RemoveAll || !cleared.RemoveAll || cleared.Version != 5 || cleared.Entry != (sidecar.Id{}) ||
		off.Disable == nil || !*off.Disable || off.RemoveAll {
		t.Errorf("changed %+v, %+v, %+v", deleted, cleared, off)
	}
}

// Notes that weren't read yet are named after the list and after a clear, never taken for none. --older asks below the
// version the list named until a read finds them, and stops where one reads no further.
func TestUrMemoryShowsOlderNotes(t *testing.T) {
	const more = "Older notes weren't read yet"
	note := sidecar.HarnessMemoryEntry{Id: sidecar.Id{0x61}, Kind: "success", Text: "the newest note", TimeMillis: 1794312000000}
	old := sidecar.HarnessMemoryEntry{Id: sidecar.Id{0x62}, Kind: "preference", Text: testUrMailHostile, TimeMillis: 1794311000000}
	store := &testUrMemory{}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(store.method()); err != nil {
			t.Fatal(err)
		}
	})
	for name, testCase := range map[string]struct {
		olderBelow uint64
		older      []sidecar.HarnessMemory
		code       int
		below      []uint64
		shows      string
	}{
		"read to the end": {code: urExitOk, shows: "there are no older notes\n"},
		"found by the third read": {
			olderBelow: 700, older: []sidecar.HarnessMemory{{OlderBelow: 444}, {OlderBelow: 188}, {Entries: []sidecar.HarnessMemoryEntry{old}}},
			code: urExitOk, below: []uint64{700, 700, 700}, shows: testUrMailHostileShown,
		},
		"none to find":       {olderBelow: 700, older: []sidecar.HarnessMemory{{OlderBelow: 444}, {}}, code: urExitOk, below: []uint64{700, 700}, shows: "there are no older notes\n"},
		"reading no further": {olderBelow: 700, older: []sidecar.HarnessMemory{{OlderBelow: 444}}, code: urExitFailed, below: []uint64{700, 700}},
	} {
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
		store.stateLock.Lock()
		store.memory = sidecar.HarnessMemory{Vault: sidecar.Id{0x51}, Version: 701, Entries: []sidecar.HarnessMemoryEntry{note}, OlderBelow: testCase.olderBelow}
		store.older, store.below = testCase.older, nil
		store.stateLock.Unlock()
		if code := testUrRun(cli, "memory", "ls"); code != urExitOk || !strings.Contains(stdout.String(), note.Text) || strings.Contains(stdout.String(), more) != (testCase.olderBelow != 0) {
			t.Errorf("%s: ls: exit %d, %q", name, code, stdout.String())
		}
		stdout.Reset()
		if code := testUrRun(cli, "memory", "ls", "--older"); code != testCase.code || !strings.Contains(stdout.String(), testCase.shows) ||
			strings.Contains(stdout.String(), note.Text) || strings.Contains(stdout.String(), "\x1b") || code != urExitOk && !strings.Contains(stderr.String(), "try again") {
			t.Errorf("%s: ls --older: exit %d, %q, %q", name, code, stdout.String(), stderr.String())
		}
		store.stateLock.Lock()
		below := slices.Clone(store.below)
		store.stateLock.Unlock()
		if !slices.Equal(below, testCase.below) {
			t.Errorf("%s: asked below %v", name, below)
		}
		stdout.Reset()
		if code := testUrRun(cli, "memory", "clear"); code != urExitOk || strings.Contains(stdout.String(), more) != (testCase.olderBelow != 0) {
			t.Errorf("%s: clear: exit %d, %q", name, code, stdout.String())
		}
		stdout.Reset()
		store.stateLock.Lock()
		store.memory.Entries = nil
		store.stateLock.Unlock()
		if code := testUrRun(cli, "memory", "ls"); code != urExitOk || strings.Contains(stdout.String(), "nothing is remembered") != (testCase.olderBelow == 0) {
			t.Errorf("%s: ls of no notes: exit %d, %q", name, code, stdout.String())
		}
	}
}
