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
}

func (self *testUrMemory) method() *sidecar.DaemonMethod {
	return &sidecar.DaemonMethod{Name: sidecar.HarnessDaemonMethodMemory, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
		params := &sidecar.HarnessMemoryParams{}
		if err := decodeUrParams(call, params); err != nil {
			return nil, err
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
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
