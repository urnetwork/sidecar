//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"slices"
	"strings"
	"testing"
)

// A run remembers of each file how it found it, whatever it did to it since, and tells of one that is gone where it is.
func TestRunMemoryKeepsWhatTheRunFound(t *testing.T) {
	memory, text := &harnessRunMemory{said: map[string]bool{}}, func(text string) *string { return &text }
	memory.read(&harnessRememberedTable{name: "/evs/shed/a.csv"})
	memory.read(&harnessRememberedTable{name: "/evs/shed/b.csv"})
	memory.changed([]*harnessChange{
		{path: "/evs/shed/a.csv", stood: true, version: 2, before: text("who\nOrin, Oak\n"), after: text("who\nOrin, ash\n")},
		{path: "/evs/shed/new/c.md", after: text("oak\n")},
		{path: "/evs/shed/new/d.md", stood: true, version: 4, removed: true},
	})
	memory.changed([]*harnessChange{
		{path: "/evs/shed/a.csv", stood: true, version: 3, before: text("who\nOrin, ash\n"), after: text("")},
		{path: "/evs/shed/new/c.md", stood: true, version: 1, removed: true, movedTo: "/evs/shed/c.md"},
		{path: "/evs/shed/new/e.md", stood: true, version: 1, removed: true, movedTo: "/tmp/e.md", isOutside: true},
	})
	if names := memory.heldBefore("oak"); !slices.Equal(names, []string{"/evs/shed/a.csv"}) {
		t.Errorf("held before: %q", names)
	}
	if names := memory.heldBefore("ash"); len(names) != 0 {
		t.Errorf("held before: %q", names)
	}
	if file := memory.file("/evs/shed/a.csv"); file.version != 2 || file.isMade {
		t.Errorf("%+v", file)
	}
	if made := memory.file("/evs/shed/c.md"); made == nil || !made.isMade || made.isGone {
		t.Errorf("%+v", made)
	}
	// what stood before the run is the person's wherever the run puts it
	memory.changed([]*harnessChange{{path: "/evs/shed/new/f.md", stood: true, version: 6, removed: true, movedTo: "/evs/shed/old/f.md"}})
	memory.changed([]*harnessChange{{path: "/evs/shed/old/f.md", stood: true, version: 1, removed: true, movedTo: "/evs/shed/old/g.md"}})
	if moved := memory.file("/evs/shed/old/g.md"); moved == nil || moved.isMade || moved.version != 6 || moved.origin != "/evs/shed/new/f.md" {
		t.Errorf("%+v", moved)
	}
	if movedCount, deletedCount := memory.goneCounts(); movedCount != 2 || deletedCount != 1 {
		t.Errorf("%d moved, %d deleted", movedCount, deletedCount)
	}
	memory.changed([]*harnessChange{{path: "/evs/shed/old/g.md", stood: true, version: 1, removed: true}})
	if got, want := memory.goneText("/evs/shed/old/g.md"), "/evs/shed/old/g.md was deleted by this run. It was /evs/shed/new/f.md before, and version 6 of that is kept: ur evs read /evs/shed/new/f.md --version 6"; got != want {
		t.Errorf("got %s", got)
	}
	memory.files = slices.DeleteFunc(memory.files, func(file *harnessRemembered) bool {
		return strings.HasSuffix(file.name, "f.md") || strings.HasSuffix(file.name, "g.md")
	})
	if tables := memory.tablesRead(); len(tables) != 1 || tables[0].name != "/evs/shed/b.csv" {
		t.Errorf("%d tables", len(tables))
	}
	want := `/evs/shed/new/c.md was moved by this run to /evs/shed/c.md
/evs/shed/new/d.md was deleted by this run. Version 4 of it is kept: ur evs read /evs/shed/new/d.md --version 4
and 1 more`
	if got := strings.Join(memory.goneTexts(2, func(string) bool { return true }), "\n"); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if got := memory.emptiedText("/evs/shed/new"); got != "/evs/shed/new is empty. This run moved 2 files out of it and deleted 1 file of it" {
		t.Error(got)
	}
	if got := memory.emptiedText("/evs/shed"); got != "" {
		t.Error(got)
	}
	// put back, it isn't gone
	memory.changed([]*harnessChange{{path: "/evs/shed/new/d.md", after: text("d\n")}})
	if got := memory.goneText("/evs/shed/new/d.md"); got != "" {
		t.Error(got)
	}
	if memory.isTold("a") || !memory.isTold("a") {
		t.Error("what was said is not kept")
	}
}
