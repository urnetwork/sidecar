//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"strings"
	"testing"
)

// A line that comes back from an older version without the rest of its part, or in the place of one that stood beside it
// there, is told as that, with the two calls that put the whole part back. An old value again is no news.
func TestAChangeThatBringsBackHalfOfAPartSaysSo(t *testing.T) {
	const (
		whole   = "# Shed\n- lamp\n- rope\n\n## Winter\n- drain the tank\n- cover the boat\n"
		without = "# Shed\n- lamp\n- rope\n"
		undo    = "\nto undo this and put back what version 2 took out: ur evs undo /evs/shed/list.md --version 4, then ur evs undo /evs/shed/list.md --version 2"
	)
	for _, one := range []struct {
		name     string
		versions []string
		now      string
		want     string
	}{
		{"in other words", []string{whole, without, "# Shed\n- lamp\n- rope, new\n"}, "# Shed\nCover the boat.\n- rope, new\n", ""},
		{"in the place of a neighbour", []string{whole, without, "# Shed\n- lamp\n- rope, new\n"}, "# Shed\ncover the boat\n- rope, new\n",
			`line 2 is from version 1. There it was line 7, below "- drain the tank", which isn't back, like 1 more line of that part. "- lamp", which went for it, stood there too, as line 2` + undo},
		{"below the rest", []string{whole, without, "# Shed\n- lamp\n- rope, new\n"}, "# Shed\n- lamp\n- rope, new\n- drain the tank\n- cover the boat\n",
			`line 4 is from version 1. There it was line 6, below "## Winter", which isn't back` + undo},
		{"all of it", []string{whole, without, "# Shed\n- lamp\n- rope, new\n"}, "# Shed\n- lamp\n- rope, new\n\n## Winter\n- drain the tank\n- cover the boat\n", ""},
		{"an old value again", []string{"week 44\n", "week 46\n"}, "week 44\n", ""},
		{"one line that was all of it", []string{"a\nb\n", "a\n", "a\nc\n"}, "a\nc\nb\n", ""},
		{"a new line", []string{whole, without, without + "- tar\n"}, without + "- tar\n- oakum\n", ""},
	} {
		world := newTestNoteWorld(t)
		world.agent.harness.settings.EndFactsCount = 1
		versions := []*harnessTestEvsFile{}
		for _, text := range one.versions {
			versions = append(versions, testEvsVersion(text, &EvsPushProvenance{}))
		}
		world.repo.putVersions("list.md", world.network.identity.SidecarId, versions...)
		// the line beside it in the script says that the lamp's is meant to go
		_, result := world.answer(t, "a script with - rope, new", func(script *testNoteScript) {
			script.save(world.repoId, &ScriptChange{Path: "list.md", Content: []byte(one.now), BaseVersion: uint64(len(versions))})
		})
		_, got, isTold := strings.Cut(result.Changed, "\nline ")
		if isTold {
			got = "line " + got
		}
		if got != one.want {
			t.Errorf("%s: got\n%s\nwant\n%s", one.name, result.Changed, one.want)
		}
		made := world.router.made()
		notes := testRunEndNotes(made[len(made)-1])
		// the person may have wanted just that line: no order goes with it
		if at := len(notes) != 0 && strings.Contains(notes[len(notes)-1], "\nHow it stands now:\n- turn 1: line "); at != (one.want != "") || at && !strings.HasPrefix(notes[len(notes)-1], "[sidecar] Before you end. ") {
			t.Errorf("%s: the end says %q", one.name, notes)
		}
	}
}

// An older version that a script read says which it is, what is gone since and how that comes back, unless the script then
// wrote the file.
func TestAnOlderVersionSaysWhatItIs(t *testing.T) {
	world := newTestNoteWorld(t)
	person := &EvsPushProvenance{}
	world.repo.putVersions("list.md", world.network.identity.SidecarId, testEvsVersion("- lamp\n- rope\n- tar\n", person), testEvsVersion("- lamp\n", person), testEvsVersion("- lamp, green\n", person))
	const undo = " To put that back, and keep all that came since: ur evs undo /evs/shed/list.md --version 2"
	for version, want := range map[uint64]string{
		1: `version 1 of /evs/shed/list.md, not the file as it is now, which is version 3. Version 2 took out 2 lines, from "- rope" on.` + undo,
		2: `version 2 of /evs/shed/list.md, not the file as it is now, which is version 3. Version 1 still had what this one took out: 2 lines, from "- rope" on.` + undo,
		3: "version 3 of /evs/shed/list.md is the newest: this is the file as it is now",
	} {
		read := func(script *testNoteScript) {
			script.script.Watch.(*harnessShellSeen).noteOlder(&harnessOlderRead{name: "/evs/shed/list.md", version: version})
		}
		if _, result := world.answer(t, "a read", read); result.Files != want {
			t.Errorf("version %d: got\n%s\nwant\n%s", version, result.Files, want)
		}
	}
	_, result := world.answer(t, "the way back", func(script *testNoteScript) {
		script.script.Watch.(*harnessShellSeen).noteOlder(&harnessOlderRead{name: "/evs/shed/list.md", version: 1})
		script.save(world.repoId, &ScriptChange{Path: "list.md", Content: []byte("- lamp\n- rope\n- tar\n"), BaseVersion: 3})
	})
	if strings.Contains(result.Files, "not the file as it is now") {
		t.Errorf("a read for a write: %s", result.Files)
	}
}
