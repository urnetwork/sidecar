//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"fmt"
	"strings"
	"testing"
)

// What an older version of a file still has is told with each answer that shows the file, in whole the first time and in
// short after that, whatever a search told of it before, and no more once such a version was read. A search tells it once.
func TestAHintOnAFileComesWithItsText(t *testing.T) {
	world := newTestNoteWorld(t)
	person, own := &EvsPushProvenance{}, world.network.identity.SidecarId
	const first, second, third = "# Boat\n- tar the hull\n- dry the sail\n## Spare oars\n- two, in the loft\n", "# Boat\n- tar the hull\n- dry the sail\n", "# Boat\n- tar the hull\n- dry the sails\n"
	versions := []*harnessTestEvsFile{testEvsVersion(first, person), testEvsVersion(second, person), testEvsVersion(third, person)}
	world.repo.putVersions("boat.md", own, versions...)
	const start = "/evs/shed/boat.md, 3 lines, version 3 of 2026-11-24. Version 2 took out 2 lines, from \"## Spare oars\" on"
	const whole, short = start + ". What each version changed: ur evs history /evs/shed/boat.md", start + ": ur evs history /evs/shed/boat.md"
	search := func(word string) func(script *testNoteScript) {
		return func(script *testNoteScript) { script.grep(world.repoId, "/evs/shed", word, "boat.md") }
	}
	show := func(script *testNoteScript) { script.end.Stdout, _ = script.read(world.repoId, "boat.md") }
	numbered := func(script *testNoteScript) {
		text, _ := script.read(world.repoId, "boat.md")
		for i, line := range harnessTextLines(text) {
			script.end.Stdout += fmt.Sprintf("%6d\t%s\n", i+1, line)
		}
	}
	readOlder := func(script *testNoteScript) {
		script.script.Watch.(*harnessShellSeen).noteOlder(&harnessOlderRead{name: "/evs/shed/boat.md", version: 1})
	}
	opened := func(script *testNoteScript) {
		script.end.Stdout = third
		script.script.Watch.(*harnessShellSeen).noteOlder(&harnessOlderRead{name: "/evs/shed/boat.md", version: 3, isNewest: true})
	}
	count := func(script *testNoteScript) {
		script.read(world.repoId, "boat.md")
		script.end.Stdout = "3 boat.md\n"
	}
	step := func(name string, run func(script *testNoteScript), want string) {
		t.Helper()
		if _, result := world.answer(t, name, run); result.Files != want {
			t.Errorf("%s: got\n%s\nwant\n%s", name, result.Files, want)
		}
	}
	step("a search", search("tar"), whole)
	step("another search", search("sails"), "")
	step("the file, which the search only named", show, whole)
	step("the file again", show, short)
	step("with numbers before its lines", numbered, short)
	step("by ur evs read", opened, short)
	step("a search after that", search("hull"), "")
	step("a count of its lines", count, "")
	step("the older version", readOlder, `version 1 of /evs/shed/boat.md, not the file as it is now, which is version 3. Version 2 took out 2 lines, from "## Spare oars" on. To put that back, and keep all that came since: ur evs undo /evs/shed/boat.md --version 2`)
	step("the file once it was followed", show, "")
	// what goes later is news, whatever was read before
	world.repo.putVersions("boat.md", own, append(versions, testEvsVersion(third+"- a new rope\n", person), testEvsVersion(third, person))...)
	step("another line that went", show, `/evs/shed/boat.md, 3 lines, version 5 of 2026-11-24. It took out 1 line, "- a new rope". What each version changed: ur evs history /evs/shed/boat.md`)
	world.repo.putVersions("boat.md", own, testEvsVersion(second, person), testEvsVersion(second+"- a new rope\n", person))
	step("nothing gone any more", show, "")
}

// Few hints stand in one answer, the most useful first, and a list of many files has none.
func TestHintsOnFilesAreFew(t *testing.T) {
	person := &EvsPushProvenance{}
	fill := func(world *testNoteWorld, count int) []string {
		names := []string{}
		for i := range count {
			name := fmt.Sprintf("%d.md", i)
			text := fmt.Sprintf("# List %d\n- a lamp\n- a rope %d\n", i, i)
			first := text + "- a bell\n"
			if i == 0 {
				// no line of it went
				first = strings.Replace(text, "lamp", "lamb", 1)
			}
			world.repo.putVersions(name, world.network.identity.SidecarId, testEvsVersion(first, person), testEvsVersion(text, person))
			names = append(names, name)
		}
		return names
	}
	hint := func(i int) string {
		return fmt.Sprintf(`/evs/shed/%d.md, 3 lines, version 2 of 2026-11-24. It took out 1 line, "- a bell". What each version changed: ur evs history /evs/shed/%d.md`, i, i)
	}
	for _, one := range []struct {
		name  string
		count int
		show  bool
		want  []string
	}{
		{name: "a list of three", count: 3, want: []string{hint(1), hint(2)}},
		{name: "a list of many", count: 5},
		{name: "the text of five", count: 5, show: true, want: []string{hint(1), hint(2)}},
	} {
		world := newTestNoteWorld(t)
		names := fill(world, one.count)
		_, result := world.answer(t, one.name, func(script *testNoteScript) {
			if !one.show {
				script.grep(world.repoId, "/evs/shed", "lamp", names...)
				return
			}
			for _, name := range names {
				text, _ := script.read(world.repoId, name)
				script.end.Stdout += text
			}
		})
		if result.Files != strings.Join(one.want, "\n") {
			t.Errorf("%s: got\n%s\nwant\n%s", one.name, result.Files, strings.Join(one.want, "\n"))
		}
	}
}

// Some lines after each other show a file, also with their numbers, and a line here and there doesn't.
func TestAnAnswerShowsAFilesText(t *testing.T) {
	const file = "# Boat\n\n- tar the hull\n- dry the sail\n- two oars\n"
	for stdout, isShown := range map[string]bool{
		file: true, "a word\n" + file + "more\n": true, "- tar the hull\n- dry the sail\n- two oars\n": true,
		"     1\t# Boat\n     2\t\n     3\t- tar the hull\n     4\t- dry the sail\n": true, "3:- tar the hull\n4:- dry the sail\n5:- two oars\n": true,
		"- tar the hull\n- two oars\n": false, "/evs/shed/boat.md:3:- tar the hull\n/evs/shed/boat.md:4:- dry the sail\n/evs/shed/boat.md:5:- two oars\n": false, "5 boat.md\n": false, "": false,
	} {
		if newHarnessPrinted(stdout).shows(file) != isShown {
			t.Errorf("%q", stdout)
		}
	}
	if !newHarnessPrinted("one line\n").shows("one line\n") || newHarnessPrinted("anything\n").shows("\n") {
		t.Error("a file of one line, or of none")
	}
}

// The day of a version is the network's, as in every other answer, and not that of UTC.
func TestAnOlderVersionHasTheNetworksDay(t *testing.T) {
	world := newTestNoteWorld(t)
	person := &EvsPushProvenance{}
	world.repo.putVersions("boat.md", world.network.identity.SidecarId, testEvsVersion("# Boat\n- a rope\n", person), testEvsVersion("# Boat\n", person))
	world.agent.harness.network = &harnessTestZonedNetwork{harnessTestNetwork: world.network, zone: testTimeZone(t, "Pacific/Kiritimati")}
	_, result := world.answer(t, "cat boat.md", func(script *testNoteScript) { script.end.Stdout, _ = script.read(world.repoId, "boat.md") })
	const day = "/evs/shed/boat.md, 1 line, version 2 of 2026-11-25. It took out"
	if !strings.HasPrefix(result.Files, day) {
		t.Errorf("got\n%s\nwant\n%s", result.Files, day)
	}
}
