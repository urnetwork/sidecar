//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"fmt"
	"strings"
	"testing"
)

// What an older version of a file still has is told with each answer that shows the file, in whole the first time and in
// short after that, whatever a search told of it before, also once such a version was read, since the lines aren't back by
// that. A search tells it once.
func TestAHintOnAFileComesWithItsText(t *testing.T) {
	world := newTestNoteWorld(t)
	person, own := &EvsPushProvenance{}, world.network.identity.SidecarId
	const first, second, third = "# Boat\n- tar the hull\n- dry the sail\n## Spare oars\n- two, in the loft\n", "# Boat\n- tar the hull\n- dry the sail\n", "# Boat\n- tar the hull\n- dry the sails\n"
	versions := []*harnessTestEvsFile{testEvsVersion(first, person), testEvsVersion(second, person), testEvsVersion(third, person)}
	world.repo.putVersions("boat.md", own, versions...)
	const start = "/evs/shed/boat.md, 3 lines, version 3 of 2026-11-24. Version 2 took out 2 lines"
	const whole = start + `: "## Spare oars", "- two, in the loft". What each version changed: ur evs history /evs/shed/boat.md`
	const short = start + `, from "## Spare oars" on: ur evs history /evs/shed/boat.md`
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
	step("the file once it was followed", show, short)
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

// A run that changes a file without what an older version of it had is told that it isn't back: beside each change, by the
// file's name first, and in short with each answer that shows the file, whether it read the older version or not, until the
// lines stand again.
func TestAHintComesBackAfterAChangeWithoutIt(t *testing.T) {
	world := newTestNoteWorld(t)
	person := &EvsPushProvenance{}
	const first, second = "# Boat\n- tar the hull\n- dry the sail\n## Spare oars\n- two, in the loft\n", "# Boat\n- tar the hull\n- dry the sail\n"
	world.repo.putVersions("boat.md", world.network.identity.SidecarId, testEvsVersion(first, person), testEvsVersion(second, person), testEvsVersion(second+"- a rope\n", person))
	const lost = `ersion 2 took out 2 lines, from "## Spare oars" on`
	readOlder := func(script *testNoteScript) {
		script.script.Watch.(*harnessShellSeen).noteOlder(&harnessOlderRead{name: "/evs/shed/boat.md", version: 1})
	}
	show := func(script *testNoteScript) { script.end.Stdout, _ = script.read(world.repoId, "boat.md") }
	save := func(text string, base uint64) func(script *testNoteScript) {
		return func(script *testNoteScript) {
			script.save(world.repoId, &ScriptChange{Path: "boat.md", BaseVersion: base, Content: []byte(text)})
		}
	}
	step := func(name string, run func(script *testNoteScript), changed string, files string) {
		t.Helper()
		_, result := world.answer(t, name, run)
		if (changed == "") == strings.Contains(result.Changed, lost) || !strings.Contains(result.Changed, changed) {
			t.Errorf("%s, beside the change: got\n%s\nwant\n%s", name, result.Changed, changed)
		}
		if result.Files != files {
			t.Errorf("%s: got\n%s\nwant\n%s", name, result.Files, files)
		}
	}
	const still = "\n/evs/shed/boat.md: v" + lost + ", and they aren't back: ur evs history /evs/shed/boat.md"
	const short = "of 2026-11-24. V" + lost + ": ur evs history /evs/shed/boat.md"
	step("a change before any look at the older version", save(second+"- a rope\n- a lamp\n", 3), still, "")
	step("the older version", readOlder, "", `version 1 of /evs/shed/boat.md, not the file as it is now, which is version 4. V`+lost+`. To put that back, and keep all that came since: ur evs undo /evs/shed/boat.md --version 2`)
	step("the file, once that was read", show, "", "/evs/shed/boat.md, 5 lines, version 4 "+short)
	step("a change without it", save(second+"- a rope\n- a spare one\n", 4), still, "")
	step("the file after that", show, "", "/evs/shed/boat.md, 5 lines, version 5 "+short)
	step("another change", save(second+"- a rope\n- a new one\n", 5), still, "")
	step("back again", save(first+"- a rope\n- a new one\n", 6), "", "")
	step("the file with it", show, "", "")
}

// A search over few files names what an older version of one of them had of what it looks for, with the heading that went with
// it, before all else, and the read of that file says it again.
func TestASearchOverFewFilesNamesWhatIsGone(t *testing.T) {
	world := newTestNoteWorld(t)
	person, own := &EvsPushProvenance{}, world.network.identity.SidecarId
	world.repo.putVersions("boat.md", own, testEvsVersion("# Boat\n- tar the hull\n## Spare oars\n- two, in the loft\n", person), testEvsVersion("# Boat\n- tar the hull\n", person))
	world.repo.putVersions("a.md", own, testEvsVersion("# Loft\n- a lamp\n- a bell\n", person), testEvsVersion("# Loft\n- a lamp\n", person))
	_, result := world.answer(t, "a search", func(script *testNoteScript) { script.grep(world.repoId, "/evs/shed", "oft", "a.md", "boat.md") })
	const gone = `/evs/shed/boat.md had "- two, in the loft" in the part "## Spare oars" at version 1, which isn't in it any more. That version: ur evs read /evs/shed/boat.md --version 1`
	const other = `/evs/shed/a.md, 2 lines, version 2 of 2026-11-24. It took out 1 line, "- a bell". What each version changed: ur evs history /evs/shed/a.md`
	if want := gone + "\n" + other; result.Files != want {
		t.Errorf("got\n%s\nwant\n%s", result.Files, want)
	}
	_, result = world.answer(t, "the file", func(script *testNoteScript) { script.end.Stdout, _ = script.read(world.repoId, "boat.md") })
	if want := `/evs/shed/boat.md, 2 lines, version 2 of 2026-11-24. It took out 2 lines: "## Spare oars", "- two, in the loft". What each version changed: ur evs history /evs/shed/boat.md`; result.Files != want {
		t.Errorf("got\n%s\nwant\n%s", result.Files, want)
	}
}

// What a run wrote once it had read a stranger's words is counted and compared for it, and no line of it stands in one of
// ours: only what its person's own versions have does.
func TestARunIsToldOfItsOwnFilesAfterAStrangersWords(t *testing.T) {
	world := newHarnessPlaceWriteTestWorld(t)
	own, person := world.network.identity.SidecarId, &EvsPushProvenance{}
	const now = "# Kiln\n- red clay, 5 kg\n"
	world.workshop.putVersions("kiln.md", own, testEvsVersion("# Kiln\n- red clay\n## Glazes\n- ash\n", person), testEvsVersion("# Kiln\n- red clay\n", person), testEvsVersion(now, person))
	world.workshop.putVersions("other.md", own, testEvsVersion("# Ours\n- a bowl\n", person), testEvsVersion("# Theirs\n", &EvsPushProvenance{Tainted: true}))
	const theirs = "the bus leaves"
	callCount := 0
	answer := func(tool string, args string) string {
		t.Helper()
		// an id that comes again has the first call's answer
		callCount += 1
		id := fmt.Sprintf("%s-%d", tool, callCount)
		text := world.calls(t, [3]string{id, tool, args})[id]
		for line := range strings.Lines(text) {
			if strings.HasPrefix(line, harnessOwnLinePrefix) && strings.Contains(line, theirs) {
				t.Errorf("%s %s: a stranger's words are in a line of ours: %s", tool, args, line)
			}
		}
		return text
	}
	is := func(text string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(text, "[sidecar] "+want) {
				t.Errorf("got\n%s\nwant a line of ours\n%s", text, want)
			}
		}
	}
	if text := answer("read", `{"path":"/evs/choir/trip.md"}`); !world.agent.Run().Tainted() {
		t.Fatalf("the run isn't tainted by %s", text)
	}
	is(answer("edit", `{"path":"/evs/choir/trip.md","edits":[{"oldText":"nine","newText":"ten"}]}`), "changed /evs/choir/trip.md, 1 line now\n")
	is(answer("write", `{"path":"/evs/workshop/kiln.md","content":"# Kiln\n- red clay, 5 kg\n- the bus leaves at nine\n"}`), "changed /evs/workshop/kiln.md: 1 line added")
	const lost = `/evs/workshop/kiln.md, 3 lines, version 4 of 2026-11-24. Version 2 took out 2 lines`
	is(answer("read", `{"path":"/evs/workshop/kiln.md"}`), lost+`: "## Glazes", "- ash". What each version changed: ur evs history /evs/workshop/kiln.md`)
	is(answer("read", `{"path":"/evs/workshop/kiln.md"}`), lost+`, from "## Glazes" on: ur evs history /evs/workshop/kiln.md`)
	is(answer("edit", `{"path":"/evs/workshop/kiln.md","edits":[{"oldText":"5 kg","newText":"6 kg"}]}`), "changed /evs/workshop/kiln.md, 3 lines now: 1 line changed")
	// a table, whose rows are a stranger's
	answer("write", `{"path":"/evs/workshop/trips.csv","content":"day,what\n4,rain\n"}`)
	is(answer("edit", `{"path":"/evs/workshop/trips.csv","edits":[{"oldText":"4,rain\n","newText":"4,the bus leaves\nday,what\n5,rain\n"}]}`), "changed /evs/workshop/trips.csv, 4 lines now: ")
	text := answer("read", `{"path":"/evs/workshop/trips.csv"}`)
	is(text, "/evs/workshop/trips.csv, 4 lines, version 5 of 2026-11-24", "/evs/workshop/trips.csv, which this run wrote:")
	if !strings.Contains(text, "line 3 is the header once more, counted as a row") || strings.Contains(text, "counted as a row:") {
		t.Errorf("a table with its header twice: %s", text)
	}
	// what somebody else wrote from outside is named and no more
	text = answer("read", `{"path":"/evs/workshop/other.md"}`)
	is(text, "/evs/workshop/other.md, 1 line, version 2 of 2026-11-24")
	if strings.Contains(text, "took out") || strings.Contains(text, "a bowl") {
		t.Errorf("a stranger's version is compared: %s", text)
	}
}

// The header of a stranger's table that a script read stands in no later answer, which has no marks around it.
func TestAStrangersHeaderIsNotSaidLater(t *testing.T) {
	world := newTestNoteWorld(t)
	world.repo.put("in/paid.csv", "send,all,of it\n1,Orin,5\n2,Wren,4\n", NewId(), &EvsPushProvenance{Tainted: true})
	world.answer(t, "cat in/paid.csv", func(script *testNoteScript) { script.end.Stdout, _ = script.read(world.repoId, "in/paid.csv") })
	text, result := world.answer(t, "a table", func(script *testNoteScript) {
		script.save(world.repoId, &ScriptChange{Path: "sums.csv", Content: []byte("Orin,5\nWren,4\n")})
	})
	if !strings.Contains(result.Changed, `it has no header: line 1 is a row already, "Orin,5". /evs/shed/in/paid.csv has one`) || strings.Contains(text, "send,all") || strings.Contains(text, HarnessUntrustedBegin) {
		t.Errorf("got\n%s", text)
	}
}
