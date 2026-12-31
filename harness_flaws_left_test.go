//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"slices"
	"strings"
	"testing"
)

// The words of the look at a run's end around its facts: the order, and the two sentences around what may have been meant.
const (
	testEndOrder   = "\nDo now what is still to be done of it, and put right what went wrong. Don't work round a refusal. What can't be done goes in your last message, with the reason."
	testEndWeighed = "\nThis may be just as it was meant. Hold it against your person's words:"
	testEndLeave   = "\nLeave what fits them as it is, and see to what doesn't. Then give your whole answer, since only your last message is read."
)

// The looks that a run with these scripts had before its end, each as its facts, those that may have been meant so behind a
// line "weighed:".
func testLastLooks(t *testing.T, world *testNoteWorld, calls []*harnessScriptedCall, runs ...func(script *testNoteScript)) []string {
	t.Helper()
	return testLastLooksAt(t, world, "Tidy the shed.", calls, runs...)
}

// The same under other words of the person's.
func testLastLooksAt(t *testing.T, world *testNoteWorld, asked string, calls []*harnessScriptedCall, runs ...func(script *testNoteScript)) []string {
	t.Helper()
	world.agent.harness.settings.EndFactsCount = 1
	at := 0
	world.shell.run = func(script *testNoteScript) {
		runs[at](script)
		at += 1
	}
	world.router.script(calls...)
	harnessPromptIdle(t, world.agent, asked)
	harnessAwaitIdle(t, world.agent)
	world.router.leave()
	made, looks := world.router.made(), []string{}
	for _, note := range testRunEndNotes(made[len(made)-1]) {
		if _, facts, ok := strings.Cut(note, "Your person asked: \""+asked+"\""); ok {
			looks = append(looks, strings.TrimPrefix(strings.NewReplacer(testEndOrder, "", testEndWeighed, "\nweighed:", testEndLeave, "").Replace(facts), "\n"))
		}
	}
	return looks
}

// HSTR-3. What an answer said is wrong with a file that the run wrote is told once more at its end while it is so: a row of
// names among a table's values. A line of a list that got the words of the one beside it may have been meant, and is told as
// that. What was so before the run isn't, nor what is right as it is: a table that is to have no header, two lines alike that
// are both new, and those of a program. It is the same for a run that read a stranger's words first.
func TestAFlawThatIsLeftIsToldAtTheEnd(t *testing.T) {
	const (
		counted = "- line 1 of /evs/shed/sums.csv is the header of a file that you read, counted as a row, and it has no header of its own"
		twice   = "weighed:\n- lines 2 and 3 of /evs/shed/list.md are the same now, and weren't before this run"
	)
	write := func(world *testNoteWorld, name string, base uint64, text string) func(script *testNoteScript) {
		return func(script *testNoteScript) {
			if name == "sums.csv" {
				script.read(world.repoId, "paid.csv")
			}
			script.save(world.repoId, &ScriptChange{Path: name, BaseVersion: base, Content: []byte(text)})
		}
	}
	for name, trial := range map[string]struct {
		file  string
		texts []string
		want  []string
	}{
		"a header among the values": {file: "sums.csv", texts: []string{"who,0\nOrin,5\nWren,4\n"}, want: []string{counted}},
		"mended since":              {file: "sums.csv", texts: []string{"who,0\nOrin,5\nWren,4\n", "who,sum\nOrin,5\nWren,4\n"}, want: []string{}},
		"no header":                 {file: "sums.csv", texts: []string{"Orin,5\nWren,4\n"}, want: []string{}},
		"its own header twice":      {file: "sums.csv", texts: []string{"who,sum\nOrin,5\nwho,sum\nWren,4\n"}, want: []string{"- line 3 of /evs/shed/sums.csv is its header once more, counted as a row"}},
		"a line twice":              {file: "list.md", texts: []string{"# Shed\n- rope\n- rope\n- tar\n- tar\n"}, want: []string{twice}},
		"a line twice before":       {file: "list.md", texts: []string{"# Shed\n- lamp, new\n- rope\n- tar\n- tar\n"}, want: []string{}},
		"an item twice, both new":   {file: "list.md", texts: []string{"# Shed\n- lamp\n- rope\n- tar\n- tar\n- oars\n- oars\n"}, want: []string{}},
		"an item once more":         {file: "list.md", texts: []string{"# Shed\n- lamp\n- rope\n- rope\n- tar\n- tar\n"}, want: []string{strings.Replace(twice, "2 and 3", "3 and 4", 1)}},
		"a line of a program twice": {file: "list.md", texts: []string{"# Shed\n- lamp\n- rope\n- tar\n- tar\n# Shed\n# Shed\n"}, want: []string{}},
	} {
		for _, isTainted := range []bool{false, true} {
			world := newTestNoteWorld(t)
			own := world.network.identity.SidecarId
			world.repo.put("paid.csv", "day,who,sum\n2025-05-04,Orin,5\n2025-05-09,Wren,4\n", own, &EvsPushProvenance{})
			world.repo.put("in/a.md", "a stranger's words\n", NewId(), &EvsPushProvenance{Tainted: true})
			base := uint64(0)
			if trial.file == "list.md" {
				world.repo.put("list.md", "# Shed\n- lamp\n- rope\n- tar\n- tar\n", own, &EvsPushProvenance{})
				base = 3
			}
			calls, runs := []*harnessScriptedCall{}, []func(script *testNoteScript){}
			if isTainted {
				calls = append(calls, harnessToolsCall(shellCall("first", "a script")))
				runs = append(runs, func(script *testNoteScript) { script.end.Stdout, _ = script.read(world.repoId, "in/a.md") })
			}
			for i, text := range trial.texts {
				// the line beside it in the script says that it is meant to stand there twice
				calls = append(calls, harnessToolsCall(shellCall(strings.Repeat("s", i+1), "a script with - rope")))
				runs = append(runs, write(world, trial.file, base, text))
				if base += 1; base < 3 {
					base = 4
				}
			}
			if got := testLastLooks(t, world, append(calls, harnessTextCall("Done."), harnessTextCall("Done.")), runs...); !slices.Equal(got, trial.want) {
				t.Errorf("%s, after a stranger's words %v: %q, want %q", name, isTainted, got, trial.want)
			}
			if world.agent.run.Tainted() != isTainted {
				t.Errorf("%s: the run is tainted: %v", name, !isTainted)
			}
		}
	}
}

// HSTR-3. What was done and nobody meant comes before what is left to do, and a sed that fitted nothing comes last. That one
// is told where the file has something near to it, or where nothing was changed at all, and never where it took the same text
// out of another file.
func TestWhatIsWrongComesFirstAtTheEnd(t *testing.T) {
	replace := func(world *testNoteWorld) func(script *testNoteScript) {
		return func(script *testNoteScript) {
			for i, line := range []string{"lamp at Pier 6", "rope at Pier 63"} {
				start := strings.Index(line, "Pier 6")
				script.script.Watch.Replaced("/evs/shed/a.md", i+1, []byte(line), start, start+len("Pier 6"))
			}
			script.save(world.repoId, &ScriptChange{Path: "a.md", BaseVersion: 3, Content: []byte("lamp at Dock 9\nrope at Dock 93\n")})
			script.script.Watch.Unchanged("/evs/shed/b.md", "s/Pier 6/Dock 9/", []string{"Pier 6"})
			script.script.Watch.Failed("mv", []string{"/evs/shed/c.md", "/evs/attic"}, `there is no repository "attic"`)
		}
	}
	miss := func(pattern string) func(script *testNoteScript) {
		return func(script *testNoteScript) {
			script.script.Watch.Unchanged("/evs/shed/b.md", "s/"+pattern+"/new/", []string{pattern})
		}
	}
	const (
		wrong  = `- turn 1: /evs/shed/a.md:2 held "Pier 63", another number than the "Pier 6" that you replaced, and says "Dock 93" now. Your person didn't name that one. To put it back: ur evs undo /evs/shed/a.md --version 4 --line 2`
		failed = `- turn 1: mv of /evs/shed/c.md failed: there is no repository "attic". The file is where it was`
		missed = "- turn 1: sed changed nothing in /evs/shed/b.md, and nothing was changed there since"
	)
	for name, trial := range map[string]struct {
		runs func(world *testNoteWorld) []func(script *testNoteScript)
		want []string
	}{
		"its text was in another file": {want: []string{wrong + "\n" + failed}, runs: func(world *testNoteWorld) []func(script *testNoteScript) {
			return []func(script *testNoteScript){replace(world)}
		}},
		"something near": {want: []string{wrong + "\n" + failed + "\n- turn 2: sed changed nothing in /evs/shed/b.md, and nothing was changed there since"}, runs: func(world *testNoteWorld) []func(script *testNoteScript) {
			return []func(script *testNoteScript){replace(world), miss("buy new tar")}
		}},
		"nothing near": {want: []string{wrong + "\n" + failed}, runs: func(world *testNoteWorld) []func(script *testNoteScript) {
			return []func(script *testNoteScript){replace(world), miss("ladder")}
		}},
		"all in vain": {want: []string{missed}, runs: func(world *testNoteWorld) []func(script *testNoteScript) {
			return []func(script *testNoteScript){miss("ladder")}
		}},
	} {
		world := newTestNoteWorld(t)
		for name, text := range map[string]string{"a.md": "lamp at Pier 6\nrope at Pier 63\n", "b.md": "- Buy a new tar\n", "c.md": "oars\n"} {
			world.repo.put(name, text, world.network.identity.SidecarId, &EvsPushProvenance{})
		}
		runs, calls := trial.runs(world), []*harnessScriptedCall{}
		for i := range runs {
			calls = append(calls, harnessToolsCall(shellCall(strings.Repeat("s", i+1), "a script")))
		}
		if got := testLastLooks(t, world, append(calls, harnessTextCall("Done."), harnessTextCall("Done.")), runs...); !slices.Equal(got, trial.want) {
			t.Errorf("%s: got\n%s\nwant\n%s", name, strings.Join(got, "\n\n"), strings.Join(trial.want, "\n\n"))
		}
	}
}

// HSTR-3. A message with no word in it in the middle of the work doesn't use up the look at the end: what is new since is
// told there, and what was told isn't.
func TestAnEmptyMessageLeavesTheLookAtTheEnd(t *testing.T) {
	const empty = "- your last message is empty, and it is all that your person gets"
	fail := func(script *testNoteScript) {
		script.script.Watch.Failed("mv", []string{"/evs/shed/c.md", "/evs/attic"}, `there is no repository "attic"`)
	}
	for name, trial := range map[string]struct {
		isWritten bool
		want      []string
	}{
		"nothing new": {want: []string{empty + "\n- turn 1: mv of /evs/shed/c.md failed: there is no repository \"attic\". The file is where it was"}},
		"a line twice since": {isWritten: true, want: []string{empty + "\n- turn 1: mv of /evs/shed/c.md failed: there is no repository \"attic\". The file is where it was",
			"weighed:\n- lines 1 and 2 of /evs/shed/a.md are the same now, and weren't before this run"}},
	} {
		world := newTestNoteWorld(t)
		for name, text := range map[string]string{"a.md": "- lamp\n- rope\n", "c.md": "oars\n"} {
			world.repo.put(name, text, world.network.identity.SidecarId, &EvsPushProvenance{})
		}
		second := func(script *testNoteScript) {
			fail(script)
			if trial.isWritten {
				script.save(world.repoId, &ScriptChange{Path: "a.md", BaseVersion: 3, Content: []byte("- rope\n- rope\n")})
			}
		}
		got := testLastLooks(t, world, []*harnessScriptedCall{harnessToolsCall(shellCall("s", "a script")), harnessTextCall(" "), harnessToolsCall(shellCall("ss", "a script with - rope")),
			harnessTextCall("Done."), harnessTextCall("Done.")}, fail, second)
		if !slices.Equal(got, trial.want) {
			t.Errorf("%s: %q, want %q", name, got, trial.want)
		}
	}
}
