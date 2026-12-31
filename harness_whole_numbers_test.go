//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// SHL-23. An edit takes a number at an end of its text for a whole one: it goes to the one whole place, tells of each other
// one with the edit that takes it too, and is refused with the line where there is none.
func TestEditTakesWholeNumbers(t *testing.T) {
	for _, one := range []struct{ content, old, new, want, left, refusal string }{
		{content: "Pier 63 is dry\nmeet at Pier 6.\n", old: "Pier 6", new: "Dock 9", want: "Pier 63 is dry\nmeet at Dock 9.\n",
			left: `1 place was left as it was, since the number in "Pier 6" is part of a longer one there:
  a.md:1  "Pier 63 is dry"
  if it was meant too, this makes "Dock 93 is dry" of it: {"oldText":"Pier 63","newText":"Dock 93"}`},
		{content: "4 oars\n14 oars\n4.5 m\n3.4\n4 m\n", old: "4 m", new: "5 m", want: "4 oars\n14 oars\n4.5 m\n3.4\n5 m\n"},
		{content: "4: 41, 14, 4.5, 3.4, 2.45\n", old: "4", new: "7", want: "7: 41, 14, 4.5, 3.4, 2.45\n",
			left: `5 places were left as they were, since the number in "4" is part of a longer one there:
  a.md:1  "4: 41, 14, 4.5, 3.4, 2.45"
  if they were meant too, this makes "4: 71, 14, 4.5, 3.4, 2.45" of the first: {"oldText":"41","newText":"71"}`},
		{content: "one\nPier 63\n", old: "Pier 6", new: "Dock 9",
			refusal: "Nothing was changed: the number in oldText is part of a longer one wherever it stands in a.md, in line 2. If that is the one that is meant, give the whole number:\nPier 63"},
		{content: "Pier 6, Pier 6, Pier 63\n", old: "Pier 6", new: "Dock 9",
			refusal: "Nothing was changed: oldText stands 2 times in a.md, all in line 1. Give more of the text around the one that you mean"},
		// however its lines or a line of ours are written in it
		{content: "rope\nPier 63\n", old: `rope\nPier 6`, new: `rope\nDock 9`,
			refusal: "Nothing was changed: the number in oldText is part of a longer one wherever it stands in a.md, in line 1. If that is the one that is meant, give the whole number:\nrope\nPier 63"},
		{content: "[sidecar] exit 63\n", old: "> [sidecar] exit 6", new: "> [sidecar] exit 9",
			refusal: "Nothing was changed: the number in oldText is part of a longer one wherever it stands in a.md, in line 1. If that is the one that is meant, give the whole number:\n[sidecar] exit 63"},
		// a text that goes on by itself is as it was, and so is one that ends in no digit
		{content: "Pier 63\n", old: "Pier 63", new: "Dock 9", want: "Dock 9\n"},
		{content: "Pier 63\n", old: "Pier ", new: "Dock ", want: "Dock 63\n"},
		{content: "ends with 6.\n", old: "with 6", new: "with 7", want: "ends with 7.\n"},
		{content: "44\n", old: "4", new: "5", refusal: "Nothing was changed: the number in oldText is part of a longer one wherever it stands in a.md, all in line 1. If that is the one that is meant, give the whole number:\n44"},
	} {
		edits := []*harnessEditReplacement{{OldText: one.old, NewText: one.new}}
		edited, _, err := harnessApplyEdits(one.content, edits, "a.md")
		if edited != one.want || (err == nil) != (one.refusal == "") || err != nil && err.Error() != one.refusal {
			t.Errorf("%q in %q: %q, %v", one.old, one.content, edited, err)
			continue
		}
		if err != nil {
			continue
		}
		if left := strings.Join(harnessLeftNumbersOf(harnessEditLeft(one.content, edits, "a.md"), "", testUnchecked, DefaultHarnessNoteSettings()), "\n"); left != one.left {
			t.Errorf("%q in %q left\n%s\nwant\n%s", one.old, one.content, left, one.left)
		}
	}
	// where the person's own words have the number as it was looked for, nobody asked for the longer one
	for _, one := range []struct{ asked, content, want string }{
		{asked: "Pier 6 is Dock 9 from now on", content: "Pier 6\nrope at Pier 63\n", want: `Left as it was: a.md:2 has another number, "Pier 63"`},
		{asked: "Move pier 6, please.", content: "Pier 6\nPier 63, Pier 6.5\nPier 64\n", want: "Left as they were: 3 places have another number:\n  a.md:2  \"Pier 63\"\n  a.md:2  \"Pier 6.5\"\n  a.md:3  \"Pier 64\""},
		{asked: "Move Pier 6.", content: "Pier 6\nPier 61\nPier 62\nPier 63\nPier 64\n", want: "Left as they were: 4 places have another number:\n  a.md:2  \"Pier 61\"\n  a.md:3  \"Pier 62\"\n  a.md:4  \"Pier 63\"\n  and 1 more"},
		// they name both, or neither of them
		{asked: "Pier 6 and Pier 63 are Dock 9 and Dock 93", content: "Pier 6\nPier 63\n", want: "1 place was left as it was, since the number"},
		{asked: "Pier 63 is Dock 93", content: "Pier 6\nPier 63\n", want: "1 place was left as it was, since the number"},
		{asked: "Move the pier.", content: "Pier 6\nPier 63\n", want: "1 place was left as it was, since the number"},
	} {
		left := harnessEditLeft(one.content, []*harnessEditReplacement{{OldText: "Pier 6", NewText: "Dock 9"}}, "a.md")
		got := strings.Join(harnessLeftNumbersOf(left, one.asked, testUnchecked, DefaultHarnessNoteSettings()), "\n")
		if isExact := strings.HasPrefix(one.want, "Left"); isExact && got != one.want || !strings.HasPrefix(got, one.want) {
			t.Errorf("%q, %q: %s", one.asked, one.content, got)
		}
	}
	// what may not be shown isn't
	hide := func(text string) string { return strings.ReplaceAll(text, "63", "[hidden]") }
	// an edit that adds below the line has nothing of it replaced
	if left := harnessEditLeft("Pier 63\nPier 6\n", []*harnessEditReplacement{{OldText: "Pier 6", After: "Pier 6", NewText: "Dock 9"}}, "a.md"); len(left) != 0 {
		t.Errorf("an added line leaves %+v", left[0])
	}
	left := harnessEditLeft("Pier 63\nPier 6\n", []*harnessEditReplacement{{OldText: "Pier 6", NewText: "Dock 9"}}, "a.md")
	if got := strings.Join(harnessLeftNumbersOf(left, "Move Pier 6.", hide, DefaultHarnessNoteSettings()), "\n"); got != "Left as it was: a.md:1 has another number" {
		t.Errorf("a hidden line that the person didn't name: %s", got)
	}
	if got := strings.Join(harnessLeftNumbersOf(left, "", hide, DefaultHarnessNoteSettings()), "\n"); got != "1 place was left as it was, since the number in \"Pier 6\" is part of a longer one there:\n  a.md:1\n  if it was meant too, give the whole number" {
		t.Errorf("a hidden line: %s", got)
	}
}

// SHL-23. The answer of a script says behind its count which places its replacements left, and first that nothing was changed where
// that is so.
// A file that has such a place isn't said to have no line that fits.
func TestShellTellsOfTheNumbersItLeft(t *testing.T) {
	world := newTestNoteWorld(t)
	world.repo.put("a.md", "Pier 6\nPier 63\n", world.network.identity.SidecarId, &EvsPushProvenance{})
	leave := func(script *testNoteScript, name string, number int) {
		script.script.Left(&HarnessLeftNumber{Name: name, Number: number, Line: "Pier 63", Text: "Pier 6", Instead: "Dock 93", Command: "sed -i 's/Pier [6]/Dock 9/'"})
	}
	_, result := world.answer(t, "a script", func(script *testNoteScript) {
		leave(script, "/evs/shed/a.md", 2)
		script.save(world.repoId, &ScriptChange{Path: "a.md", Content: []byte("Dock 9\nPier 63\n"), BaseVersion: 3})
	})
	want := `changed 1 file, 1 line
1 place was left as it was, since the number in "Pier 6" is part of a longer one there:
  /evs/shed/a.md:2  "Pier 63"
  if it was meant too, this makes "Dock 93" of it: sed -i 's/Pier [6]/Dock 9/' /evs/shed/a.md
`
	if !strings.HasPrefix(result.Changed, want) || !strings.Contains(result.Changed, "Dock 9") {
		t.Errorf("one place: %s", result.Changed)
	}
	_, result = world.answer(t, "another", func(script *testNoteScript) {
		for i, name := range []string{"/evs/shed/a.md", "/evs/shed/b c.md", "/evs/shed/b c.md", "/evs/shed/d.md"} {
			leave(script, name, i+2)
			script.script.Watch.Unchanged(name, "s/Pier 6/Dock 9/", []string{"Pier 6"})
		}
	})
	want = `Nothing was changed: 4 places were left as they were, since the number in "Pier 6" is part of a longer one there:
  /evs/shed/a.md:2  "Pier 63"
  /evs/shed/b c.md:3  "Pier 63"
  /evs/shed/b c.md:4  "Pier 63"
  and 1 more line
  if they were meant too, this makes "Dock 93" of the first: sed -i 's/Pier [6]/Dock 9/' /evs/shed/a.md '/evs/shed/b c.md' /evs/shed/d.md`
	if result.Changed != want {
		t.Errorf("none but those: got\n%s\nwant\n%s", result.Changed, want)
	}
	named := newTestNoteWorld(t)
	named.repo.put("a.md", "Pier 63\n", named.network.identity.SidecarId, &EvsPushProvenance{})
	named.router.script(harnessToolsCall(shellCall("a", "a script")), harnessTextCall("Done."))
	named.shell.run = func(script *testNoteScript) {
		leave(script, "/evs/shed/a.md", 1)
		script.script.Watch.Unchanged("/evs/shed/a.md", "s/Pier 6/Dock 9/", []string{"Pier 6"})
	}
	harnessPromptIdle(t, named.agent, "Pier 6 is Dock 9 now.")
	harnessAwaitIdle(t, named.agent)
	made := named.router.made()
	if text := testHarnessAskToolText(t, made[len(made)-1], "a"); !strings.HasPrefix(text, "[sidecar] Nothing was changed: /evs/shed/a.md:1 has another number, \"Pier 63\"") || strings.Contains(text, "sed -i") {
		t.Errorf("a number that the person didn't name: %s", text)
	}
	_, result = world.answer(t, "a search", func(script *testNoteScript) {
		for range 2 {
			script.script.InNumbers("1 of the 2 lines")
		}
	})
	if result.Near != "1 of the 2 lines" {
		t.Errorf("a search: %q", result.Near)
	}
}

// SHL-23. An edit of a file of the network says so as well, and shows nothing of a file that others wrote.
func TestEditOfTheNetworkTellsOfTheNumbersItLeft(t *testing.T) {
	world := newHarnessPlaceWriteTestWorld(t)
	for name, tainted := range map[string]bool{"rig.md": false, "theirs.md": true} {
		world.workshop.put(name, "Pier 63\nPier 6\n", world.network.identity.SidecarId, &EvsPushProvenance{Tainted: tainted})
	}
	log := harnessCollect(t, world.agent)
	call := `{"path":"/evs/workshop/%s","edits":[{"oldText":"Pier 6","newText":"Dock 9"}]}`
	world.calls(t, [3]string{"rig", "edit", fmt.Sprintf(call, "rig.md")}, [3]string{"theirs", "edit", fmt.Sprintf(call, "theirs.md")})
	events := log.until(t, HarnessEventAgentSettled)
	const said = `1 place was left as it was, since the number in "Pier 6" is part of a longer one there:`
	rig := harnessToolResultOf(t, events, "rig").Text()
	if !bytes.Equal(world.workshop.files["rig.md"].content, []byte("Pier 63\nDock 9\n")) || !strings.Contains(rig, said+"\n") || !strings.Contains(rig, `{"oldText":"Pier 63","newText":"Dock 93"}`) {
		t.Errorf("answered %q, and the file holds %q", rig, world.workshop.files["rig.md"].content)
	}
	theirs := harnessToolResultOf(t, events, "theirs").Text()
	if strings.Contains(theirs, `"Pier 63"`) || !strings.Contains(theirs, said) {
		t.Errorf("a file of others: %q", theirs)
	}
}

// SHL-23. A model's search shows every line that fits, and says how many have the number only as part of a longer one, with the
// call that leaves those out. A terminal's says nothing of it.
func TestSearchToolsTellOfNumbersInLongerOnes(t *testing.T) {
	const target = "ur://example/repo@branch"
	const text = "ladder 4\nladder 41\nLADDER 4.5\n4 ropes, 14 ladders\n"
	repo := newTestNearRepo()
	repo.files = map[string]*testNearFile{"rack.md": {content: text, provenance: &EvsPushProvenance{}}}
	access := &RgAccess{Now: time.Unix(1000, 0), Repos: []*RgRepo{{Reader: repo, Remote: EvsRepoRemote{Url: "ur://example/repo"}, Allow: repo.allow}},
		Taint: func(context.Context) error { return nil }, Mark: func(context.Context, HarnessMark) error { return nil }}
	note := func(count string, args string) string {
		return "[sidecar] " + count + " the number only as part of a longer one. Without them: {\"args\":[\"-w\"," + args + ",\"" + target + "\"]}\n"
	}
	for _, one := range []struct {
		in   *RgArgs
		want string
	}{
		{in: &RgArgs{Args: []string{"ladder 4"}}, want: note("1 of the 2 lines has", `"ladder 4"`)},
		{in: &RgArgs{Args: []string{"-n", "-i", "ladder 4"}}, want: note("2 of the 3 lines have", `"-n","-i","ladder 4"`)},
		{in: &RgArgs{Args: []string{"-F", "4"}}, want: note("2 of the 4 lines have", `"-F","4"`)},
		{in: &RgArgs{Args: []string{"-r", "ladder 4"}, Grep: true}, want: note("1 of the 2 lines has", `"-r","ladder 4"`)},
		{in: &RgArgs{Args: []string{"-w", "ladder 4"}}},
		{in: &RgArgs{Args: []string{"ladder 41"}}},
		{in: &RgArgs{Args: []string{"41"}}},
		{in: &RgArgs{Args: []string{"ladder [4]"}}},
		{in: &RgArgs{Args: []string{"-c", "ladder 4"}}},
		{in: &RgArgs{Args: []string{"-o", "ladder 4"}}},
		{in: &RgArgs{Args: []string{"-v", "ladder 4"}}},
	} {
		one.in.Args, one.in.Near = append(one.in.Args, target), true
		out, err := access.Search(t.Context(), one.in)
		if err != nil || out.ExitCode != 0 {
			t.Fatalf("%q: %+v %v", one.in.Args, out, err)
		}
		_, said, _ := strings.Cut(out.Text, "[sidecar]")
		if said != "" {
			said = "[sidecar]" + said
		}
		if said != one.want {
			t.Errorf("%q: got\n%s\nwant\n%s", one.in.Args, out.Text, one.want)
		}
	}
	access.Apart = true
	if out, err := access.Search(t.Context(), &RgArgs{Args: []string{"ladder 4", target}, Near: true}); err != nil || strings.Contains(out.Text+out.Errors, "longer one") {
		t.Errorf("a terminal's: %+v, %v", out, err)
	}

	workspace := newHarnessTestWorkspace(t, 1024*1024)
	if _, err := workspace.WriteFile("rack.md", []byte(text)); err != nil {
		t.Fatal(err)
	}
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	harness := &Harness{settings: DefaultHarnessSettings(), clock: RealClock{}}
	tool, err := harnessToolSpecs["grep"].New(harness)
	if err != nil {
		t.Fatal(err)
	}
	call := NewHarnessCall(&HarnessCallArgs{Run: newHarnessTestRun(t, runs, nil), Profile: HarnessProfileLocal, ToolCallId: "c", ToolName: "grep", Workspace: workspace})
	for args, want := range map[string]string{
		`{"pattern":"ladder 4","path":"rack.md"}`: "rack.md:1: ladder 4\nrack.md:2: ladder 41\n[sidecar] 1 of the 2 lines has the number only as part of a longer one. Without them: " +
			`{"path":"rack.md","pattern":"\\bladder 4\\b"}`,
		`{"pattern":"\\bladder 4\\b","path":"rack.md"}`: "rack.md:1: ladder 4",
	} {
		result, err := tool.Execute(harnessCallContext(t.Context(), call), "c", []byte(args), func(*HarnessToolUpdate) {})
		if err != nil || result.Text != want {
			t.Errorf("%s: %v, got\n%s\nwant\n%s", args, err, result.Text, want)
		}
	}
}
