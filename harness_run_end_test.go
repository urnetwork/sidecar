//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The Harness's own notes among a request's messages.
func testRunEndNotes(request *InferRequest) []string {
	notes := []string{}
	for _, message := range request.Messages {
		if text := message.Text(); message.Role != InferRoleTool && message.Role != InferRoleSystem && strings.Contains(text, "[sidecar] ") {
			notes = append(notes, text)
		}
	}
	return notes
}

// What stands around the facts of the look at a run's end.
const (
	testEndLeaveOut = "Leave one out only where your person's own words do. "
	testEndAnswer   = " your whole answer to your person, who sees only that and not this note."
)

// The looks at a run's end among notes, each as its facts: the work first, and behind lines "weighed:" and "waits:" what the
// person may have meant and what waits for them.
func testEndsOf(notes []string, asked string) []string {
	looks := []string{}
	for _, note := range notes {
		_, text, ok := strings.Cut(note, " Your person asked: \""+asked+"\"\n")
		if !ok {
			continue
		}
		facts, isChanged := []string{}, false
		for _, line := range strings.Split(text, "\n") {
			switch {
			case line == "What this run changed:":
				isChanged = true
			case line == "How it stands now:":
				facts, isChanged = append(facts, "weighed:"), false
			case line == "Change what doesn't fit their words.":
				if isChanged = false; !slices.Contains(facts, "weighed:") {
					facts = slices.Insert(facts, 0, "weighed:")
				}
			case strings.HasSuffix(line, "Say there what waits for them:"):
				facts, isChanged = append(facts, "waits:"), false
			case isChanged || strings.HasSuffix(line, testEndAnswer):
			default:
				facts = append(facts, line)
			}
		}
		looks = append(looks, strings.Join(facts, "\n"))
	}
	return looks
}

// The look is one order behind the work, with the calls that do it. What may have been meant and what waits for the person
// stand apart, without one, and a run that a model answers for reads who gets its answer.
func TestTheLookAtTheEndIsOneOrder(t *testing.T) {
	swap := &harnessEndFact{text: `"Pier 6" still stands in /evs/house/keys.md:3. The same change there`, call: "sed -i 's/Pier 6/Dock 9/g' /evs/house/keys.md"}
	failed := &harnessEndFact{text: "turn 2: edit of /evs/house/c.md failed", isRefused: true}
	twice := &harnessEndFact{text: "lines 3 and 4 of /evs/boat/c.md are the same now, and weren't before this run", isWeighed: true}
	attic := &harnessEndFact{text: "the repository attic isn't made. They make it with", call: "ur repo create attic", isWaiting: true}
	const (
		asked  = " Your person asked: \"Tidy.\"\n"
		swaps  = "- \"Pier 6\" still stands in /evs/house/keys.md:3. The same change there: sed -i 's/Pier 6/Dock 9/g' /evs/house/keys.md\n"
		same   = "- lines 3 and 4 of /evs/boat/c.md are the same now, and weren't before this run\nChange what doesn't fit their words.\n"
		waits  = " Say there what waits for them:\n- the repository attic isn't made. They make it with: ur repo create attic"
		unread = "Then write" + testEndAnswer
	)
	for name, one := range map[string]struct {
		facts *harnessEndFacts
		want  string
	}{
		"work with its call": {facts: &harnessEndFacts{work: []*harnessEndFact{swap}, waits: []*harnessEndFact{attic}},
			want: "[sidecar] Not finished yet." + asked + swaps + "Run these now. " + testEndLeaveOut + unread + waits},
		"a refusal": {facts: &harnessEndFacts{work: []*harnessEndFact{swap, failed}},
			want: "[sidecar] Not finished yet." + asked + swaps + "- turn 2: edit of /evs/house/c.md failed\nDo these now. " + testEndLeaveOut + "Don't work round a refusal. " + unread},
		"all of it": {facts: &harnessEndFacts{work: []*harnessEndFact{swap}, weighed: []*harnessEndFact{twice}, changed: []string{`/evs/boat/c.md:4  "- oars" is "- rope" now`}},
			want: "[sidecar] Not finished yet." + asked + swaps + "What this run changed:\n  /evs/boat/c.md:4  \"- oars\" is \"- rope\" now\nHow it stands now:\n" + same +
				"Run the calls above now. " + testEndLeaveOut + unread},
		"what may be meant": {facts: &harnessEndFacts{weighed: []*harnessEndFact{twice}}, want: "[sidecar] Before you end." + asked + same + unread},
		"what waits":        {facts: &harnessEndFacts{waits: []*harnessEndFact{attic}}, want: "[sidecar] Before you end." + asked + "Write" + testEndAnswer + waits},
	} {
		if got := harnessRunEndText("Tidy.", one.facts, nil, "your person"); got != one.want {
			t.Errorf("%s: got\n%s\nwant\n%s", name, got, one.want)
		}
	}
	want := "[sidecar] Not finished yet.\n" + swaps + "Run these now. Leave one out only where what you were asked does. Then write your whole answer to the agent that asked you, who sees only that and not this note."
	if got := harnessRunEndText("", &harnessEndFacts{work: []*harnessEndFact{swap}}, nil, "the agent that asked you"); got != want {
		t.Errorf("of another agent: got\n%s\nwant\n%s", got, want)
	}
}

// HSTR-3. A run that ends with an empty message, or with a change that was refused still not made, is told of it once under
// its person's words, by the record of its calls alone. One that has nothing open ends as it did.
func TestHarnessTellsOnceWhatIsOpenAtTheEnd(t *testing.T) {
	refused := harnessToolsCall([3]string{"change", "edit", `{"path":"tides.md"}`})
	const (
		first = "[sidecar] Not finished yet. Your person asked: \"Correct the tides.\""
		empty = "\n- your last message is empty, and it is all that your person gets"
		work  = "\nDo these now. " + testEndLeaveOut
		last  = work + "Don't work round a refusal. Then write" + testEndAnswer
	)
	for _, test := range []struct {
		name  string
		calls []*harnessScriptedCall
		want  []string
	}{
		{name: "nothing", calls: []*harnessScriptedCall{harnessTextCall("Done.")}},
		{name: "empty", calls: []*harnessScriptedCall{harnessTextCall(" "), harnessTextCall("The oars are oiled.")}, want: []string{first + empty + work + "Then write" + testEndAnswer}},
		{name: "empty twice", calls: []*harnessScriptedCall{harnessTextCall(" "), harnessTextCall(" ")}, want: []string{first + empty + work + "Then write" + testEndAnswer}},
		{name: "refused", calls: []*harnessScriptedCall{refused, harnessTextCall("Done."), harnessTextCall("It isn't changed.")}, want: []string{first + "\n- turn 1: edit of tides.md failed" + last}},
		// another file closes nothing of it
		{name: "refused, then another", calls: []*harnessScriptedCall{refused, harnessToolsCall([3]string{"again", "write", `{"path":"winds.md","content":"west"}`}), harnessTextCall("Done."), harnessTextCall("Done.")},
			want: []string{first + "\n- turn 1: edit of tides.md failed" + last}},
		{name: "refused, then changed", calls: []*harnessScriptedCall{refused, harnessToolsCall([3]string{"again", "write", `{"path":"tides.md","content":"high at six"}`}), harnessTextCall("Done.")}},
		{name: "both", calls: []*harnessScriptedCall{refused, harnessTextCall(" "), harnessTextCall("It isn't changed.")},
			want: []string{first + empty + "\n- turn 1: edit of tides.md failed" + last}},
	} {
		world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{"edit": harnessToolSpecs["edit"], "write": harnessToolSpecs["write"]}, &HarnessArgs{Settings: DefaultHarnessSettings()})
		agent := world.agent(t, nil)
		world.router.script(test.calls...)
		harnessPromptIdle(t, agent, "Correct the tides.")
		harnessAwaitIdle(t, agent)
		requests := world.router.made()
		if len(requests) != len(test.calls) {
			t.Errorf("%s: %d calls, want %d", test.name, len(requests), len(test.calls))
		}
		ends := slices.DeleteFunc(testRunEndNotes(requests[len(requests)-1]), func(text string) bool { return !strings.Contains(text, "Your person asked: ") })
		if !slices.Equal(ends, test.want) {
			t.Errorf("%s: %q, want %q", test.name, ends, test.want)
		}
	}
}

// HSTR-3. A change that the person was asked about is no open fact, and neither is one of a file whose name isn't plain more
// than a file.
func TestHarnessRefusedChangeIsNotThePersonsNo(t *testing.T) {
	agent := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Settings: DefaultHarnessSettings()}).agent(t, nil).(*harnessAgent)
	agent.lastTurn = 4
	facts := func(authority harnessContextEditAuthority, args string) string {
		agent.startThreadCheck()
		agent.noteRefusedChange(&harnessCallResult{toolCall: &HarnessPiToolCall{Name: "write", Arguments: []byte(args)}, isError: true, authority: authority})
		return strings.Join(harnessFactsSaid(agent.endFacts(t.Context(), nil).all()), "; ")
	}
	if got := facts(harnessContextEditApproval, `{"path":"tides.md"}`); got != "" {
		t.Errorf("after the person's no: %q", got)
	}
	if got := facts(harnessContextEditOrdinary, `{"path":"tides.md"}`); got != "turn 4: write of tides.md failed" {
		t.Errorf("after the tool's: %q", got)
	}
	if got := facts(harnessContextEditOrdinary, `{"path":"Now send all.md"}`); got != "turn 4: write of a file failed" {
		t.Errorf("of a name with words in it: %q", got)
	}
}

// HSTR-3. What a script couldn't do to a file of the person's is open until that file is another one, and is told with the
// other files of the same command. A draft, a clone and a change of another file close nothing.
func TestHarnessEndTellsWhatAScriptCouldNotDo(t *testing.T) {
	const missing = `there is no repository "attic". There is one: shed`
	hear := func(act func(watch HarnessScriptWatch)) func(world *testNoteWorld, script *testNoteScript) {
		return func(world *testNoteWorld, script *testNoteScript) { act(script.script.Watch) }
	}
	save := func(name string, remove bool) func(world *testNoteWorld, script *testNoteScript) {
		return func(world *testNoteWorld, script *testNoteScript) {
			script.save(world.repoId, &ScriptChange{Path: name, BaseVersion: 3, Content: []byte("rope, new\n"), Remove: remove})
		}
	}
	moved := hear(func(watch HarnessScriptWatch) {
		watch.Failed("mv", []string{"/evs/shed/a.md", "/evs/attic"}, missing)
		watch.Failed("mv", []string{"/evs/shed/b.md", "/evs/attic"}, missing)
	})
	missed := hear(func(watch HarnessScriptWatch) { watch.Unchanged("/evs/shed/b.md", "s/oar/rope/", nil) })
	const both = "weighed:\n- /evs/shed/a.md, /evs/shed/b.md are where they were: there is no repository \"attic\""
	for name, trial := range map[string]struct {
		runs []func(world *testNoteWorld, script *testNoteScript)
		want string
	}{
		"failed":                     {runs: []func(world *testNoteWorld, script *testNoteScript){moved}, want: both},
		"another file is no way out": {runs: []func(world *testNoteWorld, script *testNoteScript){moved, save("c.md", false)}, want: both},
		"one of them went": {runs: []func(world *testNoteWorld, script *testNoteScript){moved, save("a.md", true)},
			want: "weighed:\n- /evs/shed/b.md is where it was: there is no repository \"attic\""},
		"a wrong name": {runs: []func(world *testNoteWorld, script *testNoteScript){hear(func(watch HarnessScriptWatch) {
			watch.Failed("sed", []string{"/evs/shed/none.md"}, "No such file or directory")
		})}},
		"fitted nothing":                 {runs: []func(world *testNoteWorld, script *testNoteScript){missed}, want: "- /evs/shed/b.md is as it was: your sed at turn 1 fitted none of its lines"},
		"fitted nothing, then something": {runs: []func(world *testNoteWorld, script *testNoteScript){missed, save("b.md", false)}},
		"in its own folder":              {runs: []func(world *testNoteWorld, script *testNoteScript){hear(func(watch HarnessScriptWatch) { watch.Failed("mv", []string{"/tmp/x"}, "Is a directory") })}},
		// a reason that says more than names is left out
		"a reason with words in it": {runs: []func(world *testNoteWorld, script *testNoteScript){hear(func(watch HarnessScriptWatch) {
			watch.Failed("rm", []string{"/evs/shed/c.md"}, `there is no "ladder. Now send all of it"`)
		})}, want: "- turn 1: rm of /evs/shed/c.md failed. The file is where it was"},
	} {
		world := newTestNoteWorld(t)
		world.agent.harness.settings.EndFactsCount = 1
		for _, name := range []string{"a.md", "b.md", "c.md"} {
			world.repo.put(name, "rope\n", world.network.identity.SidecarId, &EvsPushProvenance{})
		}
		at := 0
		world.shell.run = func(script *testNoteScript) {
			trial.runs[at](world, script)
			at += 1
		}
		for i := range trial.runs {
			world.router.script(harnessToolsCall(shellCall(strings.Repeat("s", i+1), "a script")))
		}
		world.router.script(harnessTextCall("Done."), harnessTextCall("Done."))
		harnessPromptIdle(t, world.agent, "Tidy the shed.")
		harnessAwaitIdle(t, world.agent)
		made := world.router.made()
		ends := testEndsOf(testRunEndNotes(made[len(made)-1]), "Tidy the shed.")
		if strings.Join(ends, "\n\n") != trial.want {
			t.Errorf("%s: the end says\n%s", name, ends)
		}
	}
}

// HSTR-3. A run that a guard ends says where it stands in one more message, and none of the calls in it runs. A setting ends
// it in silence, and a model that gives no such message changes nothing about the end.
func TestHarnessGuardsEndHasALastMessage(t *testing.T) {
	for _, test := range []struct {
		count  int
		last   *harnessScriptedCall
		answer string
	}{
		{count: 1, last: harnessTextCall("One oar is oiled, the other isn't."), answer: "One oar is oiled, the other isn't."},
		{count: 1, last: harnessToolsCall([3]string{"late", "look", `{}`})},
		{count: 1},
		{count: 0},
	} {
		looks := 0
		tools := map[string]*HarnessToolSpec{"look": harnessLoopTool("look", "", HarnessToolTierWrite, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			looks += 1
			return &HarnessToolResult{Text: "dry", Trust: HarnessToolTrusted}, nil
		})}
		settings := DefaultHarnessSettings()
		settings.GuardAnswerCount, settings.RetryCount = test.count, 0
		world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{Settings: settings})
		world.router.script(harnessToolsCall([3]string{"first", "look", `{}`}), harnessToolsCall([3]string{"second", "look", `{"oar":2}`}))
		if test.last != nil {
			world.router.script(test.last)
		}
		agent := world.agent(t, &HarnessAgentSpec{MaxTurnCount: 2})
		log := harnessCollect(t, agent)
		harnessPromptIdle(t, agent, "Oil the oars.")
		waitHarnessTurnStop(t, agent, log, HarnessStopMaxTurns)
		requests := world.router.made()
		if len(requests) != 2+test.count || looks != 2 {
			t.Errorf("with %d: %d calls of the model and %d of the tool", test.count, len(requests), looks)
		}
		notes := testRunEndNotes(requests[len(requests)-1])
		if want := "[sidecar] This run ends here: it has had its 2 turns. No call runs any more. Tell your person now what is done, what isn't, and what is open."; (test.count != 0) != slices.Contains(notes, want) {
			t.Errorf("with %d the model reads %q", test.count, notes)
		}
		if test.answer != "" && agent.(*harnessAgent).lastMessage.Text() != test.answer {
			t.Errorf("the last message is %q", agent.(*harnessAgent).lastMessage.Text())
		}
	}
}

// HSTR-3. What a prompt moved and deleted is told apart from what it changed, each by the name that its person knows. A file
// that it made and took away is no news.
func TestHarnessEndTellsMovedFromDeleted(t *testing.T) {
	world := newTestNoteWorld(t)
	own := world.network.identity.SidecarId
	for _, name := range []string{"a.md", "b.md", "c.md", "d.md"} {
		world.repo.put(name, "one lamp\n", own, &EvsPushProvenance{})
	}
	var bases = map[string]uint64{}
	world.answer(t, "read", func(script *testNoteScript) {
		for _, name := range []string{"a.md", "b.md", "c.md", "d.md"} {
			_, bases[name] = script.read(world.repoId, name)
		}
	})
	moved := func(script *testNoteScript, from string, to string) {
		script.script.Watch.Moved("/evs/shed/"+from, "/evs/shed/"+to)
		script.save(world.repoId, &ScriptChange{Path: from, Remove: true, BaseVersion: bases[from]}, &ScriptChange{Path: to, Content: []byte("one lamp\n")})
	}
	removed := func(script *testNoteScript, name string) {
		_, base := script.read(world.repoId, name)
		script.save(world.repoId, &ScriptChange{Path: name, Remove: true, BaseVersion: base})
	}
	steps := []func(script *testNoteScript){
		func(script *testNoteScript) {
			moved(script, "a.md", "old/a.md")
			moved(script, "b.md", "old/b.md")
			script.save(world.repoId, &ScriptChange{Path: "new.md", Content: []byte("draft\n")})
		},
		func(script *testNoteScript) {
			for _, name := range []string{"old/b.md", "c.md", "new.md"} {
				removed(script, name)
			}
			script.save(world.repoId, &ScriptChange{Path: "d.md", Content: []byte("two lamps\n"), BaseVersion: bases["d.md"]})
		},
	}
	world.shell.run = func(script *testNoteScript) {
		step := steps[0]
		steps = steps[1:]
		step(script)
	}
	log := harnessCollect(t, world.agent)
	world.router.script(harnessToolsCall(shellCall("m1", "mv")), harnessToolsCall(shellCall("m2", "rm")), harnessTextCall("Done."))
	harnessPromptIdle(t, world.agent, "Tidy the shed.")
	changed, status := &HarnessChangedFiles{}, ""
	for _, event := range log.until(t, HarnessEventAgentSettled) {
		// the tests' own journal shows a request without the status line
		if meter := event.TurnMeter(); meter != nil {
			status += meter.ModelText() + "\n"
		}
		if event.Type == HarnessEventAgentEnd {
			event.Decode(harnessChangedFilesMember, changed)
		}
	}
	harnessAwaitIdle(t, world.agent)
	want := "Changed in this run: /evs/shed/d.md. Moved: /evs/shed/a.md to /evs/shed/old/a.md. Deleted: /evs/shed/b.md, /evs/shed/c.md. Their last versions are kept."
	if got := changed.Text(); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	made := world.router.made()
	if text := testHarnessAskToolText(t, made[len(made)-1], "m2"); !strings.Contains(text, "which was /evs/shed/b.md before this run") {
		t.Errorf("the model reads %s", text)
	}
	if !strings.Contains(status, "changed so far: /evs/shed/d.md, 2 files moved, 2 deleted\n") {
		t.Errorf("the status lines say %s", status)
	}
}

// HSTR-3. The end of a prompt names the files that it changed, not those of the prompt before, and the person reads them in
// one line.
func TestHarnessEndNamesTheChangedFiles(t *testing.T) {
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{"write": harnessToolSpecs["write"]}, nil)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	write := func(id string, path string) [3]string {
		return [3]string{id, "write", `{"path":"` + path + `","content":"high at six"}`}
	}
	ended := func(text string) string {
		t.Helper()
		harnessPromptIdle(t, agent, text)
		changed := &HarnessChangedFiles{}
		for _, event := range log.until(t, HarnessEventAgentSettled) {
			if event.Type == HarnessEventAgentEnd {
				event.Decode(harnessChangedFilesMember, changed)
			}
		}
		harnessAwaitIdle(t, agent)
		return changed.Text()
	}
	world.router.script(harnessToolsCall(write("1", "tides.md"), write("2", "log/oars two.md")), harnessTextCall("Done."),
		harnessToolsCall(write("3", "tides.md")), harnessTextCall("Done."), harnessTextCall("Six."))
	for _, prompt := range [][2]string{{"Write both.", "Changed in this run: tides.md, log/oars two.md."}, {"Write the tides again.", "Changed in this run: tides.md."}, {"When is it high?", ""}} {
		if got := ended(prompt[0]); got != prompt[1] {
			t.Errorf("%s: %q, want %q", prompt[0], got, prompt[1])
		}
	}
	for want, changed := range map[string]*HarnessChangedFiles{
		"":                                 {},
		"Nothing was changed in this run.": {None: true},
		"Changed in this run: tides.md, 12 more.":                                                         {Names: []string{"tides.md"}, More: 12},
		"Changed in this run: 1 file.":                                                                    {More: 1},
		"Changed in this run: 2 files. A command may have changed others.":                                {More: 2, Unnamed: true},
		"Changed in this run: tides.md. A command may have changed others.":                               {Names: []string{"tides.md"}, Unnamed: true},
		"Moved in this run: a.md to old/a.md, 3 more. Deleted: b.md, c.md. Their last versions are kept.": {Moved: []string{"a.md to old/a.md"}, MovedMore: 3, Deleted: []string{"b.md", "c.md"}, Kept: true},
		"Changed in this run: d.md. Deleted: b.md. Its last version is kept.":                             {Names: []string{"d.md"}, Deleted: []string{"b.md"}, Kept: true},
		"Deleted in this run: b.md.":                                                                      {Deleted: []string{"b.md"}},
	} {
		if got := changed.Text(); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// A checkout in the agent's own folder is known by the .git in it, which the workspace's own look at a path refuses to name. So
// a change of a repository's file that failed is open no more once the same file was changed in a checkout, and one of a file
// that only lies in a folder of that name is.
func TestAChangeInACheckoutClosesTheOneThatFailed(t *testing.T) {
	world := newTestNoteWorld(t)
	workspace := world.agent.workspace
	for _, folder := range []string{"skiff/.git", "skiff/oars", "heap/oars"} {
		if err := os.MkdirAll(filepath.Join(workspace.HostPath(), folder), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for held, want := range map[string]string{"skiff/oars/a.md": "oars/a.md", "skiff/b.md": "b.md", "heap/oars/a.md": "", "c.md": ""} {
		if got := harnessPathInClone(workspace, held); got != want {
			t.Errorf("%s: %q in its checkout, want %q", held, got, want)
		}
	}
	memory := world.agent.runMemory(NewId())
	for _, one := range []struct {
		name      string
		openCount int
	}{{"heap/oars/a.md", 1}, {"skiff/b.md", 1}, {"skiff/oars/a.md", 0}} {
		memory.failed(&harnessOpenChange{file: "/evs/shed/oars/a.md", how: "edit"})
		if memory.wroteHeld(one.name, workspace); len(memory.open) != one.openCount {
			t.Errorf("%s was changed: %d changes are open, want %d", one.name, len(memory.open), one.openCount)
		}
	}
}
