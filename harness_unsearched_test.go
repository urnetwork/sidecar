//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"cmp"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// ur_bash's world with a second repository of 3 files, a locked one, and a mailbox.
func newTestUnsearchedWorld(t *testing.T, box *harnessMailbox) (*testNoteWorld, Id) {
	t.Helper()
	world := newTestNoteWorldWith(t, &HarnessToolSpec{Name: HarnessToolMailList, Profiles: []HarnessProfile{HarnessProfileLocal}, BuiltIn: true, New: func(*Harness) (HarnessTool, error) {
		return &harnessMailTool{name: HarnessToolMailList, description: harnessMailListDescription, schema: harnessMailListSchema}, nil
	}})
	own := world.network.identity.SidecarId
	world.repo.put("a.md", "one lamp\n", own, &EvsPushProvenance{})
	world.repo.put("in/b.md", "one rope\n", own, &EvsPushProvenance{})
	houseId, house := world.network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	lockedId, _ := world.network.addRepo(protocol.RepoKind_REPO_KIND_SECRET)
	world.network.names[houseId], world.network.names[lockedId] = "house", "bank"
	for _, name := range []string{"c.md", "log/d.md", "log/e.md"} {
		house.put(name, "nothing here\n", own, &EvsPushProvenance{})
	}
	world.agent.onDevice = true
	if box != nil {
		world.agent.harness.mailboxOf = func(context.Context) (*harnessMailbox, error) { return box, nil }
	}
	return world, houseId
}

// SKL-21. A search that finds nothing says once where it didn't look: other files, other repositories, and the mail, which
// is no file. One that looked everywhere, or that found something, says nothing of it.
func TestASearchInVainSaysWhereItDidntLook(t *testing.T) {
	world, houseId := newTestUnsearchedWorld(t, &harnessMailbox{count: 14, newest: "2026-11-04"})
	_, result := world.answer(t, "grep zebra /evs/shed/a.md", func(script *testNoteScript) { script.grep(world.repoId, "/evs/shed", "zebra", "a.md") })
	want := `Nothing holds "zebra", nor a word like it, in the 1 file searched: /evs/shed/a.md
Not searched: /evs/house (3 files), /evs/shed (1 other file: in/b.md), /evs/bank (locked), your person's mail (14 messages): ur mail list`
	if result.Near != want {
		t.Errorf("got\n%s\nwant\n%s", result.Near, want)
	}
	if world.agent.run.Tainted() {
		t.Error("the count of the mail taints the run")
	}
	if marks, err := world.agent.run.Marks(); err != nil || marks != 0 {
		t.Errorf("the run is marked %v, %v", marks, err)
	}
	_, result = world.answer(t, "grep heron /evs/shed/a.md", func(script *testNoteScript) { script.grep(world.repoId, "/evs/shed", "heron", "a.md") })
	if want := `Nothing holds "heron", nor a word like it, in the 1 file searched: /evs/shed/a.md`; result.Near != want {
		t.Errorf("said twice in one run\n%s", result.Near)
	}
	everywhere := func(script *testNoteScript, word string) {
		watch := script.script.Watch.Search(&HarnessScriptSearch{Patterns: []string{word}, Places: []string{"/evs"}})
		for _, name := range []string{"/evs/shed/a.md", "/evs/shed/in/b.md", "/evs/house/c.md", "/evs/house/log/d.md", "/evs/house/log/e.md"} {
			watch.File(name)
		}
		watch.End(false)
	}
	_, result = world.answer(t, "grep -r heron /evs", func(script *testNoteScript) { everywhere(script, "heron") })
	if !strings.HasSuffix(result.Near, "\nNot searched: /evs/bank (locked), your person's mail (14 messages): ur mail list") {
		t.Errorf("after both repositories\n%s", result.Near)
	}
	_, result = world.answer(t, "grep one /evs/shed/a.md", func(script *testNoteScript) { script.grep(world.repoId, "/evs/shed", "one", "a.md") })
	if result.Near != "" {
		t.Errorf("after a search that found something\n%s", result.Near)
	}
	// its own drafts are no place of the person's
	_, result = world.answer(t, "grep heron /tmp/a.md", func(script *testNoteScript) {
		watch := script.script.Watch.Search(&HarnessScriptSearch{Patterns: []string{"heron"}, Places: []string{"/tmp/a.md"}})
		watch.File("/tmp/a.md")
		watch.End(false)
	})
	if strings.Contains(result.Near, "Not searched") {
		t.Errorf("after a search in a draft\n%s", result.Near)
	}
	// nothing to name
	world, houseId = newTestUnsearchedWorld(t, nil)
	world.network.stateLock.Lock()
	for repoId, name := range world.network.names {
		if name == "bank" {
			delete(world.network.repoKinds, repoId)
		}
	}
	world.network.stateLock.Unlock()
	_, result = world.answer(t, "grep -r heron /evs", func(script *testNoteScript) { everywhere(script, "heron") })
	if strings.Contains(result.Near, "Not searched") || houseId == (Id{}) {
		t.Errorf("after a search of all there is\n%s", result.Near)
	}
}

// The mail is told to a model that isn't on this device without how much there is.
func TestTheMailIsCountedForThisDevicesModelAlone(t *testing.T) {
	world, _ := newTestUnsearchedWorld(t, &harnessMailbox{count: 14, newest: "2026-11-04"})
	world.agent.onDevice = false
	_, result := world.answer(t, "grep zebra /evs/shed/a.md", func(script *testNoteScript) { script.grep(world.repoId, "/evs/shed", "zebra", "a.md") })
	if !strings.HasSuffix(result.Near, ", your person's mail: ur mail list") {
		t.Errorf("got\n%s", result.Near)
	}
	world, _ = newTestUnsearchedWorld(t, &harnessMailbox{})
	_, result = world.answer(t, "grep zebra /evs/shed/a.md", func(script *testNoteScript) { script.grep(world.repoId, "/evs/shed", "zebra", "a.md") })
	if !strings.HasSuffix(result.Near, ", /evs/bank (locked)") {
		t.Errorf("an empty mailbox is named\n%s", result.Near)
	}
}

// SKL-21. A find that met a name doesn't silence the search behind it, and the same search in one file after the other is
// answered as one.
func TestASearchBehindAFindIsAnswered(t *testing.T) {
	world, _ := newTestUnsearchedWorld(t, nil)
	_, result := world.answer(t, "find /evs/shed -name '*.md' -exec grep zebra {} \\;", func(script *testNoteScript) {
		names := script.script.Watch.Search(&HarnessScriptSearch{Patterns: []string{"*.md"}, Names: true, Places: []string{"/evs/shed"}})
		names.File("/evs/shed/a.md")
		names.End(true)
		for _, name := range []string{"a.md", "in/b.md"} {
			script.grep(world.repoId, "/evs/shed", "zebra", name)
		}
	})
	if want := `Nothing holds "zebra", nor a word like it, in the 2 files searched: /evs/shed/a.md, /evs/shed/in/b.md`; !strings.HasPrefix(result.Near, want+"\n") {
		t.Errorf("got\n%s", result.Near)
	}
}

// HSTR-3. A run whose search found nothing, and that never looked in the rest, reads so before it ends. One that looked
// there since, or that has changed a file by then, doesn't, and neither does one whose person named the place that it searched:
// that is told only of another one that they named too.
func TestAnEndNamesWhereARunNeverLooked(t *testing.T) {
	for _, one := range []struct {
		name  string
		asked string
		after func(world *testNoteWorld, houseId Id, script *testNoteScript)
		want  string
	}{
		{name: "the place searched is named", asked: "Is there anything about zebras in my shed?", after: func(*testNoteWorld, Id, *testNoteScript) {}},
		{name: "two places are named", asked: "Is there anything about zebras in my shed or in the house?", after: func(*testNoteWorld, Id, *testNoteScript) {}, want: "- your search at turn 1 found nothing, and this prompt never looked in /evs/house\n"},
		{name: "the mail is named", asked: "Is there anything about zebras in my shed or my e-mails?", after: func(*testNoteWorld, Id, *testNoteScript) {}, want: "- your search at turn 1 found nothing, and this prompt never looked in your person's mail (ur mail list)\n"},
		{name: "nothing else", after: func(*testNoteWorld, Id, *testNoteScript) {}, want: testEndWeighed + "\n- your search at turn 1 found nothing, and this prompt never looked in /evs/house, your person's mail (ur mail list)"},
		{name: "the files", after: func(world *testNoteWorld, houseId Id, script *testNoteScript) { script.read(houseId, "c.md") }, want: "- your search at turn 1 found nothing, and this prompt never looked in your person's mail (ur mail list)"},
		{name: "the mail too", after: func(world *testNoteWorld, houseId Id, script *testNoteScript) {
			script.read(houseId, "c.md")
			world.agent.runMemory(world.agent.run.Id()).lookedIn(harnessLookedMail)
		}},
	} {
		world, houseId := newTestUnsearchedWorld(t, &harnessMailbox{count: 2, newest: "2026-11-04"})
		world.agent.harness.settings.EndFactsCount = 1
		steps := []func(script *testNoteScript){
			func(script *testNoteScript) { script.grep(world.repoId, "/evs/shed", "zebra", "a.md", "in/b.md") },
			func(script *testNoteScript) { one.after(world, houseId, script) },
		}
		world.shell.run = func(script *testNoteScript) {
			step := steps[0]
			steps = steps[1:]
			step(script)
		}
		world.router.script(harnessToolsCall(shellCall("s1", "grep -r zebra /evs/shed")), harnessToolsCall(shellCall("s2", "cat")), harnessTextCall("Done."), harnessTextCall("Done."), harnessTextCall("Done."))
		harnessPromptIdle(t, world.agent, cmp.Or(one.asked, "Where is the zebra?"))
		harnessAwaitIdle(t, world.agent)
		made := world.router.made()
		if notes := strings.Join(testRunEndNotes(made[len(made)-1]), "\n"); one.want != "" && !strings.Contains(notes, one.want) || one.want == "" && strings.Contains(notes, "never looked") {
			t.Errorf("%s: %s", one.name, notes)
		}
	}
}

// SKL-18. The note before a prompt has the mail beside the files, by its numbers alone, also where there are no files, and
// nothing of it where there is none.
func TestTheNoteCountsTheMail(t *testing.T) {
	for want, box := range map[string]*harnessMailbox{
		"14 messages, the newest of 2026-11-04: ":          {count: 14, newest: "2026-11-04"},
		"1 message, of 2026-11-04: ":                       {count: 1, newest: "2026-11-04"},
		"50 messages and more, the newest of 2026-11-04: ": {count: 50, isMore: true, newest: "2026-11-04"},
		"": {},
	} {
		world, _ := newTestUnsearchedWorld(t, box)
		lines := world.agent.localRepoLines(t.Context(), world.agent.harness.settings.Situation)
		if len(lines) == 0 {
			t.Fatal("the note has no line")
		}
		_, mail, hasMail := strings.Cut(lines[0], "\nYour person's mail: ")
		if hasMail != (want != "") || hasMail && mail != want+"ur mail list, in ur_bash" || !strings.HasPrefix(lines[0], "Your person's files: /evs/") {
			t.Errorf("want %q in\n%s", want, lines[0])
		}
	}
	world, _ := newTestUnsearchedWorld(t, &harnessMailbox{count: 14, newest: "2026-11-04"})
	world.network.stateLock.Lock()
	clear(world.network.repoKinds)
	world.network.stateLock.Unlock()
	if lines := world.agent.localRepoLines(t.Context(), world.agent.harness.settings.Situation); len(lines) != 1 || lines[0] != "Your person's mail: 14 messages, the newest of 2026-11-04: ur mail list, in ur_bash" {
		t.Errorf("without a repository the note has %q", lines)
	}
}

// The mailbox is counted as its list has it.
func TestTheMailboxIsCounted(t *testing.T) {
	mail := newTestHarnessMail(t, nil)
	if box, err := mail.tools.mailbox(t.Context()); err != nil || box.isWorthALook() {
		t.Errorf("an empty mailbox: %+v, %v", box, err)
	}
	text := "Content-Type: text/plain\r\n\r\nbring the rope"
	mail.deposit(testHarnessMailMultipart("Rope", text), testHarnessMailMultipart("Tar", text))
	run := newTestHarnessMailRun()
	result, err := mail.tools.List(t.Context(), run.env, []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	listed := testHarnessMailListed(t, result)
	day, _, _ := strings.Cut(listed.Messages[0].Time, "T")
	if box, err := mail.tools.mailbox(t.Context()); err != nil || box.words() != "2 messages, the newest of "+day {
		t.Errorf("%+v, %v, the newest is of %s", box, err, day)
	}
	// its day is the network's, half a day from UTC the one before or after
	at, err := time.Parse(time.RFC3339, listed.Messages[0].Time)
	if err != nil {
		t.Fatal(err)
	}
	offset := 12 * 3600
	if at.Hour() < 12 {
		offset = -offset
	}
	zone := &TimeZone{Location: time.FixedZone("", offset)}
	mail.tools.zone = func() *TimeZone { return zone }
	if box, err := mail.tools.mailbox(t.Context()); err != nil || box.newest == day || box.newest != zone.DayText(at.UnixMilli()) {
		t.Errorf("in the network's zone %+v, %v, the newest is of %s", box, err, zone.DayText(at.UnixMilli()))
	}
	// a script reads a line for each, without the mark of who it is from
	lines, note, ok := harnessMailListText(result)
	if first, _, _ := strings.Cut(lines, "\n"); !ok || note != "" || strings.Count(lines, "\n") != 2 || strings.Contains(lines, HarnessUntrustedBegin) ||
		!strings.HasPrefix(first, listed.Messages[0].Id+"  "+listed.Messages[0].Time+"  unread  from ") || !strings.Contains(first, strconvQuoted(listed.Messages[0].Subject)) {
		t.Errorf("the list as text, %v, %q:\n%s", ok, note, lines)
	}
}

func strconvQuoted(text string) string { return `"` + text + `"` }

// A list that wasn't gone through to its end says so, beside the list and not in it.
func TestAMailListSaysWhereItEnds(t *testing.T) {
	message := &harnessMailListed{Id: "202611/x", Time: "2026-11-04T09:00:00Z", From: "Ada <ada@sender.example>", Subject: "Tar", Seen: true, AttachmentCount: 2}
	for want, out := range map[string]*harnessMailListOut{
		"": {Messages: []*harnessMailListed{message}},
		"The list ends at 1 message. There may be older ones, which weren't gone through":  {Messages: []*harnessMailListed{message}, CapReached: true},
		"There are older messages, which weren't gone through: ur mail list --cursor 12-3": {Messages: []*harnessMailListed{message}, NextCursor: "12-3"},
		"the mailbox is empty: 0 messages":                                                 {Messages: []*harnessMailListed{}, Note: "the mailbox is empty: 0 messages"},
	} {
		result, err := harnessMailResult(out, true, &harnessMailDetails{})
		if err != nil {
			t.Fatal(err)
		}
		lines, note, ok := harnessMailListText(result)
		if !ok || note != want || len(out.Messages) != 0 && lines != "202611/x  2026-11-04T09:00:00Z  from Ada <ada@sender.example>  \"Tar\"  (2 attachments)\n" {
			t.Errorf("%v %q %q", ok, note, lines)
		}
	}
	if _, _, ok := harnessMailListText(&HarnessToolResult{Text: "refused"}); ok {
		t.Error("a refusal is taken for a list")
	}
}

// A number stands in many files, and is no word that is near where the search has one.
func TestANumberAloneIsntNear(t *testing.T) {
	files := [][2]string{{"/evs/shed/a.md", "the bill of 2026\n"}, {"/evs/shed/b.md", "a lamp\n"}}
	if got := testNearText(&HarnessScriptSearch{Patterns: []string{"lamp 2026"}}, files); !strings.Contains(got, "/evs/shed/b.md:1") || strings.Contains(got, "a.md") {
		t.Error(got)
	}
	if got := testNearText(&HarnessScriptSearch{Patterns: []string{"zebra 2026"}}, files); strings.Contains(got, "The nearest") {
		t.Error(got)
	}
}
