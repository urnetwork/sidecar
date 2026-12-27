//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// A thread's words, read whole for secrets before they are cut.

import (
	"strings"
	"testing"
	"time"
)

// A thread store whose person hides one value, which it finds only whole.
type threadTestHidingStore struct {
	*ThreadStore
}

// The text cut after the hidden value was taken out of it.
func (self *threadTestHidingStore) Words(runId *Id, text string, maxCharCount int) string {
	return threadTextCut(strings.ReplaceAll(text, testScrubCutHidden, "[REDACTED]"), maxCharCount)
}

// text with the hidden value 8 characters before the cut at maxCharCount, after opening.
func threadTestCutText(opening string, maxCharCount int, ending string) string {
	return opening + strings.Repeat("x", maxCharCount-len(opening)-9) + " " + testScrubCutHidden + ending
}

// The words of a thread filed for a session, and what a thread closes with, are read whole before they are cut (§37.8's
// cut row): of a value across the cut the beginning would stand in the vault.
func TestThreadClosesAreReadBeforeTheyAreCut(t *testing.T) {
	memory, _ := newThreadTestStore(nil)
	store := &threadTestHidingStore{ThreadStore: memory}
	settings := store.Settings()
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Threads: store})
	monitor, err := world.harness.ThreadMonitor()
	if err != nil {
		t.Fatal(err)
	}
	source := ThreadSource{Kind: ThreadSourceSession, Harness: "codex", Folder: t.TempDir(), Session: "one"}
	if err := monitor.Session(t.Context(), ThreadSessionActivity{Source: source, Ended: true,
		LastMessage: "Done. " + threadTestCutText("Should I update ", settings.TitleMaxCharCount, "?")}); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(time.Minute)
	if err := monitor.request(t.Context(), monitor.poll); err != nil {
		t.Fatal(err)
	}
	if err := monitor.SessionReply(t.Context(), "codex", "one", threadTestCutText("Yes ", settings.WhyMaxCharCount, " and go on")); err != nil {
		t.Fatal(err)
	}

	runId := NewId()
	threads := &harnessThreads{harness: world.harness, store: store}
	run := ThreadSource{Kind: ThreadSourceRun, RunId: &runId}
	request := &HarnessQuestionRequest{Id: NewId(), RunId: runId, Questions: []HarnessQuestion{{Question: "Which port?"}}}
	for _, sample := range []*HarnessQuestionResolution{
		{Source: HarnessQuestionWithdrawn, Why: threadTestCutText("Found ", settings.WhyMaxCharCount, " in it")},
	} {
		if _, err := store.File(t.Context(), &ThreadFileArgs{Source: RecordSourceObserved, Thread: &Thread{Kind: ThreadKindQuestion, What: ThreadWhatAsked,
			Source: run, Title: "Which port?", Where: ThreadWhere{Message: harnessQuestionThreadMessage(request.Id, 0)}}}); err != nil {
			t.Fatal(err)
		}
		threads.questionAnswered(t.Context(), request, sample)
	}
	asked, err := store.File(t.Context(), &ThreadFileArgs{Source: RecordSourceObserved, Thread: &Thread{Kind: ThreadKindQuestion, What: ThreadWhatAsk,
		Source: run, Title: "Is the retry safe?"}})
	if err != nil {
		t.Fatal(err)
	}
	askId := asked.Version.Thread.Id
	if _, err := store.Change(t.Context(), askId, RecordSourceObserved, func(thread *Thread) error {
		thread.State = ThreadStateFinishing
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	threads.continued = map[Id]*threadContinued{askId: {threadId: askId, what: ThreadWhatAsk, runId: runId}}
	threads.closeContinued(t.Context(), runId, true, threadTestCutText("Yes, ", settings.WhyMaxCharCount, " as it reads"))

	versions, err := store.List(t.Context())
	if err != nil || len(versions) != 3 {
		t.Fatalf("%d threads, %v", len(versions), err)
	}
	for _, version := range versions {
		thread := version.Thread
		if thread.State != ThreadStateFinished || thread.Close == nil {
			t.Fatalf("not closed: %+v", thread)
		}
		if part := testRgPartOf(thread.Title+thread.Close.Text, testScrubCutHidden); part != "" || !strings.Contains(thread.Close.Text, "[RED") {
			t.Errorf("%q of the value shows in %q, closed with %q", part, thread.Title, thread.Close.Text)
		}
	}
	if text := threadAnswerText(store, &runId, threadTestCutText("port ", settings.WhyMaxCharCount-len("your answer: "), " or not")); testRgPartOf(text, testScrubCutHidden) != "" ||
		!strings.Contains(text, "[RED") {
		t.Errorf("an answer reads %q", text)
	}
}

// So are the words of the threads a template's runs leave, by the vault's own redactor.
func TestTemplateThreadsAreReadBeforeTheyAreCut(t *testing.T) {
	_, _, spool := newTestSpool(t, testSpoolSettings())
	spoolTestTexts(t, spool, "threads")
	settings := DefaultThreadSettings()
	store, err := NewThreadStore(&SidecarRecord{writer: &recordWriter{spool: spool}}, settings, RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	secret := "ur_sk_" + strings.Repeat("ab", 16)
	runs := &templateThreadRuns{run: NewId(), runner: NewId(), schedule: NewId(), program: NewId(), result: &ProgramTemplateRunResult{
		Notes: []ProgramTemplateRunNote{{Kind: ProgramTemplateNoteFlaky, Rule: "crash", Place: "api/user.go:42",
			Text:   strings.Repeat("x", settings.TitleMaxCharCount-20) + " " + secret + " again",
			Reason: strings.Repeat("y", settings.WhyMaxCharCount-len(templateAgentSays)-20) + " " + secret + " again"}},
	}}
	threads := runs.wanted(settings, store.cutRead)
	if len(threads) != 1 {
		t.Fatalf("%d threads", len(threads))
	}
	for _, words := range []string{threads[0].Title, threads[0].Why} {
		if strings.Contains(words, "ur_sk_") || !strings.HasSuffix(words, "…") {
			t.Errorf("a thread reads %q", words)
		}
	}
}

// A thread whose words hold a value stands as it was filed at the next look at the same run, however short they are: one
// that did not would be written again at every look.
func TestTemplateThreadWithAValueIsWrittenOnce(t *testing.T) {
	_, _, spool := newTestSpool(t, testSpoolSettings())
	spoolTestTexts(t, spool, "threads")
	settings := DefaultThreadSettings()
	store, err := NewThreadStore(&SidecarRecord{writer: &recordWriter{spool: spool}}, settings, RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	secret := "ur_sk_" + strings.Repeat("ab", 16)
	for _, padding := range []int{0, settings.TitleMaxCharCount} {
		runs := &templateThreadRuns{run: NewId(), runner: NewId(), schedule: NewId(), program: NewId(), result: &ProgramTemplateRunResult{
			Notes: []ProgramTemplateRunNote{{Kind: ProgramTemplateNoteOwner, Rule: "secret", Place: "api/user.go:42", Text: "found " + secret + strings.Repeat(" x", padding)}},
		}}
		filed := runs.wanted(settings, store.cutRead)[0].Clone()
		store.redactWords(filed)
		if !strings.Contains(filed.Title, "[REDACTED:") {
			t.Fatalf("the thread reads %q", filed.Title)
		}
		// the next run's words are the same, and the same run writes a thread once in any case
		runs.run = NewId()
		if again := (&ThreadVersion{Thread: filed}).template(runs.wanted(settings, store.cutRead)[0]); again != nil {
			t.Errorf("a run that says the same changes %q to %q", filed.Title, again.Title)
		}
	}
}

// Two of the person's devices hide a value under a key each until they share one. Neither writes a thread again for the
// other's marker, wherever the title's cut falls in it: each writing would be a change the other answers with its own.
func TestTemplateThreadIsWrittenOnceByTwoDevices(t *testing.T) {
	settings := DefaultThreadSettings()
	stores := []*ThreadStore{}
	for range 2 {
		_, _, spool := newTestSpool(t, testSpoolSettings())
		spoolTestTexts(t, spool, "threads")
		store, err := NewThreadStore(&SidecarRecord{writer: &recordWriter{spool: spool}}, settings, RealClock{})
		if err != nil {
			t.Fatal(err)
		}
		stores = append(stores, store)
	}
	apart := 0
	for lead := range settings.TitleMaxCharCount + 1 {
		text := strings.Repeat("x", lead) + " ur_sk_" + strings.Repeat("ab", 16) + " again"
		runs := &templateThreadRuns{run: NewId(), runner: NewId(), schedule: NewId(), program: NewId(), result: &ProgramTemplateRunResult{
			Notes: []ProgramTemplateRunNote{{Kind: ProgramTemplateNoteOwner, Rule: "secret", Place: "api/user.go:42", Text: text}},
		}}
		filed := runs.wanted(settings, stores[0].cutRead)[0].Clone()
		stores[0].redactWords(filed)
		runs.run = NewId()
		other := runs.wanted(settings, stores[1].cutRead)[0]
		if filed.Title != other.Title {
			apart++
		}
		if again := (&ThreadVersion{Thread: filed}).template(other); again != nil {
			t.Errorf("the second device changes %q to %q", filed.Title, again.Title)
		}
		if !stores[1].holds(filed.Title, text, settings.TitleMaxCharCount) {
			t.Errorf("the second device doesn't know %q", filed.Title)
		}
	}
	if apart == 0 {
		t.Fatal("both devices hide the value under one key")
	}

	// a runner whose key turned since says that the same thing is broken
	runs := &templateThreadRuns{run: NewId(), runner: NewId(), schedule: NewId(), program: NewId()}
	ids := map[Id]bool{}
	for _, hash := range []string{"0a1b2c3d", "4e5f6071"} {
		runs.result = &ProgramTemplateRunResult{State: ProgramTemplateRunBroken, Words: "The host refused [REDACTED:ur-oauth-secret:" + hash + "]"}
		ids[runs.wanted(settings, threadTextCut)[0].Id] = true
	}
	if len(ids) != 1 {
		t.Errorf("one broken host is %d problems", len(ids))
	}
}

// A finding's question names its file as it stands, though its name reads as a value: the person's yes is matched to the
// finding by it. A place that names no line is words, and none of the three is written again at the next look.
func TestTemplateQuestionNamesItsFileAsItStands(t *testing.T) {
	_, _, spool := newTestSpool(t, testSpoolSettings())
	spoolTestTexts(t, spool, "threads")
	settings := DefaultThreadSettings()
	store, err := NewThreadStore(&SidecarRecord{writer: &recordWriter{spool: spool}}, settings, RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	file := "testdata/ur_sk_" + strings.Repeat("ab", 16) + "/user.go"
	line := templateLineDigest("value := parse()")
	for _, note := range []ProgramTemplateRunNote{
		{Kind: ProgramTemplateNoteQuestion, Rule: "SA4006", Place: file + ":42", Line: line},
		{Kind: ProgramTemplateNoteOwner, Rule: "deadcode", Place: file + ":42", Line: line, Text: "Remove it?"},
		{Kind: ProgramTemplateNoteOwner, Rule: "deadcode", Place: file, Text: "Who owns it?"},
	} {
		runs := &templateThreadRuns{run: NewId(), runner: NewId(), schedule: NewId(), program: NewId(), result: &ProgramTemplateRunResult{
			Notes: []ProgramTemplateRunNote{note},
		}}
		filed := runs.wanted(settings, store.cutRead)[0].Clone()
		store.redactWords(filed)
		runs.run = NewId()
		if again := (&ThreadVersion{Thread: filed}).template(runs.wanted(settings, store.cutRead)[0]); again != nil {
			t.Errorf("a run that says the same changes %+v to %+v", filed.Where, again.Where)
		}
		asked := filed.askedFinding()
		if note.Line == "" {
			if strings.Contains(filed.Where.Message, "ur_sk_") {
				t.Errorf("a place of no line reads %q", filed.Where.Message)
			}
		} else if asked == nil || asked.File != file || asked.Rule != note.Rule || asked.id(runs.schedule) != filed.Id && asked.ownerId(runs.schedule) != filed.Id {
			t.Errorf("a yes to %+v covers %+v", filed.Where, asked)
		}
	}
}

// A stash's message that needs no cut is the person's words as its title is, and is kept without their values. What names
// the stash is its commit.
func TestThreadKeepsAStashsMessageRedacted(t *testing.T) {
	_, _, spool := newTestSpool(t, testSpoolSettings())
	spoolTestTexts(t, spool, "threads")
	store, err := NewThreadStore(&SidecarRecord{writer: &recordWriter{spool: spool}}, DefaultThreadSettings(), RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	secret := "ur_sk_" + strings.Repeat("ab", 16)
	stash := &Thread{Kind: ThreadKindWork, What: ThreadWhatStash, Title: "stash: On main: try " + secret,
		Where: ThreadWhere{Repository: "/fixture", Oid: &EvsGitOid{1}, Message: "On main: try " + secret}}
	store.redactWords(stash)
	for _, words := range []string{stash.Title, stash.Where.Message} {
		if strings.Contains(words, secret) || !strings.Contains(words, "On main: try [REDACTED:") {
			t.Errorf("a stash reads %q", words)
		}
	}
}
