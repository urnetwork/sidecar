//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

// Texts that are cut, checked whole before the cut, so that no part of a hidden value shows.

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// A value of the person's redaction list.
const testScrubCutHidden = "hx7-vyqm-wkz9-bjt4-q"

// An agent of a local Harness whose live check reads a list that holds the hidden value.
func newTestScrubCutAgent(t *testing.T, workspace *harnessWorkspace, settings *HarnessSettings) *harnessAgent {
	t.Helper()
	agent := harnessRgTestAgent(t, workspace, settings)
	agent.run.harness = agent.harness
	testScrubCutHide(t, agent.harness)
	return agent
}

// Gives harness a list that holds the hidden value.
func testScrubCutHide(t *testing.T, harness *Harness) *RedactionList {
	t.Helper()
	list := newTestRedactionList(t, nil, 86)
	check, err := NewScrubLiveCheck(func() *RedactionList { return list }, nil, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := list.Redact([]byte(testScrubCutHidden)); err != nil {
		t.Fatal(err)
	}
	harness.liveCheck = check
	return list
}

// A text whose hidden value begins at the byte at, 8 of its bytes before a cut 8 further on, and which goes on after it.
func testScrubCutText(at int) string {
	return strings.Repeat("x", at-1) + " " + testScrubCutHidden + " " + strings.Repeat("y", 4*at)
}

// Pi's grep checks a line whole before it cuts it: of a value across the cut the beginning alone would show.
func TestHarnessGrepChecksALineBeforeItIsCut(t *testing.T) {
	settings := DefaultHarnessSettings()
	line := testScrubCutText(settings.GrepLineCharCount - 8)
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"key.txt": "above\n" + line + "\nbelow\n"})
	agent := newTestScrubCutAgent(t, workspace, settings)
	for name, tool := range map[string]HarnessTool{
		"grep":     &harnessGrepTool{settings: settings, harness: agent.harness},
		"GNU grep": &harnessGnuGrepTool{harness: agent.harness, harnessGrepTool: harnessGrepTool{settings: settings, harness: agent.harness}},
	} {
		for _, input := range []string{`{"pattern":"xxx"}`, `{"pattern":"below","context":1}`} {
			result, err := tool.Execute(harnessGrepTestContext(t, workspace), "grep-test", []byte(input), nil)
			if err != nil {
				t.Fatalf("%s %s: %v", name, input, err)
			}
			// the cut falls inside the marker that stands for the value
			if part := testRgPartOf(result.Text, testScrubCutHidden); part != "" || !strings.Contains(result.Text, "[REDACT") ||
				!strings.Contains(result.Text, "... [truncated]") {
				t.Errorf("%s %s showed %q of the hidden value in %q", name, input, part, result.Text)
			}
		}
	}
}

// A result past the model's cap goes to the model as its head and its tail, neither with a part of a hidden value, and
// result_read's part of it holds none.
func TestHarnessResultCapHidesAValueAcrossTheCut(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.ResultCapByteCount = 2000
	head := int(float64(settings.ResultCapByteCount) * settings.ResultCapHeadFraction)
	found := testScrubCutText(head - 8)
	router := newHarnessScriptedRouter(t)
	world := newHarnessRecordTestWorld(t, router, map[string]*HarnessToolSpec{"lookup": harnessLoopTool("lookup", "", HarnessToolTierRead,
		func(context.Context, []byte) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: found, Trust: HarnessToolTrusted}, nil
		})})
	world.harness.settings.ResultCapByteCount = settings.ResultCapByteCount
	testScrubCutHide(t, world.harness)
	router.script(harnessToolsCall([3]string{"call_1", "lookup", `{"q":"status"}`}), harnessTextCall("Done."))
	agent := world.agent(t, &HarnessAgentSpec{Name: "looks"})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(context.Background(), "Look it up.", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	made := router.made()
	request, err := json.Marshal(made[len(made)-1])
	if err != nil {
		t.Fatal(err)
	}
	if part := testRgPartOf(string(request), testScrubCutHidden); part != "" || !strings.Contains(string(request), "left out ...]") {
		t.Fatalf("the model read %q of the hidden value: %s", part, request)
	}
	if read := harnessResultLines(agent.(*harnessAgent).run.checkedText(found), 1, 0, head); testRgPartOf(read, testScrubCutHidden) != "" {
		t.Fatalf("result_read showed a part of the hidden value: %q", read)
	}
}

// Everything that shows a part of a longer text shows no part of a hidden value across the cut.
func TestHarnessCutTextsHideAValueAcrossTheCut(t *testing.T) {
	const cut = 400
	settings := DefaultHarnessSettings()
	settings.OutputByteCount, settings.JobExcerptByteCount, settings.ParkedResultByteCount = cut, 2*cut+5, cut
	agent := newTestScrubCutAgent(t, rgWalkWorkspaceFixture(t, map[string]string{"a.txt": "a\n"}), settings)
	text := testScrubCutText(cut - 8)
	run := agent.run
	job := func(result *harnessCallResult) *harnessJob {
		return &harnessJob{agent: agent, call: &HarnessPiToolCall{Id: "c1", Name: "bash"}, id: "j1", result: result, slot: true}
	}
	shows := map[string]string{}

	stdout, _, _ := gitCapOutput(text, "", cut, run.checkedText)
	shows["git"] = stdout

	bash, err := harnessBashOutcome(run, &harnessEnclaveProcessOutcome{stdout: text[:cut], stdoutTruncated: true, stderr: text[:cut], stderrTruncated: true})
	if err != nil {
		t.Fatal(err)
	}
	shows["bash, cut at its bound"] = bash.Text
	bash, err = harnessBashOutcome(run, &harnessEnclaveProcessOutcome{stdout: text[:cut], timedOut: true})
	if err != nil {
		t.Fatal(err)
	}
	shows["bash, stopped"] = bash.Text

	ssh, err := (&SshExecTool{}).toolResult(&HarnessCall{run: run}, &SshExecResult{Stdout: text[:cut], Truncated: true})
	if err != nil {
		t.Fatal(err)
	}
	shows["ssh_exec"] = ssh.Text

	done := job(&harnessCallResult{text: text, keep: true})
	shows["a job's excerpt"] = done.excerpt(text, settings.JobExcerptByteCount)
	running := job(nil)
	running.snapshot = func() string { return "listening\n" + text[:cut] }
	view, _ := running.viewWithLock()
	if !strings.HasPrefix(view.SoFar, "listening\n") {
		t.Errorf("a running job says %q", view.SoFar)
	}
	shows["a running job"] = view.SoFar

	turn := &harnessDrivenTurn{agent: agent}
	shows["a driven harness's result"] = harnessDrivenHead(turn.agent.run.checkedText(text), cut)
	long := strings.Repeat("x", harnessDrivenQuestionCharCount-10) + " " + testScrubCutHidden + "?"
	ask := newHarnessDrivenQuestions("1", []harnessDrivenQuestion{{question: long, header: "Gate", options: []harnessDrivenOption{
		{label: "Open", preview: testScrubCutText(harnessQuestionPreviewByteCount - 40)}, {label: "Shut", description: "No."}}}}, run.checkedText, nil)
	if ask.refused != "" {
		t.Fatal(ask.refused)
	}
	card, err := json.Marshal(ask.questions)
	if err != nil {
		t.Fatal(err)
	}
	shows["a driven harness's question"] = string(card)
	ask = newHarnessDrivenPermission("2", &harnessDrivenAct{wants: "Codex wants to change a file.", shown: "file: a", contents: testScrubCutText(harnessQuestionPreviewByteCount - 40)}, run.checkedText, nil)
	shows["a driven harness's permission"] = ask.questions[0].Options[harnessDrivenAllow].Preview

	oauth := DefaultOauthSettings()
	oauth.ModelBodyMaxCharacterCount = cut
	service, err := serviceReadResult(&ServiceCall{Service: "files", Label: "work"}, &serviceAnswer{status: 200, header: map[string][]string{"Content-Type": {"text/plain"}}, body: []byte(text)},
		newServiceMask(nil, nil, nil, oauth), run.checkedText, oauth)
	if err != nil {
		t.Fatal(err)
	}
	shows["a service's body"] = service.Text

	fetch := &WebFetchTool{settings: DefaultFetchSettings()}
	page := &FetchedPage{Text: text + "\n# Later\nmore", Title: "Gate", Outline: []*FetchHeading{{Level: 1, Text: "Later", Offset: len(text) + 3}}}
	checked := fetch.checkedPage(run, page)
	shows["a page's first window"] = FetchRenderModel(checked, &FetchRenderArgs{Parts: []string{WebFetchPartText}, MaxChars: cut})
	shows["a page's second window"] = FetchRenderModel(checked, &FetchRenderArgs{Parts: []string{WebFetchPartText}, Start: cut, MaxChars: cut})
	if at := checked.Outline[0].Offset; !strings.HasPrefix(checked.Text[at:], "Later") || page.Outline[0].Offset != len(text)+3 {
		t.Errorf("the heading stands at %d of the checked page, %+v of the page", at, page.Outline[0])
	}
	page = &FetchedPage{Text: text[:cut], Truncated: true, Description: long[:harnessDrivenQuestionCharCount]}
	limits := *fetch.settings.Extract
	limits.MetaMaxChars = harnessDrivenQuestionCharCount
	fetch.settings.Extract = &limits
	cutPage, err := json.Marshal(fetch.checkedPage(run, page))
	if err != nil {
		t.Fatal(err)
	}
	shows["a page the fetcher cut"] = string(cutPage)

	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		t.Fatal(err)
	}
	search := DefaultSearchResultSettings()
	confirmer := &searchConfirmer{normalizer: normalizer, settings: search, redactions: agent.harness.liveCheck.activeList}
	for name, original := range map[string]string{
		"a snippet that would end in the value":   "needle " + testScrubCutText(search.SnippetMaxByteCount-15),
		"a snippet that would begin in the value": strings.Repeat("z ", search.SnippetMaxByteCount/4-4) + testScrubCutHidden + strings.Repeat(" w", search.SnippetMaxByteCount/2-20) + " needle " + strings.Repeat("v ", 400),
	} {
		snippet, err := confirmer.snippetIn([]byte(original), "needle")
		if err != nil || !strings.Contains(snippet, "needle") {
			t.Errorf("%s: %q, %v", name, snippet, err)
		}
		shows[name] = strings.ReplaceAll(snippet, testScrubCutHidden, "")
	}

	for name, shown := range shows {
		if part := testRgPartOf(shown, testScrubCutHidden); part != "" || shown == "" && !strings.HasPrefix(name, "a snippet") {
			t.Errorf("%s showed %q of the hidden value in %q", name, part, shown)
		}
	}
}

// A running command's output shows no line of an encoding whose next one may end a value it began.
func TestHarnessSoFarHoldsAWrappedEncoding(t *testing.T) {
	agent := newTestScrubCutAgent(t, rgWalkWorkspaceFixture(t, map[string]string{"a.txt": "a\n"}), DefaultHarnessSettings())
	plain := strings.Repeat("a", 45) + " " + testScrubCutHidden + strings.Repeat(" c d", 40)
	lines := strings.SplitAfter(testScrubWrapped(t, plain, testScrubCutHidden)["base64"][0], "\n")
	if got := agent.run.checkedSoFar("reading\n" + lines[0]); got != "reading\n" {
		t.Errorf("with one line written it shows %q", got)
	}
	if got := agent.run.checkedSoFar("reading\n" + strings.Join(lines, "") + "\ndone\n"); !strings.HasSuffix(got, "\ndone\n") || strings.Count(got, "[REDACTED:") != 1 {
		t.Errorf("with every line written it shows %q", got)
	}
}

// With no list a running command's output shows no part of one of ur's own tokens either, whatever of its encoding is
// written so far, and shows lines of hashes as they come.
func TestHarnessSoFarHoldsABegunTokenWithNoList(t *testing.T) {
	agent := harnessRgTestAgent(t, rgWalkWorkspaceFixture(t, map[string]string{"a.txt": "a\n"}), DefaultHarnessSettings())
	agent.run.harness = agent.harness
	token := testScrubToken("ur_sk_", testScrubAlnum, 43, 92)
	for _, before := range []string{"", strings.Repeat("a", 45) + " "} {
		for name, form := range testScrubWrapped(t, before+token+strings.Repeat(" c d", 40), token) {
			for end := 1; end <= len(form[0]); end += 1 {
				got := agent.run.checkedSoFar("reading\n" + form[0][:end])
				shown := strings.NewReplacer("\\n", "", "\r", "", "\n", "", " ", "").Replace(got)
				if part := testScrubPartOf(shown, form[1], 12); part != "" || !strings.HasPrefix(got, "reading\n") {
					t.Fatalf("%s after %d bytes, %d of them written: %q of the token in %q", name, len(before), end, part, got)
				}
			}
			if got := agent.run.checkedSoFar(form[0] + "\n"); strings.Count(got, "[REDACTED:") != 1 {
				t.Errorf("%s after %d bytes, with every line written: %q", name, len(before), got)
			}
		}
	}
	hashes := strings.Repeat(strings.Repeat("0a1b2c3d", 5)+"\n", 20)
	if got := agent.run.checkedSoFar(hashes); got != hashes {
		t.Errorf("of 20 hashes it shows %q", got)
	}
}

// One of ur's own tokens at the end of a cut text goes with no list, and prose stays.
func TestScrubUncutTakesABegunTokenAlone(t *testing.T) {
	for text, want := range map[string]string{
		"the key is ur_sk_" + strings.Repeat("a1", 6): "the key is ",
		"the key is here": "the key is here",
		// the encoding of a token begun, and of words that hold one's first letters
		"it is " + base64.StdEncoding.EncodeToString([]byte("a: ur_sk_a1a1a1")):   "it is YTog",
		"it is " + base64.StdEncoding.EncodeToString([]byte("return_code: 3456")): "it is " + base64.StdEncoding.EncodeToString([]byte("return_code: 3456")),
		"": "",
	} {
		if got := scrubUncut(nil, DefaultScrubSettings(), text); got != want {
			t.Errorf("%q leaves %q, want %q", text, got, want)
		}
	}
}

// An open thread's title that is cut holds no beginning of a token the vault's redactor hides.
func TestThreadWordsAreRedactedBeforeTheyAreCut(t *testing.T) {
	_, _, spool := newTestSpool(t, testSpoolSettings())
	spoolTestTexts(t, spool, "threads")
	settings := DefaultThreadSettings()
	store, err := NewThreadStore(&SidecarRecord{writer: &recordWriter{spool: spool}}, settings, RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	secret := "ur_sk_" + strings.Repeat("ab", 16)
	run := NewId()
	question := strings.Repeat("x", settings.TitleMaxCharCount-20) + " " + secret + " or not?"
	title := store.Words(&run, question, settings.TitleMaxCharCount)
	if strings.Contains(title, "ur_sk_") || !strings.HasSuffix(title, "…") || !store.holds(title, question, settings.TitleMaxCharCount) {
		t.Fatalf("the title is %q", title)
	}
	if title := store.Words(&run, "Which port?", settings.TitleMaxCharCount); title != "Which port?" {
		t.Fatalf("a short title is %q", title)
	}
}

// The end of a stream cut at its limit goes after its whole values are marked: cut first, a whole value near the end would
// lose its own end, and its beginning show.
func TestHumanUncutKeepsNoHalfValue(t *testing.T) {
	list := newTestRedactionList(t, nil, 87)
	if _, err := list.Redact([]byte(testScrubCutHidden)); err != nil {
		t.Fatal(err)
	}
	values := &humanValues{echoes: list}
	held := len(testScrubCutHidden) * scrubEncodedByteCount
	stream := []byte("out " + testScrubCutHidden + " " + strings.Repeat("z", held-10) + " " + testScrubCutHidden[:9])
	if shown := string(values.uncut(values.mask(stream))); testRgPartOf(shown, testScrubCutHidden) != "" || !strings.HasPrefix(shown, "out ") {
		t.Fatalf("the stream shows %q", shown)
	}
}

// mail_read's window of a message ends inside the marker of a value that stands across its end, never in the value.
func TestHarnessMailWindowHidesAValueAcrossItsEnd(t *testing.T) {
	const cut = 400
	mail := newTestHarnessMail(t, nil)
	mail.deposit(testMailIngestMessage("Long", testScrubCutText(cut-8)))
	agent := newTestScrubCutAgent(t, rgWalkWorkspaceFixture(t, map[string]string{"a.txt": "a\n"}), DefaultHarnessSettings())
	run := newTestHarnessMailRun()
	id := testHarnessMailListed(t, mustHarnessMail(t)(mail.tools.List(t.Context(), run.env, []byte(`{}`)))).Messages[0].Id
	call := NewHarnessCall(&HarnessCallArgs{Profile: HarnessProfileLocal, ToolCallId: "read-test", ToolName: "mail_read", Workspace: agent.workspace})
	call.run = agent.run
	read := testHarnessMailRead(t, mustHarnessMail(t)(mail.tools.Read(harnessCallContext(t.Context(), call), run.env,
		fmt.Appendf(nil, `{"id":%q,"max_chars":%d}`, id, cut))))
	if part := testRgPartOf(read.Text, testScrubCutHidden); part != "" || !strings.HasSuffix(read.Text, " [REDACTE") {
		t.Fatalf("the window ends %q and shows %q of the value", read.Text[max(0, len(read.Text)-20):], part)
	}
}

// What a measured agent said and ran, of which the writer of the next draft reads a part, holds no hidden value.
func TestProgramTemplateEvalTrajectoryHidesAValue(t *testing.T) {
	ctx, agents, _, world, _ := newTemplateEvalAgentTest(t, ApprovalStatusApproved, harnessTextCall("The key is "+testScrubCutHidden+" here."))
	testScrubCutHide(t, world.harness)
	attempt, err := agents.Work(ctx, templateEvalTestRoom(0), "AGENTS.md", "Run make.\n", "Handle the error\n\nIt is dropped.")
	if err != nil {
		t.Fatal(err)
	}
	if part := testRgPartOf(attempt.trajectory, testScrubCutHidden); part != "" || !strings.Contains(attempt.trajectory, "[REDACTED") {
		t.Fatalf("the trajectory shows %q of the value: %q", part, attempt.trajectory)
	}
}
