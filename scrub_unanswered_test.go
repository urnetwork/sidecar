//go:build !js && !ios_extension && !sidecar_http

package sidecar

// What becomes of a value nobody has answered for (CO-75's "kept until you answer"; DESIGN-COMPUTE §37.7): where it is
// sealed as written, where it is its marker all the same, and what the person's answer changes.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A session's threads as a tool of an attached harness answers them, over store.
func SessionThreadsForTest(ctx context.Context, store *ThreadStore, source ThreadSource) ([]string, error) {
	harness := &Harness{clock: store.clock}
	harness.threads = &harnessThreads{harness: harness, store: store}
	return harness.SessionThreads(ctx, source, "")
}

// A redactor of a person's device with a list of its own.
func newTestUnansweredRedactor(t *testing.T, seed uint64) (*Redactor, *RedactionList) {
	t.Helper()
	list, redactor := newTestRedactionList(t, nil, seed), newTestRedactor(t)
	redactor.SetList(list, func() bool { return true })
	return redactor, list
}

// The person's one answer to everything the list asks.
func testAnswerAll(t *testing.T, list *RedactionList, answer string) {
	t.Helper()
	view, err := list.List()
	if err != nil {
		t.Fatal(err)
	}
	decisions := []*RedactionDecision{}
	for _, entry := range view.Entries {
		if entry.State == RedactionStateAsked {
			decisions = append(decisions, &RedactionDecision{EntryId: entry.Id, Answer: answer})
		}
	}
	if len(decisions) == 0 {
		t.Fatal("nothing is asked")
	}
	if _, err := list.Decide(decisions); err != nil {
		t.Fatal(err)
	}
}

// A new value is sealed as written while its one question is open, after "Redact" it is its marker and after "Keep" it
// stays, in every form it is met in. ur's own formats and private keys are markers from the first sight, with no
// question. No answer is asked for twice.
func TestScrubKeptUntilAnswered(t *testing.T) {
	token := testScrubToken("ghp_", testScrubAlnum, 36, 301)
	for _, row := range []struct {
		answer string
		kept   bool
	}{{answer: RedactionAnswerRedact}, {answer: RedactionAnswerKeep, kept: true}} {
		redactor, list := newTestUnansweredRedactor(t, 301)
		seal := func(text string, runId Id) string {
			sealed, _ := redactor.RedactAt(&RedactWhere{RunId: &runId, Place: "tool_result"}, []byte(text))
			return string(sealed)
		}
		text := "push with " + token + " now"
		first, second := NewId(), NewId()
		for _, runId := range []Id{first, first, second} {
			if sealed := seal(text, runId); sealed != text {
				t.Fatalf("before an answer sealed as %q", sealed)
			}
		}
		view, err := list.List()
		if err != nil || len(view.Entries) != 1 || view.Entries[0].State != RedactionStateAsked || len(view.Asks) != 1 || !view.Asks[0].Open() ||
			view.Asks[0].RunId == nil || *view.Asks[0].RunId != first {
			t.Fatalf("the one question: %+v, %v", view, err)
		}
		testAnswerAll(t, list, row.answer)
		for _, form := range []string{text, `{"command":"GH=` + token + `"}`} {
			sealed := seal(form, NewId())
			if row.kept && sealed != form || !row.kept && (strings.Contains(sealed, token) || !strings.Contains(sealed, "[REDACTED:github-pat:")) {
				t.Errorf("after %q sealed as %q", row.answer, sealed)
			}
		}
		if view, err := list.List(); err != nil || len(view.Entries) != 1 || len(view.Asks) != 1 || view.Asks[0].Open() {
			t.Errorf("after %q it is asked about again: %+v, %v", row.answer, view, err)
		}
	}

	redactor, list := newTestUnansweredRedactor(t, 302)
	own := map[string]string{"urn-api-key": testScrubToken("urn_", testScrubUpper, 52, 303), "private-key": "-----BEGIN " + "PRIVATE KEY-----\n" +
		strings.Repeat(testScrubToken("", testScrubAlnum, 64, 304)+"\n", 3) + "-----END " + "PRIVATE KEY-----"}
	for rule, value := range own {
		sealed, _ := redactor.Redact([]byte("it is " + value + "\n"))
		if bytes.Contains(sealed, []byte(value[len(value)/2:])) || !bytes.HasPrefix(sealed, []byte("it is [REDACTED:")) {
			t.Errorf("the %s is sealed as %q", rule, sealed)
		}
	}
	if view, err := list.List(); err != nil || len(view.Entries) != len(own) || len(view.Asks) != 0 ||
		slices.ContainsFunc(view.Entries, func(entry *RedactionEntry) bool { return entry.State != RedactionStateRedact }) {
		t.Errorf("ur's own formats: %+v, %v", view, err)
	}
}

// An entry of a kind that no replacement may stand for holds a value for good, so there it is its marker until the person
// keeps it, and so it is where RedactWhere.Masked asks for that.
func TestScrubUnansweredIsMaskedWhereNothingTakesItOut(t *testing.T) {
	redactor, list := newTestUnansweredRedactor(t, 305)
	token := testScrubToken("ghp_", testScrubAlnum, 36, 305)
	text := []byte("sent to " + token)
	seal := func() (string, string, string) {
		disclosed, _ := redactor.RedactKind(RecordKindDisclosure, text)
		answered, _ := redactor.RedactAt(&RedactWhere{Place: "tool_result", Masked: true}, text)
		written, _ := redactor.RedactKind(RecordKindSessionEntry, text)
		return string(disclosed), string(answered), string(written)
	}
	if replaced, _ := recordRedactedKind(RecordKindDisclosure); replaced {
		t.Fatal("a disclosure takes a replacement")
	}
	disclosed, answered, written := seal()
	if !strings.HasPrefix(disclosed, "sent to [REDACTED:github-pat:") || answered != disclosed || written != string(text) {
		t.Fatalf("before an answer: a disclosure %q, a tool's answer %q, a session entry %q", disclosed, answered, written)
	}
	testAnswerAll(t, list, RedactionAnswerKeep)
	if disclosed, answered, written = seal(); disclosed != string(text) || answered != string(text) || written != string(text) {
		t.Fatalf("kept: a disclosure %q, a tool's answer %q, a session entry %q", disclosed, answered, written)
	}
}

// A text sealed as written ends before a value that a cut would leave in part, one the person was asked about or kept: a
// later answer finds only whole ones (§37.8's cut row).
func TestScrubCutEndsBeforeAValue(t *testing.T) {
	redactor, list := newTestUnansweredRedactor(t, 306)
	token := testScrubToken("ghp_", testScrubAlnum, 36, 306)
	opening := "set größe to "
	text := []byte(opening + token + " and go on")
	if sealed, _ := redactor.Redact(text); !bytes.Equal(sealed, text) {
		t.Fatalf("sealed as %q", sealed)
	}
	ends := func(when string) {
		t.Helper()
		start, end := len(opening), len(opening)+len(token)
		for at := 0; at <= len(text); at++ {
			want := at
			if start < at && at < end {
				want = start
			}
			if got := redactor.WholeEnd(text, at); got != want {
				t.Fatalf("%s, a cut at %d ends at %d, not %d", when, at, got, want)
			}
		}
	}
	ends("asked about")
	testAnswerAll(t, list, RedactionAnswerKeep)
	ends("kept")
	if redactor.SetList(nil, nil); redactor.WholeEnd(text, len(opening)+5) != len(opening)+5 {
		t.Error("with no list a cut moved")
	}
}

// A run's prompts wait for its next context entry. The one that a cut would leave a value of in part ends before it, and
// one the person redacted a value of meanwhile is written with the marker.
func TestHarnessPromptsAreSealedAsTheListStands(t *testing.T) {
	token := testScrubToken("ghp_", testScrubAlnum, 36, 307)
	first := "use " + token + " here"
	room := DefaultRecordBodySettings().ContextPromptByteCount
	for _, row := range []struct {
		name   string
		answer string
	}{{name: "unanswered"}, {name: "redacted", answer: RedactionAnswerRedact}} {
		world := newHarnessRecordTestWorld(t, nil, nil)
		list := newTestRedactionList(t, nil, 307)
		world.sessions.redactor.SetList(list, func() bool { return true })
		world.router.script(harnessTextCall("first"), harnessTextCall("second"), harnessTextCall("third"))
		agent := world.agent(t, &HarnessAgentSpec{Name: "switcher"})
		filling := strings.Repeat("x", room-len(first)-10) + " "
		for _, prompt := range []string{first, filling + token + " again"} {
			harnessPromptIdle(t, agent, prompt)
			if err := agent.WaitForIdle(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if row.answer != "" {
			testAnswerAll(t, list, row.answer)
		}
		if err := agent.SetModel("chutes-kimi-3-high"); err != nil {
			t.Fatal(err)
		}
		harnessPromptIdle(t, agent, "three")
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		contexts, _ := world.record.ofKind(RecordKindContext)
		if len(contexts) != 2 {
			t.Fatalf("%s: %d contexts", row.name, len(contexts))
		}
		body := harnessRecordBody(t, contexts[1], &protocol.ContextBody{})
		if err := RecordBodyValidate(RecordKindContext, body); err != nil {
			t.Fatalf("%s: the record refuses the context: %v", row.name, err)
		}
		prompts := body.GetPrompts()
		if len(prompts) != 3 || strings.Contains(prompts[1], "ghp_") || !strings.HasPrefix(filling, prompts[1]) || prompts[2] != "three" {
			t.Fatalf("%s: the context entry holds %q", row.name, prompts)
		}
		if masked := !strings.Contains(prompts[0], token) && strings.HasPrefix(prompts[0], "use [REDACTED:github-pat:"); masked != (row.answer != "") ||
			!masked && prompts[0] != first {
			t.Errorf("%s: the first prompt is sealed as %q", row.name, prompts[0])
		}
	}
}

// What a refining run's trial leaves is sealed in its session as written and cut to its limit, so it ends before a value
// that would stand there in part: a Redact later finds only whole ones. A shorter one is sealed whole.
func TestRefineReceiptEndsBeforeAValue(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	world.sessions.redactor.SetList(newTestRedactionList(t, nil, 310), func() bool { return true })
	agent := world.agent(t, &HarnessAgentSpec{Name: "refiner"}).(*harnessAgent)
	token := testScrubToken("ghp_", testScrubAlnum, 36, 310)
	filling := strings.Repeat("x", agent.harness.settings.RefineByteCount-11) + " "
	for answer, want := range map[string]string{filling + token + " at last": filling, "push with " + token: "push with " + token} {
		trial := &harnessRefineTrial{}
		if err := trial.finish(agent, answer); err != nil {
			t.Fatal(err)
		}
		if trial.receipt != want {
			t.Errorf("an answer of %d bytes is sealed as %d, ending %q", len(answer), len(trial.receipt), trial.receipt[max(0, len(trial.receipt)-50):])
		}
	}
}

// A thread's words end before a value a cut would leave in part, as any text sealed as written does.
func TestScrubThreadCutEndsBeforeAValue(t *testing.T) {
	redactor, _ := newTestUnansweredRedactor(t, 308)
	token := testScrubToken("ghp_", testScrubAlnum, 36, 308)
	store := newThreadStoreOn(&threadRecordLog{record: &SidecarRecord{writer: &recordWriter{}}, redactor: redactor}, nil, nil)
	limit := store.Settings().TitleMaxCharCount
	opening := "Ünter " + strings.Repeat("x", limit-20) + " "
	item := &Thread{Kind: ThreadKindQuestion, What: ThreadWhatAsk, Source: ThreadSource{Kind: ThreadSourceSession}, Next: "try " + token}
	store.redactWords(item)
	if item.Next != "try "+token {
		t.Errorf("a whole value nobody answered for reads %q", item.Next)
	}
	words, _ := store.cutWords(opening+token+" or not?", limit)
	if want := strings.TrimSpace(opening); strings.TrimSpace(strings.TrimSuffix(words, "…")) != want || !strings.HasSuffix(words, "…") {
		t.Errorf("cut as %q", words)
	}
}

// A copy that leaves is named in a disclosure for good, so where it went is told with a marker for a value nobody answered
// for, and a file whose own name holds one is not given out. Its save is, in entries the person's answer reaches.
func TestScrubUnansweredFileNameIsNotDisclosed(t *testing.T) {
	redactor, list := newTestUnansweredRedactor(t, 309)
	hash := sha256.Sum256([]byte("content"))
	name := "keys/" + testScrubToken("ghp_", testScrubAlnum, 36, 309)
	link := &protocol.FileLink{Where: 1, Path: name, FileId: NewId().Bytes(), RepoId: NewId().Bytes(), RefId: NewId().Bytes(), Sha256: hash[:], Version: 1}
	saved := &fileEditorVersion{path: name, link: link, token: fileVersionToken(link)}
	if held, err := filePersonLink(saved, 3, redactor); err != nil || held.GetPath() != name {
		t.Errorf("the save of the file: %v, %v", held, err)
	}
	if held, err := filePersonLink(saved, 8, redactor); !errors.Is(err, errHarnessDesignNotAllowed) {
		t.Errorf("a copy of the file goes out as %v, %v", held, err)
	}
	folder := name[len("keys/"):]
	if target := fileDisclosureTarget(redactor, "To  "+folder); !strings.HasPrefix(target, "To [REDACTED:github-pat:") {
		t.Errorf("the copy went to %q", target)
	}
	testAnswerAll(t, list, RedactionAnswerKeep)
	if target := fileDisclosureTarget(redactor, "To  "+folder); target != "To "+folder {
		t.Errorf("kept, the copy went to %q", target)
	}
	if held, err := filePersonLink(saved, 8, redactor); err != nil || held.GetPath() != name {
		t.Errorf("kept, a copy of the file: %v, %v", held, err)
	}
}
