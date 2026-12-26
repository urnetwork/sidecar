//go:build !js && !ios && !android && !sdk_mobile_bind

// QD-900's prompts in the record: each UserPromptSubmit writes its prompt, redacted, in a stage 2 context entry of its
// own as it arrives, carrying the run's title, a session title winning over the first prompt's line; only the run's
// first RunCardPromptByteCount of prompts is written, joined one a line as a card joins them; nothing unredacted is
// written, a secret across the budget's cut included; and ingestCut keeps a rune whole, so a title or prompt cut
// inside a rune still seals (its regression test).

package mcp

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The context drafts that carry prompts, in order.
func testPromptedContexts(env *ingestTestEnv) []*protocol.ContextBody {
	prompted := []*protocol.ContextBody{}
	for _, draft := range env.writer.of(sidecar.RecordKindContext) {
		if body := draft.Body.(*protocol.ContextBody); len(body.Prompts) != 0 {
			prompted = append(prompted, body)
		}
	}
	return prompted
}

// Each prompt, as it arrives, is a stage 2 context entry of its own holding it whole, a full restatement carrying the
// run's harness, model and title, the title the first prompt's first line; the run's capture holds the same prompts one
// a line. A restatement with no prompt carries none.
func TestPromptsWrittenAsTheyArrive(t *testing.T) {
	env := newIngestTestEnv(t)
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	if err := harness.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	prompts := []string{"Split the parser\ninto two files", "keep the old names", "and add the tests"}
	for i, prompt := range prompts {
		if err := harness.Hook(harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": prompt})); err != nil {
			t.Fatal(err)
		}
		if prompted := testPromptedContexts(env); len(prompted) != i+1 {
			t.Fatalf("after prompt %d: %d prompted entries", i+1, len(prompted))
		}
	}
	contexts := env.writer.of(sidecar.RecordKindContext)
	if len(contexts) != 1+len(prompts) || len(contexts[0].Body.(*protocol.ContextBody).Prompts) != 0 {
		t.Fatalf("%d context entries, the first carrying prompts %v", len(contexts), contexts[0].Body.(*protocol.ContextBody).Prompts)
	}
	for i, body := range testPromptedContexts(env) {
		if body.Stage != 2 || !slices.Equal(body.Prompts, []string{prompts[i]}) || body.Title != "Split the parser" ||
			body.Harness != sidecartest.FakeHarnessClaudeCode || body.Model != "test-model" {
			t.Errorf("prompt %d's entry: %+v", i+1, body)
		}
	}
	runId := env.runOf("claude", "s1")
	if capture := env.ingest.Capture(env.networkId, runId); capture.Prompts != strings.Join(prompts, "\n") {
		t.Errorf("the capture's prompts %q", capture.Prompts)
	}
	if env.hasGap(runId, sidecar.RecordCoverageGapMissedEvent) {
		t.Error("a prompt's entry was refused")
	}
}

// A busy daemon reads a hook's event once the hook has left (§16.7; REC-6), so nothing names its process any more: the
// prompt is in its session's run all the same, which is neither tainted nor short of an event for it.
func TestPromptOfAHookThatLeft(t *testing.T) {
	env := newIngestTestEnv(t)
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	if err := harness.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	left := harness.ShellChild("ur")
	env.table.Exit(left.Identity.Pid)
	if err := harness.HookFrom(left, harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": "Split the parser"})); err != nil {
		t.Fatal(err)
	}
	prompted := testPromptedContexts(env)
	if len(prompted) != 1 || !slices.Equal(prompted[0].Prompts, []string{"Split the parser"}) || !slices.Equal(prompted[0].SessionIds, []string{"s1"}) {
		t.Fatalf("the prompted entries %+v", prompted)
	}
	if file := env.runFile(env.runOf("claude", "s1")); file.Tainted || len(file.Gaps) != 0 {
		t.Errorf("the run is tainted %t with the gaps %v", file.Tainted, file.Gaps)
	}
}

// Claude Code's session_title, set by --name or /rename, is the run's title, and a prompt's entry carries it rather
// than the prompt's own first line (§16.7's title row).
func TestPromptEntriesCarryTheSessionTitle(t *testing.T) {
	env := newIngestTestEnv(t)
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	if err := harness.Hook(harness.Payload("s1", "SessionStart", map[string]any{"source": "startup", "model": "test-model", "session_title": "Named by the person"})); err != nil {
		t.Fatal(err)
	}
	if err := harness.Hook(harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": "Not the title"})); err != nil {
		t.Fatal(err)
	}
	prompted := testPromptedContexts(env)
	if len(prompted) != 1 || prompted[0].Title != "Named by the person" || !slices.Equal(prompted[0].Prompts, []string{"Not the title"}) {
		t.Fatalf("the prompt's entry: %+v", prompted)
	}
}

// Only the run's first RunCardPromptByteCount of prompts is written, joined one a line as a card joins them: the
// prompt that crosses the bound is cut to what is left, and one past it writes nothing, so the entries' prompts, joined,
// never pass a card's bound and every entry is within the format's cap. A restart keeps the count.
func TestPromptsStopAtTheCardBound(t *testing.T) {
	env := newIngestTestEnv(t)
	bound := env.server.settings.Ingest.RunCardPromptByteCount
	if bound != 2*1024 || bound > sidecar.DefaultRecordBodySettings().ContextPromptByteCount {
		t.Fatalf("the capture's bound %d against the format's %d", bound, sidecar.DefaultRecordBodySettings().ContextPromptByteCount)
	}
	harness := env.harnessIn(sidecartest.FakeHarnessCodex)
	first := strings.Repeat("a", bound-48)
	if err := harness.Hook(harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": first})); err != nil {
		t.Fatal(err)
	}
	env.restartIngest()
	harness = env.harnessIn(sidecartest.FakeHarnessCodex)
	for _, prompt := range []string{strings.Repeat("b", 100), "past the bound"} {
		if err := harness.Hook(harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": prompt})); err != nil {
			t.Fatal(err)
		}
	}
	prompted := testPromptedContexts(env)
	// 48 B were left: the line that joins it, then 47 of the second prompt's
	if len(prompted) != 2 || !slices.Equal(prompted[0].Prompts, []string{first}) || !slices.Equal(prompted[1].Prompts, []string{strings.Repeat("b", 47)}) {
		t.Fatalf("the prompted entries: %d", len(prompted))
	}
	joined := []string{}
	for _, body := range prompted {
		joined = append(joined, body.Prompts...)
	}
	runId := env.runOf("codex", "s1")
	capture := env.ingest.Capture(env.networkId, runId)
	if text := strings.Join(joined, "\n"); len(text) != bound || capture.Prompts != text {
		t.Errorf("the entries' prompts, joined, are %d bytes; the capture's %d", len(text), len(capture.Prompts))
	}
	if env.hasGap(runId, sidecar.RecordCoverageGapMissedEvent) {
		t.Error("a prompt's entry was refused")
	}
}

// Nothing unredacted is written: a prompt's secret becomes the redactor's marker in its entry and the capture, and a
// secret that crosses the bound's cut is redacted whole before the cut, so no part of it is written.
func TestPromptsNeverUnredacted(t *testing.T) {
	env := newIngestTestEnv(t)
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	if err := harness.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	if err := harness.Hook(harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": "deploy with " + ingestTestSecret + " now"})); err != nil {
		t.Fatal(err)
	}
	bound := env.server.settings.Ingest.RunCardPromptByteCount
	filler := strings.Repeat("f", bound-len(testPromptedContexts(env)[0].Prompts[0])-1-18)
	if err := harness.Hook(harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": filler})); err != nil {
		t.Fatal(err)
	}
	// 17 B are left after the line that joins it: the secret's first 17 bytes, had the cut come first
	if err := harness.Hook(harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": ingestTestSecret + " tail"})); err != nil {
		t.Fatal(err)
	}
	prompted := testPromptedContexts(env)
	if len(prompted) != 3 {
		t.Fatalf("%d prompted entries", len(prompted))
	}
	if !strings.Contains(prompted[0].Prompts[0], "[REDACTED:") || len(prompted[2].Prompts[0]) != 17 || !strings.HasPrefix(prompted[2].Prompts[0], "[REDACTED:") {
		t.Errorf("the redacted prompts %q and %q", prompted[0].Prompts[0], prompted[2].Prompts[0])
	}
	for _, draft := range env.writer.drafts {
		encoded, err := proto.Marshal(draft.Body)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(encoded, []byte(ingestTestSecret)) || bytes.Contains(encoded, []byte(ingestTestSecret[:17])) {
			t.Errorf("a %s entry holds the secret or its start", draft.Kind)
		}
	}
	capture := env.ingest.Capture(env.networkId, env.runOf("claude", "s1"))
	if strings.Contains(capture.Prompts, ingestTestSecret[:17]) || strings.Contains(capture.Title, ingestTestSecret[:17]) {
		t.Errorf("the capture holds the secret: %q", capture.Title)
	}
	if !env.hasGap(env.runOf("claude", "s1"), sidecar.RecordCoverageGapRedaction) {
		t.Error("no redaction gap")
	}
}

// ingestCut keeps a rune whole: a cut inside a rune, or just past a whole one, ends at a rune's start, so a cut string
// is valid UTF-8; bytes that are no UTF-8 are cut where asked, and a non-positive count cuts everything.
func TestIngestCutKeepsRunesWhole(t *testing.T) {
	cases := []struct {
		text      string
		byteCount int64
		want      string
		cut       bool
	}{
		{text: "a€b", byteCount: 5, want: "a€b", cut: false},
		{text: "a€b", byteCount: 4, want: "a€", cut: true},
		{text: "a€b", byteCount: 3, want: "a", cut: true},
		{text: "a€b", byteCount: 2, want: "a", cut: true},
		{text: "a€b", byteCount: 1, want: "a", cut: true},
		{text: "aé", byteCount: 2, want: "a", cut: true},
		{text: "a😀", byteCount: 4, want: "a", cut: true},
		{text: "a😀b", byteCount: 5, want: "a😀", cut: true},
		{text: "\x80\x80\x80\x80\x80\x80", byteCount: 4, want: "\x80\x80\x80\x80", cut: true},
		{text: "abc", byteCount: 0, want: "", cut: true},
		{text: "abc", byteCount: -1, want: "", cut: true},
	}
	for _, c := range cases {
		got, cut := ingestCut([]byte(c.text), c.byteCount)
		if string(got) != c.want || cut != c.cut {
			t.Errorf("%q cut at %d: %q, %v; want %q, %v", c.text, c.byteCount, got, cut, c.want, c.cut)
		}
		if utf8.ValidString(c.text) && !utf8.Valid(got) {
			t.Errorf("%q cut at %d is no UTF-8: %q", c.text, c.byteCount, got)
		}
	}
}

// The regression on the hook path: a first prompt whose line crosses the title's 120 B inside a rune, and a later one
// crossing the prompts' bound inside a rune, each still seal: the title and the prompt end before the rune, and no
// entry is refused. With ingestCut leaving a rune's lead byte, the title was no UTF-8, every context entry carrying it
// failed to marshal, and each was a missed_event.
func TestPromptCutInsideARuneStillSeals(t *testing.T) {
	env := newIngestTestEnv(t)
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	if err := harness.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	first := strings.Repeat("a", 119) + "é and more"
	if err := harness.Hook(harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": first})); err != nil {
		t.Fatal(err)
	}
	bound := env.server.settings.Ingest.RunCardPromptByteCount
	// one byte is left for the third prompt, inside its first rune
	second := strings.Repeat("s", bound-len(first)-1-2)
	third := "€uro"
	for _, prompt := range []string{second, third} {
		if err := harness.Hook(harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": prompt})); err != nil {
			t.Fatal(err)
		}
	}
	runId := env.runOf("claude", "s1")
	if env.hasGap(runId, sidecar.RecordCoverageGapMissedEvent) {
		t.Fatal("an entry was refused")
	}
	prompted := testPromptedContexts(env)
	if len(prompted) != 2 || prompted[0].Title != strings.Repeat("a", 119) || !slices.Equal(prompted[0].Prompts, []string{first}) ||
		!slices.Equal(prompted[1].Prompts, []string{second}) {
		t.Fatalf("the prompted entries %d", len(prompted))
	}
	if capture := env.ingest.Capture(env.networkId, runId); !utf8.ValidString(capture.Title) || !utf8.ValidString(capture.Prompts) {
		t.Errorf("the capture is no UTF-8: %q", capture.Title)
	}
}

// A value the person has not answered for is sealed as written (CO-75), so a cut ends before one it would leave in part:
// no later answer finds half a value. The title and the prompts a run keeps go by the list as it stands at each entry, so
// one the person redacts leaves them too.
func TestUnansweredValueIsWholeOrMissingWhereATextIsCut(t *testing.T) {
	env := newIngestTestEnv(t)
	list, err := sidecar.NewRedactionList(nil)
	if err != nil {
		t.Fatal(err)
	}
	env.redactor.SetList(list, func() bool { return true })
	token := "ghp_" + strings.Join([]string{"Vb7Nk2Xs9Qd4", "Lm3Tz8Rw6Fh1", "Gc5Jp0Ya2Ue7"}, "")
	settings := env.server.settings.Ingest
	settings.ContextTitleByteCount = 30
	settings.PayloadByteCount = 1024
	settings.RunCardPromptByteCount = 100
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	env.writeTranscript("s1", `{"text":"`+strings.Repeat("y", 990)+" "+token+`"}`+"\n")
	if err := harness.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	prompt := "push it with " + token
	for _, payload := range [][]byte{
		harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": prompt}),
		harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": "and then once more with " + token}),
		harness.Payload("s1", "PostToolUse", map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": "make"},
			"tool_response": strings.Repeat("z", 930) + " " + token + " " + token, "tool_use_id": "toolu_1"}),
	} {
		if err := harness.Hook(payload); err != nil {
			t.Fatal(err)
		}
	}
	runId := env.runOf("claude", "s1")
	whole := 0
	for _, draft := range env.writer.drafts {
		body, err := proto.Marshal(draft.Body)
		if err != nil {
			t.Fatal(err)
		}
		whole += bytes.Count(body, []byte(token))
		if bytes.Contains(bytes.ReplaceAll(body, []byte(token), nil), []byte(token[:5])) {
			t.Errorf("a %s holds a part of the value", draft.Kind)
		}
	}
	prompted := testPromptedContexts(env)
	if whole == 0 || len(prompted) != 2 || prompted[0].Title != "push it with " || !slices.Equal(prompted[0].Prompts, []string{prompt}) ||
		!slices.Equal(prompted[1].Prompts, []string{"and then once more with "}) {
		t.Fatalf("the value stands whole %d times, the prompts are %+v", whole, prompted)
	}
	if capture := env.ingest.Capture(env.networkId, runId); !strings.Contains(capture.Prompts, token) {
		t.Fatalf("before an answer the run keeps %q", capture.Prompts)
	}

	// a title that fits holds the value as written until the person redacts it
	settings.ContextTitleByteCount = 120
	if err := harness.Hook(harness.Payload("s2", "UserPromptSubmit", map[string]any{"prompt": prompt})); err != nil {
		t.Fatal(err)
	}
	if prompted = testPromptedContexts(env); len(prompted) != 3 || prompted[2].Title != prompt {
		t.Fatalf("before an answer the title is %+v", prompted[len(prompted)-1])
	}
	view, err := list.List()
	if err != nil || len(view.Entries) != 1 {
		t.Fatalf("the list holds %+v, %v", view, err)
	}
	if _, err := list.Decide([]*sidecar.RedactionDecision{{EntryId: view.Entries[0].Id, Answer: sidecar.RedactionAnswerRedact}}); err != nil {
		t.Fatal(err)
	}
	if err := harness.Hook(harness.Payload("s2", "UserPromptSubmit", map[string]any{"prompt": "go on"})); err != nil {
		t.Fatal(err)
	}
	prompted = testPromptedContexts(env)
	if len(prompted) != 4 || !slices.Equal(prompted[3].Prompts, []string{"go on"}) || !strings.HasPrefix(prompted[3].Title, "push it with [REDACTED:github-pat:") {
		t.Fatalf("after the answer the entry reads %+v", prompted[len(prompted)-1])
	}
	if capture := env.ingest.Capture(env.networkId, env.runOf("claude", "s2")); strings.Contains(capture.Title+capture.Prompts, token) ||
		!strings.HasSuffix(capture.Prompts, "\ngo on") {
		t.Errorf("after the answer the run keeps %q, %q", capture.Title, capture.Prompts)
	}
}
