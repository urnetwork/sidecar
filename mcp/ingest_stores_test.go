//go:build !js && !ios && !android && !sdk_mobile_bind

// What the capture tells of attached harnesses' own files, and how it reads on after the person has one rewritten
// (DESIGN-COMPUTE §37.13; D-SCRUB-8). Fixture folders alone: no harness's real folder is named.

package mcp

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Records what the capture tells.
type testIngestStores struct {
	sessions []*sidecar.HarnessStoreSession
	noteErr  error
}

// See ingestStoreNetwork.
func (self *testIngestStores) NoteHarnessStoreSession(session *sidecar.HarnessStoreSession) error {
	self.sessions = append(self.sessions, session)
	return self.noteErr
}

// Each hook tells the network of its session, the transcript it names, the harness's own process and its end; a network
// that can't take it costs the capture nothing.
func TestIngestNotesASessionsOwnFiles(t *testing.T) {
	env := newIngestTestEnv(t)
	stores := &testIngestStores{noteErr: errors.New("no list")}
	env.network.stores = stores
	path := env.writeTranscript("s1", "{\"n\":1}\n")
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	harness.SessionStart("s1", "startup")
	harness.Hook(harness.Payload("s1", "Stop", nil))
	harness.SessionEnd("s1", "exit")
	if len(stores.sessions) != 3 {
		t.Fatalf("%d hooks were told of", len(stores.sessions))
	}
	for i, session := range stores.sessions {
		if session.Harness != "claude" || session.SessionId != "s1" || session.TranscriptPath != path || session.Process != harness.Process().Identity ||
			session.Processes == nil || session.Ended != (i == 2) {
			t.Errorf("hook %d told of %+v", i, session)
		}
	}
	if transcripts := env.writer.of(sidecar.RecordKindTranscript); len(transcripts) != 1 {
		t.Errorf("%d transcript entries were captured", len(transcripts))
	}
}

// A transcript the person had rewritten keeps its lines and moves its bytes: the capture reads on from the line it had
// reached, neither twice nor past one, and counts no gap, after a restart too. Nothing tells it: another network of the
// computer may have asked for the rewrite.
func TestIngestReadsOnAfterARewrite(t *testing.T) {
	env := newIngestTestEnv(t)
	path := env.writeTranscript("s1", "{\"text\":\"a long value\"}\n{\"text\":\"a long value\"}\n")
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	harness.SessionStart("s1", "startup")
	runId := env.runOf("claude", "s1")
	harness.Hook(harness.Payload("s1", "Stop", nil))
	rewrite := func(content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	captured := func(count int, firstLine uint64, lines string) {
		t.Helper()
		transcripts := env.writer.of(sidecar.RecordKindTranscript)
		if len(transcripts) != count {
			t.Fatalf("%d transcript entries, not %d", len(transcripts), count)
		}
		if body := transcripts[count-1].Body.(*protocol.TranscriptBody); body.FirstLine != firstLine || string(body.Lines) != lines {
			t.Errorf("the capture read on with line %d: %q", body.FirstLine, body.Lines)
		}
	}
	captured(1, 1, "{\"text\":\"a long value\"}\n{\"text\":\"a long value\"}\n")

	// shorter than the byte it had reached
	rewrite("{\"text\":\"[-]\"}\n{\"text\":\"[-]\"}\n{\"n\":3}\n")
	harness.Hook(harness.Payload("s1", "Stop", nil))
	captured(2, 3, "{\"n\":3}\n")
	// longer, across a restart, a line half written at its end
	rewrite("{\"text\":\"[a much longer marker]\"}\n{\"text\":\"[a much longer marker]\"}\n{\"n\":3}\n{\"n\":4}\n{\"half")
	env.restartIngest()
	harness = env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	harness.Hook(harness.Payload("s1", "Stop", nil))
	captured(3, 4, "{\"n\":4}\n")
	// the same bytes again say nothing new
	harness.Hook(harness.Payload("s1", "Stop", nil))
	captured(3, 4, "{\"n\":4}\n")
	if env.hasGap(runId, sidecar.RecordCoverageGapMissedEvent) {
		t.Error("a rewrite of the person's own counts as a missed event")
	}

	// fewer lines than it had read is no such rewrite: the capture starts over and says so
	rewrite("{\"n\":9}\n")
	harness.Hook(harness.Payload("s1", "Stop", nil))
	captured(4, 1, "{\"n\":9}\n")
	if !env.hasGap(runId, sidecar.RecordCoverageGapMissedEvent) {
		t.Error("a transcript that lost lines left no gap")
	}
}

// A line past the cap that is still being written waits for its newline, so it is one line, and every line after it is
// found again by its number.
func TestIngestLongLineWaitsForItsEnd(t *testing.T) {
	env := newIngestTestEnv(t)
	env.server.settings.Ingest.PayloadByteCount = 1024
	long := "{\"long\":\"" + strings.Repeat("y", 3000)
	path := env.writeTranscript("s1", "{\"n\":1}\n"+long)
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	harness.SessionStart("s1", "startup")
	harness.Hook(harness.Payload("s1", "Stop", nil))
	if transcripts := env.writer.of(sidecar.RecordKindTranscript); len(transcripts) != 1 {
		t.Fatalf("half a line was captured: %d entries", len(transcripts))
	}
	for _, more := range []string{"\"}\n{\"n\":3}\n", "{\"n\":4}\n"} {
		file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, err = file.WriteString(more)
		if err := errors.Join(err, file.Close()); err != nil {
			t.Fatal(err)
		}
		harness.Hook(harness.Payload("s1", "Stop", nil))
		// the next tail finds its place by line
		env.restartIngest()
		harness = env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	}
	firsts := []uint64{}
	for _, entry := range env.writer.of(sidecar.RecordKindTranscript) {
		body := entry.Body.(*protocol.TranscriptBody)
		firsts = append(firsts, body.FirstLine)
		if body.Truncated != (body.FirstLine == 2) {
			t.Errorf("line %d is cut: %v", body.FirstLine, body.Truncated)
		}
	}
	if !slices.Equal(firsts, []uint64{1, 2, 3, 4}) {
		t.Errorf("the captured lines are %v", firsts)
	}
}

// A line's place is found across reads of any size.
func TestIngestLineOffset(t *testing.T) {
	path := t.TempDir() + "/lines"
	content := "one\n\nthree is long\nfour"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	for _, bufferByteCount := range []int{1, 3, 4, 1024} {
		for line, want := range map[uint64]int{0: 0, 1: 0, 2: 4, 3: 5, 4: strings.Index(content, "four")} {
			if offset, found, err := ingestLineOffset(file, line, bufferByteCount); err != nil || !found || offset != int64(want) {
				t.Errorf("line %d by %d bytes is at %d, %t, %v", line, bufferByteCount, offset, found, err)
			}
		}
		if _, found, err := ingestLineOffset(file, 5, bufferByteCount); found || err != nil {
			t.Errorf("a line past the last was found: %v", err)
		}
	}
}

// The kinds of copy the one entry of the env's list is known to have gone to, each with whether it may only have.
func ingestVendorCopies(t *testing.T, list *sidecar.RedactionList) []string {
	t.Helper()
	copies := []string{}
	for _, sent := range ingestSentEntry(t, list).SentTo {
		if sent.Kind == sidecar.RedactionSentToHarness {
			continue
		}
		word := sent.Kind + " " + sent.Provider
		if sent.Possible {
			word += " perhaps"
		}
		copies = append(copies, word)
	}
	slices.Sort(copies)
	return copies
}

// What a harness's vendor keeps of a session is named where the harness says so in its own lines, for what the session
// met before too, and never for a tool's output that reads the same.
func TestIngestNamesTheVendorsCopies(t *testing.T) {
	setup := func(kind string) (*ingestTestEnv, *sidecartest.FakeHarness, *sidecar.RedactionList) {
		env := newIngestTestEnv(t)
		list, err := sidecar.NewRedactionList(nil)
		if err != nil {
			t.Fatal(err)
		}
		env.redactor.SetList(list, func() bool { return true })
		return env, env.harnessIn(kind), list
	}
	env, harness, list := setup(sidecartest.FakeHarnessClaudeCode)
	lines := "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"use " + ingestTestSecret + "\"}}\n" +
		"{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":[{\"type\":\"tool_result\",\"content\":\"<command-name>/feedback</command-name> bridge_status\"}]}}\n"
	path := env.writeTranscript("s1", lines)
	harness.SessionStart("s1", "startup")
	harness.Hook(harness.Payload("s1", "Stop", nil))
	if copies := ingestVendorCopies(t, list); len(copies) != 0 {
		t.Errorf("a session on this device alone went to %q", copies)
	}
	lines += "{\"type\":\"system\",\"subtype\":\"bridge_status\",\"content\":\"on\"}\n" +
		"{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"<command-name>/feedback</command-name>\"}}\n"
	if err := os.WriteFile(path, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	harness.Hook(harness.Payload("s1", "Stop", nil))
	if copies := ingestVendorCopies(t, list); !slices.Equal(copies, []string{"feedback Anthropic perhaps", "synced Anthropic"}) {
		t.Errorf("a synced session whose feedback was sent went to %q", copies)
	}

	_, harness, list = setup(sidecartest.FakeHarnessCopilot)
	harness.SessionStart("c1", "startup")
	harness.Hook(harness.Payload("c1", "userPromptSubmitted", map[string]any{"prompt": "use " + ingestTestSecret}))
	if copies := ingestVendorCopies(t, list); !slices.Equal(copies, []string{"synced GitHub perhaps"}) {
		t.Errorf("a Copilot CLI session went to %q", copies)
	}
}
