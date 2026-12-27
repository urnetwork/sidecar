//go:build !ios_extension && !sidecar_http && !js

// A value the vault holds as written because nobody had answered for it (CO-75's "kept until you answer"; DESIGN-COMPUTE
// §37.7, §37.9; INTEGRATION.md SCRUB-1, SCRUB-3 and SCRUB-5), over scrub_rewrite_test.go's world.

package sidecar_test

import (
	"crypto/rand"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The person's answer to one of the device's values, by the rule's last characters of value.
func (self *testShareDevice) answer(value string, answer string) {
	self.t.Helper()
	for _, entry := range self.view().Entries {
		if entry.State == sidecar.RedactionStateAsked && strings.HasSuffix(value, entry.LastCharacters) && entry.LastCharacters != "" {
			if _, err := self.list.Decide([]*sidecar.RedactionDecision{{EntryId: entry.Id, Answer: answer}}); err != nil {
				self.t.Fatal(err)
			}
			return
		}
	}
	self.t.Fatal("the value is not asked about")
}

// What was sealed as written before the person answered is gone from the vault on every device once they hide it, on the
// bytes of every body that still opens, and what they keep stays as it was. A private key was never sealed as written.
// Neither device asks about either value again.
func TestRedactionOfValuesKeptUntilAnswered(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop, phone := world.shareDevice(1, nil), world.shareDevice(2, nil)
	world.admit(laptop.testRecordDevice)
	if err := phone.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	hidden, kept, own := testShareToken(31), testShareToken(32), testSharePrivateKey(33)
	runId := sidecar.NewId()
	world.runs.StartRun(runId)
	text := "push with " + hidden + ", read with " + kept + "\n"
	sealed := laptop.seal(text+own, runId)
	if !strings.HasPrefix(sealed, text+"[REDACTED:") || strings.Contains(sealed, "-----BEGIN") {
		t.Fatalf("before an answer sealed as %q", sealed)
	}
	refs := laptop.write(testRecordNote(&runId, sealed), testRecordNote(&runId, laptop.seal("again "+hidden, runId)))
	for _, device := range []*testShareDevice{laptop, phone} {
		if held := testShareNote(t, device.shown(refs[0].EntryId)); held != sealed {
			t.Fatalf("before an answer a device reads %q", held)
		}
	}
	if laptop.openAsks() != 1 {
		t.Fatalf("%d questions for one run", laptop.openAsks())
	}

	laptop.answer(hidden, sidecar.RedactionAnswerRedact)
	laptop.answer(kept, sidecar.RedactionAnswerKeep)
	testShareSettle(5, laptop, phone)
	want := strings.Split(sealed, hidden)
	for _, device := range []*testShareDevice{laptop, phone} {
		first, second := device.shown(refs[0].EntryId), device.shown(refs[1].EntryId)
		held := testShareNote(t, first)
		if first.State != sidecar.RecordEntryRedacted || strings.Contains(held, hidden) || !strings.HasPrefix(held, want[0]+"[REDACTED:github-pat:") ||
			!strings.HasSuffix(held, want[1]) || !strings.Contains(held, kept) {
			t.Fatalf("after the answers a device reads %s: %q", first.State, held)
		}
		if again := testShareNote(t, second); second.State != sidecar.RecordEntryRedacted || !strings.HasPrefix(again, "again [REDACTED:github-pat:") {
			t.Fatalf("after the answers the second entry reads %s: %q", second.State, again)
		}
		other := sidecar.NewId()
		if now := device.seal(text, other); strings.Contains(now, hidden) || !strings.Contains(now, kept) {
			t.Fatalf("after the answers sealed as %q", now)
		}
		if view := device.view(); device.openAsks() != 0 || view.HistoryRewritePending {
			t.Fatalf("%d questions stand open, the rewrite is pending %t", device.openAsks(), view.HistoryRewritePending)
		}
	}
	if erasures := world.requireGone(hidden, laptop, phone); len(erasures) == 0 {
		t.Fatal("nothing was erased")
	}
	world.requireGone(own, laptop, phone)
	testShareAlarms(t, laptop.testRecordDevice, phone.testRecordDevice)
}

// A result that a tool of an attached session gives its model is refused whole for one token in it. A value that waits
// for an answer, which the vault holds as written, is its marker in a query's rows and in a thread's line, and stands
// there as written once the person keeps it.
func TestKeptValueIsItsMarkerInAToolsAnswer(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop := world.shareDevice(1, nil)
	redactor, err := sidecar.NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	redactor.SetList(laptop.list, func() bool { return true })
	laptop.record.RedactForTest(redactor)
	threads := testThreadStore(t, laptop.record)
	folder, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	token := testShareToken(34)
	runId := sidecar.NewId()
	world.runs.StartRun(runId)
	note := "the deploy key is " + token
	laptop.write(testRecordNote(&runId, laptop.seal(note, runId)))
	source := sidecar.ThreadSource{Kind: sidecar.ThreadSourceSession, Harness: "claude", Session: "one", Folder: folder}
	filed, err := threads.File(t.Context(), &sidecar.ThreadFileArgs{Thread: &sidecar.Thread{Kind: sidecar.ThreadKindQuestion, What: sidecar.ThreadWhatAsk,
		Source: source, Title: "Rotate " + token + " now?"}})
	if err != nil {
		t.Fatal(err)
	}
	if title := filed.Version.Thread.Title; title != "Rotate "+token+" now?" {
		t.Fatalf("the vault holds the thread as %q", title)
	}
	answers := func() (string, string) {
		t.Helper()
		found := ""
		for _, row := range testRecordQueryAll(t, testRecordProjection(t, laptop.record, 64), &sidecar.RecordQueryArgs{Taint: func() error { return nil }, Untrusted: true}) {
			if text, ok := row.Fields["text"].(string); ok {
				found += text
			}
		}
		lines, err := sidecar.SessionThreadsForTest(t.Context(), threads, source)
		if err != nil {
			t.Fatal(err)
		}
		return found, strings.Join(lines, "\n")
	}
	row, line := answers()
	if strings.Contains(row, token) || !strings.HasPrefix(row, "the deploy key is [REDACTED:github-pat:") {
		t.Errorf("before an answer a query's row reads %q", row)
	}
	if strings.Contains(line, token) || !strings.Contains(line, "Rotate [REDACTED:github-pat:") {
		t.Errorf("before an answer a thread's line reads %q", line)
	}
	laptop.decide(sidecar.RedactionAnswerKeep)
	if row, line = answers(); row != note || !strings.Contains(line, "Rotate "+token+" now?") {
		t.Errorf("kept, the row reads %q and the line %q", row, line)
	}
}
