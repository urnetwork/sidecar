//go:build !js && !ios_extension && !sidecar_http

package sidecar

// A find over the text of sessions this device has not opened.

import (
	"crypto/sha256"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A vault this device has synced, whose two sessions no one has opened on it: the older about budget notes, the newer
// about harbor lanterns.
func testUnopenedSessions(t *testing.T) (*Sidecar, *testPinFetchStreams) {
	t.Helper()
	host, record, streams := testPinFetch(t, StorageModeHosted)
	record.writer.identityPublicKey = streams.world.auth.publicKey
	host.clock = RealClock{}
	env := testRecordSealEnv(t, streams.world.writerId, streams.world.key, slices.Concat(testRecordSealedFixture().randoms...))
	streams.notes = nil
	for i, words := range []string{"the budget notes", "the harbor lanterns"} {
		at := time.Unix(int64(1762387200+i), 0)
		runId := NewId()
		message := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", at, NewHarnessPiUserMessage(words, nil, at.UnixMilli()))
		_, session, err := SessionNodeOfHarness(&HarnessJournalNode{RunId: runId, AgentId: NewId(), Entry: message}, nil)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(session.Item)
		input := testRecordNoteArgs(streams.world.auth.logId, "")
		input.Kind, input.RunId = RecordKindSessionEntry, &runId
		input.Body = &protocol.SessionEntryBody{NodeId: NewId().Bytes(), Type: uint32(session.Type), Item: session.Item, ItemSha256: sum[:], ChainSha256: sum[:]}
		entry, err := RecordSeal(env, input)
		if err != nil || !entry.BodyApart {
			t.Fatalf("the session's text is not filed apart: %v", err)
		}
		streams.notes = append(streams.notes, entry)
	}
	streams.slot.Rows = []*RecordSlotRow{streams.notes[0].SlotRow(0), streams.notes[1].SlotRow(1), streams.notes[0].SlotRow(2)}
	if err := record.Reader().Sync(t.Context(), streams.world.auth.logId); err != nil {
		t.Fatal(err)
	}
	return host, streams
}

// What the person said in the history a find looks in, sorted.
func testFileHistoryWords(t *testing.T, history *fileHistory) string {
	t.Helper()
	if history == nil {
		t.Fatal("a find has no history")
	}
	words := []string{}
	for _, turn := range history.turns {
		words = append(words, turn.user)
	}
	slices.Sort(words)
	return strings.Join(words, ", ")
}

// A find looks in the words of a session no one opened on this device, whose text is filed apart from its entry, and
// not only in what its tool calls named (FILE-4). The next find fetches none of it again.
func TestFileHistoryHoldsUnopenedSessions(t *testing.T) {
	host, streams := testUnopenedSessions(t)
	for range 2 {
		history := host.fileHistory(t.Context(), DefaultFileFindSettings())
		if got := testFileHistoryWords(t, history); got != "the budget notes, the harbor lanterns" || history.partial || !history.valid() {
			t.Fatalf("a find looks in %q, partial %t, valid %t", got, history.partial, history.valid())
		}
	}
	if len(streams.bodies) != 2 {
		t.Fatalf("two finds read %d bodies", len(streams.bodies))
	}
}

// Session text past what a device holds for its finds stays in evs, the oldest first, and a find says that it did not
// look there. It says the same where the text could not be read.
func TestFileHistorySaysWhatItLeftOut(t *testing.T) {
	bounded := func(host *Sidecar, streams *testPinFetchStreams) int64 {
		record, err := host.Record()
		if err != nil {
			t.Fatal(err)
		}
		return sessionEntryByteCount(record.Reader().Entries(streams.world.auth.logId)[1])
	}
	refused := func(_ *Sidecar, streams *testPinFetchStreams) int64 {
		streams.onBody = func(index int, data []byte) (*Blob, error) {
			if index == 0 {
				return nil, ErrRecordStreamsUnavailable
			}
			return BlobOf(data), nil
		}
		return DefaultFileFindSettings().HistoryByteCount
	}
	for name, limit := range map[string]func(*Sidecar, *testPinFetchStreams) int64{"past the bound": bounded, "refused": refused} {
		host, streams := testUnopenedSessions(t)
		settings := DefaultFileFindSettings()
		settings.HistoryByteCount = limit(host, streams)
		history := host.fileHistory(t.Context(), settings)
		if got := testFileHistoryWords(t, history); got != "the harbor lanterns" || !history.partial {
			t.Errorf("with the older text %s a find looks in %q, partial %t", name, got, history.partial)
		}
		said, err := host.rankWithHistory(t.Context(), func([]*fileTurn) error { return nil })
		if want := map[string]string{"past the bound": "", "refused": fileHistoryPartial}[name]; err != nil || said != want {
			t.Errorf("with the older text %s a find within the default says %q, %v", name, said, err)
		}
	}
}
