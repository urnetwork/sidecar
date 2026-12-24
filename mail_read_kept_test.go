//go:build !sidecar_http && !js && !ios_extension

// An agent's reads of messages (mail_read_kept.go; DESIGN-THIRD-PASS §53.4's mail body row), over the mail client's
// in-memory world: a message read and parsed once for its windows, for other agents and for calls at once, an erased one
// never served, and the kept messages and reads in flight under one memory limit.

package sidecar

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The world's mailbox with its message reads counted, held where a test holds them, and erasures of its own.
type mailReadTestStore struct {
	mailStore
	// set before use: a message's read goes on once it closes
	held chan struct{}

	stateLock sync.Mutex
	bodyReads int
	erasures  []*EvsErasure
}

func (self *mailReadTestStore) ReadBlob(ctx context.Context, path string, maxByteCount int64) (*Blob, uint64, error) {
	if _, _, ok := ParseMailMessagePath(path); ok {
		self.stateLock.Lock()
		self.bodyReads += 1
		self.stateLock.Unlock()
		if self.held != nil {
			select {
			case <-self.held:
			case <-ctx.Done():
				return nil, 0, ctx.Err()
			}
		}
	}
	return self.mailStore.ReadBlob(ctx, path, maxByteCount)
}

func (self *mailReadTestStore) Erasures(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	after := []*EvsErasure{}
	for _, erasure := range self.erasures {
		if afterVersion < erasure.Version {
			after = append(after, erasure)
		}
	}
	return after, nil
}

// How many times a message's content was read.
func (self *mailReadTestStore) readCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.bodyReads
}

// Commits an erasure of the message.
func (self *mailReadTestStore) erase(month MailYearMonth, id Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.erasures = append(self.erasures, &EvsErasure{Version: uint64(len(self.erasures) + 1), ErasureId: NewId(), Complete: true,
		Note: mailErasureNote([]mailErasedMessage{{Month: month, MessageId: id}}, nil)})
}

// The world's parts with the store in the mailbox's place.
type mailReadTestParts struct {
	*mailClientTestParts
	reader *mailReadTestStore
}

func (self *mailReadTestParts) store(repoId Id) mailStore {
	return self.reader
}

// A mailbox holding one message from outside with body, the client's kept messages on clock.
type mailReadTestWorld struct {
	t      *testing.T
	client *MailClient
	store  *mailReadTestStore
	clock  *harnessTestClock
	month  MailYearMonth
	id     Id
}

func newMailReadTestWorld(t *testing.T, body string) *mailReadTestWorld {
	t.Helper()
	return newMailReadTestWorldOf(t, testMailIngestMessage("Notes", body))
}

// The world holding message.
func newMailReadTestWorldOf(t *testing.T, message []byte) *mailReadTestWorld {
	t.Helper()
	world := newMailClientTestWorld(t)
	mailboxId := world.enable()
	if _, err := world.client.CreateAlias(t.Context(), &MailAliasCreateArgs{LocalPart: "bo"}); err != nil {
		t.Fatal(err)
	}
	world.ingest.depositMessage(message)
	world.ingestAll(mailboxId)
	entries := world.ingest.entries(MailYearMonthOf(testMailIngestReceiveMillis))
	if len(entries) != 1 {
		t.Fatalf("%d messages ingested", len(entries))
	}
	read := &mailReadTestWorld{t: t, client: world.client, clock: newHarnessTestClock(),
		store: &mailReadTestStore{mailStore: world.ingest.store}, month: MailYearMonthOf(testMailIngestReceiveMillis), id: mailEntryId(entries[0])}
	world.client.stateLock.Lock()
	defer world.client.stateLock.Unlock()
	world.client.partsOverride = &mailReadTestParts{mailClientTestParts: &mailClientTestParts{world: world}, reader: read.store}
	world.client.views = map[Id]*MailView{}
	world.client.keptReads = newMailKeptReads(nil, read.clock)
	return read
}

func (self *mailReadTestWorld) read(ctx context.Context, start int, maxChars int) (*HarnessMailRead, error) {
	return self.client.ReadForAgent(ctx, &HarnessMailReadArgs{Month: self.month, Id: self.id, Start: start, MaxChars: maxChars})
}

// What the client's kept messages count for.
func (self *mailReadTestWorld) keptByteCount() int64 {
	kept := self.client.messageReads()
	kept.stateLock.Lock()
	defer kept.stateLock.Unlock()
	return kept.byteCount
}

// A long message read window by window, by one agent and then another, is read from the mailbox once; its time over,
// once more. Each answer is its caller's own.
func TestMailAgentReadParsesOnce(t *testing.T) {
	line := "A line of notes.\r\n"
	world := newMailReadTestWorld(t, strings.Repeat(line, 200))
	whole := strings.Builder{}
	for start, windows := 0, 0; ; windows += 1 {
		read, err := world.read(t.Context(), start, 500)
		if err != nil || 20 < windows {
			t.Fatalf("window %d: %v", windows, err)
		}
		if read.Trust != MailTrustUntrusted || len(read.Headers) == 0 || read.Entry.GetSubject() != "Notes" {
			t.Fatalf("a window's message: %+v", read.MailReadResult)
		}
		// what one caller changes of its answer is not the next one's
		read.Trust, read.Headers[0], read.Body = MailTrustMember, &MailReadHeader{Name: "changed"}, "changed"
		whole.WriteString(read.Window)
		if start = read.NextStart; start == 0 {
			break
		}
	}
	if strings.Count(whole.String(), "A line of notes.") != 200 {
		t.Errorf("the windows read %d lines", strings.Count(whole.String(), "A line of notes."))
	}
	if count := world.store.readCount(); count != 1 {
		t.Errorf("a message read %d times for its windows", count)
	}
	world.clock.Advance(DefaultMailAgentReadSettings().KeptDuration)
	if kept := world.keptByteCount(); kept != 0 {
		t.Errorf("%d bytes kept past their time", kept)
	}
	if _, err := world.read(t.Context(), 0, 0); err != nil || world.store.readCount() != 2 {
		t.Errorf("after its time: %d reads, %v", world.store.readCount(), err)
	}
}

// Agents that need a message at once wait for one read of it, which goes on when the one that started it gives up.
func TestMailAgentReadsAtOnceReadOnce(t *testing.T) {
	world := newMailReadTestWorld(t, "One note.\r\n")
	world.store.held = make(chan struct{})
	firstCtx, leave := context.WithCancel(t.Context())
	defer leave()
	firstErr, errs := make(chan error, 1), make(chan error, 8)
	go func() {
		_, err := world.read(firstCtx, 0, 0)
		firstErr <- err
	}()
	joins := world.client.messageReads().joins
	mailboxId, err := world.client.mailboxId()
	if err != nil {
		t.Fatal(err)
	}
	key := mailReadKey{repoId: mailboxId, month: world.month, id: world.id,
		calendarMaxByteCount: DefaultCalendarSettings().InvitationMaxByteCount, extract: (*FetchExtractSettings)(nil)}
	awaitWorkJoinCallers(t, joins, key, 1)
	for range cap(errs) {
		go func() {
			read, err := world.read(t.Context(), 0, 0)
			if err == nil && !strings.Contains(read.Body, "One note.") {
				err = errors.New("another body: " + read.Body)
			}
			errs <- err
		}()
	}
	awaitWorkJoinCallers(t, joins, key, 1+cap(errs))
	leave()
	if err := <-firstErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("the agent that gave up: %v", err)
	}
	close(world.store.held)
	for range cap(errs) {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if count := world.store.readCount(); count != 1 {
		t.Errorf("%d reads for agents at once", count)
	}
}

// A message erased after it was read is refused to the next agent, and nothing of it stays in memory.
func TestMailAgentReadErased(t *testing.T) {
	world := newMailReadTestWorld(t, "One note.\r\n")
	if _, err := world.read(t.Context(), 0, 0); err != nil {
		t.Fatal(err)
	}
	if world.keptByteCount() == 0 {
		t.Fatal("nothing was kept")
	}
	world.store.erase(world.month, world.id)
	if read, err := world.read(t.Context(), 0, 0); !errors.Is(err, ErrMailViewEntryAbsent) {
		t.Fatalf("an erased message was read: %+v, %v", read, err)
	}
	if kept := world.keptByteCount(); kept != 0 {
		t.Errorf("%d bytes kept of an erased message", kept)
	}
	if count := world.store.readCount(); count != 1 {
		t.Errorf("an erased message's content was read again")
	}
}

// Waits until count reads wait for room.
func awaitMailReadsWaiting(t *testing.T, kept *mailKeptReads, count int) {
	t.Helper()
	awaitSearchState(t, "reads waiting for room", func() bool {
		kept.stateLock.Lock()
		defer kept.stateLock.Unlock()
		return len(kept.waiting) == count
	})
}

// The reads in flight and the messages kept share the limit: a read past it waits in turn, a kept message goes to make
// room for one, and a read that gives up while it waits passes its turn on.
func TestMailKeptReadsShareOneLimit(t *testing.T) {
	kept := newMailKeptReads(&MailAgentReadSettings{MemoryMaxByteCount: 100 * 1024, ReadByteCount: 40 * 1024, KeptDuration: time.Minute}, newHarnessTestClock())
	message := &mailMessageRead{parsed: &MailParsed{Attachments: []*protocol.MailAttachment{}}, body: strings.Repeat("a", 30*1024), hasBody: true}
	keys, release, done := []mailReadKey{}, []chan struct{}{}, []chan error{}
	for range 5 {
		keys = append(keys, mailReadKey{id: NewId()})
		release = append(release, make(chan struct{}))
		done = append(done, make(chan error, 1))
	}
	started := make(chan int, len(keys))
	leaveCtx, leave := context.WithCancel(t.Context())
	defer leave()
	for index, key := range keys {
		ctx := t.Context()
		if index == 3 {
			ctx = leaveCtx
		}
		go func() {
			_, err := kept.read(ctx, key, func(ctx context.Context) (*mailMessageRead, error) {
				started <- index
				<-release[index]
				return message, nil
			})
			done[index] <- err
		}()
		if index < 2 {
			if first := <-started; first != index {
				t.Fatalf("read %d started, not %d", first, index)
			}
		} else {
			awaitMailReadsWaiting(t, kept, index-1)
		}
	}
	leave()
	if err := <-done[3]; !errors.Is(err, context.Canceled) {
		t.Fatalf("the read that gave up: %v", err)
	}
	awaitMailReadsWaiting(t, kept, 2)
	// each read that ends lets the next in, in turn
	close(release[0])
	if index := <-started; index != 2 {
		t.Fatalf("read %d came in, not 2", index)
	}
	close(release[1])
	if index := <-started; index != 4 {
		t.Fatalf("read %d came in, not 4", index)
	}
	close(release[2])
	close(release[4])
	for _, index := range []int{0, 1, 2, 4} {
		if err := <-done[index]; err != nil {
			t.Fatal(err)
		}
	}
	kept.stateLock.Lock()
	defer kept.stateLock.Unlock()
	if kept.readCount != 0 || len(kept.keys) == 0 || kept.settings.MemoryMaxByteCount < kept.byteCount ||
		kept.byteCount != int64(len(kept.keys))*message.byteCount() || len(kept.keys) != len(kept.keyKept) {
		t.Errorf("at rest: %d reads, %d kept, %d bytes", kept.readCount, len(kept.keys), kept.byteCount)
	}
}
