//go:build !ios_extension && !sidecar_http && !js

// How much mail one look of Block Wizard reads, and that it misses no sender by reading less.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A mail store that reads messages together too, as evs's does, and keeps what it was asked for.
type testMailBlockTogetherStore struct {
	*mailTestStore
	// how many messages each joint read was asked for, and the messages read by themselves
	asked []int
	alone []string
	// the messages a joint read leaves out, and those whose own read fails
	left    map[string]bool
	failing map[string]error
	// what the joint reads gave, and how many readers ended
	given      []*Blob
	closeCount int
}

func (self *testMailBlockTogetherStore) together() mailTogether { return self }

func (self *testMailBlockTogetherStore) close() { self.closeCount += 1 }

func (self *testMailBlockTogetherStore) read(ctx context.Context, paths []string, maxByteCount int64) []*Blob {
	self.asked = append(self.asked, len(paths))
	blobs := make([]*Blob, len(paths))
	for index, path := range paths {
		if self.left[path] {
			continue
		}
		if blob, _, err := mailTestReadBlob(ctx, self.mailTestStore, path, maxByteCount); err == nil {
			blobs[index], self.given = blob, append(self.given, blob)
		}
	}
	return blobs
}

// Counts a message's own read.
func (self *testMailBlockTogetherStore) ReadBlob(ctx context.Context, path string, maxByteCount int64) (*Blob, uint64, error) {
	if strings.HasPrefix(path, "m/") {
		self.alone = append(self.alone, path)
		if err := self.failing[path]; err != nil {
			return nil, 0, err
		}
	}
	return mailTestReadBlob(ctx, self.mailTestStore, path, maxByteCount)
}

// The client's parts, its mail in a store of the test's.
type testMailBlockStoreParts struct {
	*mailCodesTestParts
	mail mailStore
}

func (self *testMailBlockStoreParts) store(repoId Id) mailStore { return self.mail }

// Block Wizard over a mailbox of received mails, for the tests of this package and of sidecar_test, which gives it a
// real store.
type MailBlockScanForTest struct {
	world *mailClientTestWorld
	parts *testMailBlockStoreParts
	// everyone who wrote to the mailbox, sorted
	Senders []string
}

// A mailbox of count mails: three of one sender, and one each of the others.
func NewMailBlockScanForTest(t *testing.T, count int) *MailBlockScanForTest {
	t.Helper()
	world, _, _ := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
	senders := []string{"ada@sender.example"}
	for n := range count - 3 {
		words := &testMailBlockWords{
			from: fmt.Sprintf("news@list%d.example", n), list: fmt.Sprintf("letters.list%d.example", n),
			subject: "Weekly letter", text: "What is new.", count: 1, dmarc: protocol.DmarcVerdict_DMARC_PASS,
		}
		words.deposit(t, world.ingest)
		senders = append(senders, words.from)
	}
	mailbox, err := world.client.mailboxId()
	if err != nil {
		t.Fatal(err)
	}
	world.ingestAll(mailbox)
	if paths := world.ingest.messagePaths(); len(paths) != count {
		t.Fatalf("the mailbox holds %d mails, not %d", len(paths), count)
	}
	parts := &testMailBlockStoreParts{mailCodesTestParts: world.client.partsOverride.(*mailCodesTestParts), mail: world.ingest.store}
	world.client.partsOverride = parts
	slices.Sort(senders)
	return &MailBlockScanForTest{world: world, parts: parts, Senders: senders}
}

// The mailbox's files by their paths: the mails themselves, and what lists them.
func (self *MailBlockScanForTest) Files() (map[string][]byte, map[string][]byte) {
	store := self.world.ingest.store
	store.stateLock.Lock()
	defer store.stateLock.Unlock()
	mails, lists := map[string][]byte{}, map[string][]byte{}
	for path, file := range store.files {
		if strings.HasPrefix(path, "m/") {
			mails[path] = file.content
		} else {
			lists[path] = file.content
		}
	}
	return mails, lists
}

// One look through the mailbox as repo holds it: the senders it found, sorted.
func (self *MailBlockScanForTest) Scan(ctx context.Context, repo *EvsRepo) ([]string, error) {
	self.parts.mail = newMailEvsStore(repo, nil, DefaultMailStoreSettings())
	messages, _, _, err := self.world.client.scanBlockMessages(ctx, Id{})
	return testMailBlockAddresses(messages), err
}

// Who sent messages, each once, sorted.
func testMailBlockAddresses(messages []*mailBlockMessage) []string {
	addresses := map[string]bool{}
	for _, message := range messages {
		addresses[message.address] = true
	}
	return slices.Sorted(maps.Keys(addresses))
}

// The wizard and its count read a page's mails in one read, and by itself only what that read leaves out, so no sender
// is missed. Whom the person wrote to comes from the index, however long ago: a sent copy is read only where its entry
// may lack somebody. A mail that can't be read by itself either ends the look with its error, and leaves nothing open.
func TestMailBlockScanReadsItsMailTogether(t *testing.T) {
	const count, sentCount = 106, 70
	wizard := NewMailBlockScanForTest(t, count)
	client, ctx, plain := wizard.world.client, t.Context(), wizard.world.ingest.store
	paths := wizard.world.ingest.messagePaths()

	// sent copies whose originals stand nowhere, so a look that reads one fails
	label := func(month MailYearMonth, n uint64) *MailFlagChange {
		return &MailFlagChange{Month: month, MessageId: testMailId(n), Kind: protocol.MailFlagKind_MAIL_FLAG_LABEL, Set: true, Label: MailLabelSent}
	}
	longAgo, month := MailYearMonth(202311), MailYearMonthOf(testMailIngestReceiveMillis)
	changes := []*MailFlagChange{}
	for n := uint64(1); n <= sentCount; n += 1 {
		entry := testMailIndexEntry(n, testMailDayMillis(longAgo, 5)+n)
		entry.Address = testMailIngestRecipient
		entry.SentTo = []uint64{mailSentToKey(fmt.Sprintf("friend%d@elsewhere.example", n))}
		if n == 40 {
			entry.SentTo = append(entry.SentTo, mailSentToKey("News@list5.example"))
		}
		testMailAppend(t, plain, entry)
		changes = append(changes, label(longAgo, n))
	}
	// one to more people than an entry holds, whose original names the rest
	const many = sentCount + 1
	original := []byte("From: Bo <" + testMailIngestRecipient + ">\r\nTo: news@list7.example\r\nSubject: To all\r\n\r\nHello.\r\n")
	entry := testMailIndexEntry(many, testMailIngestReceiveMillis)
	entry.Address, entry.Size = testMailIngestRecipient, uint64(len(original))
	for n := range mailIndexSentToMaxCount {
		entry.SentTo = append(entry.SentTo, mailSentToKey(fmt.Sprintf("guest%d@elsewhere.example", n)))
	}
	testMailAppend(t, plain, entry)
	manyPath := MailMessagePath(month, testMailId(many))
	if _, err := plain.Write(ctx, []*mailStoreWrite{{Path: manyPath, Content: original}}); err != nil {
		t.Fatal(err)
	}
	testMailFlag(t, plain, 900, append(changes, label(month, many))...)

	store := &testMailBlockTogetherStore{mailTestStore: plain, left: map[string]bool{paths[10]: true, paths[50]: true}, failing: map[string]error{}}
	wizard.parts.mail = store
	for name, look := range map[string]func(){
		"the wizard": func() {
			messages, _, _, err := client.scanBlockMessages(ctx, Id{})
			if err != nil {
				t.Fatal(err)
			}
			if senders := testMailBlockAddresses(messages); !slices.Equal(senders, wizard.Senders) || len(messages) != count {
				t.Errorf("%d mails of %d senders, not %d of %d", len(messages), len(senders), count, len(wizard.Senders))
			}
			for _, message := range messages {
				if want := message.address == "news@list5.example" || message.address == "news@list7.example"; message.protected != want {
					t.Errorf("%s is protected: %t", message.address, message.protected)
				}
			}
		},
		"its count": func() {
			if senders, err := client.BlockPreviewCount(ctx); err != nil || senders != 1 {
				t.Errorf("%d senders to review, %v", senders, err)
			}
		},
	} {
		store.asked, store.alone, store.given, store.closeCount = nil, nil, nil, 0
		look()
		together := 0
		for _, asked := range store.asked {
			together += asked
			if 64 < asked {
				t.Errorf("%s asks for %d mails at once", name, asked)
			}
		}
		if together != count || 3 < len(store.asked) {
			t.Errorf("%s reads %d mails in %d reads: %v", name, together, len(store.asked), store.asked)
		}
		want := []string{paths[10], paths[50], manyPath}
		slices.Sort(want)
		slices.Sort(store.alone)
		if !slices.Equal(store.alone, want) {
			t.Errorf("%s reads %d mails by themselves: %q, not %q", name, len(store.alone), store.alone, want)
		}
		if store.closeCount != 1 {
			t.Errorf("%s ends its reader %d times", name, store.closeCount)
		}
	}

	refused := errors.New("synthetic refusal")
	store.given, store.failing[paths[10]] = nil, refused
	if _, _, _, err := client.scanBlockMessages(ctx, Id{}); !errors.Is(err, refused) {
		t.Errorf("a mail that can't be read: %v", err)
	}
	for index, blob := range store.given {
		if !blob.closed.Load() {
			t.Errorf("mail %d of %d stays open", index, len(store.given))
		}
	}
}
