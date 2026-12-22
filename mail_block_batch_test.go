//go:build !ios_extension

// Exercise the suggestions, review boundary and consent needed to block mail in batches.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Build a dated message history with the requested number of mailing lists.
func testBlockMessages(now time.Time, lists int) []*mailBlockMessage {
	var messages []*mailBlockMessage
	for i := 0; i < lists; i++ {
		for j := 0; j < 3; j++ {
			messages = append(messages, &mailBlockMessage{
				ref: fmt.Sprintf("message-%d-%d", i, j), address: fmt.Sprintf("person-%d-%d@example.org", i, j), list: fmt.Sprintf("letters%d.example", i),
				subject: fmt.Sprintf("Subject %d", j), name: "Letters", received: now.Add(-time.Duration(10*i+j) * time.Hour),
				read: i == 0 && j < 2, verified: true, dmarc: true, unsubscribe: "post", target: "https://example.org/remove",
			})
		}
	}
	return messages
}

// Omit sensitive senders even when their history would otherwise qualify.
func TestMailBlockCandidatesProtectSensitiveSenders(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	messages := testBlockMessages(now, 5)
	messages[7].protected = true
	messages[9].received = now.AddDate(0, 0, -61)
	messages[12].excluded = true
	candidates := mailBlockCandidates(DefaultMailBlockSettings(), now, messages, nil, nil, "")
	if len(candidates) != 2 || candidates[0].card.Key != "list:letters1.example" || candidates[1].card.Opened != 2 || candidates[0].card.Subjects[0] != "Subject 0" {
		t.Fatalf("ranking or exclusions %+v", candidates)
	}
	if !mailBlockSensitive("Your invoice", "") || !mailBlockSensitive("New login", "Security alert") {
		t.Fatal("protected mail")
	}
	if own := mailBlockCandidates(DefaultMailBlockSettings(), now, messages, nil, map[string]bool{"example.org": true}, ""); len(own) != 0 {
		t.Fatal("network sender offered")
	}
}

// Require three distinct authenticated addresses before offering a whole domain.
func TestMailBlockDomainNeedsThreeAuthenticatedAddresses(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	messages := testBlockMessages(now, 1)
	for _, message := range messages {
		message.spam = true
		message.list = ""
		message.unsubscribe = ""
	}
	got := mailBlockCandidates(DefaultMailBlockSettings(), now, messages, nil, nil, "")
	if len(got) != 1 || got[0].card.Key != "domain:example.org" || got[0].card.Unsubscribe != "none" {
		t.Fatalf("domain %+v", got)
	}
	messages[0].dmarc = false
	if got := mailBlockCandidates(DefaultMailBlockSettings(), now, messages, nil, nil, ""); len(got) != 0 {
		t.Fatal("domain from forged mail")
	}
	messages[0].dmarc = true
	messages[0].protected = true
	if got := mailBlockCandidates(DefaultMailBlockSettings(), now, messages, nil, nil, ""); len(got) != 0 {
		t.Fatal("protected domain")
	}
	for _, message := range messages {
		message.address = strings.ReplaceAll(message.address, "example.org", mailBlockGmailDomain)
		message.protected = false
	}
	if got := mailBlockCandidates(DefaultMailBlockSettings(), now, messages, nil, nil, ""); len(got) != 0 {
		t.Fatal("public mailbox domain")
	}
	messages[0].spam = false
	got = mailBlockCandidates(DefaultMailBlockSettings(), now, messages, nil, nil, messages[0].ref)
	if len(got) != 1 || got[0].card.Kind != "person" || !strings.HasPrefix(got[0].card.Key, "address:") {
		t.Fatal("one person's address")
	}
}

// Check review through completion and the effect of undoing an individual choice.
func TestMailBlockBatchUntilDoneAndUnblock(t *testing.T) {
	ctx := context.Background()
	store := newMailVaultTestStore()
	device := newMailVaultTestDevice(t, store, testMailVaultDeviceId, nil)
	other := newMailVaultTestDevice(t, store, testMailVaultOtherId, nil)
	now := device.clock.Now()
	book, err := device.vault.blockBook(ctx)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := book.start(ctx, mailBlockCandidates(DefaultMailBlockSettings(), now, testBlockMessages(now, 15), nil, nil, ""))
	if err != nil || len(batch.Cards) != 12 || batch.Left != 3 || batch.Resumed {
		t.Fatalf("first batch %+v %v", batch, err)
	}
	if err := book.decide(ctx, batch.Cards[0].Key, "block"); err != nil {
		t.Fatal(err)
	}
	if len(book.blocks()) != 0 || len(book.history().Entries) != 0 {
		t.Fatal("decision took effect before Done")
	}
	if _, err := book.finish(ctx, now); !errors.Is(err, ErrMailBlockChoice) {
		t.Fatalf("partial Done %v", err)
	}
	book, err = other.vault.blockBook(ctx)
	if err != nil {
		t.Fatal(err)
	}
	batch, err = book.start(ctx, nil)
	if err != nil || !batch.Resumed || len(batch.Cards) != 12 || batch.Cards[0].Decision != "block" {
		t.Fatalf("resume %+v %v", batch, err)
	}
	for i, card := range batch.Cards {
		choice := "later"
		if i == 0 {
			choice = "keep"
		}
		if i == 1 {
			choice = "unsubscribe_block"
		}
		if err := book.decide(ctx, card.Key, choice); err != nil {
			t.Fatal(err)
		}
	}
	result, err := book.finish(ctx, now)
	if err != nil || !result.Done || book.history().Count != 1 || len(book.blocks()) != 1 || len(book.open()) != 0 {
		t.Fatalf("finished %+v %v", result, err)
	}
	if err := book.unblock(ctx, batch.Cards[1].Key); err != nil || book.history().Count != 0 {
		t.Fatalf("unblock %v", err)
	}
	for _, path := range store.writtenPaths {
		if strings.Contains(path, "letters") || strings.Contains(path, "example") {
			t.Fatal("sender in path")
		}
	}
}

// A vault store that answers many paths' versions in one round, as the one over evs does.
type mailBlockVersionsTestStore struct {
	*mailVaultTestStore
}

func (self *mailBlockVersionsTestStore) headVersions(ctx context.Context, paths []string) (map[string]uint64, error) {
	versions := map[string]uint64{}
	for _, path := range paths {
		if file := self.mailVaultTestStore.file(path); file != nil {
			versions[path] = file.version
		}
	}
	return versions, nil
}

// Every pass, publication and look at the history takes all of the mailbox's decisions, up to 5,000 files. A device
// that read or wrote them reads again only those another device changed since, and shows those as they stand.
func TestMailBlockBookReadsOnlyWhatChanged(t *testing.T) {
	ctx := context.Background()
	store := newMailVaultTestStore()
	device := newMailVaultTestDevice(t, store, testMailVaultDeviceId, nil)
	device.vault.store = &mailBlockVersionsTestStore{mailVaultTestStore: store}
	other := newMailVaultTestDevice(t, store, testMailVaultOtherId, nil)
	now := device.clock.Now()
	// the book as a device reads it, and how many files that read
	load := func(vault *MailVault) (*mailBlockBook, int) {
		before := store.readCount
		book, err := vault.blockBook(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return book, store.readCount - before
	}
	book, _ := load(device.vault)
	batch, err := book.start(ctx, mailBlockCandidates(DefaultMailBlockSettings(), now, testBlockMessages(now, 12), nil, nil, ""))
	if err != nil || len(batch.Cards) != 12 {
		t.Fatalf("batch %+v %v", batch, err)
	}
	key := batch.Cards[0].Key
	book, reads := load(device.vault)
	if reads != 0 || len(book.decisions) != 12 || mailBlockReview(book.open()) != batch.Review {
		t.Errorf("a device read %d of the %d files it wrote", reads, len(book.decisions))
	}
	// what a caller does to its book is its own until it is saved
	book.decisions[key].Card.Decision = "block"
	if book, reads = load(device.vault); reads != 0 || book.decisions[key].Card.Decision == "block" {
		t.Errorf("a choice nobody saved is shown, after %d reads", reads)
	}
	if book, reads = load(other.vault); reads != 12 {
		t.Errorf("a store that answers no versions had %d of 12 files read", reads)
	}
	if err := book.decide(ctx, key, "keep"); err != nil {
		t.Fatal(err)
	}
	if book, reads = load(device.vault); reads != 1 || book.decisions[key].Card.Decision != "keep" {
		t.Errorf("after another device's choice %d files were read, and the card says %q", reads, book.decisions[key].Card.Decision)
	}
	if _, reads = load(device.vault); reads != 0 {
		t.Errorf("%d files were read again", reads)
	}
	device.authority.set(testMailVaultDeviceId, testMailVaultOwnerId, false)
	if _, err := device.vault.blockBook(ctx); !errors.Is(err, ErrMailVaultNotConsented) {
		t.Errorf("the decisions a device holds outlive its consent: %v", err)
	}
}

// Two of the owner's devices that open the wizard at once show one batch: the second write loses, and its device shows
// the batch that stands. A write that failed for another reason still answers its error.
func TestMailBlockTwoDevicesOpenOneBatch(t *testing.T) {
	ctx := context.Background()
	store := newMailVaultTestStore()
	first := newMailVaultTestDevice(t, store, testMailVaultDeviceId, nil)
	second := newMailVaultTestDevice(t, store, testMailVaultOtherId, nil)
	now := first.clock.Now()
	propose := func() []*mailBlockCandidate {
		return mailBlockCandidates(DefaultMailBlockSettings(), now, testBlockMessages(now, 3), nil, nil, "")
	}
	// both read the mailbox before either writes
	firstBook, err := first.vault.blockBook(ctx)
	if err != nil {
		t.Fatal(err)
	}
	secondBook, err := second.vault.blockBook(ctx)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := firstBook.start(ctx, propose())
	if err != nil || opened.Resumed || len(opened.Cards) != 3 {
		t.Fatalf("the first device opened %+v: %v", opened, err)
	}
	shown, err := secondBook.start(ctx, propose())
	if err != nil || !shown.Resumed || shown.Review != opened.Review || len(shown.Cards) != len(opened.Cards) {
		t.Fatalf("the second device opened %+v, not the batch that stands: %v", shown, err)
	}
	// the batch is the second device's to decide too
	for _, card := range shown.Cards {
		if err := secondBook.decide(ctx, card.Key, "keep"); err != nil {
			t.Fatalf("the second device's choice: %v", err)
		}
	}
	if done, err := secondBook.finish(ctx, now); err != nil || !done.Done {
		t.Fatalf("the second device's Done: %+v %v", done, err)
	}
	if _, err := firstBook.finish(ctx, now); err == nil {
		t.Error("Done took effect twice")
	}
	if open := firstBook.openedMeanwhile(ctx, firstBook.open(), errors.New("no disk")); open != nil {
		t.Errorf("a failed write answered %d cards", len(open))
	}
}

// Require consent before key creation and avoid rotating the key twice.
func TestMailBlockKeyRequiresConsentAndRotatesOnce(t *testing.T) {
	ctx := context.Background()
	store := newMailVaultTestStore()
	first := newMailVaultTestDevice(t, store, testMailVaultDeviceId, nil)
	second := newMailVaultTestDevice(t, store, testMailVaultOtherId, nil)
	key, err := first.vault.blockKey(ctx, nil)
	if err != nil || len(key) != 32 {
		t.Fatalf("initial key %v", err)
	}
	rotation, err := second.vault.blockKey(ctx, key)
	if err != nil || bytes.Equal(key, rotation) {
		t.Fatalf("rotation %v", err)
	}
	if replay, err := first.vault.blockKey(ctx, key); err != nil || !bytes.Equal(replay, rotation) {
		t.Fatalf("duplicate rotation %v", err)
	}
	second.authority.set(testMailVaultOtherId, testMailVaultOwnerId, false)
	if _, err := second.vault.blockKey(ctx, nil); !errors.Is(err, ErrMailVaultNotConsented) {
		t.Fatalf("key refusal %v", err)
	}
	if _, err := second.vault.blockBook(ctx); !errors.Is(err, ErrMailVaultNotConsented) {
		t.Fatalf("decision refusal %v", err)
	}
}
