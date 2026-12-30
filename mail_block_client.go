//go:build !ios_extension && !sidecar_http

// Block Wizard (§15.9.2). Only a consented mailbox reader builds a batch,
// and only a completed decision may affect a receiver or a sender.
package sidecar

import (
	"cmp"
	"context"
	"errors"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The current choices, accessible only while the device has owner consent.
func (self *MailClient) blockBook(ctx context.Context) (*mailBlockBook, error) {
	vault, err := self.Vault()
	if err != nil {
		return nil, err
	}
	return vault.blockBook(ctx)
}

// A completed choice, or the first 90 days since an unblock, covers the
// sender. Later is eligible for another batch.
func (self *mailBlockBook) covered(now time.Time) map[string]bool {
	covered := map[string]bool{}
	for key, record := range self.decisions {
		if record.Finished != 0 && record.Card.Decision != "later" && (record.Unblocked == 0 || now.Before(time.UnixMilli(record.Unblocked).AddDate(0, 0, self.vault.settings.blockSettings().UnblockDays))) {
			covered[key] = true
		}
	}
	return covered
}

// The last 60 days of received mail and the correspondents protected by sent copies.
func (self *MailClient) scanBlockMessages(ctx context.Context, only Id) ([]*mailBlockMessage, map[string]bool, string, error) {
	return self.scanMailMessages(ctx, only, false)
}

// One mail a scan reads the original of, with what its list says of it.
type mailBlockScanned struct {
	entry   *MailViewEntry
	message *MailInboxMessage
	ref     MailMessageRef
	at      time.Time
	sent    bool
	// outside the batch's folders or its window, asked for by its id
	direct bool
}

// The originals a scan reads. The small ones of a page come in one read, since what a mail's read brings beside the
// mail, every push after its last read, is the same for them all and counts as the person's transfer. One the read
// leaves out is read by itself, which gives its content or its error. Not for concurrent use.
type mailBlockOriginals struct {
	store        mailStore
	maxByteCount int64
	// nil for a store that reads each by itself
	together mailTogether
	// what was read ahead and not taken yet, by its path
	ahead map[string]*Blob
}

// The reader of store's originals, which the caller closes.
func newMailBlockOriginals(store mailStore, maxByteCount int64) *mailBlockOriginals {
	originals := &mailBlockOriginals{store: store, maxByteCount: maxByteCount, ahead: map[string]*Blob{}}
	if joint, ok := store.(mailStoreTogether); ok {
		originals.together = joint.together()
	}
	return originals
}

// Reads ahead what one read gives of the files at paths.
func (self *mailBlockOriginals) ask(ctx context.Context, paths []string) {
	if self.together == nil || len(paths) < 2 {
		return
	}
	for index, blob := range self.together.read(ctx, paths, self.maxByteCount) {
		if blob != nil {
			self.ahead[paths[index]] = blob
		}
	}
}

// The file at path, which the caller closes.
func (self *mailBlockOriginals) take(ctx context.Context, path string) (*Blob, error) {
	if blob := self.ahead[path]; blob != nil {
		delete(self.ahead, path)
		return blob, nil
	}
	blob, _, err := self.store.ReadBlob(ctx, path, self.maxByteCount)
	return blob, err
}

// Lets go of what was not taken.
func (self *mailBlockOriginals) close() {
	for _, blob := range self.ahead {
		blob.Close()
	}
	if self.together != nil {
		self.together.close()
	}
}

// Whom a sent copy went to, as its index entry keeps them; false where the entry may lack one of them.
func mailBlockSentTo(entry *protocol.IndexEntry) ([]uint64, bool) {
	keys := entry.GetSentTo()
	// a received mail's entry says nothing of whom the person wrote to
	received := entry.GetTlsLabel() != protocol.MailTlsLabel_MAIL_TLS_LABEL_UNSPECIFIED
	return keys, !received && 0 < len(keys) && len(keys) < mailIndexSentToMaxCount
}

// scanBlockMessages, over the archive and the trash too where everywhere asks it: a rule leaves alone what the person
// opened, wherever they put it after. No only with everywhere.
func (self *MailClient) scanMailMessages(ctx context.Context, only Id, everywhere bool) ([]*mailBlockMessage, map[string]bool, string, error) {
	view, mailbox, parts, err := self.inboxView(nil)
	if err != nil {
		return nil, nil, "", err
	}
	kinds := self.inboxAddressKinds(ctx)
	own := map[string]bool{}
	for address := range kinds {
		_, domain := mailBlockAddress(address)
		own[domain] = true
	}
	root := self.inboxRoot()
	network := self.inboxNetwork()
	for _, label := range append(slices.Clone(network.RetiringAliases), network.Label, network.Alias) {
		if label != "" {
			own[strings.ToLower(label+"."+root)] = true
		}
	}
	cutoff := self.clock.Now().AddDate(0, 0, -self.settings.Vault.blockSettings().ScanDays)
	protected := map[string]bool{}
	for _, contact := range self.heldContactAddresses() {
		if address, _ := mailBlockAddress(contact); address != "" {
			protected[address] = true
		}
	}
	binding, _, err := self.bound()
	if err != nil {
		return nil, nil, "", err
	}
	if binding.ContactAddresses != nil {
		contacts, err := binding.ContactAddresses(ctx)
		if err != nil {
			return nil, nil, "", err
		}
		for _, contact := range contacts {
			address, _ := mailBlockAddress(contact)
			protected[address] = true
		}
	}
	// whom the sent copies name, as their index entries keep an address
	wroteTo := map[uint64]bool{}
	var messages []*mailBlockMessage
	selected := ""
	originals := newMailBlockOriginals(parts.store(mailbox), int64(self.settings.ReadMaxByteCount))
	defer originals.close()
	folders := []MailFolder{MailFolderSent, MailFolderInbox, MailFolderSpam}
	if only != (Id{}) || everywhere {
		folders = append(folders, MailFolderArchive, MailFolderTrash)
	}
	for _, folder := range folders {
		outsideFolder := !everywhere && (folder == MailFolderArchive || folder == MailFolderTrash)
		if outsideFolder && selected != "" {
			break
		}
		// a page's originals are one read
		args := &MailListArgs{Folder: folder, Limit: DefaultEvsFormatSettings().ReadMaxPathCount}
		for {
			page, err := view.List(ctx, args)
			if err != nil {
				return nil, nil, "", err
			}
			older := false
			scanned, paths := []*mailBlockScanned{}, []string{}
			for _, entry := range page.Entries {
				if entry.Waiting || entry.RepoId != mailbox || entry.Entry == nil {
					continue
				}
				message := mailInboxMessageOf(entry, root, kinds)
				if message.BurnerLabel != "" || message.AddressKind == "group" || message.AddressKind == "burner" || message.AddressKind == "reverse_alias" {
					continue
				}
				// a sent copy may stand in the archive or the trash
				sent := folder == MailFolderSent || everywhere && slices.Contains(message.Labels, MailLabelSent)
				at := time.UnixMilli(int64(message.TimeMillis))
				// B26 can name a received message outside the wizard's window.
				// Read only that message beyond the window and never a sent copy.
				direct := outsideFolder || folder != MailFolderSent && at.Before(cutoff)
				if direct {
					if only == (Id{}) || selected != "" {
						older = true
						break
					}
					if mailEntryId(entry.Entry) != only || slices.Contains(message.Labels, MailLabelSent) {
						continue
					}
				}
				if sent {
					if keys, whole := mailBlockSentTo(entry.Entry); whole {
						for _, key := range keys {
							wroteTo[key] = true
						}
						continue
					}
				}
				ref, err := ParseMailMessageRef(message.Id)
				if err != nil {
					return nil, nil, "", err
				}
				scanned = append(scanned, &mailBlockScanned{entry: entry, message: message, ref: ref, at: at, sent: sent, direct: direct})
				paths = append(paths, MailMessagePath(ref.Month, ref.Id))
			}
			originals.ask(ctx, paths)
			for index, one := range scanned {
				blob, err := originals.take(ctx, paths[index])
				if err != nil {
					return nil, nil, "", err
				}
				item, header, err := mailBlockRead(ctx, self.settings.Vault.blockSettings(), blob, one.entry, one.message)
				blob.Close()
				if err != nil {
					if errors.Is(err, ErrMailUnsubscribeHeader) && !one.sent {
						continue
					}
					return nil, nil, "", err
				}
				if one.sent {
					for _, name := range []string{"To", "Cc", "Bcc"} {
						for _, value := range header.Values(name) {
							addresses, _ := mail.ParseAddressList(value)
							for _, recipient := range addresses {
								address, _ := mailBlockAddress(recipient.Address)
								protected[address] = true
							}
						}
					}
					continue
				}
				if item == nil {
					continue
				}
				address, _ := mailBlockAddress(item.address)
				item.received = one.at
				if one.direct {
					item.direct = true
					item.target = ""
					return []*mailBlockMessage{item}, own, one.message.Id, nil
				}
				item.protected = item.protected || protected[address] || wroteTo[mailSentToKey(address)] || one.message.Trust == "member"
				if one.ref.Id == only {
					selected = one.message.Id
				}
				messages = append(messages, item)
			}
			if older || page.Next == nil {
				break
			}
			args.After = page.Next
		}
	}
	return messages, own, selected, nil
}

// Takes the email addresses in the contacts of the device's person, which an app reads where they allow it: Block Wizard
// offers none of them (§15.9.2, D-BW-12). Each call replaces the last, and none, as once they no longer allow it, leaves
// the wizard's other rules. The addresses stay in this process's memory: nothing writes, logs or sends one.
func (self *MailClient) SetContactAddresses(addresses []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.contactAddresses = slices.Clone(addresses)
}

// The contacts' addresses an app handed over last.
func (self *MailClient) heldContactAddresses() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.contactAddresses
}

// Resumes unfinished work before scanning the inbox for eligible senders.
func (self *MailClient) beginBlockBatch(ctx context.Context, only Id, spamOnly, preview bool) (*MailBlockBatch, error) {
	book, err := self.blockBook(ctx)
	if err != nil {
		return nil, err
	}
	if records := book.open(); len(records) > 0 {
		if only != (Id{}) {
			return nil, ErrMailBlockChoice
		}
		self.sidecar.noteHeldWait(&HarnessWait{Row: "K-132", Cause: HarnessWaitPerson, Holds: HarnessWaitHoldsCall, On: "your Done"})
		return mailBlockBatchOf(records, true, false), nil
	}
	messages, own, ref, err := self.scanBlockMessages(ctx, only)
	if err != nil {
		return nil, err
	}
	if only != (Id{}) && ref == "" {
		return nil, ErrMailBlockChoice
	}
	now := self.clock.Now()
	candidates := mailBlockCandidates(self.settings.Vault.blockSettings(), now, messages, book.covered(now), own, ref)
	if ref == "" {
		// A Later choice returns after unseen candidates. Otherwise the same
		// twelve skipped senders could permanently hide the rest.
		later := func(key string) int64 {
			if record := book.decisions[key]; record != nil && record.Card.Decision == "later" {
				return record.Finished
			}
			return 0
		}
		slices.SortStableFunc(candidates, func(a, b *mailBlockCandidate) int { return cmp.Compare(later(a.card.Key), later(b.card.Key)) })
		// what the person's rule just left, or was told to keep, is no card
		candidates = slices.DeleteFunc(candidates, book.listRuleHides)
		if mailbox, err := self.mailboxId(); err == nil {
			candidates = self.blockCounts(mailbox, now, 0, 0).reduceSpam(self.settings.Vault.blockSettings(), candidates)
		}
	}
	if ref != "" {
		if len(candidates) != 1 {
			return nil, ErrMailBlockChoice
		}
		previous := book.decisions[candidates[0].card.Key]
		candidates[0].fromMessage = previous == nil
		if previous != nil && (previous.blocked() || previous.State == "kept") {
			return nil, ErrMailBlockChoice
		}
	}
	if spamOnly {
		candidates = slices.DeleteFunc(candidates, func(candidate *mailBlockCandidate) bool { return candidate.card.Kind != "spam" })
	}
	if preview {
		answer := &MailBlockBatch{}
		for _, candidate := range candidates[:min(len(candidates), self.settings.Vault.blockSettings().BatchSize)] {
			answer.Cards = append(answer.Cards, &candidate.card)
		}
		return answer, nil
	}
	return book.start(ctx, candidates)
}

// Count only the cards B18 would show now. A preview writes no choices and opens no batch.
func (self *MailClient) BlockPreviewCount(ctx context.Context) (int32, error) {
	batch, err := self.beginBlockBatch(ctx, Id{}, false, true)
	if err != nil {
		return 0, err
	}
	return int32(len(batch.Cards)), nil
}

// B20 resumes a prior batch, or offers only senders with Spam-folder messages.
func (self *MailClient) GetSpamBlockBatch(ctx context.Context) (*MailBlockBatch, error) {
	return self.beginBlockBatch(ctx, Id{}, true, false)
}

// The open batch on any owner device, or a newly selected batch.
func (self *MailClient) GetBlockBatch(ctx context.Context) (*MailBlockBatch, error) {
	return self.beginBlockBatch(ctx, Id{}, false, false)
}

// A single card for the message's sender, including a personal address.
func (self *MailClient) BlockSender(ctx context.Context, messageId Id) (*MailBlockBatch, error) {
	if messageId == (Id{}) {
		return nil, ErrMailBlockChoice
	}
	return self.beginBlockBatch(ctx, messageId, false, false)
}

// Stages one choice in the mailbox so another owner device can resume it.
func (self *MailClient) DecideBlock(ctx context.Context, key, choice string) error {
	_, err := self.changeBlock(ctx, key, func(book *mailBlockBook) error { return book.decide(ctx, key, choice) })
	return err
}

// Makes a person's change to one sender's decision. A finished decision is written by her devices too, as one teaches
// the filter its messages or takes a step of its work, so a change that met such a write is made again on what it
// left. A card of an open batch is hers alone, and there the write that came first stands.
func (self *MailClient) changeBlock(ctx context.Context, key string, change func(book *mailBlockBook) error) (*mailBlockBook, error) {
	for attempt := 0; ; attempt++ {
		book, err := self.blockBook(ctx)
		if err != nil {
			return nil, err
		}
		record := book.decisions[key]
		err = change(book)
		if err == nil {
			return book, nil
		}
		if record == nil || record.Finished == 0 || !errors.Is(err, ErrMailStoreConflict) || book.vault.settings.WriteRetryCount <= attempt {
			return nil, err
		}
	}
}

// Commits the choices together before publishing the receiver set and scheduling work.
func (self *MailClient) FinishBlockBatch(ctx context.Context) (*MailBlockBatch, error) {
	return self.finishBlockBatch(ctx, "")
}

// Compare the review against the same read whose versions will guard the conditional write.
func (self *MailClient) finishBlockBatch(ctx context.Context, review string) (*MailBlockBatch, error) {
	book, err := self.blockBook(ctx)
	if err != nil {
		return nil, err
	}
	if review != "" && review != mailBlockReview(book.open()) {
		return nil, ErrMailBlockChoice
	}
	// a block changed to Keep is undone in the history, as an unblock is (D-BW-11)
	undone := 0
	for _, record := range book.open() {
		if record.Prior != nil && record.Prior.blocked() && record.Card.Decision == "keep" {
			undone++
		}
	}
	batch, err := book.finish(ctx, self.clock.Now())
	if err != nil {
		return nil, err
	}
	if mailbox, err := self.mailboxId(); err == nil {
		self.blockCounts(mailbox, self.clock.Now(), undone, 0)
		for _, card := range batch.Cards {
			record := book.decisions[card.Key]
			if record.FromMessage && record.blocked() {
				self.blockCounts(mailbox, self.clock.Now(), 0, 1)
			}
		}
	}
	if err := self.publishMailChoice(ctx, book); err != nil {
		return batch, err
	}
	self.changedMailBlocks()
	return batch, nil
}

// The latest completed decisions and their current outcomes.
func (self *MailClient) GetBlockHistory(ctx context.Context) (*MailBlockHistory, error) {
	book, err := self.blockBook(ctx)
	if err != nil {
		return nil, err
	}
	return book.history(), nil
}

// Removes one sender from the active set and publishes its replacement.
func (self *MailClient) Unblock(ctx context.Context, key string) error {
	book, err := self.changeBlock(ctx, key, func(book *mailBlockBook) error { return book.unblock(ctx, key) })
	if err != nil {
		return err
	}
	if mailbox, err := self.mailboxId(); err == nil {
		self.blockCounts(mailbox, self.clock.Now(), 1, 0)
	}
	return self.publishMailChoice(ctx, book)
}

// Wakes the mail component after a choice or a relevant repo change.
func (self *MailClient) changedMailBlocks() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.notifyWithLock()
}
