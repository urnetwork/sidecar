//go:build !ios_extension

// The mailbox owner's records for Block Wizard. One conditional push saves
// a batch, another commits its choices. A receiver never reads this family.
package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

var ErrMailBlockChoice = errors.New("invalid or expired Block Wizard choice")

const mailBlockFamily = "bw"

// A sharded digest of the normalized identity, keeping sender names out of paths.
func (self mailBlockSender) path() string {
	sum := sha256.Sum256([]byte(self.Kind + "\x00" + self.Value))
	return mailShardedPath(mailBlockFamily, mailBinaryName(sum[:]))
}

// The key that seals what Block Wizard publishes to the mailbox's receivers.
func mailBlockKeyPath() string { return mailShardedPath(mailVaultFamily, "block-key") }

// An existing key stands across devices. On a membership change, replace
// only the generation that the withdrawing receiver could have read.
func (self *MailVault) blockKey(ctx context.Context, withdrawn []byte) ([]byte, error) {
	if err := self.consented(); err != nil {
		return nil, err
	}
	path := mailBlockKeyPath()
	store := mailStoreHolderOf(self.store)
	for attempt := 0; ; attempt++ {
		data, version, err := store.readAtHolder(ctx, path, self.settings.EntryMaxByteCount)
		if err == nil {
			var record protocol.MailBlockKey
			if proto.Unmarshal(data, &record) != nil || len(record.GetKey()) != mailBlockKeySize {
				return nil, errMailBlockInvalid
			}
			if !bytes.Equal(withdrawn, record.GetKey()) {
				return bytes.Clone(record.GetKey()), nil
			}
		} else if !errors.Is(err, ErrEvsPathAbsent) {
			return nil, err
		}
		key := make([]byte, mailBlockKeySize)
		if _, err = rand.Read(key); err != nil {
			return nil, err
		}
		data, err = proto.Marshal(&protocol.MailBlockKey{Key: key})
		if err != nil {
			return nil, err
		}
		_, err = store.writeAtHolder(ctx, []*mailStoreWrite{{Path: path, Content: data, IfVersion: version}})
		if err == nil {
			return key, nil
		}
		if !mailStoreConflictOn(err, path) || attempt >= self.settings.WriteRetryCount {
			return nil, err
		}
	}
}

// One encrypted mailbox record per sender, including any bounded background work.
type mailBlockDecision struct {
	settings *MailBlockSettings
	// An edited history choice remains effective until the replacement is committed.
	Prior        *mailBlockDecision `json:"prior,omitempty"`
	FromMessage  bool               `json:"from_message,omitempty"`
	Card         MailBlockCard      `json:"card"`
	Sender       mailBlockSender    `json:"sender"`
	Batch        Id                 `json:"batch"`
	Position     int                `json:"position"`
	Left         int32              `json:"left"`
	Device       Id                 `json:"device"`
	Created      int64              `json:"created"`
	Finished     int64              `json:"finished,omitempty"`
	Unblocked    int64              `json:"unblocked,omitempty"`
	Refs         []string           `json:"refs"`
	Inbox        string             `json:"inbox,omitempty"`
	Target       string             `json:"target,omitempty"`
	SubscribeUrl string             `json:"subscribe_url,omitempty"`
	State        string             `json:"state,omitempty"`
	Failure      string             `json:"failure,omitempty"`
	Claim        Id                 `json:"claim,omitempty"`
	ClaimUntil   int64              `json:"claim_until,omitempty"`
	NextTry      int64              `json:"next_try,omitempty"`
	Attempts     int                `json:"attempts,omitempty"`
	ApprovedHash []byte             `json:"approved_hash,omitempty"`
	FirstAttempt int64              `json:"first_attempt,omitempty"`
	LastExit     Id                 `json:"last_exit,omitempty"`
	Trained      bool               `json:"trained,omitempty"`
	// A rule's own record, and what a rule decided on one list (mail_list_rule.go).
	Rule      *mailListRuleState `json:"rule,omitempty"`
	RuleId    string             `json:"rule_id,omitempty"`
	RuleGrant Id                 `json:"rule_grant,omitempty"`
	// The person keeps this list, whatever the rule did with it.
	Kept bool `json:"kept,omitempty"`
	// When the person let the rule decide on it anew.
	Released int64 `json:"released,omitempty"`
	// The message whose link was used wears the rule's label.
	Labeled bool `json:"labeled,omitempty"`
	version uint64
}

// The choice in force while a replacement is still being edited.
func (self *mailBlockDecision) effective() *mailBlockDecision {
	if self.Finished == 0 && self.Prior != nil {
		return self.Prior
	}
	return self
}

// Whether this record contributes a real tag to the receiver set.
func (self *mailBlockDecision) blocked() bool {
	self = self.effective()
	return self.Finished != 0 && self.Unblocked == 0 && (self.Card.Decision == "block" || self.Card.Decision == "unsubscribe_block")
}

// A consented device's snapshot of the mailbox decisions and their versions.
type mailBlockBook struct {
	vault     *MailVault
	decisions map[string]*mailBlockDecision
}

// The decisions a device keeps between two reads of them, as they stood at mark. A mailbox may hold thousands, and each
// is a file of its own: without them every message that lands would have a receiver read all of them again. In memory
// alone, by shard and then by path; none is ever changed. Those it wrote itself since stand beside them (savedBlocks).
type mailBlockHeld struct {
	mark   *evsHeadMark
	shards map[string]map[string]*mailBlockDecision
}

// Held with the decisions this device wrote after its mark, up to head, laid over it.
func (self *mailBlockHeld) with(saved map[uint64]map[string]*mailBlockDecision, head *evsHeadMark) *mailBlockHeld {
	if self.mark == nil || head == nil {
		return self
	}
	versions := []uint64{}
	for version := range saved {
		if self.mark.version < version && version <= head.version {
			versions = append(versions, version)
		}
	}
	if len(versions) == 0 {
		return self
	}
	slices.Sort(versions)
	held := &mailBlockHeld{mark: self.mark, shards: map[string]map[string]*mailBlockDecision{}}
	for shard, decisions := range self.shards {
		held.shards[shard] = maps.Clone(decisions)
	}
	for _, version := range versions {
		for path, decision := range saved[version] {
			shard, _, _ := strings.Cut(strings.TrimPrefix(path, mailBlockFamily+"/"), "/")
			if held.shards[shard] == nil {
				held.shards[shard] = map[string]*mailBlockDecision{}
			}
			held.shards[shard][path] = decision
		}
	}
	return held
}

// Keeps the decisions one push of this device wrote, each as its file reads at its version, so the next look does not
// read them again. Nothing is kept of a write that waits in this device's queue, or of a store that names no push.
func (self *MailVault) keepSavedBlocks(writes []*mailStoreWrite, versions []uint64) {
	push := writes[0].pushVersion
	if push == 0 {
		return
	}
	decisions := map[string]*mailBlockDecision{}
	for i, write := range writes {
		decision, err := self.openBlock(write.Path, write.Content, versions[i])
		if err != nil {
			return
		}
		decisions[write.Path] = decision
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.savedBlocks == nil {
		self.savedBlocks = map[uint64]map[string]*mailBlockDecision{}
	}
	self.savedBlocks[push] = decisions
}

// The current choices, accessible only while the device has owner consent. Those this device holds that no push has
// touched since are not read again, nor those it wrote itself.
func (self *MailVault) blockBook(ctx context.Context) (*mailBlockBook, error) {
	held, saved := func() (*mailBlockHeld, map[uint64]map[string]*mailBlockDecision) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.heldBlocks, maps.Clone(self.savedBlocks)
	}()
	read, err := self.readBlocks(ctx, held, saved)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		switch {
		case errors.Is(err, ErrMailVaultNotConsented):
			self.heldBlocks, self.savedBlocks = nil, nil
		case err == nil && self.heldBlocks == held:
			// where another read of this device ended first, the next one asks from its mark
			self.heldBlocks = read
			maps.DeleteFunc(self.savedBlocks, func(version uint64, _ map[string]*mailBlockDecision) bool {
				return read.mark == nil || version <= read.mark.version
			})
		}
	}()
	if err != nil {
		return nil, err
	}
	book := &mailBlockBook{vault: self, decisions: map[string]*mailBlockDecision{}}
	for _, shard := range read.shards {
		for _, decision := range shard {
			// the book's own, which a job may change before it saves it
			record := *decision
			book.decisions[record.Card.Key] = &record
		}
	}
	return book, nil
}

// Every decision that stands, those of held that did not move, and those of saved, taken as they are.
func (self *MailVault) readBlocks(ctx context.Context, held *mailBlockHeld, saved map[uint64]map[string]*mailBlockDecision) (*mailBlockHeld, error) {
	if err := self.consented(); err != nil {
		return nil, err
	}
	if held == nil {
		held = &mailBlockHeld{}
	}
	read := &mailBlockHeld{shards: map[string]map[string]*mailBlockDecision{}}
	shards, moved, mark, err := mailStoreListMoves(ctx, self.store, mailBlockFamily, held.mark, func(version uint64) bool { return saved[version] != nil })
	if errors.Is(err, ErrEvsPathAbsent) {
		return read, nil
	}
	if err != nil {
		return nil, err
	}
	read.mark = mark
	held = held.with(saved, mark)
	shards = slices.DeleteFunc(shards, func(shard string) bool {
		return len(shard) != len(MailShard("")) || !isDnsLowerBytes(shard, "")
	})
	decisions := make([]map[string]*mailBlockDecision, len(shards))
	if err := mailBlockEach(ctx, len(shards), self.settings.blockSettings().DecisionReadCount, func(ctx context.Context, index int) error {
		shard, parent := shards[index], mailBlockFamily+"/"+shards[index]
		if kept := held.shards[shard]; kept != nil && !moved(parent) {
			decisions[index] = kept
			return nil
		}
		names, err := self.store.List(ctx, parent)
		if err != nil && !errors.Is(err, ErrEvsPathAbsent) {
			return err
		}
		decisions[index] = map[string]*mailBlockDecision{}
		for _, name := range names {
			if len(name) != evsTokenEncoding.EncodedLen(sha256.Size) || !isDnsLowerBytes(name, "") || MailShard(name) != shard {
				continue
			}
			path := parent + "/" + name
			decision := held.shards[shard][path]
			if decision == nil || moved(path) {
				if decision, err = self.readBlock(ctx, path); err != nil {
					return err
				}
			}
			decisions[index][path] = decision
		}
		return nil
	}); err != nil {
		return nil, err
	}
	for index, shard := range shards {
		read.shards[shard] = decisions[index]
	}
	return read, nil
}

// One decision as it stands, checked to be its path's.
func (self *MailVault) readBlock(ctx context.Context, path string) (*mailBlockDecision, error) {
	content, version, err := self.store.Read(ctx, path, self.settings.blockSettings().DecisionMaxByteCount)
	if err != nil {
		return nil, err
	}
	return self.openBlock(path, content, version)
}

// The decision whose file at path reads content at version.
func (self *MailVault) openBlock(path string, content []byte, version uint64) (*mailBlockDecision, error) {
	record := &mailBlockDecision{}
	if json.Unmarshal(content, record) != nil || record.Sender.path() != path || record.Card.Key != record.Sender.key() || record.Batch == (Id{}) || record.Device == (Id{}) {
		return nil, errMailBlockInvalid
	}
	record.settings = self.settings.blockSettings()
	record.version = version
	return record, nil
}

// Runs work for each index below count, at most concurrentCount at once: the first failure ends the rest.
func mailBlockEach(ctx context.Context, count int, concurrentCount int, work func(ctx context.Context, index int) error) error {
	workCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	indexes := make(chan int)
	var waitGroup sync.WaitGroup
	for range min(max(1, concurrentCount), count) {
		waitGroup.Go(func() {
			for index := range indexes {
				if workCtx.Err() != nil {
					continue
				}
				if err := work(workCtx, index); err != nil {
					cancel(err)
				}
			}
		})
	}
	for index := range count {
		indexes <- index
	}
	close(indexes)
	waitGroup.Wait()
	return context.Cause(workCtx)
}

// Writes only against the versions the caller read, updating its snapshot after success.
func (self *mailBlockBook) save(ctx context.Context, records []*mailBlockDecision, holder bool) error {
	if err := self.vault.consented(); err != nil {
		return err
	}
	var writes []*mailStoreWrite
	for _, record := range records {
		content, err := json.Marshal(record)
		if err != nil {
			return err
		}
		if len(content) > self.vault.settings.blockSettings().DecisionMaxByteCount {
			return errMailBlockInvalid
		}
		writes = append(writes, &mailStoreWrite{Path: record.Sender.path(), Content: content, IfVersion: record.version})
	}
	if len(writes) == 0 {
		return nil
	}
	var versions []uint64
	var err error
	if holder {
		versions, err = mailStoreHolderOf(self.vault.store).writeAtHolder(ctx, writes)
	} else {
		versions, err = self.vault.store.Write(ctx, writes)
	}
	if err != nil {
		return err
	}
	self.vault.keepSavedBlocks(writes, versions)
	for i, record := range records {
		record.settings = self.vault.settings.blockSettings()
		record.version = versions[i]
		self.decisions[record.Card.Key] = record
	}
	return nil
}

// The earliest pending batch, in the order originally presented to the person.
func (self *mailBlockBook) open() []*mailBlockDecision {
	var open []*mailBlockDecision
	for _, record := range self.decisions {
		if record.Finished == 0 {
			open = append(open, record)
		}
	}
	slices.SortFunc(open, func(a, b *mailBlockDecision) int {
		if order := bytes.Compare(a.Batch[:], b.Batch[:]); order != 0 {
			return order
		}
		return a.Position - b.Position
	})
	if len(open) > 0 {
		batch := open[0].Batch
		open = slices.DeleteFunc(open, func(record *mailBlockDecision) bool { return record.Batch != batch })
	}
	return open
}

// Bind Done to the exact batch and revisions shown. A change on another device requires a new review.
func mailBlockReview(records []*mailBlockDecision) string {
	if len(records) == 0 {
		return ""
	}
	hash := sha256.New()
	for _, record := range records {
		key := sha256.Sum256([]byte(record.Card.Key))
		hash.Write(record.Batch[:])
		hash.Write(key[:])
		hash.Write(binary.BigEndian.AppendUint64(nil, record.version))
	}
	return hex.EncodeToString(hash.Sum(nil))
}

// A detached SDK view whose slices cannot alter durable choices.
func mailBlockBatchOf(records []*mailBlockDecision, resumed, done bool) *MailBlockBatch {
	answer := &MailBlockBatch{Cards: []*MailBlockCard{}, Resumed: resumed, Done: done}
	if !done {
		answer.Review = mailBlockReview(records)
	}
	for _, record := range records {
		card := record.Card
		card.Reasons = slices.Clone(card.Reasons)
		card.Subjects = slices.Clone(card.Subjects)
		answer.Cards = append(answer.Cards, &card)
		answer.Left = record.Left
	}
	return answer
}

// Persists the proposed cards before returning them for editing.
func (self *mailBlockBook) start(ctx context.Context, candidates []*mailBlockCandidate) (*MailBlockBatch, error) {
	if records := self.open(); len(records) != 0 {
		return mailBlockBatchOf(records, true, false), nil
	}
	batch := NewId()
	now := self.vault.clock.Now().UnixMilli()
	left := int32(max(0, len(candidates)-self.vault.settings.blockSettings().BatchSize))
	var records []*mailBlockDecision
	for i, candidate := range candidates[:min(self.vault.settings.blockSettings().BatchSize, len(candidates))] {
		latest := candidate.messages[0]
		record := &mailBlockDecision{
			FromMessage: candidate.fromMessage, Card: candidate.card, Sender: candidate.sender, Batch: batch, Position: i, Left: left, Created: now, Device: self.vault.sidecarId,
			Inbox: latest.inbox, Target: latest.target, SubscribeUrl: latest.subscribe,
		}
		if previous := self.decisions[record.Card.Key]; previous != nil {
			record.version = previous.version
		}
		for _, message := range candidate.messages[:min(len(candidate.messages), self.vault.settings.blockSettings().ReferenceMaxCount)] {
			if !message.direct {
				record.Refs = append(record.Refs, message.ref)
			}
		}
		records = append(records, record)
	}
	if err := self.save(ctx, records, false); err != nil {
		if open := self.openedMeanwhile(ctx, records, err); len(open) != 0 {
			return mailBlockBatchOf(open, true, false), nil
		}
		return nil, err
	}
	return mailBlockBatchOf(records, false, false), nil
}

// The batch another of the owner's devices opened between this one's read and its write, which this device shows
// instead of its own. None where the write failed for another reason.
func (self *mailBlockBook) openedMeanwhile(ctx context.Context, records []*mailBlockDecision, failure error) []*mailBlockDecision {
	if !slices.ContainsFunc(records, func(record *mailBlockDecision) bool { return mailStoreConflictOn(failure, record.Sender.path()) }) {
		return nil
	}
	current, err := self.vault.blockBook(ctx)
	if err != nil {
		return nil
	}
	self.decisions = current.decisions
	return self.open()
}

// Replaces a draft choice, or stages a change from the history for confirmation.
func (self *mailBlockBook) decide(ctx context.Context, key, choice string) error {
	record := self.decisions[key]
	if record == nil || record.ruled() || record.Rule != nil {
		return ErrMailBlockChoice
	}
	if record.Finished != 0 {
		if len(self.open()) != 0 || (!record.blocked() && record.State != "kept") || (choice != "keep" && choice != "block") || choice == record.Card.Decision {
			return ErrMailBlockChoice
		}
		next := &mailBlockDecision{
			Card: record.Card, Sender: record.Sender, Batch: NewId(), Device: self.vault.sidecarId,
			Created: self.vault.clock.Now().UnixMilli(), Refs: record.Refs, Inbox: record.Inbox,
			Target: record.Target, SubscribeUrl: record.SubscribeUrl, Prior: record, version: record.version,
		}
		next.Card.Decision = choice
		return self.save(ctx, []*mailBlockDecision{next}, false)
	}
	if !slices.Contains(self.open(), record) {
		return ErrMailBlockChoice
	}
	switch choice {
	case "keep", "block", "later":
	case "unsubscribe_block":
		if record.Card.Unsubscribe != "post" && record.Card.Unsubscribe != "mailto" || record.Target == "" {
			return ErrMailBlockChoice
		}
	default:
		return ErrMailBlockChoice
	}
	next := *record
	next.Card.Decision = choice
	next.Device = self.vault.sidecarId
	return self.save(ctx, []*mailBlockDecision{&next}, false)
}

// All active sender identities, without skipped or unconfirmed cards.
func (self *mailBlockBook) blocks() []mailBlockSender {
	var senders []mailBlockSender
	for _, record := range self.decisions {
		if record.blocked() {
			senders = append(senders, record.Sender)
		}
	}
	return senders
}

// Applies one complete batch in a single conditional push or changes nothing.
func (self *mailBlockBook) finish(ctx context.Context, now time.Time) (*MailBlockBatch, error) {
	records := self.open()
	if len(records) == 0 {
		return nil, ErrMailBlockChoice
	}
	count := len(self.blocks())
	for i, record := range records {
		next := *record
		if record.Prior != nil {
			if record.Card.Decision == "later" {
				saved := *record.Prior
				saved.version = record.version
				records[i] = &saved
				continue
			}
			if record.Prior.blocked() {
				count--
			}
			next.Prior = nil
		}
		next.Finished = now.UnixMilli()
		switch record.Card.Decision {
		case "keep":
			next.State = "kept"
		case "block":
			next.State = "blocked"
			count++
		case "unsubscribe_block":
			next.State = "pending"
			count++
		case "later":
			next.State = "later"
		default:
			return nil, ErrMailBlockChoice
		}
		records[i] = &next
	}
	if count > self.vault.settings.blockSettings().SenderMaxCount {
		return nil, ErrMailBlockFull
	}
	if err := self.save(ctx, records, false); err != nil {
		return nil, err
	}
	return mailBlockBatchOf(records, false, true), nil
}

// Preserves the former choice and its retirement time for the 90-day exclusion.
func (self *mailBlockBook) unblock(ctx context.Context, key string) error {
	record := self.decisions[key]
	if record == nil || record.Finished == 0 || !record.blocked() {
		return ErrMailBlockChoice
	}
	next := *record
	next.Unblocked = self.vault.clock.Now().UnixMilli()
	next.State = "unblocked"
	return self.save(ctx, []*mailBlockDecision{&next}, false)
}

// The choices still visible to the person and the count against the mailbox limit.
func (self *mailBlockBook) history() *MailBlockHistory {
	history := &MailBlockHistory{Entries: []*MailBlockEntry{}}
	for _, record := range self.decisions {
		record = record.effective()
		if record.Sender.Kind == "request" || record.Finished == 0 || record.Card.Decision == "later" || record.Rule != nil || record.listRuleSilent() {
			continue
		}
		if record.blocked() {
			history.Count++
		}
		state := record.State
		switch state {
		case "sent":
			state = "unsubscribe_sent"
		case "failed":
			state = "unsubscribe_failed"
		}
		entry := &MailBlockEntry{
			Card: &record.Card, State: state, Time: max(record.Unblocked, record.Finished), SubscribeUrl: record.SubscribeUrl, Failure: record.Failure,
			RuleId: record.RuleId, Kept: record.Kept,
		}
		if record.Card.Why == "website" {
			entry.UnsubscribeUrl = record.Target
		}
		history.Entries = append(history.Entries, entry)
	}
	slices.SortFunc(history.Entries, func(a, b *MailBlockEntry) int {
		if a.Time > b.Time {
			return -1
		}
		if a.Time < b.Time {
			return 1
		}
		return strings.Compare(a.Card.Key, b.Card.Key)
	})
	return history
}
