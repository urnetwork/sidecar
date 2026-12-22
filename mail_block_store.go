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
	"iter"
	"maps"
	"slices"
	"strings"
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

// An existing key stands across devices. On a membership change, replace
// only the generation that the withdrawing receiver could have read.
func (self *MailVault) blockKey(ctx context.Context, withdrawn []byte) ([]byte, error) {
	if err := self.consented(); err != nil {
		return nil, err
	}
	path := mailShardedPath(mailVaultFamily, "block-key")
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
	version      uint64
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

// A copy of each decision this vault holds of paths that still stands at the version it was read at. The versions of all
// come in a few rounds, where 5,000 decisions read one by one take minutes, at every pass and every look at the history.
func (self *MailVault) heldBlockDecisions(ctx context.Context, paths []string) (map[string]*mailBlockDecision, error) {
	store, ok := self.store.(mailStoreVersions)
	if !ok {
		return nil, nil
	}
	held := map[string]*mailBlockDecision{}
	heldPaths := []string{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, path := range paths {
			if record := self.blockDecisions[path]; record != nil {
				copied := *record
				held[path] = &copied
				heldPaths = append(heldPaths, path)
			}
		}
	}()
	if len(heldPaths) == 0 {
		return nil, nil
	}
	versions, err := store.headVersions(ctx, heldPaths)
	if err != nil {
		return nil, err
	}
	for _, path := range heldPaths {
		if version, ok := versions[path]; !ok || version != held[path].version {
			delete(held, path)
		}
	}
	return held, nil
}

// Holds a copy of each of records for the next read, which checks its version. With whole, records are all there are.
func (self *MailVault) holdBlockDecisions(records iter.Seq[*mailBlockDecision], whole bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if whole {
		self.blockDecisions = map[string]*mailBlockDecision{}
	}
	for record := range records {
		copied := *record
		self.blockDecisions[record.Sender.path()] = &copied
	}
}

// The current choices, accessible only while the device has owner consent.
func (self *MailVault) blockBook(ctx context.Context) (*mailBlockBook, error) {
	if err := self.consented(); err != nil {
		return nil, err
	}
	book := &mailBlockBook{vault: self, decisions: map[string]*mailBlockDecision{}}
	shards, err := self.store.List(ctx, mailBlockFamily)
	if errors.Is(err, ErrEvsPathAbsent) {
		return book, nil
	}
	if err != nil {
		return nil, err
	}
	paths := []string{}
	for _, shard := range shards {
		if len(shard) != len(MailShard("")) || !isDnsLowerBytes(shard, "") {
			continue
		}
		parent := mailBlockFamily + "/" + shard
		names, err := self.store.List(ctx, parent)
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			if len(name) != evsTokenEncoding.EncodedLen(sha256.Size) || !isDnsLowerBytes(name, "") || MailShard(name) != shard {
				continue
			}
			paths = append(paths, parent+"/"+name)
		}
	}
	held, err := self.heldBlockDecisions(ctx, paths)
	if err != nil {
		return nil, err
	}
	for _, path := range paths {
		record := held[path]
		if record == nil {
			if record, err = self.readBlockDecision(ctx, path); err != nil {
				return nil, err
			}
		}
		book.decisions[record.Card.Key] = record
	}
	self.holdBlockDecisions(maps.Values(book.decisions), true)
	return book, nil
}

// One decision from its file, refused unless it is its path's.
func (self *MailVault) readBlockDecision(ctx context.Context, path string) (*mailBlockDecision, error) {
	content, version, err := self.store.Read(ctx, path, self.settings.blockSettings().DecisionMaxByteCount)
	if err != nil {
		return nil, err
	}
	record := &mailBlockDecision{}
	if json.Unmarshal(content, record) != nil || record.Sender.path() != path || record.Card.Key != record.Sender.key() || record.Batch == (Id{}) || record.Device == (Id{}) {
		return nil, errMailBlockInvalid
	}
	record.settings = self.settings.blockSettings()
	record.version = version
	return record, nil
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
	for i, record := range records {
		record.settings = self.vault.settings.blockSettings()
		record.version = versions[i]
		self.decisions[record.Card.Key] = record
	}
	self.vault.holdBlockDecisions(slices.Values(records), false)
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
	if record == nil {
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
		if record.Sender.Kind == "request" || record.Finished == 0 || record.Card.Decision == "later" {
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
