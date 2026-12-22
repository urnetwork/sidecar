//go:build !ios_extension && !sidecar_http

// The redaction list on every device of its person (DESIGN-COMPUTE §37.6's published form; RECORD.md section 6.4,
// kind 62; QD-1937, QD-2021): each device writes what its list decided to the person's own vault, and takes what
// their other devices decided from there, so a value is asked about once and handled the same way on all of them.
//
//	written   an entry whose epoch the shared key record holds (scrub_key.go), so another device can match it, while no
//	          version the vault holds decides it as strongly: its keyed hash, its rule and class, when and where it was
//	          first seen, its state and who decided it, and never the value, its last characters, its surroundings,
//	          where it went or a person's words. An entry whose version expired is written anew
//	replaces  a version names the one it follows by entry id and commitment. A new version takes its place beside the
//	          old, which stays; two devices that write at once both stand, and neither takes the other's back
//	taken     every version its writer's own device signed into its own stream, as record_verify.go holds it to, whose
//	          labels are this build's and which follows the one it names (scrub_record.go). The strongest decides: a
//	          redaction over a value kept, a decision over a question. No order of arrival changes it, so every device
//	          ends the same. A value turned to redact here redraws what is shown, as a decision made here does
//	asked     a question another device opened is answered on any. Its thread stays the opening device's, which closes it
//	key       a version under an epoch this device cannot open yet waits for its seal, which the device keeper asks for.
//	          The repo the key lives in is made only once the person has decided about a value on this device
//
// The pass runs beside the record's push loop, in its own goroutine, since it reads the key's repo: woken by a change
// of the list, a push to the vault or a sync that read something new, and every ScrubSettings.ShareInterval. An
// agents' enclave takes decisions and writes none: a person's device alone writes them. Safe for concurrent use.

package sidecar

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// One verified version of a value's decision, or one this device wrote that its reader has not read back yet.
type scrubShareVersion struct {
	entryId    Id
	writerId   Id
	commitment []byte
	timeMs     int64
	body       *protocol.RedactionBody
}

// One value's decision as the vault has it.
type scrubShareValue struct {
	// the version that decides it: the strongest, the newest among equals
	head *scrubShareVersion
	// every version that redacts it. A device that applied one of them applied the redaction
	redactIds []Id
}

// A decision's state in the list, or empty for one this build applies nothing of.
func scrubShareState(state uint32) RedactionState {
	switch state {
	case scrubRecordAsked:
		return RedactionStateAsked
	case scrubRecordRedact:
		return RedactionStateRedact
	case scrubRecordKept:
		return RedactionStateKept
	}
	return ""
}

// The rank of the value's decision, 0 where the vault holds none.
func (self *scrubShareValue) rank() int {
	if self == nil || self.head == nil {
		return 0
	}
	return scrubShareState(self.head.body.GetState()).rank()
}

// Takes version into the value.
func (self *scrubShareValue) take(version *scrubShareVersion) {
	state := scrubShareState(version.body.GetState())
	if state == "" {
		return
	}
	if state == RedactionStateRedact {
		self.redactIds = append(self.redactIds, version.entryId)
	}
	if self.head == nil || cmp.Or(
		cmp.Compare(self.rank(), state.rank()),
		cmp.Compare(self.head.timeMs, version.timeMs),
		self.head.entryId.Cmp(version.entryId),
	) < 0 {
		self.head = version
	}
}

// Every value's decision in entries, the vault's kind-62 rows as its reader verified them, by the value's id in the
// list. A version counts once the one it names does; a predecessor whose key is gone counts by its header.
func scrubShareFold(vault Id, entries []*RecordReadEntry) map[string]*scrubShareValue {
	held := map[Id]*RecordReadEntry{}
	for _, entry := range entries {
		held[entry.EntryId] = entry
	}
	waiting := map[Id][]*RecordReadEntry{}
	ready := []*RecordReadEntry{}
	rows := map[Id]*protocol.RedactionBody{}
	for _, entry := range entries {
		check := &scrubRecordCheck{vault: vault}
		row := &protocol.RedactionBody{}
		if entry.Header == nil || entry.Header.Header == nil || entry.Kind() != RecordKindRedaction ||
			!check.holds(entry, entry.EntryId[:]) || proto.Unmarshal(entry.CommittedBody(), row) != nil {
			continue
		}
		rows[entry.EntryId] = row
		if row.GetReplaces() == nil {
			ready = append(ready, entry)
			continue
		}
		previousId := recordIdOf(row.GetReplaces().GetObjectId())
		switch previous := held[previousId]; {
		case previous == nil || previousId == entry.EntryId:
			// read later, with the version it follows
		case previous.State.KeyGone():
			ready = append(ready, entry)
		default:
			waiting[previousId] = append(waiting[previousId], entry)
		}
	}
	values := map[string]*scrubShareValue{}
	for 0 < len(ready) {
		entry := ready[0]
		ready = ready[1:]
		row, header := rows[entry.EntryId], entry.Header.Header
		check := &scrubRecordCheck{vault: vault, posted: held}
		if row.GetReplaces() != nil {
			check.previous = held[recordIdOf(row.GetReplaces().GetObjectId())]
		}
		if !check.validDecision(row, header) {
			// what follows a refused version is refused with it
			continue
		}
		id := hex.EncodeToString(row.GetValueHmac())
		value := values[id]
		if value == nil {
			value = &scrubShareValue{}
			values[id] = value
		}
		value.take(&scrubShareVersion{
			entryId: entry.EntryId, writerId: recordIdOf(header.GetWriterSidecarId()), commitment: header.GetBodyCommitment(),
			timeMs: header.GetTimeMillis(), body: row,
		})
		ready = append(ready, waiting[entry.EntryId]...)
		delete(waiting, entry.EntryId)
	}
	maps.DeleteFunc(values, func(id string, value *scrubShareValue) bool { return value.head == nil })
	return values
}

// A place of the list as a version may name it: a schema's word, or none. A reader refuses any other text.
func scrubSharePlace(place string) string {
	switch place {
	case "prompt", "model_call", "model_output", "tool_input", "tool_result", "transcript", "session_entry", "redact":
		return place
	}
	return ""
}

// The version that says what entry says, following before, nil for the value's first, and the source that makes it.
// nowMs is the writer's clock, which no time in it passes. What names the value is its first version's.
func scrubShareBody(entry *RedactionEntry, before *scrubShareVersion, vault Id, nowMs int64) (*protocol.RedactionBody, RecordSource, error) {
	var row *protocol.RedactionBody
	if before != nil {
		row = proto.Clone(before.body).(*protocol.RedactionBody)
		row.Replaces = &protocol.ContentRef{RepoId: vault.Bytes(), ObjectId: before.entryId.Bytes(), Commitment: slices.Clone(before.commitment)}
		row.Postings = nil
	} else {
		mac, err := hex.DecodeString(entry.Id)
		if err != nil {
			return nil, 0, err
		}
		row = &protocol.RedactionBody{
			ValueHmac: mac, Epoch: uint64(entry.Epoch), Rule: entry.Rule, Class: string(entry.Class),
			FirstSeenMs: min(entry.FirstSeenMs, nowMs), FirstSeenPlace: scrubSharePlace(entry.FirstSeenPlace),
		}
		if entry.FirstSeenRunId != nil {
			row.FirstSeenRunId = entry.FirstSeenRunId.Bytes()
		}
		if !scrubRecordRuleFinds(entry.Rule) && 0 < entry.Length {
			fingerprint, err := strconv64(entry.Fingerprint)
			if err != nil {
				return nil, 0, err
			}
			row.Length, row.Fingerprint = uint32(entry.Length), binary.BigEndian.AppendUint64(nil, fingerprint)
		}
	}
	source := RecordSourceObserved
	switch entry.State {
	case RedactionStateAsked:
		row.State, row.DecidedBy, row.DecidedHow, row.DecidedMs = scrubRecordAsked, "", "", 0
	case RedactionStateRedact, RedactionStateKept:
		row.State = scrubRecordKept
		if entry.State == RedactionStateRedact {
			row.State = scrubRecordRedact
		}
		row.DecidedBy, row.DecidedHow = entry.DecidedBy, entry.DecidedHow
		row.DecidedMs = min(max(entry.DecidedMs, row.FirstSeenMs), nowMs)
		if entry.DecidedBy == RedactionDeciderYou {
			source = RecordSourceApprover
		}
	default:
		return nil, 0, ErrRecordBodyInvalid
	}
	var follows *protocol.RedactionBody
	if before != nil {
		follows = before.body
	}
	if !scrubRecordDecision(row, follows, source, nowMs) {
		return nil, 0, ErrRecordBodyInvalid
	}
	return row, source, nil
}

// What a merge of the vault's decisions into the list came to.
type scrubShareMerged struct {
	// a value turned to redact here
	redacted bool
	// a decision under an epoch this device holds no key of
	missing bool
}

// Takes the vault's decisions into the list: a value it does not hold joins, and one it holds takes a stronger state,
// which closes the questions it answers. No state weakens, and an entry's own metadata stays.
func (self *RedactionList) mergeShared(values map[string]*scrubShareValue) (scrubShareMerged, error) {
	merged := scrubShareMerged{}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return merged, err
	}
	now := self.clock.Now()
	changed, decided := false, false
	for _, id := range slices.Sorted(maps.Keys(values)) {
		head := values[id].head
		row := head.body
		state := scrubShareState(row.GetState())
		if !slices.ContainsFunc(self.file.Epochs, func(epoch *redactionEpoch) bool { return uint64(epoch.Epoch) == row.GetEpoch() }) {
			merged.missing = true
			continue
		}
		entry := self.entries[id]
		switch {
		case entry == nil:
			if self.settings.ListEntryCount <= len(self.entries) {
				continue
			}
			entry = &RedactionEntry{
				Id: id, Epoch: int64(row.GetEpoch()), Rule: row.GetRule(), Class: ScrubClass(row.GetClass()), Length: int(row.GetLength()),
				FirstSeenMs: row.GetFirstSeenMs(), FirstSeenPlace: row.GetFirstSeenPlace(), State: state,
				DecidedBy: row.GetDecidedBy(), DecidedHow: row.GetDecidedHow(), DecidedMs: row.GetDecidedMs(),
			}
			if len(row.GetFingerprint()) != 0 {
				entry.Fingerprint = hex.EncodeToString(row.GetFingerprint())
			}
			if runId, err := IdFromBytes(row.GetFirstSeenRunId()); err == nil {
				entry.FirstSeenRunId = &runId
			}
			if state == RedactionStateAsked {
				self.askRemoteWithLock(entry, head.writerId)
			}
			self.indexWithLock(entry)
		case entry.State.rank() < state.rank():
			entry.State, entry.DecidedBy, entry.DecidedHow, entry.DecidedMs = state, row.GetDecidedBy(), row.GetDecidedHow(), row.GetDecidedMs()
			if state == RedactionStateRedact {
				entry.LastCharacters = ""
			}
		default:
			continue
		}
		changed = true
		decided = decided || state != RedactionStateAsked
		merged.redacted = merged.redacted || state == RedactionStateRedact
	}
	if !changed {
		return merged, nil
	}
	if decided {
		self.historyRevision++
	}
	if merged.redacted {
		self.historyRedacted = true
		self.redactSurroundingsWithLock()
	}
	self.closeAnsweredWithLock(now)
	self.asksDirty = true
	self.dirty = true
	return merged, self.flushWithLock()
}

// Files entry in the open question its writer's device asks about its run, as this device shows it.
func (self *RedactionList) askRemoteWithLock(entry *RedactionEntry, writerId Id) {
	base := redactionLooseAskId
	if entry.FirstSeenRunId != nil {
		base = "run:" + entry.FirstSeenRunId.String()
	}
	ask := self.openAskWithLock(base+"@"+writerId.String(), entry.FirstSeenRunId, entry.FirstSeenMs)
	ask.Remote = true
	ask.EntryIds = append(ask.EntryIds, entry.Id)
	entry.AskId = ask.Id
}

// Copies of the entries another device could match and whose decision is stronger than rank says the vault's is, at most
// limit of them, the first seen first, and whether there are more.
func (self *RedactionList) unshared(rank func(id string) int, limit int) ([]*RedactionEntry, bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, false, err
	}
	shared := map[int64]bool{}
	for _, epoch := range self.file.Epochs {
		shared[epoch.Epoch] = epoch.Shared
	}
	entries := []*RedactionEntry{}
	for _, entry := range self.entries {
		if shared[entry.Epoch] && rank(entry.Id) < entry.State.rank() {
			copied := *entry
			entries = append(entries, &copied)
		}
	}
	slices.SortFunc(entries, func(a *RedactionEntry, b *RedactionEntry) int {
		return cmp.Or(cmp.Compare(a.FirstSeenMs, b.FirstSeenMs), cmp.Compare(a.Id, b.Id))
	})
	if limit < len(entries) {
		return entries[:limit], true, nil
	}
	return entries, false, nil
}

// Whether the person has decided about a value on this device while an epoch it made entries under is not shared yet.
func (self *RedactionList) wantsShare() (confirmed bool, wants bool, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return false, false, err
	}
	unshared := map[int64]bool{}
	for _, epoch := range self.file.Epochs {
		unshared[epoch.Epoch] = !epoch.Shared
		wants = wants || epoch.Rotated
	}
	for _, entry := range self.entries {
		wants = wants || unshared[entry.Epoch]
	}
	return self.file.ShareConfirmed, self.file.ShareConfirmed && wants, nil
}

// Has a durable change of the list wake wake.
func (self *RedactionList) wakesShare(wake chan<- struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.shareWake = wake
}

// The pass that shares one device's list (the file's comment).
type scrubShare struct {
	record *SidecarRecord
	// the list where it applies to this sidecar now, else nil
	list func() *RedactionList
	// brings the list and the member's shared key together (redactionKeyStore.sync)
	keys func(ctx context.Context, list *RedactionList, confirmed bool) (bool, error)
	wake chan struct{}
	// a push to the vault, which another device may have made
	hints chan struct{}

	stepLock sync.Mutex
	// what the last fold read: the reader's log and its revision
	log      *recordReadLog
	revision uint64
	vault    Id
	of       *RedactionList
	values   map[string]*scrubShareValue
	// this device's own versions its reader has not read back, by the value's id
	pending map[string]*scrubShareVersion
	// the vault is read again before the next pass's fold
	syncDue bool
	// when the key is looked at next with nothing to say so, and whether the last look left what this device needs
	keysAt    time.Time
	keysAsked bool
}

// Gives every enrolled record its pass, which its component runs (record_component.go).
func init() {
	recordSidecarSharing = func(owner *Sidecar, record *SidecarRecord) any {
		return newScrubShare(owner, record)
	}
}

// The share pass of record's list on owner.
func newScrubShare(owner *Sidecar, record *SidecarRecord) *scrubShare {
	var held *redactionKeyStore
	return &scrubShare{
		record: record,
		list:   owner.activeRedactions,
		keys: func(ctx context.Context, list *RedactionList, confirmed bool) (bool, error) {
			store, err := owner.ConnectionStore()
			if err != nil {
				return false, err
			}
			if held == nil || held.store != store || held.list != list {
				held = &redactionKeyStore{store: store, list: list, create: owner.createRedactionKeyRepo}
			}
			return held.sync(ctx, confirmed)
		},
		wake: make(chan struct{}, 1), hints: make(chan struct{}, 1), syncDue: true,
	}
}

// Makes the member's `secret` repo for the shared key, which the person's own confirmed decision about a value asked for
// (redactionListFile.ShareConfirmed): the one statement the pass files, where the evs client has no poster of its own.
func (self *Sidecar) createRedactionKeyRepo(ctx context.Context, memberId Id) (Id, error) {
	client := self.EvsClient()
	if client == nil {
		return Id{}, ErrRedactionKeyUnavailable
	}
	args := &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_SECRET, OwnerMemberId: &memberId, Confirmed: true}
	if client.args.FileStatement == nil {
		args.FileStatement = self.ConfirmedStatements(nil)
	}
	repo, err := client.CreateRepo(ctx, args)
	if err != nil {
		return Id{}, err
	}
	return repo.RepoId(), nil
}

// Has the next pass run now. Never blocks.
func (self *scrubShare) signal() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// One pass: reads what the vault holds, takes it into the list, shares the key where this device's entries need it, and
// writes what the vault does not hold. Answers how long the next may wait, and why this one could not finish, if so.
func (self *scrubShare) step(ctx context.Context) (time.Duration, error) {
	self.stepLock.Lock()
	defer self.stepLock.Unlock()
	list := self.list()
	if list == nil {
		return DefaultScrubSettings().ShareInterval, nil
	}
	settings := list.Settings()
	select {
	case <-self.hints:
		self.syncDue = true
	default:
	}
	if self.of != list {
		self.of, self.log, self.values, self.keysAt, self.keysAsked = list, nil, nil, time.Time{}, false
		self.pending = map[string]*scrubShareVersion{}
		self.syncDue = true
		list.wakesShare(self.wake)
	}
	writer := self.record.writer
	auth := writer.auth()
	vault, ok := recordThreadVault(auth, writer.sidecarId)
	if !ok || !auth.Reads(vault, writer.sidecarId) {
		return settings.ShareInterval, nil
	}
	err := self.stepVault(ctx, list, vault)
	if err != nil {
		return settings.ShareRetryTimeout, err
	}
	return settings.ShareInterval, nil
}

// step, over the vault, with stepLock held.
func (self *scrubShare) stepVault(ctx context.Context, list *RedactionList, vault Id) error {
	settings, writer := list.Settings(), self.record.writer
	var failed error
	if self.syncDue || !self.synced(vault) {
		self.syncDue = false
		if err := self.record.reader.Sync(ctx, vault); err != nil {
			// what this device read before stands
			self.syncDue = true
			failed = err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	self.read(vault)
	merge := func() (scrubShareMerged, error) {
		merged, err := list.mergeShared(self.values)
		if err == nil && merged.redacted {
			// what is shown redraws, as after a decision made here
			list.tellRedacted()
		}
		return merged, err
	}
	merged, err := merge()
	if err != nil {
		return err
	}
	confirmed, wants, err := list.wantsShare()
	if err != nil {
		return err
	}
	now := writer.clock.Now()
	if asks := wants || merged.missing; !now.Before(self.keysAt) || asks && !self.keysAsked {
		_, err := self.keys(ctx, list, confirmed)
		if err != nil {
			failed = errors.Join(failed, err)
		}
		if merged, err = merge(); err != nil {
			return err
		}
		if _, wants, err = list.wantsShare(); err != nil {
			return err
		}
		self.keysAsked = wants || merged.missing
		self.keysAt = now.Add(settings.ShareInterval)
		if failed != nil || self.keysAsked {
			self.keysAt = now.Add(settings.ShareRetryTimeout)
		}
	}
	if device, ok := recordProgramVault(writer.auth(), writer.sidecarId); ok && device == vault {
		if err := self.publish(list, vault); err != nil {
			return errors.Join(failed, err)
		}
	}
	if failed == nil && self.keysAsked {
		// a seal another device makes, or a head this device could not write yet: looked for again before long
		return ErrRedactionKeyUnavailable
	}
	return failed
}

// Whether this process has read the vault whole since it started.
func (self *scrubShare) synced(vault Id) bool {
	reader := self.record.reader
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	log := reader.logs[vault]
	return log != nil && log.complete
}

// Folds the vault's decisions where its reader's log changed since the last fold.
func (self *scrubShare) read(vault Id) {
	reader := self.record.reader
	reader.stateLock.Lock()
	log := reader.logs[vault]
	revision := uint64(0)
	if log != nil {
		revision = log.searchRevision
	}
	reader.stateLock.Unlock()
	if self.values != nil && self.log == log && self.revision == revision && self.vault == vault {
		return
	}
	if self.vault != vault {
		clear(self.pending)
	}
	entries, _ := reader.EntriesOfKinds(vault, 0, RecordKindRedaction)
	self.log, self.revision, self.vault = log, revision, vault
	self.values = scrubShareFold(vault, entries)
	maps.DeleteFunc(self.pending, func(id string, version *scrubShareVersion) bool {
		return slices.ContainsFunc(entries, func(entry *RecordReadEntry) bool { return entry.EntryId == version.entryId })
	})
}

// Writes each decision of the list the vault holds none as strong as, at most ScrubSettings.ShareVersionCount of them.
func (self *scrubShare) publish(list *RedactionList, vault Id) error {
	writer := self.record.writer
	head := func(id string) *scrubShareVersion {
		value := self.values[id]
		if waiting := self.pending[id]; waiting != nil && value.rank() <= scrubShareState(waiting.body.GetState()).rank() {
			return waiting
		}
		if value == nil {
			return nil
		}
		return value.head
	}
	entries, more, err := list.unshared(func(id string) int {
		version := head(id)
		if version == nil {
			return 0
		}
		return scrubShareState(version.body.GetState()).rank()
	}, list.Settings().ShareVersionCount)
	if err != nil {
		return err
	}
	written := 0
	for _, entry := range entries {
		nowMs := writer.clock.Now().UnixMilli()
		row, source, err := scrubShareBody(entry, head(entry.Id), vault, nowMs)
		if err != nil {
			// a decision no reader would take, as of a rule this build no longer has: it holds on this device
			continue
		}
		draft := &RecordDraft{Kind: RecordKindRedaction, Source: source, Body: row, LogId: &vault, NoSession: true}
		refs, err := writer.Append(draft)
		if err != nil {
			return err
		}
		if len(refs) != 1 || refs[0] == nil || refs[0].Spooled || refs[0].LogId != vault {
			return ErrRedactionVaultUnavailable
		}
		self.pending[entry.Id] = &scrubShareVersion{
			entryId: refs[0].EntryId, writerId: writer.sidecarId, commitment: refs[0].Commitment[:], timeMs: nowMs, body: row,
		}
		written += 1
	}
	if more && 0 < written {
		self.signal()
	}
	return nil
}

// Passes until ctx ends: one client generation's.
func (self *scrubShare) run(ctx context.Context) {
	writer := self.record.writer
	unsubscribe := func() {}
	defer func() { unsubscribe() }()
	var version uint64
	var subscribed *Id
	for {
		streams, bound, auth := writer.binding()
		vault, ok := recordThreadVault(resolveRecordAuth(auth), writer.sidecarId)
		if subscribed != nil && (!ok || bound != version || *subscribed != vault) {
			unsubscribe()
			unsubscribe, subscribed = func() {}, nil
		}
		if ok && subscribed == nil && streams != nil {
			version, subscribed = bound, &vault
			unsubscribe = streams.Subscribe(vault, func(Id) { self.pushed() })
			self.pushed()
		}
		wait, err := self.step(ctx)
		if err != nil && ctx.Err() == nil && writer.log.V(1).Enabled() {
			writer.log.Infof("[redaction]the list waits to be shared: %s", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-self.wake:
		case <-writer.clock.After(wait):
		}
	}
}

// Has the next pass read the vault, and run now. It waits for no pass under way.
func (self *scrubShare) pushed() {
	select {
	case self.hints <- struct{}{}:
	default:
	}
	self.signal()
}
