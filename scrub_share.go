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
// What the pass does after that, once a value is to go from earlier history too, is scrub_rewrite.go's and
// scrub_confirm.go's: settle has this device confirm what it applied, rewrite the vault where that is its turn, and
// say what the redaction still waits for.
//
// The pass runs beside the record's push loop, in its own goroutine, since it reads the key's repo: woken by a change
// of the list, a push to the vault or a sync that read something new, and every ScrubSettings.ShareInterval, which
// reads the vault again, since a device may miss the word of a push. An agents' enclave takes decisions, confirms them
// and writes none: a person's device alone decides, and rewrites. Safe for concurrent use.
//
// Where the list redacts something and the device may read the Team's record, the pass reads that record too, at once and
// then every ShareInterval, for the flags on it (scrub_flag.go).

package sidecar

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"sync"
	"sync/atomic"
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
	// since when it stands, for the devices whose turn comes after
	sinceMillis int64
	body        *protocol.RedactionBody
	// how many versions before it, in its own line, redact what the one before them redacted
	round int
	// its writer is one of the person's devices now. A device that comes later, from after its log's base, reads no
	// other's versions (record_verify.go), so what only a removed device decided is written again
	standing bool
}

// Whether other decides over self: the stronger, the one after more rounds, one that every device reads, the newest.
func (self *scrubShareVersion) less(other *scrubShareVersion) bool {
	stands := func(version *scrubShareVersion) int {
		if version.standing {
			return 1
		}
		return 0
	}
	return cmp.Or(
		cmp.Compare(scrubShareState(self.body.GetState()).rank(), scrubShareState(other.body.GetState()).rank()),
		cmp.Compare(self.round, other.round),
		cmp.Compare(stands(self), stands(other)),
		cmp.Compare(self.timeMs, other.timeMs),
		self.entryId.Cmp(other.entryId),
	) < 0
}

// One value's decision as the vault has it.
type scrubShareValue struct {
	versions []*scrubShareVersion
	// the version that decides it (scrubShareVersion.less), and the one of those the person's devices of now wrote, nil
	// where they wrote none
	head     *scrubShareVersion
	standing *scrubShareVersion
	// the versions of the last round that redact it, a removed device's only where no other is. A device that applied
	// one of them applied the redaction. A version
	// that redacts what the one before it redacted already starts a round: its writer met the value in earlier history
	// again, so what was confirmed and swept before says nothing any more
	redactIds []Id
	round     int
	// the other versions that redact it, whose sweeps still count the places they rewrote
	pastIds []Id
	// the devices that filed any version of it
	writerIds []Id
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

// Whether earlier history may hold the value as written, by what its versions say: as RedactionEntry.pastWritten.
func (self *scrubShareValue) pastWritten() bool {
	body := self.head.body
	return 0 < self.round || body.GetDecidedBy() != RedactionDeciderRule || body.GetFirstSeenMs() < body.GetDecidedMs()
}

// Takes version into the value.
func (self *scrubShareValue) take(version *scrubShareVersion) {
	if scrubShareState(version.body.GetState()) == "" {
		return
	}
	self.versions = append(self.versions, version)
	if !slices.Contains(self.writerIds, version.writerId) {
		self.writerIds = append(self.writerIds, version.writerId)
	}
	if self.head == nil || self.head.less(version) {
		self.head = version
	}
	if version.standing && (self.standing == nil || self.standing.less(version)) {
		self.standing = version
	}
}

// Sorts out which of its versions redact the value now, once each was taken.
func (self *scrubShareValue) settle() {
	if self.rank() != RedactionStateRedact.rank() {
		return
	}
	// no redaction is of a later round than the one that decides
	self.round = self.head.round
	for _, version := range self.versions {
		switch {
		case scrubShareState(version.body.GetState()) != RedactionStateRedact:
		case version.round == self.round && version.standing == self.head.standing:
			self.redactIds = append(self.redactIds, version.entryId)
		default:
			self.pastIds = append(self.pastIds, version.entryId)
		}
	}
}

// Every value's decision in entries, the vault's kind-62 rows as its reader verified them, by the value's id in the
// list. A version counts once the one it names does; a predecessor whose key is gone counts by its header. standing says
// whether a writer is one of the person's devices now.
func scrubShareFold(vault Id, entries []*RecordReadEntry, standing func(writerId Id) bool) map[string]*scrubShareValue {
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
	rounds := map[Id]int{}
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
		previousId := recordIdOf(row.GetReplaces().GetObjectId())
		rounds[entry.EntryId] = rounds[previousId]
		if row.GetState() == scrubRecordRedact && rows[previousId].GetState() == scrubRecordRedact {
			rounds[entry.EntryId] += 1
		}
		value.take(&scrubShareVersion{
			entryId: entry.EntryId, writerId: recordIdOf(header.GetWriterSidecarId()), commitment: header.GetBodyCommitment(),
			timeMs: header.GetTimeMillis(), sinceMillis: entry.sinceMillis(), body: row, round: rounds[entry.EntryId], standing: standing(recordIdOf(header.GetWriterSidecarId())),
		})
		ready = append(ready, waiting[entry.EntryId]...)
		delete(waiting, entry.EntryId)
	}
	maps.DeleteFunc(values, func(id string, value *scrubShareValue) bool { return value.head == nil })
	for _, value := range values {
		value.settle()
	}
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
// nowMs is the writer's clock, which no time in it passes. What names the value is its first version's. A rule's decision
// about a value a scan met in earlier history is as of then, later than its first sighting: that is how another device
// reads that history holds it (RedactionEntry.pastWritten).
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
		if entry.DecidedBy == RedactionDeciderRule && entry.pastWritten() && row.DecidedMs <= row.FirstSeenMs {
			row.DecidedMs = nowMs
			if before == nil {
				row.FirstSeenMs = min(row.FirstSeenMs, nowMs-1)
			}
		}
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
	// the values redacted elsewhere that a full list here has no room for
	full []string
}

// Takes the vault's decisions into the list: a value it does not hold joins, and one it holds takes a stronger state,
// which closes the questions it answers, or the word that earlier history holds it. No state weakens, and an entry's own
// metadata stays.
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
		case entry == nil && state == RedactionStateAsked && self.following.Load():
			// a question is the person's to read on their own devices: here the value is any match
			continue
		case entry == nil:
			if self.settings.ListEntryCount <= len(self.entries) {
				if state == RedactionStateRedact {
					merged.full = append(merged.full, id)
				}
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
		case state == RedactionStateRedact && entry.State == RedactionStateRedact && values[id].pastWritten() && !entry.pastWritten():
			entry.InHistory = true
			changed, decided = true, true
			continue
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

// Copies of the entries another device could match and that says holds something the vault does not, at most limit of
// them, the first seen first, and whether there are more.
func (self *RedactionList) unshared(says func(entry *RedactionEntry) bool, limit int) ([]*RedactionEntry, bool, error) {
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
		if shared[entry.Epoch] && says(entry) {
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

// The vault knows that earlier history holds the values of ids.
func (self *RedactionList) historyTold(ids []string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, id := range ids {
		if entry := self.entries[id]; entry != nil && entry.HistoryMs != 0 {
			entry.HistoryMs, self.dirty = 0, true
		}
	}
	return self.flushWithLock()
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
	// what the last fold read: the reader's log and its revision, and the state it judged the writers by
	log      *recordReadLog
	revision uint64
	pinned   uint64
	vault    Id
	of       *RedactionList
	values   map[string]*scrubShareValue
	// this device's own versions its reader has not read back, by the value's id
	pending map[string]*scrubShareVersion
	// who holds the vault's history, false where auth cannot tell (scrub_rewrite.go)
	holders func(auth RecordAuthView, vault Id) ([]scrubHolder, bool)
	// what the vault's confirmations say, folded with values, and what this device confirmed that was not read back
	confirms  *scrubConfirms
	confirmed map[Id]bool
	// the decisions this device said its list has no room for, which it may confirm yet
	full map[Id]bool
	// this device's rewrite of the vault's history, and the places it found that no replacement takes, by value
	rewrite *scrubRewrite
	memory  *scrubMemory
	left    map[string]int
	// this device's own look at what another rewrites, before it confirms (checked)
	check *scrubRewrite
	// since when this device waits for another's word on what its rescan has not read, what it fetched for it that this
	// release does not read, and the rules it said its own was made with (scrub_rescan.go)
	rescanSince  time.Time
	rescanUnread map[Id]bool
	rescanSaid   int
	// the vault is read again before the next pass's fold, and when it is with nothing to say that it moved
	syncDue bool
	syncAt  time.Time
	// when the last whole read of the vault began, since what was pushed after may not be here, and how many there were
	syncedAt  time.Time
	syncCount uint64
	// by erasure this device's reader took no word of (scrubConfirms.unread): the read of the vault that brought its name
	unread map[Id]uint64
	// the last whole read of the vault whose decisions the list took, each of them, and how many client generations run the
	// pass, for who waits for the next (awaitTaken)
	taken   *MonitorValue[scrubShareTaken]
	running atomic.Int32
	// when the key is looked at next with nothing to say so, and whether the last look left what this device needs
	keysAt    time.Time
	keysAsked bool

	// one read of the Team's record at a time, beside the passes, and when it is read again for the flags on it, zero
	// before it was
	teamLock   sync.Mutex
	teamSyncAt time.Time
}

// One whole read of the vault that a list took: how many there were before and when it began.
type scrubShareTaken struct {
	of        *RedactionList
	syncCount uint64
	at        time.Time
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
		holders: scrubHolders,
		memory:  newScrubMemory(owner),
		wake:    make(chan struct{}, 1), hints: make(chan struct{}, 1), syncDue: true,
		taken: NewMonitorValue(scrubShareTaken{}),
	}
}

// Makes the member's `secret` repo for the shared key, which the person's own confirmed decision about a value asked for
// (redactionListFile.ShareConfirmed): the one statement the pass files, but the withdrawal of an id that another creator
// holds, where the evs client has no poster of its own.
// An id beside an error is of a repo that may stand in the log half made, for the next sync to go on with.
func (self *Sidecar) createRedactionKeyRepo(ctx context.Context, memberId Id) (Id, error) {
	client := self.EvsClient()
	if client == nil {
		return Id{}, ErrRedactionKeyUnavailable
	}
	args := EvsCreateRepoArgs{OwnerMemberId: &memberId, Confirmed: true}
	if client.args.FileStatement == nil {
		args.FileStatement = self.ConfirmedStatements(nil)
	}
	return self.createSecretRepo(ctx, client, args)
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
		// no person's list applies here, or not yet
		return DefaultScrubSettings().ShareRetryTimeout, nil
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
		self.confirms, self.confirmed, self.full, self.rewrite, self.left, self.check = nil, nil, nil, nil, nil, nil
		self.rescanSince, self.rescanUnread, self.rescanSaid = time.Time{}, nil, 0
		self.syncDue = true
		list.wakesShare(self.wake)
	}
	writer := self.record.writer
	auth := writer.auth()
	vault, ok := recordThreadVault(auth, writer.sidecarId)
	if !ok || !auth.Reads(vault, writer.sidecarId) {
		// admitted a moment ago, or the vault is still to be made: nothing says when it is there
		return settings.ShareRetryTimeout, nil
	}
	if err := self.stepVault(ctx, list, vault); err != nil {
		return settings.ShareRetryTimeout, err
	}
	return settings.ShareInterval, nil
}

// step, over the vault, with stepLock held.
func (self *scrubShare) stepVault(ctx context.Context, list *RedactionList, vault Id) error {
	settings, writer := list.Settings(), self.record.writer
	var failed error
	fresh := true
	if err := self.sync(ctx, vault, settings.ShareInterval); err != nil {
		// what this device read before stands
		fresh, failed = false, err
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
	if asks := wants || merged.missing; !now.Before(self.keysAt) || now.Before(self.keysAt.Add(-settings.ShareInterval)) || asks && !self.keysAsked {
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
	if fresh && !merged.missing {
		// only now: a decision may be sealed under a key that this device got just above, or has yet to get
		self.taken.Set(scrubShareTaken{of: list, syncCount: self.syncCount, at: self.syncedAt})
	}
	auth := writer.auth()
	device, own := recordProgramVault(auth, writer.sidecarId)
	_, followed, follows := recordProgramRunnerVault(auth, writer.sidecarId)
	if own && device == vault || follows && followed == vault {
		// read before the list is published: what a rescan asked that ends from here on is the next pass's to publish
		looked := list.rescanEnded()
		if own && !list.following.Load() {
			if err := self.publish(list, vault); err != nil {
				return errors.Join(failed, err)
			}
		}
		if err := self.settle(ctx, list, vault, fresh, merged.full); err != nil {
			failed = errors.Join(failed, err)
		}
		if own && failed == nil && !wants && !merged.missing && !list.following.Load() {
			// every decision the vault holds is in the list, and the list's in the vault
			failed = self.rescan(ctx, list, vault, looked)
		}
	}
	if failed == nil && (wants || merged.missing) {
		// a seal another device makes, or a head this device could not write yet: looked for again before long
		return ErrRedactionKeyUnavailable
	}
	return failed
}

// Reads the vault where something said that it moved, or it was last read an interval ago, or after now, by a clock that
// was set back since.
func (self *scrubShare) sync(ctx context.Context, vault Id, interval time.Duration) error {
	now := self.record.writer.clock.Now()
	if !self.syncDue && self.synced(vault) && now.Before(self.syncAt) && !now.Before(self.syncAt.Add(-interval)) {
		return nil
	}
	self.syncDue = true
	if err := self.record.reader.Sync(ctx, vault); err != nil {
		return err
	}
	self.syncDue, self.syncAt, self.syncedAt = false, now.Add(interval), now
	self.syncCount += 1
	return nil
}

// Reads the Team's record for the review, which flags only what this device's reader holds there and takes a flag back
// only once the reader saw the entry erased (scrub_flag.go): at once where the list redacts something, then every
// ShareInterval. On a computer nothing else reads that record in the background, but on a device that takes in its
// deposits. The reader's sync wakes the review where it read something new (wakeHistory). A first read can take long, so it
// runs beside the passes and holds up no decision. Answers how long the next may wait, and why this one failed, if so.
func (self *scrubShare) syncTeam(ctx context.Context) (time.Duration, error) {
	self.teamLock.Lock()
	defer self.teamLock.Unlock()
	list, writer := self.list(), self.record.writer
	if list == nil {
		self.teamSyncAt = time.Time{}
		return DefaultScrubSettings().ShareRetryTimeout, nil
	}
	settings, auth := list.Settings(), writer.auth()
	team, _ := recordTeamLogs(auth)
	_, own := recordProgramVault(auth, writer.sidecarId)
	if team == nil || !own || !auth.Reads(*team, writer.sidecarId) || recordIngests(auth, writer.sidecarId, *team) || !list.redactsHistory() {
		self.teamSyncAt = time.Time{}
		return settings.ShareInterval, nil
	}
	interval, now := settings.ShareInterval, writer.clock.Now()
	if now.Before(self.teamSyncAt) && !now.Before(self.teamSyncAt.Add(-interval)) {
		return self.teamSyncAt.Sub(now), nil
	}
	if err := self.record.reader.Sync(ctx, *team); err != nil {
		return settings.ShareRetryTimeout, fmt.Errorf("the Team's record: %w", err)
	}
	self.teamSyncAt = now.Add(interval)
	return interval, nil
}

// syncTeam after each pass, which passed tells of, and once its time comes, until ctx ends.
func (self *scrubShare) runTeam(ctx context.Context, passed <-chan struct{}) {
	writer := self.record.writer
	for {
		wait, err := self.syncTeam(ctx)
		if err != nil && ctx.Err() == nil && writer.log.V(1).Enabled() {
			writer.log.Infof("[redaction]the flags wait: %s", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-passed:
		case <-writer.clock.After(wait):
		}
	}
}

// Whether this process has read the vault whole since it started.
func (self *scrubShare) synced(vault Id) bool {
	reader := self.record.reader
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	log := reader.logs[vault]
	return log != nil && log.complete
}

// Folds the vault's decisions where its reader's log, or who the person's devices are, changed since the last fold.
func (self *scrubShare) read(vault Id) {
	reader := self.record.reader
	reader.stateLock.Lock()
	log := reader.logs[vault]
	revision := uint64(0)
	if log != nil {
		revision = log.searchRevision
	}
	reader.stateLock.Unlock()
	auth := self.record.writer.auth()
	pinned := auth.Pin().GetVersion()
	if self.values != nil && self.log == log && self.revision == revision && self.vault == vault && self.pinned == pinned {
		return
	}
	if self.vault != vault {
		clear(self.pending)
		self.confirmed, self.full, self.rewrite, self.check, self.unread = nil, nil, nil, nil, nil
		self.rescanSince, self.rescanUnread, self.rescanSaid = time.Time{}, nil, 0
	}
	entries, _ := reader.EntriesOfKinds(vault, 0, RecordKindRedaction)
	self.log, self.revision, self.vault, self.pinned = log, revision, vault, pinned
	self.values = scrubShareFold(vault, entries, func(writerId Id) bool {
		own, ok := recordProgramVault(auth, writerId)
		return ok && own == vault
	})
	confirms, _ := reader.EntriesOfKinds(vault, 0, RecordKindRedactionConfirm, RecordKindErasure)
	self.confirms = scrubConfirmFold(confirms, reader.redactionsTaken(vault), func(entry *RecordReadEntry) bool {
		return !scrubEnclave(auth, recordIdOf(entry.Header.Header.GetWriterSidecarId())) && recordPushedByAdmin(auth, vault, entry)
	})
	maps.DeleteFunc(self.pending, func(id string, version *scrubShareVersion) bool {
		return slices.ContainsFunc(entries, func(entry *RecordReadEntry) bool { return entry.EntryId == version.entryId })
	})
}

// Writes each decision of the list the vault holds none as strong as from a device of the person's of now, and again one
// whose value a scan of earlier history met since, at most ScrubSettings.ShareVersionCount of them. An open question is
// written once: it was its device's.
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
		return value.standing
	}
	told := []string{}
	entries, more, err := list.unshared(func(entry *RedactionEntry) bool {
		version, rank := head(entry.Id), 0
		if version != nil {
			rank = scrubShareState(version.body.GetState()).rank()
		}
		value := self.values[entry.Id]
		if rank < entry.State.rank() {
			return entry.State != RedactionStateAsked || value == nil
		}
		if entry.State == RedactionStateRedact && self.pending[entry.Id] == nil && version.round < value.round {
			// a removed device met it in earlier history again
			return true
		}
		if entry.State != RedactionStateRedact || entry.HistoryMs == 0 || self.pending[entry.Id] != nil {
			return false
		}
		if value.pastWritten() && !self.confirms.swept(value) && slices.Contains(value.writerIds, writer.sidecarId) {
			// a rewrite under way takes it, and waits for this device's own look (settle)
			told = append(told, entry.Id)
			return false
		}
		return true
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
			entryId: refs[0].EntryId, writerId: writer.sidecarId, commitment: refs[0].Commitment[:], timeMs: nowMs, sinceMillis: nowMs, body: row,
		}
		written += 1
		if entry.State == RedactionStateRedact && entry.HistoryMs != 0 {
			told = append(told, entry.Id)
		}
	}
	if len(told) != 0 {
		if err := list.historyTold(told); err != nil {
			return err
		}
	}
	if more && 0 < written {
		self.signal()
	}
	return nil
}

// Writes body, this device's own word on a redaction, and has the next pass read it back. said is called once it is in
// this device's chain, which carries it to the vault sooner or later.
func (self *scrubShare) say(ctx context.Context, vault Id, body *protocol.RedactionConfirmBody, said func()) error {
	refs, err := self.record.writer.Append(&RecordDraft{
		Kind: RecordKindRedactionConfirm, Source: RecordSourceObserved, Body: body, LogId: &vault, NoSession: true,
	})
	if err != nil {
		return err
	}
	said()
	if err := self.record.Land(ctx, refs); err != nil {
		return err
	}
	self.pushed()
	return nil
}

// Confirms what device applied and the vault does not know yet: of applied, the values its list redacts, and every
// erasure of a redaction, or of another reason a sweep names, that its reader read, whose bodies went as it read them, or
// that a whole read since its name came passed. Of refused, the values its full list cannot take, it says that instead, so
// the person reads why their redaction waits for this device.
func (self *scrubShare) confirm(ctx context.Context, vault Id, applied []*scrubShareValue, refused []*scrubShareValue) error {
	id := self.record.writer.sidecarId
	unread, passed := map[Id]uint64{}, []Id{}
	for _, erasureId := range self.confirms.unread {
		if self.confirms.erasures[id][erasureId] {
			continue
		}
		at, named := self.unread[erasureId]
		if !named {
			at = self.syncCount
		}
		unread[erasureId] = at
		if at < self.syncCount || self.record.reader.otherErased(vault, erasureId) {
			passed = append(passed, erasureId)
		}
	}
	self.unread = unread
	if len(passed) < len(unread) {
		// the next pass reads the vault again
		self.pushed()
	}
	body := self.confirms.owes(id, applied, passed, refused)
	if body == nil {
		return nil
	}
	said := func(id []byte) bool { return self.confirmed[Id(id)] }
	body.DecisionIds, body.ErasureIds = slices.DeleteFunc(body.DecisionIds, said), slices.DeleteFunc(body.ErasureIds, said)
	body.FullIds = slices.DeleteFunc(body.FullIds, func(id []byte) bool { return self.full[Id(id)] })
	if len(body.DecisionIds)+len(body.ErasureIds)+len(body.FullIds) == 0 {
		// written, and on its way
		return nil
	}
	return self.say(ctx, vault, body, func() {
		if self.confirmed == nil {
			self.confirmed = map[Id]bool{}
		}
		for _, id := range slices.Concat(body.DecisionIds, body.ErasureIds) {
			self.confirmed[Id(id)] = true
		}
		if self.full == nil {
			self.full = map[Id]bool{}
		}
		for _, id := range body.FullIds {
			self.full[Id(id)] = true
		}
	})
}

// What a value redacted on one device still needs on the others (scrub_confirm.go): this device's confirmation of what
// it applied, the rewrite of the vault's history where that is its turn, and what the person is told of it. fresh says
// that this pass read the vault to its head, and full which values this device's list has no room for.
func (self *scrubShare) settle(ctx context.Context, list *RedactionList, vault Id, fresh bool, full []string) error {
	writer := self.record.writer
	auth := writer.auth()
	holders, ok := self.holders(auth, vault)
	if !ok || !slices.ContainsFunc(holders, func(holder scrubHolder) bool { return holder.id == writer.sidecarId }) {
		return nil
	}
	values, err := list.historyValues()
	if err != nil {
		return err
	}
	redacted := map[string]*scrubShareValue{}
	applied, refused := []*scrubShareValue{}, []*scrubShareValue{}
	for _, id := range slices.Sorted(maps.Keys(self.values)) {
		value := self.values[id]
		if value.rank() == RedactionStateRedact.rank() {
			redacted[id] = value
			switch {
			case list.redacts(id):
				applied = append(applied, value)
			case slices.Contains(full, id):
				refused = append(refused, value)
			}
		}
	}
	applied, failed := self.checked(ctx, list, vault, values, applied, holders)
	failed = errors.Join(failed, self.confirm(ctx, vault, applied, refused))
	if failed == nil && fresh && len(values) != 0 {
		failed = self.rewriteHistory(ctx, list, vault, values, redacted, holders)
	}
	progress, open := map[string]*RedactionProgress{}, self.record.reader.erasuresOpen(vault)
	for id, value := range redacted {
		progress[id] = self.confirms.progress(value, holders)
		progress[id].LeftCount = self.left[id]
		progress[id].waits(open, holders, writer.sidecarId)
	}
	list.setProgress(progress)
	return failed
}

// What of applied this device may confirm now. A device that filed a version of a value and may not rewrite the vault is
// the one that met the value there, perhaps by rules the rewriting device's release does not have: it confirms once the
// bodies it holds show the value no more, by its own rules, so the redaction never ends on a scan that read less than it
// did (DESIGN-COMPUTE §37.9's confirms).
func (self *scrubShare) checked(ctx context.Context, list *RedactionList, vault Id, values map[string]*RedactionEntry,
	applied []*scrubShareValue, holders []scrubHolder) ([]*scrubShareValue, error) {
	id := self.record.writer.sidecarId
	unchecked := map[string]*RedactionEntry{}
	if !slices.ContainsFunc(holders, func(holder scrubHolder) bool { return holder.id == id && holder.admin }) {
		for valueId, entry := range values {
			value := self.values[valueId]
			if value == nil || !slices.Contains(applied, value) || !slices.Contains(value.writerIds, id) {
				continue
			}
			if _, confirmed := self.confirms.confirmed(id, value); !confirmed {
				unchecked[valueId] = entry
			}
		}
	}
	if len(unchecked) == 0 {
		self.check = nil
		return applied, nil
	}
	if self.check == nil {
		self.check = &scrubRewrite{record: self.record, vault: vault}
	}
	standing, err := self.check.standing(ctx, list, unchecked)
	return slices.DeleteFunc(applied, func(value *scrubShareValue) bool {
		valueId := hex.EncodeToString(value.head.body.GetValueHmac())
		return standing[valueId] || err != nil && unchecked[valueId] != nil
	}), err
}

// Rewrites the vault's history of values where that is this device's turn, and says so once a scan left nothing.
func (self *scrubShare) rewriteHistory(ctx context.Context, list *RedactionList, vault Id, values map[string]*RedactionEntry,
	redacted map[string]*scrubShareValue, holders []scrubHolder) error {
	settings, writer := list.Settings(), self.record.writer
	now := writer.clock.Now()
	var newest *scrubShareVersion
	uncovered := map[string][]Id{}
	// when the last thing the vault waits for the rewrite of was said, and up to when the oldest finished scan read
	waitedMillis, sinceMillis := int64(0), int64(-1)
	// since when an entry erased for any other reason may have held a value of uncovered on a device that was away since
	erasedMillis := int64(math.MaxInt64)
	for id, entry := range values {
		value := redacted[id]
		if value == nil {
			// decided here and not shared, or shared and not read back yet
			waitedMillis, sinceMillis = max(waitedMillis, entry.DecidedMs), 0
			uncovered[id] = nil
			continue
		}
		if newest == nil || cmp.Or(cmp.Compare(newest.timeMs, value.head.timeMs), newest.entryId.Cmp(value.head.entryId)) < 0 {
			newest = value.head
		}
		swept := int64(0)
		for _, decisionId := range value.redactIds {
			for _, sweep := range self.confirms.sweeps[decisionId] {
				swept = max(swept, sweep.readMillis)
			}
		}
		if sinceMillis < 0 || swept < sinceMillis {
			sinceMillis = swept
		}
		if ids, _ := self.confirms.confirmsOf(value, holders); !self.confirms.covered(value, ids) {
			uncovered[id] = ids
			waitedMillis = max(waitedMillis, value.head.sinceMillis)
			for _, holder := range holders {
				if confirm, ok := self.confirms.confirmed(holder.id, value); ok {
					waitedMillis = max(waitedMillis, confirm.sinceMillis)
					// what was there at the last finished scan, or erased before it, that scan read or named
					erasedMillis = min(erasedMillis, max(swept, confirm.sinceMillis))
				}
			}
		}
	}
	firstId := writer.sidecarId
	if newest != nil {
		firstId = newest.writerId
	}
	turn, admin := scrubRewriteTurn(holders, writer.sidecarId, firstId, settings.RewriteTakeoverTimeout)
	if !admin || 0 < turn && (len(uncovered) == 0 || now.Before(time.UnixMilli(waitedMillis).Add(turn))) {
		// another device's to do, for now at least: what this one read of the vault is not kept up, but for what it left
		if self.left = nil; self.rewrite != nil && len(self.rewrite.unmade) == 0 {
			self.rewrite = nil
		}
		return nil
	}
	if self.rewrite == nil {
		self.rewrite = &scrubRewrite{record: self.record, vault: vault, memory: self.memory}
	}
	made, err := self.rewrite.finish(ctx, now, settings)
	if err != nil {
		return err
	}
	if len(made) == 0 && self.rewrite.current(self.log, self.revision, values) {
		if len(uncovered) == 0 {
			return nil
		}
		// a wait for an erasure's end can take a day: nothing new is there to look through
		if erasing, err := self.rewrite.erasing(nil); err != nil {
			return err
		} else if erasing {
			return ErrRedactionHistoryLeft
		}
	}
	// from where on in its own chain each writer's entries hold none of the values: past its last confirmation of one
	clean := map[Id]scrubConfirm{}
	for device := range self.confirms.decisions {
		last, all := scrubConfirm{}, true
		for id := range values {
			confirm, ok := scrubConfirm{}, false
			if value := redacted[id]; value != nil {
				confirm, ok = self.confirms.confirmed(device, value)
			}
			if last.seq < confirm.seq {
				last = confirm
			}
			all = all && ok
		}
		if all {
			clean[device] = last
		}
	}
	result, err := self.rewrite.run(ctx, list, values, max(sinceMillis, 0), clean)
	self.left = map[string]int{}
	for id, left := range result.left {
		self.left[id] = len(left)
		if _, waits := uncovered[id]; waits {
			// which value each held is no longer told: none of those here is gone before they are
			self.left[id] += self.rewrite.refusedCount()
		}
	}
	if err != nil {
		return err
	}
	made = append(made, result.erasureIds...)
	if 0 < len(made) {
		// the erasures are read back, and confirmed, at the next pass
		self.pushed()
	}
	// once the scan is over: it read nothing of what was erased as it began
	passes := self.rewrite.await(uncovered)
	erasing, err := self.rewrite.erasing(made)
	if err != nil {
		return err
	}
	if result.finished {
		self.rewrite.log, self.rewrite.revision = self.log, self.revision
		if !self.record.reader.erasedStanding(vault) {
			// the erasure of a copy that still stands opens once it is erased, and is awaited then
			self.rewrite.passed = passes
		}
	}
	if !result.finished || erasing {
		// what another device's replacement stands for, or left beside this one's, still opens until it is erased, as a late
		// copy of an erased entry does; and the search index lists what was erased until its files are written again
		return ErrRedactionHistoryLeft
	}
	// no scan reads an entry erased before it, and a holder that read the vault last before the erasure has it still
	var others []Id
	if erasedMillis != math.MaxInt64 {
		others = self.record.reader.othersErasedSince(vault, erasedMillis-settings.RewriteScanOverlapTimeout.Milliseconds())
	}
	return self.sweep(ctx, vault, redacted, uncovered, holders, slices.Concat(made, self.confirms.unconfirmed(holders, others)), result)
}

// Says, for each value of uncovered, that a whole scan found it nowhere: past which confirmations, which are its ids,
// and that the holders have still to confirm erasureIds, each named once.
func (self *scrubShare) sweep(ctx context.Context, vault Id, redacted map[string]*scrubShareValue, uncovered map[string][]Id,
	holders []scrubHolder, erasureIds []Id, result *scrubRewritten) error {
	limits := DefaultRecordBodySettings()
	slices.SortFunc(erasureIds, Id.Cmp)
	chunks := slices.Collect(slices.Chunk(slices.Compact(erasureIds), limits.RedactionConfirmCount))
	if len(chunks) == 0 {
		chunks = [][]Id{nil}
	}
	raw := func(ids []Id) [][]byte {
		encoded := [][]byte{}
		for _, id := range ids {
			encoded = append(encoded, id.Bytes())
		}
		return encoded
	}
	// a scan may take hours, or sleep with its device: what others pushed meanwhile is not read
	readMs := min(self.syncedAt.UnixMilli(), result.readMillis)
	sweeps := []*protocol.RedactionSweep{}
	for _, id := range slices.Sorted(maps.Keys(uncovered)) {
		value, confirmIds := redacted[id], uncovered[id]
		if value == nil || len(confirmIds) == 0 {
			// not shared, or nobody's list has it confirmed: this device's own confirmation comes first
			continue
		}
		told := self.confirms.progress(value, holders)
		placeCount, reasoningCount := max(told.PlaceCount, len(result.places[id])), max(told.ReasoningCount, result.reasoningCounts[id])
		for _, chunk := range chunks {
			sweeps = append(sweeps, &protocol.RedactionSweep{
				DecisionId: value.head.entryId.Bytes(), ConfirmIds: raw(confirmIds), ErasureIds: raw(chunk),
				PlaceCount: uint32(placeCount), ReasoningCount: uint32(reasoningCount), ReadMs: readMs,
			})
		}
	}
	for batch := range slices.Chunk(sweeps, limits.RedactionSweepCount) {
		if err := self.say(ctx, vault, &protocol.RedactionConfirmBody{Sweeps: batch}, func() {}); err != nil {
			return err
		}
	}
	return nil
}

// Waits until list has taken what the person's other devices decided, from a read of the vault that began less than age ago,
// and has the pass make one where none did. A read from before the device slept is as old as the sleep was long. It waits
// until ctx ends at most, and not at all while no client generation runs the pass: false then.
func (self *scrubShare) awaitTaken(ctx context.Context, list *RedactionList, age time.Duration) bool {
	for {
		taken, changed := self.taken.Get()
		if taken.of == list && clockBeforeEnd(self.record.writer.clock.Now(), taken.at.Add(age)) {
			return true
		}
		if self.running.Load() <= 0 {
			return false
		}
		self.pushed()
		select {
		case <-ctx.Done():
			return false
		case <-changed:
		}
	}
}

// Passes until ctx ends: one client generation's.
func (self *scrubShare) run(ctx context.Context) {
	// a generation that ends beside its successor leaves the pass running
	self.running.Add(1)
	defer self.running.Add(-1)
	writer := self.record.writer
	unsubscribe := func() {}
	defer func() { unsubscribe() }()
	passed := make(chan struct{}, 1)
	team := sync.WaitGroup{}
	defer team.Wait()
	team.Go(func() { self.runTeam(ctx, passed) })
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
		case passed <- struct{}{}:
		default:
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
