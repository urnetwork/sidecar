//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The journal (DESIGN-DETAILS 8.2.8; D-EVS-28): one sealed file per ref with open work, local/<repo>/journal/<ref_id>,
// rewritten whole under the ref's apply lock L_r. It records intent, never truth: what the daemon meant to do with a
// ref and every push id it sent for it. An outcome is read from the ref's history and nowhere else (resolve), so no
// crash, lost answer or late attempt can make it wrong in a way that moves a ref.
//
//	state      written                                          at a start
//	RECEIVED   before anything else an update does              shared: delete it (nothing was sent, no ref moved);
//	                                                            owned: the local ref is old -> move it, go LOCAL;
//	                                                            else delete it
//	LOCAL      an owned ref's local ref is new                  the queue goes on
//	SENT       before an attempt's first POST, with its record, resolve(r)
//	           on every update the attempt covers
//	(deleted)  the update is applied, refused or dead
//
//	resolve    replay(r) to the head, from the cluster; then under L_r: an attempt's push id in the history
//	           (its statement hash equal; another hash alarms) -> committed, settle applies it and deletes the update;
//	           the head above every attempt's base and none in the history -> dead, TIP lets none commit, a shared
//	           receive deleted and an owned or locally accepted Community update back to LOCAL. Otherwise pending,
//	           checked at each hint and each JournalResolveInterval, and dead once the local clock is past each attempt's
//	           time bound (10 min, 30 for parts) plus JournalResolveMargin and a head read after that shows none. An
//	           attempt whose base a verified EvsReseed took (§11.13) is dead at once: no history holds it. So is one
//	           made on another chain than evs's at its base, on a ref whose pin keeps such a loss: the pin keeps the
//	           newest alone, dated by a clock that may have been set back
//
// A daemon never sends a statement again after a restart, and never needs to: an attempt in the history committed,
// one the head has passed never will, and one that is neither can land only until its statement's time bound. A
// wrong "dead" moves no ref: a late attempt that commits after all is a version like any other, which replay applies.
//
// The record is JSON, as the local tier's other records are: it is never sent, and DESIGN-DETAILS 8.2.8's message is
// its shape. Oids are hex.
//
// Desktop legs only. Package functions are safe for concurrent use as the store is; callers hold L_r.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"
)

// An update's states (8.2.8's table).
type EvsJournalState int

const (
	EvsJournalReceived EvsJournalState = 1
	EvsJournalLocal    EvsJournalState = 2
	EvsJournalSent     EvsJournalState = 3
)

// Who journaled an update.
type EvsJournalKind int

const (
	EvsJournalKindReceive  EvsJournalKind = 1
	EvsJournalKindQueue    EvsJournalKind = 2
	EvsJournalKindImport   EvsJournalKind = 3
	EvsJournalKindConflict EvsJournalKind = 4
)

// One ref's journal (8.2.8's EvsJournalRef).
type EvsJournalRef struct {
	RefName []byte `json:"ref_name,omitempty"`
	// The authenticated Community store for all active updates and attempts.
	Source *evsCacheStoreRef `json:"source,omitempty"`
	// With no Source, the Genesis of the store that the work was made for: our servers', or one this device held itself, which
	// keeps no queue. Another device can hold that store by now, and the work is settled there (checkSource). Nil for work
	// from before it was noted.
	Genesis *[sha256.Size]byte `json:"genesis,omitempty"`
	// A Git ref transaction moving this journal's work to an owned conflict branch.
	Conflict *evsGitConflictIntent `json:"conflict,omitempty"`
	// A linked conflict target remains fenced until the source handoff is complete.
	TransferFrom *Id `json:"transfer_from,omitempty"`
	// The mount's bare repository was made again under the updates: their commits, pins and local ref went with the old
	// one, and each waits for mend's look (evs_local_mend.go).
	Remade bool `json:"remade,omitempty"`
	// Oldest first. More than one shared update can wait behind a local acceptance on Community.
	Updates []*EvsJournalUpdate `json:"updates,omitempty"`
	// Every push id sent for them and not yet resolved, oldest first.
	Attempts []*EvsJournalAttempt `json:"attempts,omitempty"`
	NextSeq  uint64               `json:"next_seq,omitempty"`
	// An owned ref's final refusal, which holds its queue until its local ref moves or `ur evs retry`: the refusal's
	// code and when it came. Empty for none.
	HoldCode string `json:"hold_code,omitempty"`
	HoldMs   int64  `json:"hold_ms,omitempty"`
	// The local ref when the hold came, so a move of it releases the hold.
	HoldLocal string `json:"hold_local,omitempty"`
	// A hold the git-lfs tip check made: the objects the local tip needs that the store does not hold, in hex.
	HoldLfsOids []string `json:"hold_lfs_oids,omitempty"`
}

// One update of a ref.
type EvsJournalUpdate struct {
	Seq   uint64           `json:"seq"`
	Queue *evsGitQueueSlot `json:"queue,omitempty"`
	// Hex oids, empty for none.
	Old        string          `json:"old,omitempty"`
	New        string          `json:"new,omitempty"`
	State      EvsJournalState `json:"state"`
	Kind       EvsJournalKind  `json:"kind"`
	ReceivedMs int64           `json:"received_ms"`
	// The writing run's tainted bit (evsGitReceiveCommand.runTainted), for a push that goes out after this receive ended.
	Tainted bool `json:"tainted,omitempty"`
}

// One attempt sent for a ref's updates.
type EvsJournalAttempt struct {
	// Last update covered by this attempt, zero for legacy and foreground attempts.
	Through         uint64 `json:"through,omitempty"`
	PushId          Id     `json:"push_id"`
	StatementSha256 string `json:"statement_sha256"`
	BaseVersion     uint64 `json:"base_version"`
	// C at the base version, which resolve walks the statement at base + 1 from: local state beside 8.2.8's
	// fields, so the walk is the verifier's.
	BaseChain string `json:"base_chain"`
	Old       string `json:"old,omitempty"`
	New       string `json:"new,omitempty"`
	// The statement's time, and whether it seals (30 min) or posts (10 min).
	TimeMs int64 `json:"time_ms"`
	Parts  bool  `json:"parts,omitempty"`
}

// A journal record that does not decode.
var ErrEvsJournalInvalid = errors.New("evs: a journal record that does not decode")

// An oid's hex, empty for none.
func evsOidText(oid *EvsGitOid) string {
	if oid == nil {
		return ""
	}
	return hex.EncodeToString(oid[:])
}

// The oid hex gives, nil for empty.
func evsOidOfText(text string) (*EvsGitOid, error) {
	if text == "" {
		return nil, nil
	}
	oid, err := evsGitOidDecodeHex([]byte(text))
	if err != nil {
		return nil, err
	}
	return &oid, nil
}

// Whether two optional oids are one.
func evsOidEqual(a *EvsGitOid, b *EvsGitOid) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// The ref's journal, empty when it has none.
func (self *evsLocalState) journal(refId Id) (*EvsJournalRef, error) {
	journal := &EvsJournalRef{}
	if _, err := self.readJson(EvsLocalKey{Family: EvsLocalJournals, RefId: refId}, journal); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEvsJournalInvalid, err)
	}
	return journal, nil
}

// Writes the ref's journal whole, durable once it answers, or removes it when it holds no work.
func (self *evsLocalState) writeJournal(refId Id, journal *EvsJournalRef) error {
	key := EvsLocalKey{Family: EvsLocalJournals, RefId: refId}
	if len(journal.Updates) == 0 && len(journal.Attempts) == 0 && journal.HoldCode == "" && journal.Conflict == nil {
		return self.remove(key)
	}
	return self.writeJson(key, journal)
}

// Every ref with a journal.
func (self *evsLocalState) journalRefIds() ([]Id, error) {
	keys, err := self.list(EvsLocalJournals)
	if err != nil {
		return nil, err
	}
	refIds := make([]Id, 0, len(keys))
	for _, key := range keys {
		refIds = append(refIds, key.RefId)
	}
	return refIds, nil
}

// The bound operation's queued journal source: another device's store, and this device's own while changes made before it held
// that store wait for it (EvsClient.queuesAt). Hosted and other local stores retain their existing journal behavior.
func (self *EvsClient) gitJournalSource(ctx context.Context) (*evsCacheStoreRef, error) {
	endpoint, err := self.http.endpointFor(ctx)
	if err != nil {
		return nil, err
	}
	if !self.queuesAt(endpoint) {
		return nil, nil
	}
	source, err := self.queueSource(endpoint)
	if err != nil {
		return nil, err
	}
	return &source, nil
}

// Notes which store journal's work is for from now on: source, or with nil the store that ctx is bound to, which keeps no
// queue.
func (self *EvsClient) setJournalStore(ctx context.Context, journal *EvsJournalRef, source *evsCacheStoreRef) {
	journal.Source, journal.Genesis = source, nil
	if source != nil {
		return
	}
	if endpoint, err := self.http.endpointFor(ctx); err == nil {
		if own, err := self.queueSource(endpoint); err == nil {
			journal.Genesis = &own.GenesisSha256
			return
		}
	}
	// our servers name no log themselves: it is the network's, which this device follows there
	state, err := self.verifier.config()
	if log, ok := state.(interface{ GenesisSha256() []byte }); err == nil && ok {
		if genesis := log.GenesisSha256(); len(genesis) == sha256.Size {
			journal.Genesis = (*[sha256.Size]byte)(genesis)
		}
	}
}

// Requires the original store, whichever device holds it, for any pending work, hold or conflict in the journal. Work with
// no Source was made for a store that keeps no queue, and goes on at the device that the same store has moved to.
func (self *EvsJournalRef) checkSource(source *evsCacheStoreRef) error {
	if len(self.Updates) == 0 && len(self.Attempts) == 0 && self.HoldCode == "" && self.Conflict == nil {
		return nil
	}
	switch {
	case self.Source == nil && source == nil, self.Source != nil && source != nil && self.Source.sameStore(*source),
		self.Source == nil && self.Genesis != nil && source != nil && *self.Genesis == source.GenesisSha256:
		return nil
	}
	return errEvsQueueStoreChanged
}

// Checks the ref's saved journal against the Git client's current store.
func (self *EvsGitSyncEngine) checkJournalSource(ctx context.Context, refId Id) error {
	source, err := self.client.gitJournalSource(ctx)
	if err != nil {
		return err
	}
	journal, err := self.state.journal(refId)
	if err != nil {
		return err
	}
	return journal.checkSource(source)
}

// Adds an update in state, answering it.
func (self *EvsJournalRef) add(old *EvsGitOid, new *EvsGitOid, state EvsJournalState, kind EvsJournalKind, at time.Time) *EvsJournalUpdate {
	self.NextSeq += 1
	update := &EvsJournalUpdate{
		Seq: self.NextSeq, Old: evsOidText(old), New: evsOidText(new), State: state, Kind: kind, ReceivedMs: at.UnixMilli(),
	}
	self.Updates = append(self.Updates, update)
	return update
}

// Whether a tainted run made one of the updates.
func (self *EvsJournalRef) tainted() bool {
	return slices.ContainsFunc(self.Updates, func(update *EvsJournalUpdate) bool { return update.Tainted })
}

// Called only after the receive moved the local ref. Keep the acceptance of a shared update in the same
// journal write as LOCAL so a later SENT can be distinguished from an unanswered foreground receive.
func (self *EvsJournalRef) acceptLocal(update *EvsJournalUpdate) {
	update.State = EvsJournalLocal
	if _, owned := EvsOwnedRefOwner(self.RefName); self.Source != nil && !owned {
		update.Kind = EvsJournalKindQueue
	}
}

// A shared Community receive or a linked owned push whose history has yet to resolve.
func (self *EvsJournalRef) pendingQueuedAttempt() bool {
	_, owned := EvsOwnedRefOwner(self.RefName)
	return self.Source != nil && len(self.Attempts) != 0 && (!owned || self.Attempts[0].Through != 0)
}

// A shared receive accepted offline by an older binary kept KindReceive at LOCAL. Upgrade only a durable
// local queue on its authenticated store. A previous SENT cannot prove how the receive was answered.
func (self *EvsJournalRef) legacySharedQueue(tip *EvsGitOid) (bool, error) {
	if _, owned := EvsOwnedRefOwner(self.RefName); self.Source == nil || owned || len(self.Attempts) != 0 {
		return false, nil
	}
	if !slices.ContainsFunc(self.Updates, func(update *EvsJournalUpdate) bool {
		return update != nil && update.Kind == EvsJournalKindReceive && update.State == EvsJournalLocal
	}) {
		return false, nil
	}
	if len(self.RefName) == 0 || self.Conflict != nil || self.HoldCode != "" {
		return false, ErrEvsJournalInvalid
	}
	var previous *EvsJournalUpdate
	for _, update := range self.Updates {
		if update == nil || update.State != EvsJournalLocal || update.Seq == 0 ||
			(update.Kind != EvsJournalKindReceive && update.Kind != EvsJournalKindQueue) {
			return false, ErrEvsJournalInvalid
		}
		// Settle can retire covered intermediate updates. Consecutive updates must join.
		if previous != nil && (update.Seq <= previous.Seq || update.Seq == previous.Seq+1 && update.Old != previous.New) {
			return false, ErrEvsJournalInvalid
		}
		previous = update
	}
	if previous.New != evsOidText(tip) {
		return false, ErrEvsJournalInvalid
	}
	return true, nil
}

// The update of seq, nil for none.
func (self *EvsJournalRef) update(seq uint64) *EvsJournalUpdate {
	for _, update := range self.Updates {
		if update.Seq == seq {
			return update
		}
	}
	return nil
}

// Deletes the update of seq.
func (self *EvsJournalRef) deleteUpdate(seq uint64) {
	kept := self.Updates[:0]
	for _, update := range self.Updates {
		if update.Seq != seq {
			kept = append(kept, update)
		}
	}
	self.Updates = kept
	self.Attempts = slices.DeleteFunc(self.Attempts, func(attempt *EvsJournalAttempt) bool {
		return attempt.Through != 0 && attempt.Through == seq
	})
	if len(self.Updates) == 0 {
		// no update left for an attempt to cover
		self.Attempts = nil
	}
}

// Notes an attempt sent for the updates, before its first POST.
func (self *EvsJournalRef) addAttempt(attempt *EvsJournalAttempt) {
	self.Attempts = append(self.Attempts, attempt)
	// every update the attempt covers, a receive's RECEIVED or the queue's LOCAL, goes SENT
	for _, update := range self.Updates {
		if attempt.Through != 0 && update.Seq > attempt.Through {
			break
		}
		update.State = EvsJournalSent
	}
}

// Whether it queues work for an owned ref whose local ref is local: settle's Q (DESIGN-DETAILS 8.2.7), its newest
// LOCAL or SENT update's new being the local ref.
func (self *EvsJournalRef) queued(local *EvsGitOid) bool {
	for i := len(self.Updates) - 1; 0 <= i; i -= 1 {
		update := self.Updates[i]
		if update.State == EvsJournalLocal || update.State == EvsJournalSent {
			return update.New == evsOidText(local)
		}
	}
	return false
}

// The statement hash of a built push, as an attempt records it.
func evsStatementHashText(digest [sha256.Size]byte) string {
	return hex.EncodeToString(digest[:])
}

// A statement's own time bounds, §11.8's: a push posts within 10 minutes of its time_ms, and one in parts seals within
// 30. Format values every evs process applies, not tunables.
const (
	evsStatementPostBound = 10 * time.Minute
	evsStatementSealBound = 30 * time.Minute
)

// What resolve found of one attempt.
type evsJournalOutcome int

const (
	evsJournalPending evsJournalOutcome = iota
	evsJournalCommitted
	evsJournalDead
)

// resolve(r) (see the file header): the ref replayed to its head from the cluster, then each attempt judged by the
// history alone. A git-mode push on base b can commit only at b + 1 (TIP), so the statement at b + 1, walked from the
// attempt's base chain, says whether it did: its push id the attempt's is committed (another statement hash under it
// alarms), any other is dead; a head still at b is pending until the attempt's time bound and JournalResolveMargin
// have passed and a head read after that still shows none.
func (self *EvsGitReceiver) resolve(ctx context.Context, refId Id) error {
	ctx, _ = self.client.http.withQueueEndpoint(ctx)
	source, err := self.client.gitJournalSource(ctx)
	if err != nil {
		return err
	}
	if err := self.engine.recoverConflictHandoff(ctx, refId, source); err != nil {
		return err
	}
	journal, err := self.engine.state.journal(refId)
	if err != nil {
		return err
	}
	if err := journal.checkSource(source); err != nil || len(journal.Attempts) == 0 {
		return err
	}
	if err := self.engine.Replay(ctx, refId); err != nil {
		return err
	}
	// An earlier snapshot can arrive after expiry and still miss a push accepted before the deadline.
	readStarted := self.clock.Now()
	head, err := self.repo.pinnedHead(ctx, refId)
	if err != nil {
		return err
	}
	outcomes := map[Id]evsJournalOutcome{}
	for _, attempt := range journal.Attempts {
		outcome, err := self.judgeAttempt(ctx, refId, head, attempt, readStarted)
		if err != nil {
			return err
		}
		outcomes[attempt.PushId] = outcome
	}
	for _, attempt := range journal.Attempts {
		if attempt.Through != 0 {
			return self.resolveLinked(ctx, refId, source, outcomes)
		}
	}
	return self.withApply(ctx, refId, func() error {
		journal, err := self.engine.state.journal(refId)
		if err != nil {
			return err
		}
		if err := journal.checkSource(source); err != nil {
			return err
		}
		committed, pending := false, false
		kept := []*EvsJournalAttempt{}
		for _, attempt := range journal.Attempts {
			outcome, judged := outcomes[attempt.PushId]
			switch {
			case !judged, outcome == evsJournalPending:
				pending = true
				kept = append(kept, attempt)
			case outcome == evsJournalCommitted:
				committed = true
			}
		}
		journal.Attempts = kept
		_, owned := EvsOwnedRefOwner(journal.RefName)
		switch {
		case committed:
			// the version applied through the replay above; what settle has not covered goes too
			ref, err := self.engine.state.gitRef(refId)
			if err != nil {
				return err
			}
			if err := self.engine.dropCoveredWithLock(ctx, ref, journal); err != nil {
				return err
			}
			for _, update := range slices.Clone(journal.Updates) {
				if update.State == EvsJournalSent && !owned {
					journal.deleteUpdate(update.Seq)
				}
			}
		case !pending:
			// dead: TIP lets none of them commit, ever
			for _, update := range slices.Clone(journal.Updates) {
				if update.State != EvsJournalSent {
					continue
				}
				// A shared receive that answered ok locally still owes the holder its update (§11.11).
				// An ordinary or unmarked SENT carries no such evidence.
				if owned || source != nil && update.Kind == EvsJournalKindQueue {
					update.State = EvsJournalLocal
				} else {
					journal.deleteUpdate(update.Seq)
				}
			}
		}
		return self.engine.state.writeJournal(refId, journal)
	})
}

// One attempt's outcome against the verified head.
func (self *EvsGitReceiver) judgeAttempt(ctx context.Context, refId Id, head *EvsVerifiedHead, attempt *EvsJournalAttempt, now time.Time) (evsJournalOutcome, error) {
	based := &evsQueueAttempt{RefId: refId, BaseVersion: attempt.BaseVersion, TimeMs: attempt.TimeMs}
	if lost, err := self.client.writeQueue().lostBase(self.mount.RepoId, based, head.Version); err != nil {
		return evsJournalPending, err
	} else if lost {
		// evs takes no statement whose base a site loss took from its history
		return evsJournalDead, nil
	}
	pin, pinned, err := self.client.pins.Pin(self.mount.RepoId, refId)
	if err != nil {
		return evsJournalPending, err
	}
	reseeded := pinned && pin.Loss != nil
	if head.Version <= attempt.BaseVersion {
		if reseeded && head.Version == attempt.BaseVersion && evsStatementHashText(head.Chain) != attempt.BaseChain {
			return evsJournalDead, nil
		}
		if attempt.Through != 0 && (head.Version < attempt.BaseVersion || evsStatementHashText(head.Chain) != attempt.BaseChain) {
			return evsJournalPending, ErrEvsChainBroken
		}
		bound := evsStatementPostBound
		if attempt.Parts {
			bound = evsStatementSealBound
		}
		if now.After(time.UnixMilli(attempt.TimeMs).Add(bound + self.settings.JournalResolveMargin)) {
			// this head was read after the bound passed, and shows none
			return evsJournalDead, nil
		}
		return evsJournalPending, nil
	}
	chainBytes, err := hex.DecodeString(attempt.BaseChain)
	if err != nil || len(chainBytes) != 32 {
		return evsJournalPending, fmt.Errorf("%w: an attempt's base chain", ErrEvsJournalInvalid)
	}
	version := attempt.BaseVersion + 1
	statements, err := self.client.readLog(ctx, self.mount.RepoId, refId, version, version)
	if err != nil {
		return evsJournalPending, err
	}
	if reseeded && 0 < len(statements) && statements[0].GetVersion() == version {
		if other, err := evsOtherGitBase(statements[0], [sha256.Size]byte(chainBytes)); err != nil {
			return evsJournalPending, err
		} else if other {
			return evsJournalDead, nil
		}
	}
	walked, err := self.client.verifier.walk(ctx, self.mount.RepoId, refId, attempt.BaseVersion, [32]byte(chainBytes), statements, version)
	if err != nil {
		return evsJournalPending, err
	}
	statement := walked[0].Statement
	if Id(statement.Push.GetPushId()) != attempt.PushId {
		return evsJournalDead, nil
	}
	if evsStatementHashText(statement.Sha256) != attempt.StatementSha256 {
		// a statement under this device's push id that is not the one it journaled: one push id signed twice
		self.client.alarm(self.mount.RepoId, refId, SidecarEvsAlarmTamper, "", nil)
		if attempt.Through != 0 {
			return evsJournalPending, ErrEvsChainBroken
		}
	}
	return evsJournalCommitted, nil
}

// resolve for every ref with an attempt open: the queue's each JournalResolveInterval, and each hint's.
func (self *EvsGitReceiver) resolveAll(ctx context.Context) {
	refIds, err := self.engine.state.journalRefIds()
	if err != nil {
		return
	}
	for _, refId := range refIds {
		if err := self.resolve(ctx, refId); err != nil && self.client.log.V(1).Enabled() {
			self.client.log.Infof("[evs]resolve of repo %s ref %s: %v", self.mount.RepoId, refId, err)
		}
	}
}

// One ref's open work as `ur status` shows it: its pending outcomes, LOCAL updates and hold.
type EvsJournalStatus struct {
	RefId   Id
	RefName []byte
	// An attempt whose outcome is unknown: "remote outcome pending".
	Pending bool
	// Updates the queue has not published.
	Queued int
	// A final refusal holding an owned ref's queue: its code, empty for none.
	HoldCode string
	// The objects a git-lfs hold waits for, in hex (evs_lfs_tipcheck.go).
	HoldLfsOids []string
}

// Every ref's open work in the mount's journals.
func (self *EvsGitReceiver) JournalStatus() ([]*EvsJournalStatus, error) {
	refIds, err := self.engine.state.journalRefIds()
	if err != nil {
		return nil, err
	}
	statuses := []*EvsJournalStatus{}
	for _, refId := range refIds {
		journal, err := self.engine.state.journal(refId)
		if err != nil {
			return nil, err
		}
		status := &EvsJournalStatus{RefId: refId, RefName: journal.RefName, Pending: 0 < len(journal.Attempts), HoldCode: journal.HoldCode, HoldLfsOids: journal.HoldLfsOids}
		for _, update := range journal.Updates {
			if update.State == EvsJournalLocal {
				status.Queued += 1
			}
		}
		statuses = append(statuses, status)
	}
	return statuses, nil
}
