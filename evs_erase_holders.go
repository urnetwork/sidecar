//go:build !ios_extension

// Who may still hold a copy of what an erasure destroyed (§11.12's holders row, STORE-4, REC-5): derived when asked,
// from what this device can verify, and stored nowhere.
//
//	could    each sidecar that read the repo at the authorization pin an ERASE of the erasure, or its DROP, names, at
//	         its time; at a pin this device no longer keeps, each that reads it now. An erasure's index rewrite sends
//	         ERASEs of its own, hours later maybe, so the readers at each count, not the newest's alone. This device
//	         and the newest one's eraser are left out, since each applied the erasure itself
//	synced   a device is off the list only once something it signed or said places it past the erasure: past the
//	         newest ERASE on the erasure ref, or past the DROP on the file's ref. A device that read the file's
//	         removal alone may still hold its keys, so on the keys route the file's ref shows nothing
//	           signed  a verified statement of its whose base, the head it had read, holds that version
//	           said    a HeadCheck message in which it named such a head (evs_peer_refs.go)
//	         Clocks decide nothing here. A device being online says nothing of what it synced, so presence is not read
//	past     having read past the erasure is what is known. UR on that device deletes its copies as that sync ends, and
//	         no device reports that it did
//	last     the newest moment before the erasure at which a listed device is known to have been in sync with the ref
//	removed  a device that no longer reads the repo stays listed, marked so: it does not sync again
//	unknown  what no device reports: a copy made outside UR, such as a clone made with stock git, and what a device
//	         that lost its access before the erasure had read. Every list is shown beside SidecarErasureUnknownCopies
//
// It errs one way. At most EvsSettings.HolderStatementCount of a ref's newest statements are read, a statement that does
// not verify counts for nothing, and a reader that signs nothing and exchanged no HeadCheck stays listed, so a listed
// device may in fact have synced, and one that is not listed did. A log evs does not serve leaves HoldersKnown false and
// the erasure listed.
//
// On every leg but ios_extension. Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"math"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a device must have synced past for an erasure to have reached it.
type evsErasureMark struct {
	// Each ERASE of it, or its DROP.
	reads []evsErasureRead
	// The newest's, and its signer.
	at       time.Time
	eraserId Id
	// The erasure ref's version of the newest ERASE, 0 for a file erased by a DROP.
	eraseVersion uint64
	// A file's ref, zero for any other erasure, and its DROP's version there, 0 for one erased by an ERASE.
	refId       Id
	dropVersion uint64
}

// One ERASE or DROP: the devices that read the repo at its pin and time could hold a copy.
type evsErasureRead struct {
	at      time.Time
	authPin *bridge.AuthPin
}

// The head of one ref a device showed it had read, and when.
type evsSyncMark struct {
	version uint64
	at      time.Time
}

// A file erased by a DROP, as its statement and sealed note give it.
type evsFileEraseDrop struct {
	erasure *SidecarErasure
	mark    *evsErasureMark
}

// The file erasures among the repo's drops, those whose DROP's sealed metadata carries a file erasure's note, each in
// the state evs gives its drop. None in a slot-keyed repo, whose file erasures are ERASEs.
func (self *EvsRepo) fileEraseDrops(ctx context.Context) ([]*evsFileEraseDrop, error) {
	repo, err := self.repoRow()
	if err != nil {
		return nil, err
	}
	if repo.GetKind() != protocol.RepoKind_REPO_KIND_GENERAL || evsRepoSlotKeyed(repo) {
		return nil, nil
	}
	drops, err := self.Drops(ctx, &EvsDropsArgs{})
	if err != nil {
		return nil, err
	}
	heads := map[Id]*EvsVerifiedHead{}
	erasures := []*evsFileEraseDrop{}
	for _, drop := range drops {
		state, ok := SidecarDropStateOf(drop.Status.GetState())
		if !ok || state == SidecarDropCancelled {
			continue
		}
		refId, err := IdFromBytes(drop.Status.GetRefId())
		if err != nil {
			continue
		}
		head := heads[refId]
		if head == nil {
			if head, err = self.readHeadAlone(ctx, refId, false); err != nil {
				return nil, err
			}
			heads[refId] = head
		}
		held, err := self.fileEraseDrop(ctx, head, drop.Status)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			// a drop this device cannot read is listed by Drops, and names no file here
			self.client.log.Warningf("[evs]a drop was not read for a file erasure: %s", err)
			continue
		}
		if held == nil {
			continue
		}
		erasure, mark := *held.erasure, *held.mark
		erasure.Finish = evsTime(drop.Status.GetNotBeforeMs()).Add(self.client.settings.DropDeleteStartAfter)
		switch state {
		case SidecarDropDone:
			erasure.State, erasure.Finish = SidecarErasureDone, time.Time{}
		case SidecarDropRefused, SidecarDropInvalid:
			// a lock stood as its job started: its versions stand until the file is erased again
			erasure.State, erasure.Finish = SidecarErasureStalled, time.Time{}
		default:
			erasure.State = SidecarErasureRewriting
		}
		erasures = append(erasures, &evsFileEraseDrop{erasure: &erasure, mark: &mark})
	}
	return erasures, nil
}

// The file erasure a drop table's status names, nil for an ordinary drop. A DROP never changes, so each is read once.
func (self *EvsRepo) fileEraseDrop(ctx context.Context, head *EvsVerifiedHead, status *protocol.EvsDropStatus) (*evsFileEraseDrop, error) {
	dropId, err := IdFromBytes(status.GetDropId())
	if err != nil {
		return nil, err
	}
	drops := self.client.dropClient()
	held, read := func() (*evsFileEraseDrop, bool) {
		drops.stateLock.Lock()
		defer drops.stateLock.Unlock()
		held, read := drops.dropIdErasures[dropId]
		return held, read
	}()
	if read {
		return held, nil
	}
	statement, err := self.dropStatement(ctx, head, status)
	if err != nil {
		return nil, err
	}
	erasureId, note, err := self.dropErasureNote(ctx, head, statement)
	if err != nil {
		return nil, err
	}
	if note != nil {
		push := statement.Statement.Push
		eraserId, _ := IdFromBytes(push.GetSignerSidecarId())
		at := evsTime(push.GetTimeMs())
		held = &evsFileEraseDrop{
			erasure: &SidecarErasure{ErasureId: erasureId, Path: note.path, ErasedAt: at, EraserSidecarId: eraserId},
			mark: &evsErasureMark{
				reads: []evsErasureRead{{at: at, authPin: push.GetAuth()}}, at: at, eraserId: eraserId,
				refId: head.RefId, dropVersion: statement.Version,
			},
		}
	}
	drops.stateLock.Lock()
	defer drops.stateLock.Unlock()
	if drops.dropIdErasures == nil {
		drops.dropIdErasures = map[Id]*evsFileEraseDrop{}
	}
	drops.dropIdErasures[dropId] = held
	return held, nil
}

// The file erasure's note a DROP's sealed metadata carries, nil for none, a DROP in parts, as a file of many versions
// takes, read as any push in parts is. The note is its signer's word for what the DROP lists, and this device holds it to
// the lineages listed: one that names another path is no erasure of it.
func (self *EvsRepo) dropErasureNote(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement) (Id, *evsFileEraseNote, error) {
	payload, noteBytes, err := self.erasureNoteOf(ctx, head, statement)
	if err != nil || len(noteBytes) == 0 {
		return Id{}, nil, err
	}
	erasureId, complete, callerNote, err := ParseEvsEraseNote(noteBytes)
	if err != nil || !complete {
		return Id{}, nil, nil
	}
	note, ok := parseEvsFileEraseNote(callerNote)
	if !ok || note.refId != head.RefId || payload.Drop == nil || payload.Drop.History == nil {
		return Id{}, nil, nil
	}
	covered, err := self.dropNames(ctx, payload.Drop.History, []string{note.path})
	if err != nil || len(covered) == 0 {
		return Id{}, nil, err
	}
	return erasureId, note, nil
}

// Fills each erasure's holders: see the file header. A failure to read what they rest on leaves HoldersKnown false.
func (self *EvsRepo) deriveHolders(ctx context.Context, erasures []*SidecarErasure, erasureIdMarks map[Id]*evsErasureMark) error {
	if len(erasures) == 0 {
		return nil
	}
	refIds := []Id{}
	need := func(refId Id) {
		if !slices.Contains(refIds, refId) {
			refIds = append(refIds, refId)
		}
	}
	for _, erasure := range erasures {
		mark := erasureIdMarks[erasure.ErasureId]
		if 0 < mark.eraseVersion {
			need(EvsErasureRefId(self.repoId))
		}
		if mark.refId != (Id{}) {
			need(mark.refId)
		}
	}
	syncs, err := self.refSyncs(ctx, refIds)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		self.client.log.Warningf("[evs]who may hold an erased copy was not read: %s", err)
		return nil
	}
	state, err := self.client.verifier.config()
	if err != nil {
		return err
	}
	for _, erasure := range erasures {
		erasure.Holders = self.erasureHolders(state, erasureIdMarks[erasure.ErasureId], syncs)
		erasure.HoldersKnown = true
	}
	return nil
}

// Each device that could hold a copy and is not known to have synced past mark, by sidecar id.
func (self *EvsRepo) erasureHolders(state GkmAuthView, mark *evsErasureMark, refIdSyncs map[Id]map[Id][]evsSyncMark) []*SidecarErasureHolder {
	reads := map[Id]bool{}
	for _, readerId := range state.RepoReadersAt(self.repoId, self.client.clock.Now()) {
		reads[readerId] = true
	}
	readerIds := []Id{}
	for _, read := range mark.reads {
		then := state
		if read.authPin != nil {
			if at, err := state.At(read.authPin); err == nil {
				then = at
			}
		}
		readerIds = append(readerIds, then.RepoReadersAt(self.repoId, read.at)...)
	}
	slices.SortFunc(readerIds, Id.Cmp)
	past := func(syncs []evsSyncMark, version uint64) bool {
		return 0 < version && slices.ContainsFunc(syncs, func(sync evsSyncMark) bool { return version <= sync.version })
	}
	holders := []*SidecarErasureHolder{}
	// a device that left its network is one of the others: the zero id is no reader's
	sidecarId, _ := self.client.ownSidecarId()
	for _, readerId := range slices.Compact(readerIds) {
		if readerId == sidecarId || readerId == mark.eraserId {
			continue
		}
		erased := refIdSyncs[EvsErasureRefId(self.repoId)][readerId]
		filed := refIdSyncs[mark.refId][readerId]
		if past(erased, mark.eraseVersion) || past(filed, mark.dropVersion) {
			continue
		}
		holder := &SidecarErasureHolder{SidecarId: readerId, Removed: !reads[readerId]}
		for _, syncs := range [][]evsSyncMark{erased, filed} {
			for _, sync := range syncs {
				if holder.LastSync.Before(sync.at) && !sync.at.After(mark.at) {
					holder.LastSync = sync.at
				}
			}
		}
		if row := state.SidecarRow(readerId); row != nil {
			if memberId, err := IdFromBytes(row.GetMemberId()); err == nil && memberId != (Id{}) {
				holder.MemberId = &memberId
			}
		}
		holders = append(holders, holder)
	}
	return holders
}

// Every other device that reads the repo now, with the newest moment each was in sync with refId: who keeps a copy of a
// file until it next syncs, were it erased now.
func (self *EvsRepo) fileEraseReaders(ctx context.Context, refId Id) ([]*SidecarErasureHolder, error) {
	syncs, err := self.refSyncs(ctx, []Id{refId})
	if err != nil {
		return nil, err
	}
	state, err := self.client.verifier.config()
	if err != nil {
		return nil, err
	}
	now := self.client.clock.Now()
	return self.erasureHolders(state, &evsErasureMark{reads: []evsErasureRead{{at: now}}, at: now, refId: refId, dropVersion: math.MaxUint64}, syncs), nil
}

// What each device showed it had read of each ref, and when: see the file header's synced row.
func (self *EvsRepo) refSyncs(ctx context.Context, refIds []Id) (map[Id]map[Id][]evsSyncMark, error) {
	refIdSyncs := map[Id]map[Id][]evsSyncMark{}
	for _, refId := range refIds {
		syncs, err := self.signedSyncs(ctx, refId)
		if err != nil {
			return nil, err
		}
		for peerId, note := range self.client.peerRefNotes().of(self.repoId, refId) {
			syncs[peerId] = append(syncs[peerId], note)
		}
		refIdSyncs[refId] = syncs
	}
	return refIdSyncs, nil
}

// The base of each device's verified statements among refId's newest HolderStatementCount: the head it had read when it
// signed.
func (self *EvsRepo) signedSyncs(ctx context.Context, refId Id) (map[Id][]evsSyncMark, error) {
	syncs := map[Id][]evsSyncMark{}
	head, err := self.readHeadAlone(ctx, refId, true)
	if err != nil || head.Version == 0 {
		return syncs, err
	}
	since := uint64(1)
	if count := uint64(max(1, self.client.settings.HolderStatementCount)); count < head.Version {
		since = head.Version - count + 1
	}
	logged, err := self.client.readLog(ctx, self.repoId, refId, since, head.Version)
	if err != nil {
		return nil, err
	}
	// the head read above kept a merged ref's boundary: its statements there are proven together below
	boundary := self.client.MovedBoundary(self.repoId, refId)
	movedSha256s := map[uint64][sha256.Size]byte{}
	for _, entry := range logged {
		version := entry.GetVersion()
		statement, err := self.client.verifier.verifyWalked(ctx, entry.GetStatement(), self.repoId, refId, version, boundary)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		if signerId, err := IdFromBytes(statement.Push.GetSignerSidecarId()); err == nil {
			syncs[signerId] = append(syncs[signerId], evsSyncMark{version: statement.Push.GetBaseVersion(), at: evsTime(statement.Push.GetTimeMs())})
			if statement.movedUnjudged {
				movedSha256s[version] = statement.Sha256
			}
		}
	}
	if err := self.client.verifier.vouchMovedStatements(ctx, boundary, movedSha256s); err != nil {
		return nil, err
	}
	return syncs, nil
}
