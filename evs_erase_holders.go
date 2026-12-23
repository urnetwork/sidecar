//go:build !ios_extension

// Who may still hold a copy of what an erasure destroyed (§11.12's holders row, STORE-4, REC-5): derived when asked,
// from what this device can verify, and stored nowhere.
//
//	could    each sidecar that read the repo at the authorization pin the ERASE, or the DROP, names, at its time; at a
//	         pin this device no longer keeps, each that reads it now. This device and the eraser are left out, since
//	         each applied the erasure itself
//	synced   a device is off the list only once something it signed or said places it past the erasure:
//	           signed  its newest statement on the ref, verified, whose base, the head it had read, holds the file's
//	                   removal and which it signed after the erasure, or which it signed on the erasure ref on a base
//	                   holding the ERASE
//	           said    a HeadCheck message in which it named such a head (evs_peer_refs.go)
//	         A device being online says nothing of what it synced, so presence is not read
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
	at       time.Time
	authPin  *bridge.AuthPin
	eraserId Id
	// The erasure ref's version of the newest ERASE, 0 for a file erased by a DROP.
	eraseVersion uint64
	// A file's: its ref, and the ref version of its removal, or of its DROP. A zero version for any other erasure.
	refId   Id
	version uint64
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
// the state evs gives its drop. None in a format-1 network or a slot-keyed repo, whose file erasures are ERASEs.
func (self *EvsRepo) fileEraseDrops(ctx context.Context) ([]*evsFileEraseDrop, error) {
	repo, err := self.repoRow()
	if err != nil {
		return nil, err
	}
	if repo.GetKind() != protocol.RepoKind_REPO_KIND_GENERAL || evsRepoSlotKeyed(repo) || !self.client.Format2Admitted() {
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
	noteBytes, err := self.dropErasureNote(ctx, head, statement)
	if err != nil {
		return nil, err
	}
	if 0 < len(noteBytes) {
		if erasureId, complete, callerNote, err := ParseEvsEraseNote(noteBytes); err == nil && complete {
			if note, ok := parseEvsFileEraseNote(callerNote); ok && note.refId == head.RefId {
				push := statement.Statement.Push
				eraserId, _ := IdFromBytes(push.GetSignerSidecarId())
				at := evsTime(push.GetTimeMs())
				held = &evsFileEraseDrop{
					erasure: &SidecarErasure{ErasureId: erasureId, Path: note.path, ErasedAt: at, EraserSidecarId: eraserId},
					mark:    &evsErasureMark{at: at, authPin: push.GetAuth(), eraserId: eraserId, refId: head.RefId, version: statement.Version},
				}
			}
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

// The erasure note a DROP's sealed metadata carries, empty for none. A DROP in parts is never a file erasure's own, and
// reads as none.
func (self *EvsRepo) dropErasureNote(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement) ([]byte, error) {
	if statement.Statement.Push.GetPartCount() != 0 {
		return nil, nil
	}
	_, note, err := self.erasureNoteOf(ctx, head, statement)
	return note, err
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
		if 0 < mark.version {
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
func (self *EvsRepo) erasureHolders(state GkmAuthView, mark *evsErasureMark, refIdSyncs map[Id]map[Id]evsSyncMark) []*SidecarErasureHolder {
	then := state
	if mark.authPin != nil {
		if at, err := state.At(mark.authPin); err == nil {
			then = at
		}
	}
	reads := map[Id]bool{}
	for _, readerId := range state.RepoReadersAt(self.repoId, self.client.clock.Now()) {
		reads[readerId] = true
	}
	erasureRefId := EvsErasureRefId(self.repoId)
	holders := []*SidecarErasureHolder{}
	readerIds := slices.Clone(then.RepoReadersAt(self.repoId, mark.at))
	slices.SortFunc(readerIds, Id.Cmp)
	for _, readerId := range slices.Compact(readerIds) {
		if readerId == self.client.args.Identity().SidecarId || readerId == mark.eraserId {
			continue
		}
		erased := refIdSyncs[erasureRefId][readerId]
		filed := refIdSyncs[mark.refId][readerId]
		if 0 < mark.eraseVersion && mark.eraseVersion <= erased.version {
			continue
		}
		if 0 < mark.version && mark.version <= filed.version && !filed.at.Before(mark.at) {
			continue
		}
		holder := &SidecarErasureHolder{SidecarId: readerId, LastSync: filed.at, Removed: !reads[readerId]}
		if holder.LastSync.Before(erased.at) {
			holder.LastSync = erased.at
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
	return self.erasureHolders(state, &evsErasureMark{at: self.client.clock.Now(), refId: refId, version: math.MaxUint64}, syncs), nil
}

// What each device showed it had read of each ref: see the file header's synced row.
func (self *EvsRepo) refSyncs(ctx context.Context, refIds []Id) (map[Id]map[Id]evsSyncMark, error) {
	refIdSyncs := map[Id]map[Id]evsSyncMark{}
	for _, refId := range refIds {
		syncs, err := self.signedSyncs(ctx, refId)
		if err != nil {
			return nil, err
		}
		for peerId, note := range self.client.peerRefNotes().of(self.repoId, refId) {
			if signed, ok := syncs[peerId]; !ok || signed.version < note.version || (signed.version == note.version && signed.at.Before(note.at)) {
				syncs[peerId] = note
			}
		}
		refIdSyncs[refId] = syncs
	}
	return refIdSyncs, nil
}

// The base of each device's newest verified statement among refId's newest HolderStatementCount: the head it had read
// when it signed.
func (self *EvsRepo) signedSyncs(ctx context.Context, refId Id) (map[Id]evsSyncMark, error) {
	syncs := map[Id]evsSyncMark{}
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
	for i := len(logged) - 1; 0 <= i; i -= 1 {
		version := logged[i].GetVersion()
		statement, err := self.client.verifier.verifyWalked(ctx, logged[i].GetStatement(), self.repoId, refId, version, boundary)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		signerId, err := IdFromBytes(statement.Push.GetSignerSidecarId())
		if err != nil {
			continue
		}
		if _, ok := syncs[signerId]; !ok {
			syncs[signerId] = evsSyncMark{version: statement.Push.GetBaseVersion(), at: evsTime(statement.Push.GetTimeMs())}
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
