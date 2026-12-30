//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// A mount of a repo whose ref a site loss made shorter (DESIGN-DETAILS 8.5's re-seeded row; §11.13's re-seed row,
// §19.10). The mount applied versions that no store holds any more. Once the device took the ref's EvsReseed, which
// lowers its pin and is kept there as a loss (evs_pin_store.go), the mount's record of the ref starts again:
//
//	keep     the tip the ref had goes to refs/ur/kept/<the loss's time>/<ref_id>, which git gc keeps with every commit
//	         it reaches, and refs/ur/evs/<ref_id>, which says evs holds its commits, goes: a push of them carries them
//	         again
//	restart  the ref's record goes back to version 0 with no applied tip, its tips log, tip index, held paths and born
//	         journal emptied, and the replay that found it goes on from there
//	settle   not before that replay reaches the head it was started for (EvsGitRef.SettleFrom), or the lower one a later
//	         loss left, since the tips on the way there say nothing of the local ref: at the head it follows a local ref
//	         that is an ancestor of the tip, as where another device pushed the lost commits again, and keeps any other
//	         on a conflict branch, which is published, so what the incident took and this device still holds is not lost
//	once     the record names the loss it goes on past, so a later replay goes on from what this one applied. Any other
//	         loss is a new one, whatever its time says: the device's clock may have been set back since
//	hidden   the pin keeps its newest loss alone, which may leave standing a version number whose first push an earlier
//	         loss took while this mount did not run. So at a loss, a record at or below what it left is held to evs's
//	         chain there, and starts again where that is another
//
// A mount may have applied more of the ref than the pin says, as where its replay stopped part way. A loss between the two
// lowers no pin, so the mount asks for the ref's EvsReseed at the version it applied (lossPastPin).
//
// A push this device had sent on a lost version is dead (evs_local_journal.go's resolve): evs takes no statement whose
// base its history does not hold.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"

	"github.com/urnetwork/sidecar/protocol"
)

// The ref at which a mount keeps the tip of refId that the loss at atMs took from evs.
func evsLocalLostRef(atMs int64, refId Id) string {
	return evsLocalKeptRefPrefix + strconv.FormatInt(atMs, 10) + "/" + evsUrlId(refId)
}

// The loss the ref's record does not go on past yet, nil for none. An import's is evs_local_imported.go's.
func (self *EvsGitSyncEngine) lossOf(ref *EvsGitRef) (*EvsPinLoss, error) {
	pin, pinned, err := self.client.pins.Pin(self.mount.RepoId, ref.RefId)
	if err != nil || !pinned || pin.Loss == nil || pin.Loss.At.UnixMilli() == ref.PastLossMs {
		return nil, err
	}
	if migrationId, err := IdFromBytes(pin.Loss.IncidentId); err == nil {
		taken, err := self.client.pins.importOf(self.mount.RepoId, migrationId)
		if err != nil || taken != nil {
			return nil, err
		}
	}
	return pin.Loss, nil
}

// Whether evs's history of a git-mode ref has another push at version than the one chain, C there, is of. head is the
// ref's verified head. Every push names C at the version before its own as its base, so the one after version says it,
// or the head there. This judges nothing evs says: a replay verifies the history whole.
func (self *EvsClient) otherGitHistory(ctx context.Context, repoId Id, refId Id, head *EvsVerifiedHead, version uint64, chain [sha256.Size]byte) (bool, error) {
	if version == 0 || head.Version < version {
		return false, nil
	}
	if version == head.Version {
		return head.Chain != chain, nil
	}
	statements, err := self.readLog(ctx, repoId, refId, version+1, version+1)
	if err != nil {
		return false, err
	}
	if len(statements) == 0 || statements[0].GetVersion() != version+1 {
		return false, fmt.Errorf("%w: no statement at version %d of ref %s", ErrEvsReplyInvalid, version+1, refId)
	}
	return evsOtherGitBase(statements[0], chain)
}

// Whether the push that read holds was made on the version before it, on another chain there than chain.
func evsOtherGitBase(read *protocol.EvsReadStatement, chain [sha256.Size]byte) (bool, error) {
	statement, err := ParseEvsStatementFormat2(read.GetStatement())
	if err != nil {
		return false, err
	}
	return statement.Push.GetBaseVersion()+1 == read.GetVersion() && !bytes.Equal(statement.Push.GetBaseChain(), chain[:]), nil
}

// The loss of what the mount applied past the device's pin of the ref, nil where evs serves no EvsReseed for it that
// verifies.
func (self *EvsGitSyncEngine) lossPastPin(ctx context.Context, ref *EvsGitRef) (*EvsPinLoss, error) {
	repoId := self.mount.RepoId
	reply, objects, err := self.client.postRead(ctx, repoId, &protocol.EvsReadRequest{RefId: ref.RefId.Bytes(), PinVersion: ref.Version, Fresh: true})
	if err != nil {
		return nil, err
	}
	objects.close()
	stands := reply.head.GetVersion()
	if reply.reseed == nil || ref.Version <= stands {
		return nil, nil
	}
	incidentId, _, err := self.client.verifier.checkReseed(reply.reseed, repoId, ref.RefId, reply.head)
	if errors.Is(err, ErrEvsStatementRefused) {
		self.client.log.Warningf("[evs]the reseed served for repo %s ref %s is refused: %v", repoId, ref.RefId, err)
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &EvsPinLoss{IncidentId: incidentId, FromVersion: ref.Version, ToVersion: stands, At: self.client.clock.Now()}, nil
}

// The ref's record, started again where a site loss took versions it stands on: see the file header. head is evs's head
// of the ref, which the replay goes on to.
func (self *EvsGitSyncEngine) restartPastReseed(ctx context.Context, ref *EvsGitRef, head *EvsVerifiedHead) (*EvsGitRef, error) {
	loss, err := self.lossOf(ref)
	if err != nil {
		return nil, err
	}
	pastPin := false
	if loss == nil && head.Version < ref.Version {
		loss, err = self.lossPastPin(ctx, ref)
		if err != nil {
			return nil, err
		}
		pastPin = loss != nil
	}
	if loss == nil {
		return self.settleBySurvivingHead(ctx, ref, head)
	}
	// before the apply lock, which no read of evs is made under
	hidden, err := self.client.otherGitHistory(ctx, self.mount.RepoId, ref.RefId, head, ref.Version, ref.Chain)
	if err != nil {
		return nil, err
	}
	release, err := self.mount.locks.LockApply(ctx, ref.RefId)
	if err != nil {
		return nil, err
	}
	defer release()
	if err := self.checkJournalSource(ctx, ref.RefId); err != nil {
		return nil, err
	}
	stored, err := self.state.gitRef(ref.RefId)
	if err != nil {
		return nil, err
	}
	atMs, stands := loss.At.UnixMilli(), loss.ToVersion
	if stands == 0 {
		// a loss stored before it named the head it lowered to
		stands = head.Version
	}
	if hidden && stored.Version == ref.Version && stored.Chain == ref.Chain {
		// nothing the record applied is known to stand
		stands = 0
	}
	if stored.Version <= stands {
		stored.PastLossMs = atMs
		// a record still on its way to the head an earlier loss left settles at the head this one left, which may be
		// below it
		stored.SettleFrom = min(stored.SettleFrom, head.Version)
		return stored, self.state.writeGitRef(stored)
	}
	evsRef := evsLocalEvsRefPrefix + evsUrlId(ref.RefId)
	held, err := self.mount.localRef(ctx, evsRef)
	if err != nil {
		return nil, err
	}
	lines := []string{}
	if stored.Tip != nil {
		lines = append(lines, "update "+evsLocalLostRef(atMs, ref.RefId)+" "+stored.Tip.String())
	}
	if held != nil {
		lines = append(lines, evsUpdateRefLine(evsRef, nil, held))
	}
	if 0 < len(lines) {
		if err := self.mount.updateRefs(ctx, lines); err != nil {
			return nil, err
		}
	}
	if err := self.state.emptyRef(stored); err != nil {
		return nil, err
	}
	restarted := newEvsGitRef(self.mount.RepoId, ref.RefId)
	restarted.AppliedOrder, restarted.ImportId = stored.AppliedOrder, stored.ImportId
	restarted.PastLossMs, restarted.SettleFrom = atMs, head.Version
	if pastPin && stored.PastLossMs != 0 {
		// the pin names no such loss, and the one it may name is gone on past already
		restarted.PastLossMs = stored.PastLossMs
	}
	if err := self.state.writeGitRef(restarted); err != nil {
		return nil, err
	}
	self.client.log.Warningf("[evs]a site loss took versions of repo %s ref %s, which this mount had applied up to %d: it starts again from what evs holds",
		self.mount.RepoId, ref.RefId, stored.Version)
	return restarted, nil
}

// The ref's record, settling at head where a loss took the head it was to settle at. A device whose pin never reached
// that head, its replay stopped on the way, takes no EvsReseed of it, so no loss says so.
func (self *EvsGitSyncEngine) settleBySurvivingHead(ctx context.Context, ref *EvsGitRef, head *EvsVerifiedHead) (*EvsGitRef, error) {
	if ref.SettleFrom <= head.Version {
		return ref, nil
	}
	release, err := self.mount.locks.LockApply(ctx, ref.RefId)
	if err != nil {
		return nil, err
	}
	defer release()
	if err := self.checkJournalSource(ctx, ref.RefId); err != nil {
		return nil, err
	}
	stored, err := self.state.gitRef(ref.RefId)
	if err != nil {
		return nil, err
	}
	stored.SettleFrom = min(stored.SettleFrom, head.Version)
	return stored, self.state.writeGitRef(stored)
}
