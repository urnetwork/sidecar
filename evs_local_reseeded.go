//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A mount of a repo whose ref a site loss made shorter (DESIGN-DETAILS 8.5's re-seeded row; §11.13's re-seed row,
// §19.10). The mount applied versions that no store holds any more. Once the device took the ref's EvsReseed, which
// lowers its pin and is kept there as a loss (evs_pin_store.go), the mount's record of the ref starts again:
//
//	keep     the tip the ref had goes to refs/ur/kept/<the loss's time>/<ref_id>, which git gc keeps with every commit
//	         it reaches, and refs/ur/evs/<ref_id>, which says evs holds its commits, goes: a push of them carries them
//	         again
//	restart  the ref's record goes back to version 0 with no applied tip, its tips log, tip index, held paths and born
//	         journal emptied, and the replay that found it goes on from there
//	settle   not before that replay reaches the head it was started for (EvsGitRef.SettleFrom), since the tips on the
//	         way there say nothing of the local ref: at the head it follows a local ref that is an ancestor of the tip,
//	         as where another device pushed the lost commits again, and keeps any other on a conflict branch, which is
//	         published, so what the incident took and this device still holds is not lost
//	once     the record names the loss it goes on past, so a later replay goes on from what this one applied
//
// A mount may have applied more of the ref than the pin says, as where its replay stopped part way. A loss between the two
// lowers no pin, so the mount asks for the ref's EvsReseed at the version it applied (lossPastPin).
//
// A push this device had sent on a lost version is dead (evs_local_journal.go's resolve): evs takes no statement whose
// base its history does not hold.

package sidecar

import (
	"context"
	"errors"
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
	if err != nil || !pinned || pin.Loss == nil || pin.Loss.At.UnixMilli() <= ref.PastLossMs {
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

// The ref's record, started again where a site loss took versions it stands on: see the file header. headVersion is
// evs's head of the ref, which the replay goes on to.
func (self *EvsGitSyncEngine) restartPastReseed(ctx context.Context, ref *EvsGitRef, headVersion uint64) (*EvsGitRef, error) {
	loss, err := self.lossOf(ref)
	if err == nil && loss == nil && headVersion < ref.Version {
		loss, err = self.lossPastPin(ctx, ref)
	}
	if err != nil || loss == nil {
		return ref, err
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
		stands = headVersion
	}
	if stored.Version <= stands {
		stored.PastLossMs = atMs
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
	restarted.PastLossMs, restarted.SettleFrom = atMs, headVersion
	if err := self.state.writeGitRef(restarted); err != nil {
		return nil, err
	}
	self.client.log.Warningf("[evs]a site loss took versions of repo %s ref %s past %d, which this mount had applied: it starts again from what evs holds",
		self.mount.RepoId, ref.RefId, stands)
	return restarted, nil
}
