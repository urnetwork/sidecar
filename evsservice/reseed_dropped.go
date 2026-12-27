// What a DROP took of a push that comes back to a store: a re-seed's or a move's (§11.13's re-seed row, §11.12's take
// row; §11.9's serve row; R-EVS-26, D-EVS-63, I-EVS-1; EVS2-M10-22). A store an erasure ran in serves an entry version
// that held inline content as zeros, and its job deleted the segments and slots the dropped versions alone named, so no
// mirror and no destination can hold them again. The push comes without them, and the call carries what proves it: the
// DROPs, each a later push of the same ref, as {statement, body} (EvsReseedRequest.drops).
//
//	proof     a DROP of the route's repo and the push's ref, no cancel, its body the one its drop_sha256 covers, its
//	          signature judged at its own auth pin as the push's is, and its signer one that may drop there: the rules a
//	          DROP is held to when it is replayed itself (CheckDropRefs, consent), its lock unjudged. A drop pins the
//	          head it read, so one whose base lies below the version this push commits at took nothing of it
//	zeros     each entry version that comes as zeros is one a proof lists, by its epoch, its token path and the version
//	          its statement alone gives it (evs_elided_entry.go); else the call is INVALID, refusing nothing
//	segments  a new segment seg/ does not hold stands absent where every version of the push naming it is one a proof
//	          lists. One no entry left names was named by an elided one
//	slots     a slot is sent after the history, by its own call, or not at all; its absence is nothing evs checks
//	cites     a version based on an elided one may name what that one named, which evs cannot read: its segments and
//	          slots pass unheld, as its writer's store held them at the push
//
// A part's call proves the part's own zeros before its record is written; the seal proves every part's, and what is
// absent. The DROP itself replays in its turn and its job runs again, finding its list whole by each change's
// entry_sha256. A cancel that follows a DROP is the device's to look for: a store told of a drop that was called off
// holds zeros no reader follows, which each refuses.
//
// Not safe for concurrent use: it lives on its attempt.

package evsservice

import (
	"crypto/sha256"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// One DROP a re-seed call carries as proof, its signature held to its own auth pin.
type reseedDrop struct {
	statement *sidecar.EvsStatement
	pin       *reseedPin
	lists     *sidecar.EvsDropLists
}

// Reads the call's proofs and holds each one's signature. A call with none reads nothing.
func (self *pushAttempt) readReseedDrops(sent []*protocol.EvsReseedDrop) *EvsCheckRefusal {
	if len(sent) == 0 {
		return nil
	}
	if !self.engine.format2Instance() {
		refusal := newEvsCheckRefusal(EvsCheckReasonFormatUnsupported, "a DROP at a format-1 instance")
		refusal.NeedsFormat = sidecar.EvsRepoFormat2
		return refusal
	}
	for _, drop := range sent {
		statement, err := sidecar.ParseEvsStatementFormat2(drop.GetStatement())
		if err != nil {
			return EvsCheckRefusalOfCodec(err)
		}
		push := statement.Push
		if push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) == 0 || !slices.Equal(push.GetRefId(), self.refId.Bytes()) {
			return newEvsCheckRefusal(EvsCheckReasonInvalid, "a proof that is no DROP of the push's ref")
		}
		lists, err := sidecar.NewEvsDropLists(push, drop.GetBody())
		if err != nil {
			return EvsCheckRefusalOfCodec(err)
		}
		if lists.History().GetAction() != evsDropActionDrop {
			return newEvsCheckRefusal(EvsCheckReasonInvalid, "a cancel as the proof of a drop")
		}
		pin, refusal := self.reseed.pin(self.gateView, push)
		if refusal != nil {
			return refusal
		}
		if refusal := checkReseedSignature(&PushView{RepoId: self.repoId, Statement: statement}, pin); refusal != nil {
			return refusal
		}
		self.reseed.drops = append(self.reseed.drops, &reseedDrop{statement: statement, pin: pin, lists: lists})
	}
	return nil
}

// Whether a proof lists the version a push in epoch wrote at tokenPath.
func (self *reseedAttempt) dropped(epoch uint64, tokenPath sidecar.EvsTokenPath, version uint64) bool {
	return slices.ContainsFunc(self.drops, func(drop *reseedDrop) bool {
		_, listed := drop.lists.Lists(epoch, tokenPath, version, false)
		return listed
	})
}

// Each elided change of a push held to a proof: see the file header's zeros row.
func (self *pushAttempt) checkReseedElided(changes []*sidecar.EvsCheckedChange) *EvsCheckRefusal {
	epoch := max(1, self.statement.Push.GetPathEpoch())
	for _, change := range changes {
		if !change.Elided {
			continue
		}
		entry, err := parseEvsEntryVersion(change.EntryVersion)
		if err != nil {
			return newEvsCheckRefusal(EvsCheckReasonInvalid, "an entry version that does not parse")
		}
		if !self.reseed.dropped(epoch, change.TokenPath, entry.GetVersion()) {
			refusal := newEvsCheckRefusal(EvsCheckReasonInvalid, "an entry version sent as zeros that no DROP took")
			refusal.Paths = []sidecar.EvsTokenPath{change.TokenPath}
			return refusal
		}
	}
	return nil
}

// The proofs held to what a DROP is held to when it is replayed, and the push to the proofs, over the reseed mode's
// view.
func (self *pushAttempt) checkReseedDrops(view *PushView) *EvsCheckRefusal {
	for _, drop := range self.reseed.drops {
		push := drop.statement.Push
		if push.GetBaseVersion() <= view.Head.GetVersion() {
			return newEvsCheckRefusal(EvsCheckReasonInvalid, "a DROP that read no version as late as this push's")
		}
		signerId := sidecar.Id(push.GetSignerSidecarId())
		// what CheckDropRefs and checkDropConsent read of a DROP's own view, the head being the ref's
		judged := &PushView{
			RepoId: view.RepoId, Statement: drop.statement, Repo: view.Repo, Head: view.Head, Auth: drop.pin.auth,
			TokenSidecarId: signerId, TokenClientId: sidecar.Id(push.GetClientId()),
			Rights: reseedSignerRights(drop.pin, self.repoId, signerId, push),
			Now:    time.UnixMilli(push.GetTimeMs()).Add(-self.settings.PushTimeBound),
		}
		for _, check := range []func(view *PushView) *EvsCheckRefusal{CheckDropRefs, checkDropConsent} {
			if refusal := check(judged); refusal != nil {
				return refusal
			}
		}
	}
	return self.checkReseedElided(view.Payload.Changes)
}

// Whether every version of the push naming segmentId is one a proof lists: see the file header's segments row.
func (self *pushAttempt) reseedSegmentDropped(payload *sidecar.EvsCheckedPayload, segmentId [sha256.Size]byte) bool {
	if len(self.reseed.drops) == 0 {
		return false
	}
	epoch := max(1, self.statement.Push.GetPathEpoch())
	named, elided := false, false
	for _, change := range payload.Changes {
		if !change.WritesEntry() {
			continue
		}
		if change.Elided {
			elided = true
			continue
		}
		entry, err := parseEvsEntryVersion(change.EntryVersion)
		if err != nil {
			return false
		}
		if !slices.ContainsFunc(entry.GetChain(), func(locator *protocol.EvsLocator) bool { return string(locator.GetId()) == string(segmentId[:]) }) {
			continue
		}
		if !self.reseed.dropped(epoch, change.TokenPath, entry.GetVersion()) {
			return false
		}
		named = true
	}
	return named || elided
}

// Whether a version the push writes at tokenPath may name what an elided one named: the path's newest version step 4
// read, or a reuse source of the push, is one evs holds only a stand-in for.
func evsCitesElided(view *PushView, tokenPath sidecar.EvsTokenPath) bool {
	if newest, refusal := evsPathNewestEntry(view, tokenPath); refusal == nil && newest != nil {
		if _, elided := sidecar.EvsElidedEntrySha256(newest); elided {
			return true
		}
	}
	return slices.ContainsFunc(view.Reuses, func(reuse *ReuseRead) bool {
		if reuse == nil || reuse.EntryVersion == nil {
			return false
		}
		_, elided := sidecar.EvsElidedEntrySha256(reuse.EntryVersion)
		return elided
	})
}

// The entry_sha256 of entry version bytes this store holds: their own, or the one a stand-in names.
func evsHeldEntrySha256(entryBytes []byte) [sha256.Size]byte {
	entry := &protocol.EvsEntryVersion{}
	if proto.Unmarshal(entryBytes, entry) == nil {
		if entrySha256, elided := sidecar.EvsElidedEntrySha256(entry); elided {
			return entrySha256
		}
	}
	return sha256.Sum256(entryBytes)
}
