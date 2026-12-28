//go:build !ios_extension

// Whole push records after a drop (DESIGN §11.9's serve row; DESIGN-DETAILS 10.2.9's records row; EVS2-M10-22): evs
// keeps a push's record for as long as its log, and sends each entry version a drop took that holds inline content as
// zeros of the same length, for good. A reader of whole records, an export, a mirror, a status, a cards read, goes on
// past such a version, and only past such a version.
//
//	taken     a change whose entry version is all zero has no EntryVersion and is Elided (evsPayloadCheck.elided).
//	          Its statement still says its path, its base and its hash, and every other byte of the record is held to
//	          the statement as before; of a push in parts parts_sha256 alone is not, since it covers the bytes sent
//	held      the change must be one a DROP lists: a DROP of the same ref, committed after the push, whose signer may
//	          drop, in whose body a lineage holds the change's epoch and token path, with the change's version below
//	          through_version, and which no later cancel names
//	version   one past the change's base; a creation names no base and its entry version is gone, so the least it can
//	          be stands for it, one past the head its push read (§11.7's versions row)
//	else      zeros anywhere else are evs withholding what no one dropped, and refuse the record as any entry version
//	          that does not hash to its change does
//	drops     found in the head's own statements where they reach back to the push, else in the ref's log from the
//	          push on, each statement verified: never evs's table, which forgets an ended drop after 30 days. The log
//	          is read only once zeros are met, and once a reader (evsRefDrops). A drop may commit past the head a
//	          reader stands at, so one not found is looked for once more past it
//	window    a DROP is held from its commit: evs alone knows when its window ends by its own clock, and one that
//	          withholds early withholds no more than what an admin signed away
//
// A git-mode ref, an overlay, a creates-only ref and a config, mailcfg or listeners repo take no DROP
// (evsservice/check_drop.go), so their readers take no elided version and refuse zeros as before.
//
// Package-level functions are safe for concurrent use; an evsRefDrops is one read's, not safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// One DROP of a ref, as a reader of whole records holds zeros to it.
type evsHeldDrop struct {
	version uint64
	dropId  Id
	lists   *EvsDropLists
}

// The DROPs of one ref a reader found and may follow, and the cancels among them by the drop they name.
type evsHeldDrops struct {
	drops     []*evsHeldDrop
	cancelled map[string]bool
}

// A ref's DROPs before any was read.
func newEvsHeldDrops() *evsHeldDrops {
	return &evsHeldDrops{cancelled: map[string]bool{}}
}

// How a cancel names its drop: its id and version.
func evsDropNamed(dropId []byte, version uint64) string {
	return fmt.Sprintf("%x/%d", dropId, version)
}

// Takes a DROP's or a cancel's verified statement with its checked body. One whose signer may not sign it is no
// reader's to follow and is left out.
func (self *evsHeldDrops) add(verifier *EvsVerifier, repoId Id, statement *EvsVerifiedStatement, drop *EvsCheckedDrop) error {
	if drop == nil || drop.History == nil {
		return fmt.Errorf("%w: a drop's push with no body", ErrEvsReplyInvalid)
	}
	if err := evsDropSignedBy(verifier, statement.Statement, repoId, drop.Cancel()); err != nil {
		if errors.Is(err, ErrEvsStatementRefused) {
			return nil
		}
		return err
	}
	return self.addSigned(statement.Version, statement.Statement, drop)
}

// add for a DROP or a cancel whose signer is judged.
func (self *evsHeldDrops) addSigned(version uint64, statement *EvsStatement, drop *EvsCheckedDrop) error {
	if drop.Cancel() {
		self.cancelled[evsDropNamed(drop.History.GetCancelsDropId(), drop.History.GetCancelsVersion())] = true
		return nil
	}
	lists, err := NewEvsDropLists(statement.Push, drop.Body)
	if err != nil {
		return err
	}
	dropId, err := IdFromBytes(drop.History.GetDropId())
	if err != nil {
		return fmt.Errorf("%w: a drop id", ErrEvsDropInvalid)
	}
	self.drops = append(self.drops, &evsHeldDrop{version: version, dropId: dropId, lists: lists})
	return nil
}

// The DROP listing the elided change statement made, nil for none.
func (self *evsHeldDrops) dropOf(statement *EvsVerifiedStatement, change *EvsCheckedChange) *evsHeldDrop {
	epoch := max(1, statement.Statement.Push.GetPathEpoch())
	return self.listing(statement.Version, epoch, change.TokenPath, evsElidedVersion(statement.Statement, change))
}

// The DROP past commitVersion listing a path's version, with no cancel naming it, nil for none.
func (self *evsHeldDrops) listing(commitVersion uint64, epoch uint64, tokenPath EvsTokenPath, version uint64) *evsHeldDrop {
	for _, drop := range self.drops {
		if drop.version <= commitVersion || self.cancelled[evsDropNamed(drop.dropId.Bytes(), drop.version)] {
			continue
		}
		if _, listed := drop.lists.Lists(epoch, tokenPath, version, false); listed {
			return drop
		}
	}
	return nil
}

// The DROPs of one ref at a verified head, read as a reader meets zeros.
type evsRefDrops struct {
	repo *EvsRepo
	head *EvsVerifiedHead
	held *evsHeldDrops
	// every version past from was looked at, through the head's, and past it once
	looked     bool
	from       uint64
	lookedPast bool
	// whether a change was held to a DROP past the head
	past bool
}

// The DROPs of head's ref, none of them read yet.
func newEvsRefDrops(repo *EvsRepo, head *EvsVerifiedHead) *evsRefDrops {
	return &evsRefDrops{repo: repo, head: head, held: newEvsHeldDrops()}
}

// Holds every elided change of a push to a DROP, nil where each is one's.
func (self *evsRefDrops) hold(ctx context.Context, statement *EvsVerifiedStatement, walk evsChangeWalk) error {
	return walk(func(change *EvsCheckedChange) error {
		if !change.Elided {
			return nil
		}
		_, err := self.dropOf(ctx, statement, change)
		return err
	})
}

// The DROP listing the elided change statement made, ErrEvsEntryRefused for none.
func (self *evsRefDrops) dropOf(ctx context.Context, statement *EvsVerifiedStatement, change *EvsCheckedChange) (*evsHeldDrop, error) {
	if err := self.lookFrom(ctx, statement.Version); err != nil {
		return nil, err
	}
	drop := self.held.dropOf(statement, change)
	if drop == nil && !self.lookedPast {
		if err := self.lookPast(ctx); err != nil {
			return nil, err
		}
		drop = self.held.dropOf(statement, change)
	}
	if drop == nil {
		return nil, fmt.Errorf("%w: an entry version sent as zeros that no DROP took", ErrEvsEntryRefused)
	}
	self.past = self.past || self.head.Version < drop.version
	return drop, nil
}

// Reads the DROPs past version through the head, those not yet looked at.
func (self *evsRefDrops) lookFrom(ctx context.Context, version uint64) error {
	if self.looked && self.from <= version {
		return nil
	}
	through := self.head.Version
	if self.looked {
		through = self.from
	}
	if _, walked := self.head.StatementAt(version + 1); walked {
		for at := version + 1; at <= through; at += 1 {
			statement, ok := self.head.StatementAt(at)
			if !ok {
				return fmt.Errorf("%w: a walk that lacks a version", ErrEvsReplyInvalid)
			}
			if err := self.take(ctx, self.head, statement); err != nil {
				return err
			}
		}
	} else if err := self.takeLogged(ctx, self.head, version+1, through); err != nil {
		return err
	}
	self.looked, self.from = true, version
	return nil
}

// Reads the DROPs committed past the head, once.
func (self *evsRefDrops) lookPast(ctx context.Context) error {
	newest, err := self.repo.readHeadSummary(ctx, self.head.RefId, true)
	if err != nil {
		return err
	}
	if err := self.takeLogged(ctx, newest, self.head.Version+1, newest.Version); err != nil {
		return err
	}
	self.lookedPast = true
	return nil
}

// Takes the DROPs and cancels among the ref's pushes from first through through, each verified as it is read.
func (self *evsRefDrops) takeLogged(ctx context.Context, head *EvsVerifiedHead, first uint64, through uint64) error {
	return self.repo.eachLogged(ctx, self.head.RefId, first, through, func(signer Id, statement *EvsVerifiedStatement) (bool, error) {
		return true, self.take(ctx, head, statement)
	})
}

// Takes statement where it is a DROP's or a cancel's.
func (self *evsRefDrops) take(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement) error {
	if statement.Statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) == 0 {
		return nil
	}
	// a later drop may have taken what this push itself wrote
	content, err := self.repo.pushContentElided(ctx, head, statement)
	if err != nil {
		return err
	}
	defer content.Close()
	return self.held.add(self.repo.client.verifier, self.repo.repoId, statement, content.Payload.Drop)
}

// pushContent for a reader that goes on past what a drop took: an entry version evs sent as zeros is Elided in its
// change, held to a DROP of drops.
func (self *EvsRepo) pushContentDropped(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement, drops *evsRefDrops) (*EvsCheckedPayload, error) {
	var payload *EvsCheckedPayload
	var err error
	if statement.Statement.Push.GetPartCount() == 0 {
		payload, err = self.readPushPayload(ctx, head, statement, true)
	} else {
		payload, err = self.pushParts(ctx, head, statement, nil, true)
	}
	if err != nil {
		return nil, err
	}
	if err := drops.hold(ctx, statement, evsChangesWalk(payload.Changes)); err != nil {
		return nil, err
	}
	return payload, nil
}

// The elided changes among changes that name the paths of versions whose own entry is gone.
func evsElidedPaths(statement *EvsStatement, statementVersion uint64, changes []*EvsCheckedChange) []*evsMirrorNamedPath {
	paths := []*evsMirrorNamedPath{}
	epoch := max(1, statement.Push.GetPathEpoch())
	for _, change := range changes {
		if change.Elided {
			paths = append(paths, &evsMirrorNamedPath{epoch: epoch, tokenPath: change.TokenPath, version: evsElidedVersion(statement, change), statementVersion: statementVersion})
		}
	}
	return slices.Clip(paths)
}
