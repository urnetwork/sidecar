//go:build !ios_extension

// A pairing one side never recorded (§7.9's pair row; D-CORE-27). The other device filed its own admission once both
// persons confirmed, so it lists the two as paired, admits this one for reach and keeps its SSH key. Where this
// island's admission was refused or lapsed, both sides take the pairing back:
//
//	keep     pending-unfiled/<peer>, before the statement leaves the pending ones, so a kill between them loses neither.
//	         It holds the key the person compared and stays until the other device took it and the person read it. One is
//	         kept, with nothing to read, before this device tells the peer that its person confirmed too: the peer
//	         records its side by that word, and its answer may be lost or this device stop before it signs its own. It
//	         goes once the peer says that it still waits for its person, or this island's admission landed
//	tell     the unfiled form at the peer's pairing route, again until it takes it: a refusal may be that of a device whose
//	         limits are not read yet. Not while a new pairing with the peer runs, which either lands, and nothing is left
//	         to tell, or leaves the peer to hear: the word under way ends before this device confirms the new one, which
//	         the peer would take it for. This island stays listed meanwhile, so that a peer which unpaired this device
//	         first, and refuses its streams since, can hand that over instead
//	hear     the peer's word, under the key its stream's Hello verified and this island admits: the pairing ends here as
//	         not filed by the peer, its reach, SSH key and mail receiver's place refused at once and after a restart.
//	         Its person pairs again, which lifts it, or unpairs, which signs this island's own revocation. A word that
//	         comes once the peer has offered again is of the run before: it waits until the new one ended

package sidecar

import (
	"bytes"
	"context"
	"fmt"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The route's form that takes a pairing back whose admission the sending island never recorded.
const IslandPairingFormUnfiled = "unfiled"

// The records' prefix in the core namespace.
const sidecarPendingUnfiledPrefix = "pending-unfiled/"

// A pairing that one side never recorded.
type islandPairingUnfiled struct {
	// the peer's identity key, as the person compared it or this island admits it
	peerKeySha256 [bridge.SigningKeyHashSize]byte
	flags         byte
	// in memory alone: the record's write failed, so the next one is made whatever it says
	unkept bool
}

const (
	// the peer's island never recorded it, not this one
	islandUnfiledByPeer byte = 1 << iota
	// the peer took it
	islandUnfiledTold
	// this device's person took the notice away, or there is none to read
	islandUnfiledRead
)

// Whether it was the peer's island that never recorded the pairing, so that this one refuses the peer.
func (self islandPairingUnfiled) byPeer() bool {
	return self.flags&islandUnfiledByPeer != 0
}

// The record as the core namespace keeps it: the flags, then the hash of the peer's identity key.
func (self islandPairingUnfiled) encode() []byte {
	return append([]byte{self.flags}, self.peerKeySha256[:]...)
}

// Reads what encode wrote. A record of another length, or with a flag this version does not know, is an error.
func decodeIslandPairingUnfiled(record []byte) (islandPairingUnfiled, error) {
	unfiled := islandPairingUnfiled{}
	if len(record) != 1+len(unfiled.peerKeySha256) || record[0]&^(islandUnfiledByPeer|islandUnfiledTold|islandUnfiledRead) != 0 {
		return unfiled, fmt.Errorf("%w: a record of a pairing that was not filed", ErrSidecarStoreFailed)
	}
	unfiled.flags = record[0]
	copy(unfiled.peerKeySha256[:], record[1:])
	return unfiled, nil
}

// Whether a peer is refused here: this island or the peer's ended the pairing, or the peer's never recorded it. The
// caller holds stateLock.
func (self *islandPairingEngine) refusedWithLock(peerId Id) bool {
	return self.refused[peerId] || self.unfiled[peerId].byPeer()
}

// Keeps what is known of peerId's pairing that one side never recorded, or, for nil, drops it. The memory follows
// whatever the record's write answers, so a peer is refused at once.
func (self *islandPairingEngine) setUnfiled(peerId Id, unfiled *islandPairingUnfiled) error {
	self.deps.journalLock.Lock()
	defer self.deps.journalLock.Unlock()
	return self.setUnfiledWithJournal(peerId, unfiled)
}

// See setUnfiled; the caller holds the journal's lock.
func (self *islandPairingEngine) setUnfiledWithJournal(peerId Id, unfiled *islandPairingUnfiled) error {
	if self.ctx.Err() != nil {
		return self.ctx.Err()
	}
	if unfiled == nil {
		self.stateLock.Lock()
		_, held := self.unfiled[peerId]
		delete(self.unfiled, peerId)
		self.stateLock.Unlock()
		if !held || self.deps.dropUnpair == nil {
			return nil
		}
		return self.deps.dropUnpair(sidecarPendingUnfiledPrefix, peerId)
	}
	next := *unfiled
	next.unkept = false
	self.stateLock.Lock()
	previous, held := self.unfiled[peerId]
	kept := held && previous == next
	if !kept {
		next.unkept = true
		self.unfiled[peerId] = next
	}
	self.stateLock.Unlock()
	if kept {
		return nil
	}
	if self.deps.keepUnpair == nil {
		return ErrSidecarStoreFailed
	}
	if err := self.deps.keepUnpair(sidecarPendingUnfiledPrefix, peerId, next.encode()); err != nil {
		return err
	}
	next.unkept = false
	self.stateLock.Lock()
	self.unfiled[peerId] = next
	self.stateLock.Unlock()
	return nil
}

// Adds flags to this side's own record of peerId, and drops the record once the peer took it and the person read it. The
// peer's word goes with its reading, which unpair asks for only where this island holds no admission of the peer any more.
func (self *islandPairingEngine) markUnfiled(peerId Id, flags byte) error {
	self.deps.journalLock.Lock()
	defer self.deps.journalLock.Unlock()
	return self.markUnfiledWithJournal(peerId, flags)
}

// See markUnfiled; the caller holds the journal's lock.
func (self *islandPairingEngine) markUnfiledWithJournal(peerId Id, flags byte) error {
	self.stateLock.Lock()
	unfiled, ok := self.unfiled[peerId]
	self.stateLock.Unlock()
	switch {
	case !ok:
		return nil
	case unfiled.byPeer():
		if flags&islandUnfiledRead == 0 {
			return nil
		}
		return self.setUnfiledWithJournal(peerId, nil)
	}
	unfiled.flags |= flags
	if unfiled.flags&(islandUnfiledTold|islandUnfiledRead) == islandUnfiledTold|islandUnfiledRead {
		return self.setUnfiledWithJournal(peerId, nil)
	}
	return self.setUnfiledWithJournal(peerId, &unfiled)
}

// This island's signed admission of peerId, under the key with this hash, lands no more: kept before the statement goes.
func (self *islandPairingEngine) admissionDropping(peerId Id, peerKeySha256 [bridge.SigningKeyHashSize]byte) error {
	if err := self.resume(); err != nil {
		return err
	}
	return self.setUnfiled(peerId, &islandPairingUnfiled{peerKeySha256: peerKeySha256})
}

// Keeps, before this device tells peerId that its person confirmed, that the peer may come to hold the pairing alone.
// Nothing where this island admits the peer already.
func (self *islandPairingEngine) keepConfirming(ctx context.Context, peerId Id, peerKeySha256 [bridge.SigningKeyHashSize]byte) error {
	if self.admission(peerId).standing {
		return nil
	}
	if err := self.endUnfiledPost(ctx, peerId); err != nil {
		return err
	}
	return self.setUnfiled(peerId, &islandPairingUnfiled{peerKeySha256: peerKeySha256, flags: islandUnfiledRead})
}

// The peer answered that it waits for its own person: it records nothing before this device's answer to their
// confirmation, so what keepConfirming kept goes. A notice kept since stays.
func (self *islandPairingEngine) dropConfirming(peerId Id) {
	self.deps.journalLock.Lock()
	defer self.deps.journalLock.Unlock()
	self.stateLock.Lock()
	unfiled, ok := self.unfiled[peerId]
	self.stateLock.Unlock()
	if ok && unfiled.flags == islandUnfiledRead {
		self.setUnfiledWithJournal(peerId, nil)
	}
}

// This island's admission of peerId could not be signed for its log at all, so no statement is kept that would say so
// when it ends (admissionDropping): its person reads it here, and the peer hears it.
func (self *islandPairingEngine) noteUnfiled(peerId Id, peerKeySha256 [bridge.SigningKeyHashSize]byte) {
	self.deps.journalLock.Lock()
	defer self.deps.journalLock.Unlock()
	self.stateLock.Lock()
	unfiled, ok := self.unfiled[peerId]
	self.stateLock.Unlock()
	if ok && !unfiled.byPeer() && unfiled.flags&islandUnfiledRead == 0 {
		return
	}
	self.setUnfiledWithJournal(peerId, &islandPairingUnfiled{peerKeySha256: peerKeySha256})
}

// The post of an earlier run's word to one peer.
type islandUnfiledPost struct {
	cancel context.CancelFunc
	// closed once its answer, or that there is none, is kept
	ended chan struct{}
}

// Ends the word of an earlier run that is on its way to peerId, whose person's new run is confirmed next, and waits until
// its end is kept. Later than the confirm it would take back at the peer what both confirmed anew, and its answer would
// drop what is kept for the new run. None begins while a run goes on (beginUnfiledPost).
func (self *islandPairingEngine) endUnfiledPost(ctx context.Context, peerId Id) error {
	self.stateLock.Lock()
	post := self.unfiledPosts[peerId]
	self.stateLock.Unlock()
	if post == nil {
		return nil
	}
	post.cancel()
	select {
	case <-post.ended:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Notes that peerId is about to be told, and answers the post's context and what notes its end. False while a run of the
// pairing goes on, which may have begun since the peer was looked for.
func (self *islandPairingEngine) beginUnfiledPost(peerId Id) (context.Context, func(), bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if entry := self.entries[peerId]; entry != nil && entry.state != IslandPairingEnded {
		return nil, nil, false
	}
	ctx, cancel := context.WithCancel(self.ctx)
	post := &islandUnfiledPost{cancel: cancel, ended: make(chan struct{})}
	self.unfiledPosts[peerId] = post
	return ctx, func() {
		cancel()
		self.stateLock.Lock()
		delete(self.unfiledPosts, peerId)
		self.stateLock.Unlock()
		close(post.ended)
	}, true
}

// Whether the peer is yet to take that this island never recorded the pairing.
func (self islandPairingUnfiled) untold() bool {
	return self.flags&(islandUnfiledByPeer|islandUnfiledTold) == 0
}

// Starts telling peerId that this island never recorded the pairing, unless that runs or is done.
func (self *islandPairingEngine) startTelling(peerId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.startTellingWithLock(peerId)
}

// See startTelling; the caller holds stateLock.
func (self *islandPairingEngine) startTellingWithLock(peerId Id) {
	unfiled, ok := self.unfiled[peerId]
	if !ok || !unfiled.untold() || self.telling[peerId] || self.ctx.Err() != nil {
		return
	}
	self.telling[peerId] = true
	go self.tellUnfiled(peerId)
}

// Whether this island's config has been read, so that a peer it names no admission of has none.
func (self *islandPairingEngine) configRead() bool {
	return self.deps.configRead == nil || self.deps.configRead()
}

// Tells peerId until it took it, or nothing is left to tell.
func (self *islandPairingEngine) tellUnfiled(peerId Id) {
	for {
		if self.ctx.Err() == nil && self.mayUnpair() == nil && self.tryTellUnfiled(peerId) {
			self.stateLock.Lock()
			// one kept since the last look is told as well
			unfiled, ok := self.unfiled[peerId]
			done := !ok || !unfiled.untold()
			if done {
				delete(self.telling, peerId)
			}
			self.stateLock.Unlock()
			if done {
				// nothing here is left for the peer to find this island for
				self.syncListen()
				self.changed()
				return
			}
		}
		select {
		case <-self.ctx.Done():
			return
		case <-self.deps.clock.After(self.settings().UnpairRetryInterval):
		}
	}
}

// One try: whether peerId took it, or nothing is left to tell it.
func (self *islandPairingEngine) tryTellUnfiled(peerId Id) bool {
	self.stateLock.Lock()
	unfiled, ok := self.unfiled[peerId]
	entry := self.entries[peerId]
	running := entry != nil && entry.state != IslandPairingEnded
	self.stateLock.Unlock()
	switch {
	case !ok || !unfiled.untold():
		return true
	case !self.configRead():
		// the admission may have landed all the same
		return false
	case self.admission(peerId).standing:
		return self.setUnfiled(peerId, nil) == nil
	case running:
		return false
	}
	candidate, err := self.candidate(self.ctx, peerId)
	if err != nil {
		return false
	}
	target := *candidate
	target.expectedKeySha256 = unfiled.peerKeySha256
	ctx, end, begins := self.beginUnfiledPost(peerId)
	if !begins {
		return false
	}
	defer end()
	posted, err := self.post(ctx, &target, &IslandPairingRequest{Form: IslandPairingFormUnfiled})
	if err != nil || posted.answer.State != IslandPairingAnswerUnpaired || posted.answer.Refusal != "" {
		return false
	}
	return self.markUnfiled(peerId, islandUnfiledTold) == nil
}

// The peer's word that its island never recorded the pairing: refused here from now on, and its person is told. While
// this side's own admission, or a new pairing with the peer, is under way it asks the peer to say it again, one that the
// peer offered to a side that still reads as paired included, and so while this island's own unpairing is on its way
// there, which ends both sides. A word that could not be kept is kept at the next, and so one whose sender no longer
// waits for the answer: it may have ended the word for a new pairing, which its person confirmed while the word waited
// here (beginUnfiledPost).
func (self *islandPairingEngine) serveUnfiled(ctx context.Context, peer *islandPairingPeer) *IslandPairingAnswer {
	again := &IslandPairingAnswer{Refusal: IslandPairingRefusalFailed}
	taken := &IslandPairingAnswer{State: IslandPairingAnswerUnpaired}
	if !self.configRead() {
		return again
	}
	changed := false
	self.deps.journalLock.Lock()
	defer func() {
		self.deps.journalLock.Unlock()
		if changed {
			self.changed()
		}
	}()
	admission := self.admission(peer.sidecarId)
	matches := admission.matchesKey(peer.identityPublicKey)
	self.stateLock.Lock()
	entry := self.entries[peer.sidecarId]
	running := entry != nil && entry.state != IslandPairingEnded && (entry.state != IslandPairingPaired || entry.peerRuns) &&
		bytes.Equal(entry.peerKey, peer.identityPublicKey)
	unread := entry != nil && entry.state == IslandPairingPaired && !admission.standing && !admission.revoked
	unpairing := entry != nil && entry.unpair != nil && entry.unpair.flags&(islandUnpairInTurn|islandUnpairAcknowledged) == 0
	ended, heard := self.refused[peer.sidecarId], self.unfiled[peer.sidecarId].byPeer()
	unfiled := islandPairingUnfiled{peerKeySha256: bridge.SigningKeyHash(peer.identityPublicKey), flags: islandUnfiledByPeer}
	var answer *IslandPairingAnswer
	switch {
	case ctx.Err() != nil:
		// looked at with the entry, whose new run the sender confirms only once it ended the word
		answer = again
	case admission.standing && !matches:
		answer = &IslandPairingAnswer{Refusal: IslandPairingRefusalRefused}
	case running || unread || unpairing:
		answer = again
	case !admission.standing || ended:
		answer = taken
	case !heard:
		// in the step that looked, ahead of the record: an offer that comes while the record is written begins its run on
		// what this leaves, and does not end with the run before
		self.unfiled[peer.sidecarId] = islandPairingUnfiled{peerKeySha256: unfiled.peerKeySha256, flags: unfiled.flags, unkept: true}
		self.unfiledEntryWithLock(peer.sidecarId)
	}
	self.stateLock.Unlock()
	if answer != nil {
		return answer
	}
	err := self.setUnfiledWithJournal(peer.sidecarId, &unfiled)
	if !heard {
		self.forgetStatedWithJournal(peer.sidecarId)
		changed = true
	}
	if err != nil {
		return again
	}
	return taken
}

// Whether peer hands an unpairing of a pairing that this island never recorded, and holds no part of: its side is over
// then, so the peer has nothing left to hear either. The caller holds the journal's lock.
func (self *islandPairingEngine) unpairsUnfiledWithJournal(peer *islandPairingPeer, admission islandPairingAdmission) bool {
	if admission.standing || !self.configRead() {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entry := self.entries[peer.sidecarId]
	if entry != nil && entry.state != IslandPairingEnded {
		// this island's own admission may still land, and the unpairing ends it then
		return false
	}
	unfiled, ok := self.unfiled[peer.sidecarId]
	return ok && !unfiled.byPeer() && unfiled.peerKeySha256 == bridge.SigningKeyHash(peer.identityPublicKey)
}

// The entry that lists peerId's pairing as one never recorded. The caller holds stateLock.
func (self *islandPairingEngine) unfiledEntryWithLock(peerId Id) {
	now := self.deps.clock.Now()
	self.entries[peerId] = &islandPairingEntry{pairingId: NewId(), peerId: peerId, state: IslandPairingEnded,
		filing: islandFilingDropped, since: now, endedAt: now}
}

// The pairings one side never recorded, as an earlier run of the device kept them.
func (self *islandPairingEngine) loadUnfiled() (map[Id]islandPairingUnfiled, error) {
	records, err := self.deps.loadUnpairs(sidecarPendingUnfiledPrefix)
	if err != nil {
		return nil, err
	}
	unfiled := make(map[Id]islandPairingUnfiled, len(records))
	for peerId, record := range records {
		if unfiled[peerId], err = decodeIslandPairingUnfiled(record); err != nil {
			return nil, err
		}
	}
	return unfiled, nil
}

// Keeps, before the admission a pending statement carries is dropped, that its pairing was never recorded. Nothing for
// any other statement.
func (self *Sidecar) pairingAdmissionDropping(pending *sidecarPendingStatement) error {
	peerId, peerKey := islandPairingAdmitted(pending.signed)
	if peerId == nil {
		return nil
	}
	return self.islandPairings().admissionDropping(*peerId, bridge.SigningKeyHash(peerKey))
}
