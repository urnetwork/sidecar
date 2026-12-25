//go:build !ios_extension

// A pairing one side never recorded (§7.9's pair row; D-CORE-27). The other device filed its own admission once both
// persons confirmed, so it lists the two as paired, admits this one for reach and keeps its SSH key. Where this
// island's admission was refused or lapsed, both sides take the pairing back:
//
//	keep     pending-unfiled/<peer>, before the statement leaves the pending ones, so a kill between them loses neither.
//	         It holds the key the person compared and stays until the other device took it and the person read it
//	tell     the unfiled form at the peer's pairing route, again until it answers. Not while a new pairing with the peer
//	         runs, which either lands, and nothing is left to tell, or leaves the peer to hear
//	hear     the peer's word, under the key its stream's Hello verified and this island admits: the pairing ends here as
//	         not filed by the peer, its reach, SSH key and mail receiver's place refused at once and after a restart.
//	         Its person pairs again, which lifts it, or unpairs, which signs this island's own revocation

package sidecar

import (
	"bytes"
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
}

const (
	// the peer's island never recorded it, not this one
	islandUnfiledByPeer byte = 1 << iota
	// the peer took it
	islandUnfiledTold
	// this device's person took the notice away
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
	self.stateLock.Lock()
	previous, held := self.unfiled[peerId]
	if unfiled == nil {
		delete(self.unfiled, peerId)
	} else {
		self.unfiled[peerId] = *unfiled
	}
	self.stateLock.Unlock()
	switch {
	case unfiled == nil && !held, unfiled != nil && held && previous == *unfiled:
		return nil
	case unfiled == nil:
		if self.deps.dropUnpair == nil {
			return nil
		}
		return self.deps.dropUnpair(sidecarPendingUnfiledPrefix, peerId)
	case self.deps.keepUnpair == nil:
		return ErrSidecarStoreFailed
	}
	return self.deps.keepUnpair(sidecarPendingUnfiledPrefix, peerId, unfiled.encode())
}

// Adds flags to this side's own record of peerId, and drops the record once the peer took it and the person read it.
func (self *islandPairingEngine) markUnfiled(peerId Id, flags byte) error {
	self.deps.journalLock.Lock()
	defer self.deps.journalLock.Unlock()
	self.stateLock.Lock()
	unfiled, ok := self.unfiled[peerId]
	self.stateLock.Unlock()
	if !ok || unfiled.byPeer() {
		return nil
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

// Starts telling peerId that this island never recorded the pairing, unless that runs or is done.
func (self *islandPairingEngine) startTelling(peerId Id) {
	self.stateLock.Lock()
	unfiled, ok := self.unfiled[peerId]
	start := ok && !unfiled.byPeer() && unfiled.flags&islandUnfiledTold == 0 && !self.telling[peerId] && self.ctx.Err() == nil
	if start {
		self.telling[peerId] = true
	}
	self.stateLock.Unlock()
	if start {
		go self.tellUnfiled(peerId)
	}
}

// Tells peerId until it took it, or nothing is left to tell.
func (self *islandPairingEngine) tellUnfiled(peerId Id) {
	for {
		if self.ctx.Err() == nil && self.mayUnpair() == nil && self.tryTellUnfiled(peerId) {
			self.stateLock.Lock()
			// one kept since the last look is told as well
			unfiled, ok := self.unfiled[peerId]
			done := !ok || unfiled.byPeer() || unfiled.flags&islandUnfiledTold != 0
			if done {
				delete(self.telling, peerId)
			}
			self.stateLock.Unlock()
			if done {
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

// One try: whether peerId took it, or nothing is left to tell it. A peer that refuses the form holds no pairing with
// this device.
func (self *islandPairingEngine) tryTellUnfiled(peerId Id) bool {
	self.stateLock.Lock()
	unfiled, ok := self.unfiled[peerId]
	entry := self.entries[peerId]
	running := entry != nil && entry.state != IslandPairingEnded
	self.stateLock.Unlock()
	switch {
	case !ok || unfiled.byPeer() || unfiled.flags&islandUnfiledTold != 0:
		return true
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
	posted, err := self.post(self.ctx, &target, &IslandPairingRequest{Form: IslandPairingFormUnfiled})
	if err != nil || posted.answer.State != IslandPairingAnswerUnpaired && posted.answer.Refusal != IslandPairingRefusalRefused {
		return false
	}
	return self.markUnfiled(peerId, islandUnfiledTold) == nil
}

// The peer's word that its island never recorded the pairing: refused here from now on, and its person is told. While
// this side's own admission, or a new pairing with the peer, is under way it asks the peer to say it again.
func (self *islandPairingEngine) serveUnfiled(peer *islandPairingPeer) *IslandPairingAnswer {
	again := &IslandPairingAnswer{Refusal: IslandPairingRefusalFailed}
	taken := &IslandPairingAnswer{State: IslandPairingAnswerUnpaired}
	admission := self.admission(peer.sidecarId)
	matches := admission.matchesKey(peer.identityPublicKey)
	self.stateLock.Lock()
	entry := self.entries[peer.sidecarId]
	running := entry != nil && entry.state != IslandPairingEnded && entry.state != IslandPairingPaired && bytes.Equal(entry.peerKey, peer.identityPublicKey)
	unread := entry != nil && entry.state == IslandPairingPaired && !admission.standing && !admission.revoked
	refused := self.refusedWithLock(peer.sidecarId)
	self.stateLock.Unlock()
	switch {
	case admission.standing && !matches:
		return &IslandPairingAnswer{Refusal: IslandPairingRefusalRefused}
	case running || unread:
		return again
	case !admission.standing || refused:
		return taken
	}
	self.deps.journalLock.Lock()
	err := self.setUnfiledWithJournal(peer.sidecarId, &islandPairingUnfiled{peerKeySha256: bridge.SigningKeyHash(peer.identityPublicKey), flags: islandUnfiledByPeer})
	self.stateLock.Lock()
	self.unfiledEntryWithLock(peer.sidecarId)
	self.stateLock.Unlock()
	self.forgetStatedWithJournal(peer.sidecarId)
	self.deps.journalLock.Unlock()
	self.changed()
	if err != nil {
		return again
	}
	return taken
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
