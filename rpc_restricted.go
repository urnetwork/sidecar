//go:build !sidecar_http

// D-PROTO-25's restricted session (§6.4's Local stores; D-ACL-27, D-ACL-28): on Community a peer of the
// network whose binding passes Hello's checks 1 to 5 but whose admission does not stand in this side's
// store, or any peer while this side holds no verified state yet, is not refused. It holds a restricted
// session: its identity key pinned on first use as M1's are (§2.8 EX6), in restricted-pins/, and only
// the store's pre-admission routes, the pairing route and LISTENERS cross it.
//
// What crosses, inline step 5b (receive):
//
//   - the Hello exchange, Ping, and answers to this side's own calls;
//   - a StreamOpen whose target's Listen opted in (StreamListenOptions{AcceptsRestricted: true}), and the
//     frames of the streams it opened;
//   - LISTENERS (DESIGN-COMPUTE.md §26.8), whose handler storage-listeners-community wires;
//   - ENCLAVE_STORE_LOOK and ENCLAVE_STORE_OPEN (owner decision 1620), between the enclave that holds the network's
//     storage, started again, and the device that started it: neither can read the other's admission, which lies on the
//     disk that they open. Their handlers name the one peer they answer (enclave_store_reopen_guest.go), and every other
//     device's refuses a restricted one.
//
// Every other request answers PERMISSION_DENIED, every other open INVALID, and anything that takes no
// answer is dropped. This side's own calls and opens toward a restricted peer are held to the same list
// (restrictedCallRefusal, restrictedOpenRefusal). A restricted peer is never a HeadCheck witness.
//
// Once the peer's admission stands in this side's state (a join or a pairing), the restricted Hello is
// closed at the next frame, the next Hello verifies against the admission, and its first-use pin is
// dropped: the ordinary pin replaces it. A first-use pin that names another key than a later Hello's is
// key_changed and UNAUTHENTICATED, as M1's.
//
// The predicate is SubprotocolEnv.RestrictedSessions, true on Community only (Sidecar.SetRestrictedSessions,
// which the storage component sets). With it off, or nil, nothing here runs and Pro and Team behave exactly
// as before.

package sidecar

import (
	"errors"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether restricted sessions are on for this dispatcher now.
func (self *Subprotocol) restrictedSessionsOn() bool {
	return self.restrictedSessions != nil && self.restrictedSessions()
}

// Whether a pin source's refusal leaves room for a restricted session: the peer's admission does not
// stand, or this side holds no state. A key that differs from the admission's, a generation below the
// floor and a store fault stay refusals.
func restrictedRefusal(err error) bool {
	return errors.Is(err, errHelloUnadmitted) || errors.Is(err, errHelloRevoked) ||
		errors.Is(err, errHelloParked) || errors.Is(err, errHelloNotAdmitted)
}

// The file a sidecar_id's restricted first-use pin is kept in, apart from M1's pins/, which the admission
// source drops.
func restrictedPinName(sidecarId Id) string {
	return "restricted-pins/" + sidecarId.String()
}

// First-use pins for restricted peers, in the Subprotocol's sealed store: M1's firstUseIdentityPins
// (rpc_pins.go), its form and rules, in restricted-pins/. Safe for concurrent use.
func newRestrictedIdentityPins(store SidecarStore) *firstUseIdentityPins {
	return newFirstUseIdentityPinsNamed(store, restrictedPinName)
}

// Drops sidecarId's first-use pin: its admission verified, and the ordinary pin replaces it.
func (self *firstUseIdentityPins) drop(sidecarId Id) error {
	self.pinLock.Lock()
	defer self.pinLock.Unlock()
	delete(self.sidecarIdPins, sidecarId)
	if err := self.store.Remove(self.pinName(sidecarId)); err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
		return err
	}
	return nil
}

// What step 5b does with a frame from a restricted peer.
type restrictedVerdict int

const (
	restrictedPass restrictedVerdict = iota
	// a request: PERMISSION_DENIED
	restrictedRefuse
	// a StreamOpen: StreamReject{INVALID}
	restrictedRejectStream
	// nothing answers it
	restrictedDrop
)

// Step 5b's list, by message type and flags. A StreamOpen passes here, and its listener's opt-in is
// checked at receiveStreamOpen, which knows the target.
func restrictedAdmits(messageType uint32, flags uint32) restrictedVerdict {
	if helloExchange(messageType, flags) || flags&EnvelopeFlagResponse != 0 {
		return restrictedPass
	}
	switch protocol.MessageType(messageType) {
	case protocol.MessageType_PING, protocol.MessageType_LISTENERS, protocol.MessageType_STREAM_OPEN,
		protocol.MessageType_ENCLAVE_STORE_LOOK, protocol.MessageType_ENCLAVE_STORE_OPEN:
		return restrictedPass
	}
	if streamMessageType(messageType) {
		return restrictedRejectStream
	}
	if flags&EnvelopeFlagNoReply != 0 {
		return restrictedDrop
	}
	return restrictedRefuse
}

// Whether the standing Hello with peerId is a restricted session.
func (self *Subprotocol) peerRestricted(peerId connect.Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	identity, ok := self.sourceIdIdentities[peerId]
	return ok && identity.peer != nil && identity.peer.Restricted
}

// Step 5b, inline: nil verdict pass while the peer holds an ordinary session or restricted sessions are off.
func (self *Subprotocol) restrictedGate(sourceId connect.Id, messageType uint32, flags uint32) restrictedVerdict {
	if !self.restrictedSessionsOn() || !self.peerRestricted(sourceId) {
		return restrictedPass
	}
	return restrictedAdmits(messageType, flags)
}

// A call of messageType toward a restricted peer that step 5b would refuse there, refused here first.
func (self *Subprotocol) restrictedCallRefusal(peerId connect.Id, messageType protocol.MessageType) *SubprotocolError {
	if !self.restrictedSessionsOn() || !self.peerRestricted(peerId) {
		return nil
	}
	switch messageType {
	case protocol.MessageType_PING, protocol.MessageType_LISTENERS,
		protocol.MessageType_ENCLAVE_STORE_LOOK, protocol.MessageType_ENCLAVE_STORE_OPEN:
		return nil
	}
	return &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED, Message: "a restricted session carries no such call"}
}

// An open toward a restricted peer goes only where its caller says it means a pre-admission target
// (StreamOpenRequest.Restricted, which preAdmission carries: stream_open.go is on no ios_extension leg).
func (self *Subprotocol) restrictedOpenRefusal(peerId connect.Id, preAdmission bool) *SubprotocolError {
	if preAdmission || !self.restrictedSessionsOn() || !self.peerRestricted(peerId) {
		return nil
	}
	return &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED, Message: "a restricted session carries no such open"}
}

// peerAdmissionStands for a restricted peer: it stands while restricted sessions are on and the peer's
// admission still does not stand; once it does, the restricted Hello closes, so the next one verifies
// against the admission and its pin replaces the first-use one.
func (self *Subprotocol) restrictedStands(sourceId connect.Id, peer *SubprotocolPeerIdentity) bool {
	if !self.restrictedSessionsOn() {
		self.forgetPeerIdentity(sourceId, peer)
		return false
	}
	if self.admissions == nil {
		return true
	}
	authority := self.admissions.Authority()
	if authority == nil {
		return true
	}
	stateVersion := authority.Pin().GetVersion()
	if stateVersion == peer.AdmissionVersion && authorityRemovedThrough(authority) == 0 {
		return true
	}
	if self.admissions.Admitted() && admissionStanding(admissionForKeyHash(authority, peer.SidecarId), peer.SidecarId, self.clock.Now().UnixMilli()) == nil {
		self.forgetPeerIdentity(sourceId, peer)
		return false
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if identity, ok := self.sourceIdIdentities[sourceId]; ok && identity.peer == peer && peer.AdmissionVersion < stateVersion {
			moved := peer.clone()
			moved.AdmissionVersion = stateVersion
			identity.peer = moved
			self.sourceIdIdentities[sourceId] = identity
		}
	}()
	return true
}

// The position of this side's state now, 0 with none.
func (self *Subprotocol) restrictedStateVersion() uint64 {
	if self.admissions == nil {
		return 0
	}
	if authority := self.admissions.Authority(); authority != nil {
		return authority.Pin().GetVersion()
	}
	return 0
}

// Turns D-PROTO-25's restricted sessions on or off for every dispatcher this
// sidecar runs from now on and those running: on for Community only, which the storage component sets.
// Off, Pro and Team are unchanged.
func (self *Sidecar) SetRestrictedSessions(on bool) {
	self.restrictedSessions.Store(on)
}

// Whether restricted sessions are on (SetRestrictedSessions).
func (self *Sidecar) RestrictedSessions() bool {
	return self.restrictedSessions.Load()
}
