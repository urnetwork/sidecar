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
//   - LISTENERS (DESIGN-COMPUTE.md §26.8), whose handler storage-listeners-community wires.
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
	"bytes"
	"crypto/ed25519"
	"errors"
	"io"
	"sync"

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

// First-use pins for restricted peers, in the Subprotocol's sealed store. Same form and rules as M1's
// firstUseIdentityPins. Safe for concurrent use.
type restrictedIdentityPins struct {
	store SidecarStore

	pinLock       sync.Mutex
	sidecarIdPins map[Id]*identityPin
}

func newRestrictedIdentityPins(store SidecarStore) *restrictedIdentityPins {
	return &restrictedIdentityPins{store: store, sidecarIdPins: map[Id]*identityPin{}}
}

// The stored pin, nil for none. Called with pinLock held.
func (self *restrictedIdentityPins) loadWithLock(sidecarId Id) (*identityPin, error) {
	if pin, ok := self.sidecarIdPins[sidecarId]; ok {
		return pin, nil
	}
	reader, err := self.store.Open(restrictedPinName(sidecarId))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	encoded, err := io.ReadAll(io.LimitReader(reader, int64(identityPinByteCount)+1))
	if err != nil {
		return nil, err
	}
	pin, err := decodeIdentityPin(encoded)
	if err != nil {
		return nil, err
	}
	self.sidecarIdPins[sidecarId] = pin
	return pin, nil
}

// Writes pin durably, then keeps it. Called with pinLock held.
func (self *restrictedIdentityPins) storeWithLock(sidecarId Id, pin *identityPin) error {
	testHookBarrier("rpc.hello_pin.before", sidecarId.String())
	defer testHookBarrier("rpc.hello_pin.after", sidecarId.String())
	writer, err := self.store.Create(restrictedPinName(sidecarId))
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(pin.encode()); err != nil {
		return err
	}
	if err := writer.Commit(); err != nil {
		return err
	}
	self.sidecarIdPins[sidecarId] = pin
	return nil
}

// The first binding for a sidecar_id pins its key; a later one must name it, at no lower generation.
func (self *restrictedIdentityPins) checkPin(sidecarId Id, identityPublicKey []byte, generation int64) error {
	if len(identityPublicKey) != ed25519.PublicKeySize || generation < 1 {
		return errHelloPinMismatch
	}
	self.pinLock.Lock()
	defer self.pinLock.Unlock()
	pin, err := self.loadWithLock(sidecarId)
	if err != nil {
		return err
	}
	if pin == nil {
		pin = &identityPin{generation: generation}
		copy(pin.identityPublicKey[:], identityPublicKey)
		return self.storeWithLock(sidecarId, pin)
	}
	if !bytes.Equal(pin.identityPublicKey[:], identityPublicKey) {
		return errHelloPinMismatch
	}
	if generation < pin.generation {
		return errHelloGenerationBelow
	}
	if pin.generation < generation {
		return self.storeWithLock(sidecarId, &identityPin{identityPublicKey: pin.identityPublicKey, generation: generation})
	}
	return nil
}

// Drops sidecarId's first-use pin: its admission verified, and the ordinary pin replaces it.
func (self *restrictedIdentityPins) drop(sidecarId Id) error {
	self.pinLock.Lock()
	defer self.pinLock.Unlock()
	delete(self.sidecarIdPins, sidecarId)
	if err := self.store.Remove(restrictedPinName(sidecarId)); err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
		return err
	}
	return nil
}

// Hello's step 6 for a peer the admission source refused with pinErr, while restricted sessions are on:
// the restricted first-use pin. Answers nil when the peer may hold a restricted session.
func (self *Subprotocol) checkRestrictedPin(sidecarId Id, identityPublicKey []byte, generation int64) error {
	return self.restrictedPins.checkPin(sidecarId, identityPublicKey, generation)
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
	case protocol.MessageType_PING, protocol.MessageType_LISTENERS, protocol.MessageType_STREAM_OPEN:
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
	case protocol.MessageType_PING, protocol.MessageType_LISTENERS:
		return nil
	}
	return &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED, Message: "a restricted session carries no such call"}
}

// An open toward a restricted peer goes only where its caller says it means a pre-admission target.
func (self *Subprotocol) restrictedOpenRefusal(peerId connect.Id, request *StreamOpenRequest) *SubprotocolError {
	if request.Restricted || !self.restrictedSessionsOn() || !self.peerRestricted(peerId) {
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
	if stateVersion == peer.AdmissionVersion {
		return true
	}
	if self.admissions.Admitted() && admissionStanding(authority.Admission(peer.SidecarId), peer.SidecarId, self.clock.Now().UnixMilli()) == nil {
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

// SetRestrictedSessions turns D-PROTO-25's restricted sessions on or off for every dispatcher this
// sidecar runs from now on and those running: on for Community only, which the storage component sets.
// Off, Pro and Team are unchanged.
func (self *Sidecar) SetRestrictedSessions(on bool) {
	self.restrictedSessions.Store(on)
}

// Whether restricted sessions are on (SetRestrictedSessions).
func (self *Sidecar) RestrictedSessions() bool {
	return self.restrictedSessions.Load()
}
