// The clients a host refused because its state binds them to no device yet (DESIGN-DETAILS 12.2.4's by client row;
// QD-161). A device that pairs again keeps its sidecar_id and its keys but takes a new client, and no log entry tells the
// other devices of it: the first a host sees of the new client is a contract sealed to it, whose delegation the device's
// own key signed. VerifyPrincipal refuses that contract, never waiting on a lookup, and hands the client and the
// delegation's device to the callbacks here. The sidecar role reads the client's signed binding from api and, once it
// verifies, compiles the state again (the root's bridge_refused_client.go); the state's new generation has connect ask
// the hook again for the contracts it refused, so the flow the person tries next passes.
//
// Only a delegation that verified reaches the callbacks, so nobody but a device of the network has a host look one up.
//
// A client that a later state binds to the delegation's own device was that device's all along: its refusals leave the
// principal_mismatch alarm of Bridge.Status, which goes on naming those of every other client (refusedContracts). The
// hook's own counts keep them all.
//
// The other direction is a device this one dials: a link that is refused, its contract, its destination check or its
// target's identity, or that gets no sealed session names its target's device to the callbacks of
// AddRefusedTargetCallback, and the sidecar role reads that device's current binding again (the same section's current
// row). A device that paired again fails no destination check, since its first client keeps the key it had.

package device

import (
	"sync"

	"github.com/urnetwork/connect"
)

// Takes a client the state binds to no device, and the device whose delegation the client's contract carried. Called
// inside a contract's first flow, so it must not block.
type BridgeRefusedClientFunction func(clientId connect.Id, subjectSidecarId connect.Id)

// Takes the device a link reaches, once the link was refused or got no session. Called on the links' own goroutine, so it
// must not block.
type BridgeRefusedTargetFunction func(targetSidecarId connect.Id)

// Calls callback with each client a contract was refused for because the state in force binds it to no device (the
// file's comment); the returned function removes it. A client is told again at each refusal, so one a callback had no
// room for comes back.
func (self *Bridge) AddRefusedClientCallback(callback BridgeRefusedClientFunction) func() {
	callbackId := self.policy.refusedClients.Add(callback)
	return func() {
		self.policy.refusedClients.Remove(callbackId)
	}
}

// Calls callback with the device of each link that was refused or got no session, at most once each LinkDownTimeout for
// one build of a link; the returned function removes it. An app host's link is not told of: the rules pin its client's
// key themselves, which no binding names.
func (self *Bridge) AddRefusedTargetCallback(callback BridgeRefusedTargetFunction) func() {
	return self.links.AddTargetRefusedCallback(func(target BridgeLinkTarget) {
		callback(target.SidecarId)
	})
}

// One client a contract was sealed to, and the device whose delegation the contract carried.
type bridgeRefusedContract struct {
	clientId         connect.Id
	subjectSidecarId connect.Id
}

// The contracts refused because the state bound their client to no device, counted by client until a state binds it to
// their delegation's device.
type bridgeRefusedContracts struct {
	stateLock sync.Mutex
	counts    map[bridgeRefusedContract]uint64
	// the refusals of clients a later state bound to their delegation's device
	boundCount uint64
}

// Counts a refusal, for at most RefusedClientMaxCount clients: one past it is never taken for bound, so its alarm
// stands.
func (self *BridgeEgressPolicy) countRefusedClient(refused bridgeRefusedContract) {
	self.refusedContracts.stateLock.Lock()
	defer self.refusedContracts.stateLock.Unlock()
	if self.refusedContracts.counts[refused] == 0 && self.settings.RefusedClientMaxCount <= len(self.refusedContracts.counts) {
		return
	}
	self.refusedContracts.counts[refused] += 1
	// a state published since the refusal may bind it already
	self.settleRefusedClientsWithLock()
}

// Takes the refused clients the state in force binds to their delegation's device out of the standing refusals: at each
// publish, after its swap.
func (self *BridgeEgressPolicy) settleRefusedClients() {
	self.refusedContracts.stateLock.Lock()
	defer self.refusedContracts.stateLock.Unlock()
	self.settleRefusedClientsWithLock()
}

func (self *BridgeEgressPolicy) settleRefusedClientsWithLock() {
	if len(self.refusedContracts.counts) == 0 {
		return
	}
	state := self.state.Load()
	clients := state.subjectByClientId
	if self.settings.DeviceSsh != nil && self.settings.DeviceSsh.Agents {
		clients = state.harnessByClientId
	}
	for refused, count := range self.refusedContracts.counts {
		if subject := clients[refused.clientId]; subject != nil && subject.sidecarId == refused.subjectSidecarId {
			self.refusedContracts.boundCount += count
			delete(self.refusedContracts.counts, refused)
		}
	}
}

// The contracts refused for a client that is not their delegation's device's, less those whose client a later state
// bound to it: what the principal_mismatch alarm stands on.
func (self *BridgeEgressPolicy) principalMismatchStanding() uint64 {
	// a refusal is counted before it can be found bound, so the bound ones read first are never more
	boundCount := func() uint64 {
		self.refusedContracts.stateLock.Lock()
		defer self.refusedContracts.stateLock.Unlock()
		return self.refusedContracts.boundCount
	}()
	return self.principalMismatchCount.Load() - boundCount
}

// Tells the callbacks that the state binds clientId, a contract's sealed subject, to no device.
func (self *BridgeEgressPolicy) noteRefusedClient(clientId connect.Id, subjectSidecarId connect.Id) {
	self.countRefusedClient(bridgeRefusedContract{clientId: clientId, subjectSidecarId: subjectSidecarId})
	for _, callback := range self.refusedClients.Get() {
		callback(clientId, subjectSidecarId)
	}
}
