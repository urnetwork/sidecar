// The clients a host refused because its state binds them to no device yet (DESIGN-DETAILS 12.2.4's by client row;
// QD-161). A device that pairs again keeps its sidecar_id and its keys but takes a new client, and no log entry tells the
// other devices of it: the first a host sees of the new client is a contract sealed to it, whose delegation the device's
// own key signed. VerifyPrincipal refuses that contract, never waiting on a lookup, and hands the client and the
// delegation's device to the callbacks here. The sidecar role reads the client's signed binding from api and, once it
// verifies, compiles the state again (the root's bridge_refused_client.go); the state's new generation has connect ask
// the hook again for the contracts it refused, so the flow the person tries next passes.
//
// Only a delegation that verified reaches the callbacks, so nobody but a device of the network has a host look one up.

package device

import (
	"github.com/urnetwork/connect"
)

// Takes a client the state binds to no device, and the device whose delegation the client's contract carried. Called
// inside a contract's first flow, so it must not block.
type BridgeRefusedClientFunction func(clientId connect.Id, subjectSidecarId connect.Id)

// Calls callback with each client a contract was refused for because the state in force binds it to no device (the
// file's comment); the returned function removes it. A client is told again at each refusal, so one a callback had no
// room for comes back.
func (self *Bridge) AddRefusedClientCallback(callback BridgeRefusedClientFunction) func() {
	callbackId := self.policy.refusedClients.Add(callback)
	return func() {
		self.policy.refusedClients.Remove(callbackId)
	}
}

// Tells the callbacks that the state binds clientId, a contract's sealed subject, to no device.
func (self *BridgeEgressPolicy) noteRefusedClient(clientId connect.Id, subjectSidecarId connect.Id) {
	for _, callback := range self.refusedClients.Get() {
		callback(clientId, subjectSidecarId)
	}
}
