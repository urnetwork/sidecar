// What an agents' enclave's own calls may do at the broker (DESIGN-COMPUTE §9.4, §11.4). Its agents run remote models
// and search as their person's other agents do, so its calls are its sponsor's spend, under the sponsor's model and
// search rules, the network's floor and balance, and the enclave's own budget (budget_lines.go). The routes that take
// them are marked ComputeRoute.EnclaveCalls; every other refuses scope, among them the top-up that funds the network and
// every enclave route but its own row's. On the routes it may call, nothing of its sponsor's is answered:
//
//	tunnel   a provider's evidence and attestation host, never another enclave's setup address
//	settle   a call its own identity authorized, never one of another sidecar of the network
//	dispute  a charge of its own, the same
//	raise    its own budget or its agents', by a decision a person signed on a device, which no enclave signs
//	refusals a budget's name and period, or that the network cannot pay, never an amount or a balance

package computeservice

import (
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// model_refused: no rule of the enclave's sponsor lets their devices run the model.
const ComputeDirectRefusedRule = "rule"

// Whether an agents' enclave may run model at now: where a rule lets its sponsor's devices (AclState.ComputeAllows).
// True for every other caller, whose device judges its own rules.
func computeEnclaveInfers(caller *ComputeCaller, model string, now time.Time) bool {
	if !caller.EnclaveIncarnation {
		return true
	}
	if caller.Snapshot == nil || caller.Snapshot.Acl == nil {
		return false
	}
	return caller.Snapshot.Acl.ComputeAllows(sidecar.AclSidecarSubject(caller.SidecarId), sidecar.AclComputeTarget{Model: model},
		protocol.AclAction_ACL_ACTION_INFER, now).Allowed
}
