//go:build !ios_extension && !sidecar_http

// Attached requests in an enclave act for the sponsoring member. The
// enclave can make a request, but cannot host a session or answer a prompt.
package sidecar

// Classify before looking up any offer, even for a fresh Harness run.
// A withdrawal carries no task and remains possible after a restriction.
func (self *harnessAgentsTool) enclaveRequest(call *HarnessCall) bool {
	return call.Profile() == HarnessProfileEnclave &&
		(self.spec.Name == "harness_run" || self.spec.Name == "harness_run_steer")
}

// Distinguish the enclave profile's own request from a call that
// actually traversed the container socket. Preserve every existing mark.
func attachedEnclaveReasons(reasons []RunTaintReason) []RunTaintReason {
	const reason RunTaintReason = "enclave_request"
	if len(reasons) != 0 {
		return reasons
	}
	return []RunTaintReason{reason}
}

// Direct provenance and the effect key must agree with the immutable
// first push. The key alone grants no authority to claim a sender.
func attachedEnclaveMessage(read *AgentMessageRead) bool {
	message := read.Message
	if message.From.Person || message.Kind != AgentMessageKindRun || message.Run == nil {
		return false
	}
	switch message.Run.Op {
	case "request", "steer":
		return read.attachedTaint && len(message.Effect) > 0 && message.Id == AgentMessageIdForEffect(message.Effect)
	case "stop":
		return true
	}
	return false
}
