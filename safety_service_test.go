//go:build !ios_extension && !sidecar_http && !js

// Preserve the service classification and personal approval gates on outward calls.
package sidecar

import (
	"testing"
)

// The judged call goes through the production kind 26 builder. There is
// no connected service and no request transport in these tests.
func (self *testSafetyWorkflow) service(call *ServiceCall, reasons []RunTaintReason) *StoredCanonicalAction {
	self.t.Helper()
	stored, err := ServiceWriteAction(&ServiceWriteActionArgs{Call: call, TaintReasons: reasons, Secrets: &testSafetySecrets{}})
	if err != nil {
		self.t.Fatal(err)
	}
	return stored
}

// A classified write and a send to the same connection receive separate
// decisions. The send cannot inherit the recorded write's approval.
func TestSafetyServiceWriteAndSend(t *testing.T) {
	env := newTestSafetyWorkflow(t, "ab", SafetyInputHeldWhole)
	call := testServiceWriteCall()
	reasons := env.runs.TaintReasons(env.runId)
	env.allow(env.service(call, reasons))
	call.Class = ServiceRuleSend
	env.ask(env.service(call, reasons), 0, SafetyRuleReachesPeople)
}

// A default classification is insufficient, even for a write.
func TestSafetyServiceUnclassified(t *testing.T) {
	env := newTestSafetyWorkflow(t, "ab", SafetyInputHeldWhole)
	call := testServiceWriteCall()
	call.Ruled, call.Feature = false, ""
	env.ask(env.service(call, env.runs.TaintReasons(env.runId)), 0, SafetyRuleUnclassified)
}

// Calls using a person's own definition wait as well.
func TestSafetyServiceOwnDefinition(t *testing.T) {
	env := newTestSafetyWorkflow(t, "ab", SafetyInputHeldWhole)
	call := testServiceWriteCall()
	call.OwnDefinition = true
	env.ask(env.service(call, env.runs.TaintReasons(env.runId)), 0, SafetyRuleOwnDefinition)
}

// An incomplete input history cannot support a classifier decision.
func TestSafetyServiceUnknownInputs(t *testing.T) {
	env := newTestSafetyWorkflow(t, "ab", SafetyInputHeldWhole)
	caller := &ServiceToolEnv{CountsTainted: true}
	reasons := caller.taintReasons()
	if len(reasons) != 1 || reasons[0] != ServiceTaintSession {
		t.Fatal(reasons)
	}
	env.sources.Inputs.MarkUnknown(env.runId, "the caller has not supplied all inputs")
	env.ask(env.service(testServiceWriteCall(), reasons), SafetyReasonInputsUnknown, 0)
}

// A search result that survives only as a stub cannot be scored after
// the daemon restarts. The request waits even on a familiar connection.
func TestSafetyServiceRestart(t *testing.T) {
	env := newTestSafetyWorkflow(t, "ab", SafetyInputHeldStub)
	env.openAuto()
	env.openInputs()
	env.ask(env.service(testServiceWriteCall(), env.runs.TaintReasons(env.runId)), SafetyReasonInputsUnknown, 0)
}
