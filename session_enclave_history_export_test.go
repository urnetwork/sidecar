//go:build !ios_extension && !sidecar_http && !js

// The external signed-record fixture uses the same private path and tip
// checks as takeover. This reader cannot mint an admission or a lease.
package sidecar

import (
	"context"
	"slices"
)

// Read a complete signed vault through the takeover path. Reversing a
// private copy lets the caller exercise either device observation order.
func (self *RecordReader) EnclaveLossForTest(vault Id, target EnclaveLifecycleTarget, provider string, reverse bool, writer func(Id) bool) (Id, bool) {
	entries := self.enclaveObservations(vault)
	if reverse {
		slices.Reverse(entries)
	}
	pair := sessionEnclaveAdmissionPair{Previous: target, Provider: provider}
	return pair.observedLoss(entries, vault, writer)
}

// Return the checked plan only. No prompt runs and no transfer is made.
func (self *SessionContinue) EnclaveHistoryForTest(ctx context.Context, vault, run, agent, writer, entry Id, program *Id, tainted bool, marks HarnessMark) (*SessionContinuePlan, error) {
	work, err := self.plan(ctx, &SessionContinueSpec{RunId: run})
	if err != nil {
		return nil, err
	}
	check := &sessionEnclaveTransfer{
		host: &sessionEnclaveSuccessor{continues: self},
		held: &sessionEnclaveRun{Vault: vault, Run: run, Agent: agent, Holder: writer, Program: program, Tainted: tainted, Marks: marks},
		tip:  entry,
	}
	if !check.history(ctx, work) || !check.history(ctx, nil) {
		return nil, ErrSessionContinueRefused
	}
	return work.plan, nil
}
