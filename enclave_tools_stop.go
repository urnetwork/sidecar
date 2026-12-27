//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// QD-2116. Only the active native tool may request the person's
// decision. A process or a remote session never supplies that vote.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// A process session cannot present an independently trusted prompt.
var ErrEnclaveStopNeedsPerson = errors.New("a tainted run cannot stop an enclave here. Use the app or ur enclave stop")

// The untainted process-session path. There is no confirmation argument.
func (self *EnclaveTools) Stop(ctx context.Context, name string) error {
	return self.stop(ctx, name, nil)
}

// An in-memory witness binds a parked dialog to this one target and
// the same authority. None of this private data travels in the dialog.
type enclaveStopWitness struct {
	Run, Agent, Writer, Vault, Device, Member Id
	Identity, Pin                             [sha256.Size]byte
	Version, Epoch                            uint64
	Disclosure                                uint32
	Target                                    EnclaveLifecycleTarget
	Reasons                                   []RunTaintReason
	Call                                      string
}

// A fresh question is needed even after an apparently identical offer
// if any of its verified identity, ACL or vault facts have changed.
func (self *EnclaveTools) stopQuestion(call *HarnessCall, run *RunFile, read *EnclaveSettingsRead, version uint32, target EnclaveLifecycleTarget) (*HarnessUiRequest, error) {
	acl, err := self.scope.state.Acl()
	if err != nil || acl == nil || acl.Pin() == nil {
		return nil, ErrSidecarGateDenied
	}
	proof, err := json.Marshal(acl.Pin())
	if err != nil {
		return nil, err
	}
	w := enclaveStopWitness{Run: self.run, Agent: self.agent, Writer: read.WriterSidecarId, Vault: read.vaultId, Device: self.place.sidecarId,
		Member: self.place.memberId, Identity: self.scope.identityHash, Pin: sha256.Sum256(proof), Version: read.Version, Epoch: self.scope.authorityEpoch,
		Disclosure: version, Target: target, Reasons: run.TaintReasons, Call: call.ToolCallId()}
	wire, err := json.Marshal(w)
	if err != nil {
		return nil, err
	}
	return &HarnessUiRequest{Method: HarnessUiConfirm, Title: "Stop an enclave?", stopWitness: sha256.Sum256(wire),
		Message: fmt.Sprintf("Run %s (%q) read untrusted data. Stop %q on %q, machine %q, incarnation %d? Its keeper will leave it stopped.",
			self.run, call.AgentName(), read.File.Name, read.File.Provider, read.File.Shape, target.Incarnation)}, nil
}

// Only the native K-30 screen broker may supply the exact one-use
// reply. A full parking queue cannot downgrade the prompt to plain RPC.
func enclaveStopConfirm(ctx context.Context, call *HarnessCall, q *HarnessUiRequest) error {
	if call == nil || q == nil || q.stopWitness == ([32]byte{}) || call.agent == nil || call.agent.harness == nil || call.agent.harness.parked == nil ||
		!call.Attached() || call.toolName != "enclave_stop" || call.profile != HarnessProfileLocal || call.agent.run != call.run || ctx.Err() != nil {
		return ErrEnclaveStopNeedsPerson
	}
	answer, err := call.parkDialog(q)
	if err != nil {
		return err
	}
	if answer == nil || answer.Cancelled || answer.Acknowledged || answer.Value != nil || answer.Confirmed == nil || !*answer.Confirmed || ctx.Err() != nil {
		return ErrEnclaveStopNeedsPerson
	}
	return nil
}

// Require a fresh verified card and live run before both recording a
// stop and requesting it. A scheduled run never obtains a silent stop.
func (self *EnclaveTools) stop(ctx context.Context, name string, call *HarnessCall) error {
	run := self.current(ctx)
	if run == nil || self.agent == (Id{}) {
		return ErrSidecarGateDenied
	}
	if run.Scheduled || call == nil && run.Tainted {
		return ErrEnclaveStopNeedsPerson
	}
	read, version, err := self.named(ctx, name)
	if err != nil {
		return err
	}
	controls, err := self.core.EnclaveLifecycle()
	if err != nil {
		return err
	}
	if controls.Keeper == nil || controls.Store != self.store || controls.Keeper.Store != self.store {
		return ErrSidecarGateDenied
	}
	target, _, err := enclaveKeeperTarget(read.File, self.store.settings)
	if err != nil {
		return err
	}
	card, err := controls.Keeper.Card(ctx, read.EnclaveId)
	if err != nil || card == nil || card.Indexer || !card.CanStop || card.Target != target {
		return ErrSidecarGateDenied
	}
	reason := EnclaveStopRecord{Cause: EnclaveStopRun, RunId: self.run, RunName: run.Harness, Tainted: run.Tainted}
	if call != nil {
		if call.agentId != self.agent || call.run == nil || call.run.Id() != self.run || call.run.scheduleRestricted {
			return ErrSidecarGateDenied
		}
		reason.RunName = call.agentName
	}
	if run.Tainted {
		q, err := self.stopQuestion(call, run, read, version, target)
		if err != nil {
			return err
		}
		if err := enclaveStopConfirm(ctx, call, q); err != nil {
			return err
		}
	}
	current := func() bool {
		if !self.sameTarget(ctx, read, version) {
			return false
		}
		live := self.current(ctx)
		if live == nil || live.Scheduled || live.Tainted != run.Tainted || !slices.Equal(live.TaintReasons, run.TaintReasons) {
			return false
		}
		installed, err := self.core.EnclaveLifecycle()
		if err != nil || installed != controls {
			return false
		}
		fresh, err := controls.Keeper.Card(ctx, read.EnclaveId)
		return err == nil && fresh != nil && !fresh.Indexer && fresh.CanStop && fresh.Target == target && self.stands(ctx, self.scope)
	}
	return controls.stopReviewed(ctx, target, card, reason, current)
}
