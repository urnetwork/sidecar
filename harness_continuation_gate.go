//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync/atomic"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Install only this tool's kind 24 recovery. The gate, its independent
// callers, and unrelated send lookups retain their own dispatch.
func init() {
	registerHarnessContinuationLookup = func(owner *Sidecar) func() {
		return owner.RegisterTaintedSendLookup([]string{HarnessToolContinue}, owner.lookupContinuation)
	}
}

// A person first sees the local decision. If it would cross the
// boundary, a second device sees the same selectors and context counts.
func (self *harnessContinueTool) Outward(ctx context.Context, call *HarnessCall, raw []byte) (*HarnessAuthorizeRequest, error) {
	intent, err := self.confirm(ctx, call, raw, HarnessToolTierOutward)
	if err != nil {
		return nil, err
	}
	action, err := intent.action()
	if err != nil {
		return nil, err
	}
	effect := &harnessContinuationUse{intent: intent, canonical: action.Bytes}
	return &HarnessAuthorizeRequest{Kind: SidecarActionTaintedSend, Action: action, PolicyRisk: SidecarRiskNormal, AgentAskedRisk: SidecarRiskNormal, Uses: 1, Effect: effect}, nil
}

// Only the authority-specific fields appear on the card. No raw node,
// denied data, previous prompt or model response crosses the link.
func (self *harnessContinuationIntent) action() (*StoredCanonicalAction, error) {
	if self.tier != HarnessToolTierOutward || !self.view.valid() || !self.view.reaches() || self.fields == nil || self.fields.Act != approvalComputeContextActContinue {
		return nil, ErrSessionContinueRefused
	}
	plan := self.plan
	stamp, err := harnessContinuationStamp(plan)
	if err != nil {
		return nil, err
	}
	mode, ok := enclaveEgressBridgeMode(self.view.mode)
	egress := uint32(mode)
	if self.view.mode == EnclaveEgressDirect {
		egress = approvalComputeEgressModeDirect
	} else if !ok {
		return nil, ErrSessionContinueRefused
	}
	text := fmt.Sprintf("Continue run %s at %s, listener access %t, requesting run tainted %t, private %t, limited use %t. Confirmation %s. Review %s.",
		plan.RunId, plan.NodeId, self.view.dials, self.tainted, plan.Private, plan.LimitedUse, stamp, self.review)
	send := &protocol.SendFields{TargetAgentId: plan.AgentId.Bytes(), TargetMemberId: self.view.sponsor.Bytes(), Text: text, Model: plan.Model}
	return NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionTaintedSend), Version: canonicalActionVersionCompute,
		Tool: HarnessToolContinue, Subject: self.view.guest.Bytes(), Enclave: self.view.enclave, EgressMode: egress, Send: send, Context: self.fields,
		BodySha256: self.body, TaintReasons: self.reasons,
		Auto: SafetyAutoFields(SidecarActionTaintedSend, &SafetyAutoFacts{ContinueRun: true, OutwardInAnyRun: true, Text: send.Text}, nil)})
}

// One live effect. The gate owns expiry, evidence and quorum. A stale
// presentation or recorded outcome cannot acquire a second connection.
type harnessContinuationUse struct {
	intent    *harnessContinuationIntent
	canonical []byte
	spent     atomic.Bool
}

// Require the sponsor's approving signer on another device even when
// the calling run itself was clean. No automatic or standing approval.
func harnessContinuationSpend(spend *ApprovalSpend, canonical, key []byte, requester, sponsor Id) bool {
	if !validContinuationEffectKey(key) || !harnessPersonSpend(spend, canonical, requester, sponsor) {
		return false
	}
	expected := ApprovalEffectKey(spend.ApprovalId, ApprovalActionId(spend.ApprovalId, canonical))
	if !bytes.Equal(key, expected[:]) {
		return false
	}
	for _, value := range spend.Decisions {
		signed := &bridge.Signed{}
		if proto.Unmarshal(value, signed) != nil || len(signed.SignerId) != recordIdByteCount || Id(signed.SignerId) == (Id{}) || Id(signed.SignerId) == requester {
			return false
		}
	}
	return true
}

// The same continuation may be asked for again once its person's yes no longer held (SidecarReaskedEffect).
func (self *harnessContinuationUse) AsksAgain() bool { return true }

// See harnessYesEffect. The review's digest is over the same facts and is in the action, so an earlier card's never
// match a later action.
func (self *harnessContinuationUse) yesFacts() []harnessYesFact { return self.intent.facts }

// See yesFacts.
func (self *harnessContinuationUse) askedWith([]harnessYesFact) {}

// This is the gated effect itself. After entering send, an error or
// interrupted response leaves an uncertain use for read-only lookup.
func (self *harnessContinuationUse) Run(ctx context.Context, key []byte) ([]byte, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok || self.intent == nil || !harnessContinuationSpend(spend, self.canonical, key, self.intent.requester, self.intent.view.sponsor) {
		return nil, ErrSidecarEffectNotDone
	}
	checked, err := self.intent.action()
	if err != nil || !bytes.Equal(checked.Bytes, self.canonical) || ctx.Err() != nil || !self.spent.CompareAndSwap(false, true) {
		return nil, ErrSidecarEffectNotDone
	}
	run, err := self.intent.send(ctx, key)
	if err != nil {
		return nil, err
	}
	return run.Bytes(), nil
}

// Inspect only signed native first-node metadata. Do not treat a key in
// text, a later node, a rewritten body or a receipt from another guest
// as proof. A failed match cannot justify a second start.
func harnessContinuationReceipt(view *SessionRunView, guest, parent, node Id, key []byte) bool {
	if guest == (Id{}) || parent == (Id{}) || node == (Id{}) || !validContinuationEffectKey(key) || view == nil || view.RunId == (Id{}) || view.RunId == parent || len(view.Nodes) == 0 {
		return false
	}
	first := view.Nodes[0]
	if first == nil || first.Source != RecordSourceObserved || first.WriterSidecarId != guest || first.Invalid != nil ||
		first.Untrusted || first.Flagged || first.Body == nil || first.Body.Type != uint32(SessionNodeMessage) || first.Body.Redactions != 0 || first.Body.Stubs != 0 ||
		len(first.Body.SameAs) != 0 || !bytes.Equal(first.Body.ParentNodeId, node.Bytes()) || !bytes.Equal(first.Body.ParentRunId, parent.Bytes()) {
		return false
	}
	entry := &HarnessPiEntry{}
	if json.Unmarshal(first.Body.Item, entry) != nil || entry.Message() == nil || entry.Message().Role() != HarnessPiRoleSystem {
		return false
	}
	var observed string
	return json.Unmarshal(entry.Field("continuationEffectKey"), &observed) == nil && observed == hex.EncodeToString(key)
}

// Find only candidate metadata on the approved writer's signed log.
// Full verification of the run and parent follows before reporting done.
func (self *SessionReader) continuationCandidate(ctx context.Context, vault, guest Id, key []byte) (Id, bool) {
	if !validContinuationEffectKey(key) || guest == (Id{}) {
		return Id{}, false
	}
	reader := self.record.reader
	encoded := []byte(hex.EncodeToString(key))
	// Scan the signed resident projection. Do not clone the vault or
	// fetch unrelated run bodies to reconcile one effect.
	var entries []*RecordReadEntry
	valid := func() bool {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		log := reader.logs[vault]
		if log == nil || !log.complete {
			return false
		}
		for _, entry := range log.ordered {
			if ctx.Err() != nil {
				return false
			}
			if entry.Kind() != RecordKindSessionEntry || !bytes.Equal(entry.Header.Header.GetWriterSidecarId(), guest.Bytes()) {
				continue
			}
			if entry.BodyBlob == nil && !bytes.Contains(entry.Body, encoded) {
				continue
			}
			entries = append(entries, entry.clone())
		}
		return true
	}()
	if !valid {
		return Id{}, false
	}
	return harnessContinuationCandidate(ctx, entries, guest, key)
}

// A writer reusing an effect identifier makes every matching entry
// ambiguous, including two occurrences in one run.
func harnessContinuationCandidate(ctx context.Context, entries []*RecordReadEntry, guest Id, key []byte) (Id, bool) {
	if guest == (Id{}) || !validContinuationEffectKey(key) {
		return Id{}, false
	}
	encoded := hex.EncodeToString(key)
	var found Id
	for _, entry := range entries {
		if ctx.Err() != nil {
			return Id{}, false
		}
		if entry == nil || entry.Header == nil || entry.Header.Header == nil || entry.Kind() != RecordKindSessionEntry {
			return Id{}, false
		}
		header := entry.Header.Header
		if !bytes.Equal(header.GetWriterSidecarId(), guest.Bytes()) {
			continue
		}
		body := &protocol.SessionEntryBody{}
		if entry.BodyInvalid || proto.Unmarshal(entry.BodyBytes(), body) != nil {
			continue
		}
		if !bytes.Contains(body.GetItem(), []byte("continuationEffectKey")) {
			continue
		}
		item := &HarnessPiEntry{}
		var seen string
		if json.Unmarshal(body.GetItem(), item) != nil || json.Unmarshal(item.Field("continuationEffectKey"), &seen) != nil || seen != encoded {
			continue
		}
		if found != (Id{}) || len(header.GetRunId()) != recordIdByteCount || Id(header.GetRunId()) == (Id{}) {
			return Id{}, false
		}
		found = Id(header.GetRunId())
	}
	return found, found != (Id{})
}

// Revalidate the original approval, current target and parent chain.
// Missing or conflicting evidence stays uncertain, including a lost
// start after the guest recorded both claims but before its first node.
func (self *Sidecar) lookupContinuation(ctx context.Context, canonical, key []byte) (*SidecarOutcome, error) {
	unknown := &SidecarOutcome{State: ApprovalOutcomeUncertain}
	stored, err := ParseStoredCanonicalAction(canonical)
	if err != nil || !validContinuationEffectKey(key) {
		return unknown, nil
	}
	a := stored.Action
	fields := a.GetContext()
	if a.GetKind() != uint32(SidecarActionTaintedSend) || a.GetTool() != HarnessToolContinue || fields.GetAct() != approvalComputeContextActContinue ||
		len(fields.GetRunId()) != recordIdByteCount || len(fields.GetEntryId()) != recordIdByteCount || a.GetEnclave() == nil {
		return unknown, nil
	}
	continues, err := self.SessionContinue()
	if err != nil {
		return unknown, nil
	}
	var view *harnessCrossingView
	link := &harnessContinueLink{owner: self}
	target, err := link.resolve(ctx, a.Enclave.Name, &view)
	requester := continues.reader.record.writer.sidecarId
	spend, ok := ApprovalSpendFromContext(ctx)
	if err != nil || !view.valid() || !proto.Equal(view.enclave, a.Enclave) || !bytes.Equal(a.GetSubject(), target.SidecarId.Bytes()) ||
		!ok || !harnessContinuationSpend(spend, canonical, key, requester, target.SponsorId) || continues.checkTarget(target, requester) != nil {
		return unknown, nil
	}
	vault, err := continues.reader.VaultId()
	if err != nil {
		return unknown, nil
	}
	parent := Id(fields.GetRunId())
	source, err := continues.reader.Open(ctx, vault, parent)
	if err != nil {
		return unknown, nil
	}
	var node Id
	for _, read := range source.Nodes {
		if read.EntryId != Id(fields.GetEntryId()) {
			continue
		}
		if node != (Id{}) || read.Invalid != nil || read.Body == nil {
			return unknown, nil
		}
		node, _ = read.NodeId()
	}
	if node == (Id{}) {
		return unknown, nil
	}
	work, err := continues.plan(ctx, &SessionContinueSpec{RunId: parent, At: node.String(), Act: SessionContinueActFork, Model: a.GetSend().GetModel()})
	if err != nil {
		return unknown, nil
	}
	current, body, err := harnessContextFields(work, approvalComputeContextActContinue)
	if err != nil || !proto.Equal(fields, current) || !bytes.Equal(a.BodySha256, body) ||
		!bytes.Equal(a.GetSend().GetTargetAgentId(), work.plan.AgentId.Bytes()) || !bytes.Equal(a.GetSend().GetTargetMemberId(), target.SponsorId.Bytes()) {
		return unknown, nil
	}
	run, ok := continues.reader.continuationCandidate(ctx, vault, target.SidecarId, key)
	if !ok {
		return unknown, nil
	}
	held, err := continues.reader.Open(ctx, vault, run)
	if err != nil || !harnessContinuationReceipt(held, target.SidecarId, parent, node, key) {
		return unknown, nil
	}
	if latest, ok := continues.reader.continuationCandidate(ctx, vault, target.SidecarId, key); !ok || latest != run {
		return unknown, nil
	}
	if fresh, err := link.resolve(ctx, target.Name, nil); err != nil || fresh != target || continues.checkTarget(target, requester) != nil || ctx.Err() != nil {
		return unknown, nil
	}
	return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: run.Bytes()}, nil
}
