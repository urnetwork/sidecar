//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The tool never accepts a model-selected review, caller, key or agent.
func TestHarnessContinuationArguments(t *testing.T) {
	id := NewId()
	good := `{"run":"` + id.String() + `","at":"0123456789abcdef","enclave":"studio"}`
	spec, name, err := harnessContinuationArgs([]byte(good))
	if err != nil || name != "studio" || spec.RunId != id || spec.At != "0123456789abcdef" || spec.Act != SessionContinueActContinue {
		t.Fatal("selectors", err)
	}
	for _, bad := range []string{good + good, strings.Replace(good, "studio", "", 1), strings.Replace(good, "studio", "device:bad/path", 1), strings.Replace(good, id.String(), Id{}.String(), 1),
		good[:len(good)-1] + `,"agent":"another"}`, good[:len(good)-1] + `,"confirmation":"x"}`, good[:len(good)-1] + `,"at":"12345678"}`} {
		if _, _, err := harnessContinuationArgs([]byte(bad)); err == nil {
			t.Fatal("accepted invalid selectors", bad)
		}
	}
	for flags := 0; flags < 16; flags++ {
		reach, tainted := flags&1 != 0, flags&2 != 0
		plan := &SessionContinuePlan{FlaggedCount: flags & 4, UntrustedCount: flags & 8}
		outward := harnessContinuationTier(reach, tainted, plan) == HarnessToolTierOutward
		if outward != (reach && flags&14 != 0) {
			t.Fatal("wrong tier", flags)
		}
	}
}

// Only an authenticated local view of this agent may answer the review.
// A Pi UI response cannot answer it even with a valid request id.
func TestHarnessContinuationPerson(t *testing.T) {
	agent := NewId()
	request := &HarnessUiRequest{Id: NewId().String(), Method: HarnessUiConfirm, Title: HarnessFailureRetry, continuationReview: "held"}
	pending := &harnessUiPending{agentId: agent, runId: NewId(), request: request, done: make(chan struct{})}
	ui := &HarnessUiBroker{idPendings: map[string]*harnessUiPending{request.Id: pending}}
	yes := true
	answer := &HarnessUiResponse{Id: request.Id, Confirmed: &yes}
	if harnessRelayedDialog(request) != nil || harnessRemoteAnswer(request, answer) || ui.Respond(answer) == nil ||
		ui.RespondConfirmed(t.Context(), agent, answer, SidecarActUnconfirmed) == nil || ui.RespondConfirmed(t.Context(), NewId(), answer, SidecarActConfirmed) == nil || pending.answer != nil {
		t.Fatal("foreign or unconfirmed response advanced the call")
	}
	if err := ui.RespondConfirmed(t.Context(), agent, answer, SidecarActConfirmed); err != nil || pending.answer == nil || pending.answer.continuationReview != "held" {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(pending.answer)
	if err != nil || bytes.Contains(encoded, []byte("held")) {
		t.Fatal("private confirmation leaked")
	}
	call := &HarnessCall{dialogAnswer: &harnessDialogAnswer{request: request, response: pending.answer}}
	request.waitRow = "K-30"
	changed := *request
	changed.continuationReview = "changed"
	if accepted, err := call.parkDialog(&changed); accepted != nil || err == nil || call.dialogAnswer != nil {
		t.Fatal("accepted a stale review")
	}
	call = &HarnessCall{dialogAnswer: &harnessDialogAnswer{request: request, response: pending.answer}}
	if accepted, err := call.parkDialog(request); err != nil || accepted != pending.answer || call.dialogAnswer != nil {
		t.Fatal("exact confirmation did not settle once")
	}
}

// Both identifiers are single-use, including after an interrupted start
// and reopening the same receiver store from a second management link.
func TestHarnessContinuationFrameAndRestart(t *testing.T) {
	confirmation := NewId()
	plan := SessionContinuePlan{RunId: NewId(), AgentId: NewId(), NodeId: NewId(), Model: "fixture", Act: SessionContinueActContinue,
		Enclave: &SessionEnclaveReview{ConfirmationId: confirmation}}
	cmd, err := harnessContinuationCommand(plan)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Origin = HarnessPersonOrigin()
	v1 := cmd.Id
	key := sha256.Sum256([]byte("first use"))
	next := sha256.Sum256([]byte("another use"))
	v2, err := harnessContinuationVersion(v1, key[:])
	if err != nil {
		t.Fatal(err)
	}
	cmd.Id = v2
	if _, _, err := harnessContinuationSpec(cmd); err == nil {
		t.Fatal("v1 accepted the gated frame")
	}
	spec, id, got, err := harnessContinuationFrame(cmd)
	if err != nil || spec.RunId != plan.RunId || id != confirmation || !bytes.Equal(got, key[:]) {
		t.Fatal("wrong gated frame", err)
	}
	for _, bad := range []string{v1 + ":" + hex.EncodeToString(key[:]), v2[:len(v2)-1], v2 + ":", v2[:len(v2)-64] + strings.Repeat("0", 64), strings.ToUpper(v2), strings.Replace(v2, ":2:", ":3:", 1)} {
		cmd.Id = bad
		if _, _, _, err := harnessContinuationFrame(cmd); err == nil {
			t.Fatal("accepted malformed key", bad)
		}
	}
	store := newTestAgentsStore()
	open := func() *SessionEnclaveContinue {
		return &SessionEnclaveContinue{decisions: store, decisionLock: &sync.Mutex{}}
	}
	if err := open().spend(id, key[:]); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(open().spend(id, next[:]), ErrSessionEnclaveReplay) || !errors.Is(open().spend(id, nil), ErrSessionEnclaveReplay) || !errors.Is(open().spend(NewId(), key[:]), ErrSessionEnclaveReplay) {
		t.Fatal("reconnect reused a decision or effect")
	}
}

// Verify the exact current action, the sponsor's signer on a different
// device and the ordered context digest, without a transcript on the card.
func TestHarnessContinuationSpend(t *testing.T) {
	run, role, _ := newTestHarnessCrossing(t)
	view := role.view
	view.mode = EnclaveEgressAuto
	requester := NewId()
	work := testHarnessCrossingWork(t, run, requester)
	work.plan.Live = false
	work.plan.Act = SessionContinueActContinue
	work.plan.Model = "fixture"
	work.plan.Enclave = &SessionEnclaveReview{ConfirmationId: NewId(), Target: SessionEnclaveTarget{Name: "studio", SidecarId: view.guest, EnclaveId: Id(view.enclave.EnclaveId), SponsorId: view.sponsor, Role: "agents", Incarnation: 2, Egress: view.mode}}
	fields, body, err := harnessContextFields(work, approvalComputeContextActContinue)
	if err != nil {
		t.Fatal(err)
	}
	intent := &harnessContinuationIntent{view: view, plan: *work.plan, requester: requester, tier: HarnessToolTierOutward, fields: fields, body: body, reasons: []string{"test"}, tainted: true}
	action, err := intent.action()
	if err != nil || action.Action.Context.Act != approvalComputeContextActContinue || !bytes.Equal(action.Action.BodySha256, body) || bytes.Contains(action.Bytes, []byte("synthetic private message")) {
		t.Fatal("wrong card", err)
	}
	approval := NewId()
	hash := sha256.Sum256(action.Bytes)
	decision, err := proto.Marshal(&protocol.ApprovalDecision{ApprovalId: approval.Bytes(), RequesterSidecarId: requester.Bytes(), ApproverMemberId: view.sponsor.Bytes(), PayloadSha256: hash[:],
		Channel: uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE), Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), Uses: 1})
	if err != nil {
		t.Fatal(err)
	}
	makeSpend := func(signer Id) *ApprovalSpend {
		stored, err := proto.Marshal(&bridge.Signed{Body: decision, SignerId: signer.Bytes()})
		if err != nil {
			t.Fatal(err)
		}
		return &ApprovalSpend{ApprovalId: approval, Action: action.Bytes, Decisions: [][]byte{stored}}
	}
	spend := makeSpend(NewId())
	key := ApprovalEffectKey(approval, ApprovalActionId(approval, action.Bytes))
	if !harnessContinuationSpend(spend, action.Bytes, key[:], requester, view.sponsor) || harnessContinuationSpend(makeSpend(requester), action.Bytes, key[:], requester, view.sponsor) ||
		harnessContinuationSpend(spend, action.Bytes, body, requester, view.sponsor) || harnessContinuationSpend(spend, action.Bytes, key[:], requester, NewId()) {
		t.Fatal("approval not bound to another device, exact sponsor and use")
	}
}

// Neither a later message nor a rewritten, redacted or foreign first node
// proves the original effect. Two matching signed occurrences are ambiguous.
func TestHarnessContinuationReceipt(t *testing.T) {
	guest, parent, node, run := NewId(), NewId(), NewId(), NewId()
	key := sha256.Sum256([]byte("use"))
	entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "feedface", time.Unix(1, 0), NewHarnessPiSystemMessage(nil, nil, 1))
	if err := entry.object.set("continuationEffectKey", hex.EncodeToString(key[:])); err != nil {
		t.Fatal(err)
	}
	item, err := entry.Json()
	if err != nil {
		t.Fatal(err)
	}
	first := &SessionReadNode{WriterSidecarId: guest, EntryId: NewId(), Source: RecordSourceObserved,
		Body: &protocol.SessionEntryBody{NodeId: NewId().Bytes(), ParentNodeId: node.Bytes(), ParentRunId: parent.Bytes(), Type: uint32(SessionNodeMessage), Item: item}}
	view := &SessionRunView{RunId: run, Nodes: []*SessionReadNode{first}}
	check := func() bool { return harnessContinuationReceipt(view, guest, parent, node, key[:]) }
	if !check() {
		t.Fatal("missing first-node proof")
	}
	for i, change := range []func(*SessionReadNode){
		func(n *SessionReadNode) { n.Flagged = true }, func(n *SessionReadNode) { n.Untrusted = true }, func(n *SessionReadNode) { n.Invalid = ErrSessionContinueRefused },
		func(n *SessionReadNode) { n.WriterSidecarId = NewId() }, func(n *SessionReadNode) { n.Body.ParentRunId = NewId().Bytes() },
		func(n *SessionReadNode) { n.Body.ParentNodeId = NewId().Bytes() }, func(n *SessionReadNode) { n.Body.Redactions++ },
		func(n *SessionReadNode) { n.Body.Item = nil }, func(n *SessionReadNode) { n.Body.SameAs = NewId().Bytes() },
	} {
		copyFirst := *first
		copyFirst.Body = proto.Clone(first.Body).(*protocol.SessionEntryBody)
		change(&copyFirst)
		view.Nodes = []*SessionReadNode{&copyFirst, first}
		if check() {
			t.Fatal("accepted altered first node", i)
		}
	}
	body, err := proto.Marshal(first.Body)
	if err != nil {
		t.Fatal(err)
	}
	candidate := &RecordReadEntry{Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(RecordKindSessionEntry), RunId: run.Bytes(), WriterSidecarId: guest.Bytes()}}, Body: body}
	if id, ok := harnessContinuationCandidate(t.Context(), []*RecordReadEntry{candidate}, guest, key[:]); !ok || id != run {
		t.Fatal("candidate not found")
	}
	if _, ok := harnessContinuationCandidate(t.Context(), []*RecordReadEntry{candidate, candidate}, guest, key[:]); ok {
		t.Fatal("duplicate proof")
	}
}
