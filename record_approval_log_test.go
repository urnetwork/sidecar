//go:build !sidecar_http

// record_approval_log.go on sidecartest's streams: a personal network's request, a decision by the member's other
// device, and the requester reading it back; a stored action tampered after its payload_sha256 and an action version
// this build does not know, each refused by the approver's device; §22.7's dns_set whose agent text claims other rdata
// shown by its daemon-built dns_value; a request for an approver who is not the author refused; and a tagged
// requester's non-grant action staying pending, since it reads no vault. External, as record_writer_test.go.

package sidecar_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A dns_set action as the daemon builds it.
func testRecordDnsSet(t *testing.T, value string) *sidecar.StoredCanonicalAction {
	t.Helper()
	action, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{
		Kind:     uint32(sidecar.SidecarActionDnsSet),
		DnsName:  "app.example",
		DnsType:  "A",
		DnsValue: value,
	})
	if err != nil {
		t.Fatal(err)
	}
	return action
}

// requester's ApprovalRequest for an action's stored bytes, approvers the world's member, its summary the agent's text,
// as stored.
func (self *testRecordWorld) approvalRequest(requester *testRecordDevice, actionBytes []byte, summary string, approvers [][]byte) []byte {
	self.t.Helper()
	approvalId := sidecar.NewId()
	actionId := sidecar.ApprovalActionId(approvalId, actionBytes)
	payload := sidecar.ApprovalPayloadSha256(actionBytes)
	if approvers == nil {
		approvers = [][]byte{self.memberId.Bytes()}
	}
	request := &protocol.ApprovalRequest{
		ApprovalId:         approvalId.Bytes(),
		ActionId:           actionId[:],
		CanonicalAction:    actionBytes,
		PayloadSha256:      payload[:],
		Summary:            summary,
		Risk:               uint32(protocol.SidecarRisk_SIDECAR_RISK_NORMAL),
		RequesterSidecarId: requester.sidecarId.Bytes(),
		Approvers:          approvers,
		NotAfterMillis:     self.clock.Now().Add(time.Hour).UnixMilli(),
		Version:            1,
	}
	stored, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
	if err != nil {
		self.t.Fatal(err)
	}
	return stored
}

// approver's device decision on request, channel device, as stored.
func (self *testRecordDevice) decide(request *sidecar.StoredApprovalRequest) []byte {
	self.t.Helper()
	return self.decideOn(request, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, nil)
}

// Signs a decision on the given channel and optionally countersigns the act with a presence key.
func (self *testRecordDevice) decideOn(request *sidecar.StoredApprovalRequest, channel protocol.ApprovalChannel, presenceKey *sidecartest.FixturePresenceKey) []byte {
	self.t.Helper()
	requestSha256 := request.Sha256()
	payloadSha256 := request.Action.PayloadSha256()
	decision := &protocol.ApprovalDecision{
		ApprovalId:         request.Request.GetApprovalId(),
		RequestSha256:      requestSha256[:],
		PayloadSha256:      payloadSha256[:],
		Decision:           uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE),
		Uses:               1,
		NotAfterMillis:     request.Request.GetNotAfterMillis(),
		ApproverMemberId:   self.world.memberId.Bytes(),
		Channel:            uint32(channel),
		RequesterSidecarId: request.Request.GetRequesterSidecarId(),
		AuthPin:            self.world.auth.Tip().Pin(),
		Version:            1,
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(decision)
	if err != nil {
		self.t.Fatal(err)
	}
	signed := &bridge.Signed{
		Body:      body,
		SignerId:  self.sidecarId.Bytes(),
		Signature: sidecartest.SigningKeyOf(self.key).Sign(sidecar.ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, body),
		Type:      uint32(bridge.SignedType_SIGNED_APPROVAL_DECISION),
	}
	if presenceKey != nil {
		act := []*sidecartest.FixturePresenceStatement{{Purpose: sidecar.ApprovalPurpose, Signed: signed}}
		if err := presenceKey.Countersign(self.sidecarId.Bytes(), act); err != nil {
			self.t.Fatal(err)
		}
	}
	stored, err := proto.Marshal(signed)
	if err != nil {
		self.t.Fatal(err)
	}
	return stored
}

// Parses a stored request, which must parse.
func testRecordParsedRequest(t *testing.T, stored []byte) *sidecar.StoredApprovalRequest {
	t.Helper()
	request, err := sidecar.ParseStoredApprovalRequest(stored)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

// A personal network: a request in the member's vault, the member's other device shown it by its daemon-built fields
// and deciding it, and the requester reading the decision back, bound to its request's stored bytes; once decided,
// the request is no longer pending.
func TestRecordApprovalsRoundTripInAPersonalNetwork(t *testing.T) {
	world := newTestRecordWorld(t)
	requester := world.device(true)
	approver := world.device(true)
	requesterRecord := requester.open()
	approverRecord := approver.open()
	action := testRecordDnsSet(t, "198.51.100.7")
	// §22.7: the agent's text claims other rdata than the action carries
	request := testRecordParsedRequest(t, world.approvalRequest(requester, action.Bytes, "set app.example A 192.0.2.10", nil))
	ref, err := requesterRecord.Approvals().FileRequest(request)
	if err != nil || ref.LogId != world.vaultId {
		t.Fatalf("filing: %+v, %v", ref, err)
	}
	if err := requesterRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	pending, err := approverRecord.Approvals().Pending(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending[0].Refused != nil || pending[0].Request == nil {
		t.Fatalf("pending: %d", len(pending))
	}
	if !pending[0].RaisedAt.Equal(time.UnixMilli(world.clock.Now().UnixMilli())) {
		t.Errorf("filed at %s, not %s", pending[0].RaisedAt, world.clock.Now())
	}
	shown := pending[0].Request
	if shown.Action.Action.GetDnsValue() != "198.51.100.7" || shown.Request.GetSummary() != "set app.example A 192.0.2.10" {
		t.Errorf("the approver is shown %q, with summary %q", shown.Action.Action.GetDnsValue(), shown.Request.GetSummary())
	}
	if _, err := approverRecord.Approvals().FileDecision(t.Context(), world.vaultId, approver.decide(shown), nil); err != nil {
		t.Fatal(err)
	}
	if err := approverRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	decision, err := requesterRecord.Approvals().Decision(t.Context(), request.ApprovalId())
	if err != nil {
		t.Fatal(err)
	}
	if !decision.Binds(request) || decision.Verify(bridge.SignedKeyAlgSigning, sidecartest.IdentityPublicKeyOf(approver.key)) != nil {
		t.Error("the decision does not bind or verify")
	}
	if pending, err := approverRecord.Approvals().Pending(t.Context()); err != nil || len(pending) != 0 {
		t.Errorf("still pending after its decision: %d, %v", len(pending), err)
	}
}

// A request whose stored action changed after its payload_sha256 was taken, which only a writer outside the daemon's
// own path could file, is shown refused by the approver's device, never rendered.
func TestRecordApprovalsRefusesATamperedAction(t *testing.T) {
	world := newTestRecordWorld(t)
	requester := world.device(true)
	approver := world.device(true)
	requesterRecord := requester.open()
	honest := testRecordDnsSet(t, "198.51.100.7")
	stored := world.approvalRequest(requester, honest.Bytes, "set it", nil)
	request := &protocol.ApprovalRequest{}
	if err := proto.Unmarshal(stored, request); err != nil {
		t.Fatal(err)
	}
	request.CanonicalAction = testRecordDnsSet(t, "203.0.113.66").Bytes
	tampered, err := proto.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	draft := &sidecar.RecordDraft{Kind: sidecar.RecordKindApproval, Source: sidecar.RecordSourceObserved, NoSession: true, ActionId: request.GetActionId(), StoredBody: tampered}
	testRecordAppend(t, requesterRecord, draft)
	if err := requesterRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	pending, err := approver.open().Approvals().Pending(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending[0].Request != nil || !errors.Is(pending[0].Refused, sidecar.ErrRecordStoredInvalid) {
		t.Fatalf("a tampered action: %d pending", len(pending))
	}
}

// An action of a version this build's approvers do not know is refused, never rendered (§22.5's §16 row).
func TestRecordApprovalsRefusesAnUnknownActionVersion(t *testing.T) {
	testRecordApprovalsRefusesDnsVersion(t, 11, sidecar.ErrCanonicalActionVersionUnknown, sidecar.ErrCanonicalActionInvalid)
}

// Version 8 belongs to the requested Harness grant (QD-2084). The approver recognizes it and refuses a DNS action.
func TestRecordApprovalsRefusesDnsAtVersionEight(t *testing.T) {
	testRecordApprovalsRefusesDnsVersion(t, 8, sidecar.ErrCanonicalActionInvalid, sidecar.ErrCanonicalActionVersionUnknown)
}

// Version 9 belongs to a mail category's address (§15.9). The approver recognizes it and refuses a DNS action.
func TestRecordApprovalsRefusesDnsAtVersionNine(t *testing.T) {
	testRecordApprovalsRefusesDnsVersion(t, 9, sidecar.ErrCanonicalActionInvalid, sidecar.ErrCanonicalActionVersionUnknown)
}

// Version 10 is the same for one agent, and no DNS action's either.
func TestRecordApprovalsRefusesDnsAtVersionTen(t *testing.T) {
	testRecordApprovalsRefusesDnsVersion(t, 10, sidecar.ErrCanonicalActionInvalid, sidecar.ErrCanonicalActionVersionUnknown)
}

func testRecordApprovalsRefusesDnsVersion(t *testing.T, version uint32, want, other error) {
	t.Helper()
	world := newTestRecordWorld(t)
	requester := world.device(true)
	approver := world.device(true)
	requesterRecord := requester.open()
	later, err := proto.Marshal(&protocol.CanonicalAction{
		Kind:     uint32(sidecar.SidecarActionDnsSet),
		Version:  version,
		DnsName:  "app.example",
		DnsType:  "A",
		DnsValue: "198.51.100.7",
	})
	if err != nil {
		t.Fatal(err)
	}
	stored := world.approvalRequest(requester, later, "a later action", nil)
	request := &protocol.ApprovalRequest{}
	if err := proto.Unmarshal(stored, request); err != nil {
		t.Fatal(err)
	}
	draft := &sidecar.RecordDraft{Kind: sidecar.RecordKindApproval, Source: sidecar.RecordSourceObserved, NoSession: true, ActionId: request.GetActionId(), StoredBody: stored}
	testRecordAppend(t, requesterRecord, draft)
	if err := requesterRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	pending, err := approver.open().Approvals().Pending(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 {
		t.Fatalf("DNS action at version %d: %d pending, want one", version, len(pending))
	}
	item := pending[0]
	if item.Request != nil || !errors.Is(item.Refused, want) || errors.Is(item.Refused, other) {
		t.Fatalf("DNS action at version %d: request %v, refusal %v, want %v", version, item.Request != nil, item.Refused, want)
	}
}

// A request naming an approver who is not the requester's author goes to the team record, RECORD-M6-01's: refused
// here, so it stays pending.
func TestRecordApprovalsRefusesAnotherMembersApprover(t *testing.T) {
	world := newTestRecordWorld(t)
	requester := world.device(true)
	action := testRecordDnsSet(t, "198.51.100.7")
	request := testRecordParsedRequest(t, world.approvalRequest(requester, action.Bytes, "set it", [][]byte{sidecar.NewId().Bytes()}))
	if _, err := requester.open().Approvals().FileRequest(request); !errors.Is(err, sidecar.ErrRecordApprovalTeamRoute) {
		t.Fatalf("another member's approver: %v", err)
	}
}

// A tagged sidecar files to its sponsor's vault by deposit, and its sponsor decides there; but the tagged sidecar
// reads no vault, so a decision on a non-grant action never reaches it here and stays pending, failing closed
// (plan-RECORD-deposit-only-decisions).
func TestRecordApprovalsTaggedRequestersNonGrantActionStaysPending(t *testing.T) {
	world := newTestRecordWorld(t)
	approver := world.device(true)
	tagged := world.device(false)
	delete(world.fixture.Members, tagged.sidecarId)
	world.fixture.Sponsors[tagged.sidecarId] = world.memberId
	world.publish()
	taggedRecord := tagged.open()
	action := testRecordDnsSet(t, "198.51.100.7")
	request := testRecordParsedRequest(t, world.approvalRequest(tagged, action.Bytes, "set it", nil))
	if _, err := taggedRecord.Approvals().FileRequest(request); err != nil {
		t.Fatal(err)
	}
	if err := taggedRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	approverRecord := approver.open()
	testRecordIngest(t, approverRecord, world)
	if err := approverRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	pending, err := approverRecord.Approvals().Pending(t.Context())
	if err != nil || len(pending) != 1 || pending[0].Request == nil {
		t.Fatalf("the sponsor's pending: %d, %v", len(pending), err)
	}
	if _, err := approverRecord.Approvals().FileDecision(t.Context(), world.vaultId, approver.decide(pending[0].Request), nil); err != nil {
		t.Fatal(err)
	}
	if err := approverRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := taggedRecord.Approvals().Decision(t.Context(), request.ApprovalId()); !errors.Is(err, sidecar.ErrRecordApprovalUndeliverable) {
		t.Fatalf("the tagged requester's decision: %v", err)
	}
}

// RECORD-M3-07's cancel reader, for the requester's inbox: a cancel the approver filed after its decision is found by
// Cancels, its Signed as stored, while Decision still answers the decision before it.
func TestRecordApprovalsCancelAfterDecision(t *testing.T) {
	world := newTestRecordWorld(t)
	requester := world.device(true)
	approver := world.device(true)
	requesterRecord := requester.open()
	approverRecord := approver.open()
	request := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, "198.51.100.7").Bytes, "", nil))
	if _, err := requesterRecord.Approvals().FileRequest(request); err != nil {
		t.Fatal(err)
	}
	if err := requesterRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := requesterRecord.Approvals().Cancels(t.Context(), request.ApprovalId()); !errors.Is(err, sidecar.ErrRecordApprovalPending) {
		t.Errorf("no cancel yet: %v", err)
	}
	if _, err := approverRecord.Approvals().FileDecision(t.Context(), world.vaultId, approver.decide(request), nil); err != nil {
		t.Fatal(err)
	}
	cancelBody, err := proto.Marshal(&protocol.ApprovalCancel{ApprovalId: request.ApprovalId().Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	cancel, err := proto.Marshal(&bridge.Signed{
		Body:      cancelBody,
		SignerId:  approver.sidecarId.Bytes(),
		Signature: sidecartest.SigningKeyOf(approver.key).Sign(sidecar.ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_CANCEL, cancelBody),
		Type:      uint32(bridge.SignedType_SIGNED_APPROVAL_CANCEL),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approverRecord.Approvals().FileCancel(t.Context(), world.vaultId, cancel); err != nil {
		t.Fatal(err)
	}
	if err := approverRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := requesterRecord.Approvals().Decision(t.Context(), request.ApprovalId()); err != nil {
		t.Errorf("the decision before the cancel: %v", err)
	}
	found, err := requesterRecord.Approvals().Cancels(t.Context(), request.ApprovalId())
	if err != nil || len(found) != 1 || !bytes.Equal(found[0], cancel) {
		t.Errorf("the cancel: %d, %v", len(found), err)
	}
}

// A requester takes its own request back: it leaves the approver's list, also where the requester only deposits into
// its sponsor's vault and reads none, and a decision the approver files all the same doesn't hide it.
func TestRecordApprovalsWithdrawalLeavesTheApproversList(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		world := newTestRecordWorld(t)
		approver := world.device(true)
		requester := world.device(!tagged)
		if tagged {
			delete(world.fixture.Members, requester.sidecarId)
			world.fixture.Sponsors[requester.sidecarId] = world.memberId
			world.publish()
		}
		requesterRecord, approverRecord := requester.open(), approver.open()
		listed := func() []*sidecar.RecordPendingApproval {
			if err := requesterRecord.Flush(t.Context()); err != nil {
				t.Fatal(err)
			}
			if tagged {
				testRecordIngest(t, approverRecord, world)
				if err := approverRecord.Flush(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			pending, err := approverRecord.Approvals().Pending(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			return pending
		}
		requests := []*sidecar.StoredApprovalRequest{}
		for _, value := range []string{"198.51.100.7", "198.51.100.8"} {
			request := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, value).Bytes, "", nil))
			if _, err := requesterRecord.Approvals().FileRequest(request); err != nil {
				t.Fatal(err)
			}
			requests = append(requests, request)
		}
		if pending := listed(); len(pending) != 2 {
			t.Fatalf("tagged %t: %d listed", tagged, len(pending))
		}
		if _, err := requesterRecord.Approvals().FileWithdrawal(requests[0], requester.cancel(requests[0])); err != nil {
			t.Fatalf("tagged %t: %v", tagged, err)
		}
		pending := listed()
		if len(pending) != 1 || pending[0].Request == nil || pending[0].Request.ApprovalId() != requests[1].ApprovalId() {
			t.Fatalf("tagged %t: %d listed after the withdrawal", tagged, len(pending))
		}
		if tagged {
			continue
		}
		world.clock.Advance(time.Second)
		if _, err := approverRecord.Approvals().FileDecision(t.Context(), world.vaultId, approver.decide(requests[0]), nil); err != nil {
			t.Fatal(err)
		}
		if err := approverRecord.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		// which of the two a reader meets first is up to its streams, so the withdrawal is there to be asked for by itself
		if _, err := requesterRecord.Approvals().Decision(t.Context(), requests[0].ApprovalId()); err != nil && !errors.Is(err, sidecar.ErrRecordApprovalCancelled) {
			t.Fatal(err)
		}
		if _, err := requesterRecord.Approvals().Cancels(t.Context(), requests[0].ApprovalId()); err != nil {
			t.Fatalf("the withdrawal beside a decision that came after it: %v", err)
		}
	}
}

// The device that asked says that it no longer waits for a request: the approver's list keeps it, marked, with its notice
// as it was, and it is no use and no cancel. The same said by another device of the member's marks nothing. A request that
// was approved before stands approved.
func TestRecordApprovalsRetiredStaysListed(t *testing.T) {
	world := newTestRecordWorld(t)
	requester, approver := world.device(true), world.device(true)
	requesterRecord, approverRecord := requester.open(), approver.open()
	requests := []*sidecar.StoredApprovalRequest{}
	for _, value := range []string{"198.51.100.7", "198.51.100.8", "198.51.100.9"} {
		request := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, value).Bytes, "", nil))
		if _, err := requesterRecord.Approvals().FileRequest(request); err != nil {
			t.Fatal(err)
		}
		requests = append(requests, request)
	}
	if err := requesterRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := approverRecord.Approvals().FileDecision(t.Context(), world.vaultId, approver.decide(requests[2]), nil); err != nil {
		t.Fatal(err)
	}
	for _, request := range []*sidecar.StoredApprovalRequest{requests[0], requests[2]} {
		if _, err := requesterRecord.Approvals().FileRetired(request); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := approverRecord.Approvals().FileRetired(requests[1]); err != nil {
		t.Fatal(err)
	}
	for _, record := range []*sidecar.SidecarRecord{requesterRecord, approverRecord} {
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	pending, err := approverRecord.Approvals().Pending(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	retired := map[sidecar.Id]bool{}
	for _, waiting := range pending {
		retired[waiting.Request.ApprovalId()] = waiting.Retired
	}
	if len(retired) != 2 || !retired[requests[0].ApprovalId()] || retired[requests[1].ApprovalId()] {
		t.Errorf("listed %v, want %s retired and %s not", retired, requests[0].ApprovalId(), requests[1].ApprovalId())
	}
	if _, err := requesterRecord.Approvals().Decision(t.Context(), requests[2].ApprovalId()); err != nil {
		t.Errorf("the approval given before: %v", err)
	}
	if _, err := requesterRecord.Approvals().Decision(t.Context(), requests[0].ApprovalId()); !errors.Is(err, sidecar.ErrRecordApprovalPending) {
		t.Errorf("the retired request: %v", err)
	}
}

// A device of the member's finds the request another of their devices filed in the member's vault, answered or not, so
// that it can take it back there. A device that only deposits into the vault finds none.
func TestRecordApprovalsVaultRequest(t *testing.T) {
	world := newTestRecordWorld(t)
	requester, phone, tagged := world.device(true), world.device(true), world.device(false)
	delete(world.fixture.Members, tagged.sidecarId)
	world.fixture.Sponsors[tagged.sidecarId] = world.memberId
	world.publish()
	requesterRecord, phoneRecord := requester.open(), phone.open()
	request := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, "198.51.100.7").Bytes, "", nil))
	if _, _, err := phoneRecord.Approvals().VaultRequest(t.Context(), request.ApprovalId()); !errors.Is(err, sidecar.ErrRecordApprovalUnknown) {
		t.Fatalf("a request nobody filed: %v", err)
	}
	if _, err := requesterRecord.Approvals().FileRequest(request); err != nil {
		t.Fatal(err)
	}
	if err := requesterRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, answered := range []bool{false, true} {
		if answered {
			if _, err := phoneRecord.Approvals().FileDecision(t.Context(), world.vaultId, phone.decide(request), nil); err != nil {
				t.Fatal(err)
			}
			if err := phoneRecord.Flush(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		logId, found, err := phoneRecord.Approvals().VaultRequest(t.Context(), request.ApprovalId())
		if err != nil || logId != world.vaultId || !bytes.Equal(found.Bytes, request.Bytes) {
			t.Fatalf("answered %t: the request in %s is %v, %v", answered, logId, found, err)
		}
	}
	if _, _, err := tagged.open().Approvals().VaultRequest(t.Context(), request.ApprovalId()); !errors.Is(err, sidecar.ErrRecordApprovalUnknown) {
		t.Fatalf("a device that only deposits found it: %v", err)
	}
}
