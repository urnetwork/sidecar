//go:build !js && !ios_extension && !sidecar_http

// Which denials and cancels close an approval's request, from the devices of a signed network, and what the requester and
// the approver's device make of one that does not.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A request of requesterId that asks approvers, as its log stores it.
func testClosesRequest(t *testing.T, requesterId Id, expiryMs int64, approvers ...Id) *StoredApprovalRequest {
	t.Helper()
	body := testNoticeProjectionRequest(t, testConfigId("closes approval"), expiryMs)
	body.RequesterSidecarId = requesterId.Bytes()
	for _, approver := range approvers {
		body.Approvers = append(body.Approvers, approver.Bytes())
	}
	request, err := ParseStoredApprovalRequest(testRecordStored(t, body))
	if err != nil {
		t.Fatal(err)
	}
	return request
}

// device's denial of request on channel, in its own member's name, as its log holds it.
func (self *testSpendNet) closesDenial(request *StoredApprovalRequest, device testConfigDevice, channel protocol.ApprovalChannel) *RecordReadEntry {
	self.t.Helper()
	requestSha256, payloadSha256 := request.Sha256(), request.Action.PayloadSha256()
	denial := &protocol.ApprovalDecision{
		ApprovalId: request.Request.GetApprovalId(), RequestSha256: requestSha256[:], PayloadSha256: payloadSha256[:],
		Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY), NotAfterMillis: request.Request.GetNotAfterMillis(),
		ApproverMemberId: device.memberId.Bytes(), Channel: uint32(channel), RequesterSidecarId: request.Request.GetRequesterSidecarId(),
		AuthPin: self.log.State().Pin(), Version: 1,
	}
	if channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS {
		evidence := sha256.Sum256([]byte("closes hook event"))
		denial.EvidenceSha256 = evidence[:]
	}
	stored, err := proto.Marshal(testSpendSignedBy(self.t, device.sidecarId, device.key, denial))
	if err != nil {
		self.t.Fatal(err)
	}
	return testNoticeProjectionRow(RecordKindApprovalDecision, device.sidecarId, 1, stored)
}

// A cancel of request that device signs in signerId's name, as its log holds it.
func (self *testSpendNet) closesCancel(request *StoredApprovalRequest, device testConfigDevice, signerId Id) *RecordReadEntry {
	self.t.Helper()
	body := testConfigMarshal(self.t, &protocol.ApprovalCancel{ApprovalId: request.Request.GetApprovalId()})
	return testNoticeProjectionRow(RecordKindApprovalCancel, device.sidecarId, 2, testRecordStored(self.t, &bridge.Signed{
		Body: body, SignerId: signerId.Bytes(), Type: uint32(bridge.SignedType_SIGNED_APPROVAL_CANCEL),
		Signature: testRecordSigningKey(device.key).Sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_CANCEL, body),
	}))
}

// A denial or a cancel closes a request where a device admitted to approve for its member signed it: one revoked since and
// one of a member who left count, a read_only or an ephemeral device of the same member does not, whose answers no
// requester takes. A harness's denial is the requesting sidecar's own, whether or not its member is asked. A sidecar that
// may approve nothing takes back what it asked for itself, and denies it no more than it does another's.
func TestAnswerClosesFromAnApprovingDeviceAlone(t *testing.T) {
	net := newTestSpendNet(t)
	device := protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE
	harness := protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS
	readOnly, brief, lost := net.device("closes read only", net.member), net.device("closes ephemeral", net.member), net.device("closes lost", net.member)
	net.admitDevice(net.laptop, readOnly, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	net.mustPost(net.laptop, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(brief, nil, true, net.timeMs+testConfigHourMs, 0))
	net.admitDevice(net.laptop, lost, 0)
	net.mustPost(net.laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(lost, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	_, stranger := net.consentedMember("closes stranger")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: net.other.Bytes()})

	auth := NewRecordAuthView(net.log.State())
	both := testClosesRequest(t, net.laptop.sidecarId, net.timeMs+testConfigHourMs, net.member, net.other)
	others := testClosesRequest(t, net.laptop.sidecarId, net.timeMs+testConfigHourMs, net.other)
	briefs := testClosesRequest(t, brief.sidecarId, net.timeMs+testConfigHourMs, net.member)
	for _, test := range []struct {
		name    string
		request *StoredApprovalRequest
		answer  *RecordReadEntry
		closes  bool
	}{
		{name: "the phone's cancel", request: both, answer: net.closesCancel(both, net.phone, net.phone.sidecarId), closes: true},
		{name: "the phone's denial", request: both, answer: net.closesDenial(both, net.phone, device), closes: true},
		{name: "a lost phone's cancel", request: both, answer: net.closesCancel(both, lost, lost.sidecarId), closes: true},
		{name: "a lost phone's denial", request: both, answer: net.closesDenial(both, lost, device), closes: true},
		{name: "a former member's denial", request: both, answer: net.closesDenial(both, net.otherDevice, device), closes: true},
		{name: "a read_only device's cancel", request: both, answer: net.closesCancel(both, readOnly, readOnly.sidecarId)},
		{name: "a read_only device's denial", request: both, answer: net.closesDenial(both, readOnly, device)},
		{name: "an ephemeral sidecar's cancel", request: both, answer: net.closesCancel(both, brief, brief.sidecarId)},
		{name: "an ephemeral sidecar's denial", request: both, answer: net.closesDenial(both, brief, device)},
		{name: "a stranger's cancel", request: both, answer: net.closesCancel(both, stranger, stranger.sidecarId)},
		{name: "a stranger's cancel in the phone's name", request: both, answer: net.closesCancel(both, stranger, net.phone.sidecarId)},
		{name: "the requester's harness", request: others, answer: net.closesDenial(others, net.laptop, harness), closes: true},
		{name: "another sidecar's harness", request: others, answer: net.closesDenial(others, net.phone, harness)},
		{name: "a denial by its member, not asked", request: others, answer: net.closesDenial(others, net.phone, device)},
		{name: "a cancel by its member, not asked", request: others, answer: net.closesCancel(others, net.phone, net.phone.sidecarId), closes: true},
		{name: "the requester's own cancel, which approves nothing", request: briefs, answer: net.closesCancel(briefs, brief, brief.sidecarId), closes: true},
		{name: "a stranger's cancel in the requester's name", request: briefs, answer: net.closesCancel(briefs, stranger, brief.sidecarId)},
		{name: "a read_only device's cancel of another's request", request: briefs, answer: net.closesCancel(briefs, readOnly, readOnly.sidecarId)},
		{name: "the requester's own denial, which approves nothing", request: briefs, answer: net.closesDenial(briefs, brief, device)},
	} {
		if closes := recordAnswerCloses(auth, test.request, test.answer); closes != test.closes {
			t.Errorf("%s closes the request: %t", test.name, closes)
		}
	}
}

// The approval family's log with every cancel it holds, in order.
type testCancelsLog struct {
	*testApprovalLog
	cancels [][]byte
}

// The first cancel, as the family's log answers one.
func (self *testCancelsLog) Cancel(ctx context.Context, approvalId Id) ([]byte, error) {
	return self.cancels[0], nil
}

// Every cancel.
func (self *testCancelsLog) Cancels(ctx context.Context, approvalId Id) ([][]byte, error) {
	return self.cancels, nil
}

// The approver's cancel takes the approval away though another asked member's, which takes it from nobody, came first.
func TestApproversCancelCountsAfterAnotherMembers(t *testing.T) {
	world := newTestApprovalWorld(t)
	request := world.approved(world.mailAction("someone@example.com"))
	if got := world.status(request.ApprovalId()); got != ApprovalStatusApproved {
		t.Fatalf("before any cancel: %s", got)
	}
	log := &testCancelsLog{testApprovalLog: world.log, cancels: [][]byte{world.cancel(request, world.spend.otherDevice)}}
	world.args.Approvals = log
	for _, want := range []ApprovalStatusState{ApprovalStatusApproved, ApprovalStatusCancelled} {
		if err := world.inbox.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := world.status(request.ApprovalId()); got != want {
			t.Fatalf("with %d cancels in the log: %s", len(log.cancels), got)
		}
		log.cancels = append(log.cancels, world.cancel(request, world.spend.phone))
	}
}

// The approval world's state that also knows whose a requester is.
type testRequesterStates struct {
	*testApprovalStates
	memberIds map[Id]Id
}

// The member the test gives the requester.
func (self *testRequesterStates) requesterMember(requesterId Id) (Id, bool) {
	memberId, ok := self.memberIds[requesterId]
	return memberId, ok
}

// A member cancels what their own sidecar asked after another approved it: every list holds the request no more, and the
// sidecar may not go on to use the approval. A third member's cancel takes nothing away.
func TestRequestersMemberCancelsWhatAnotherApproved(t *testing.T) {
	world := newTestApprovalWorld(t)
	spend := world.spend
	world.states.approvers, world.states.rule.named = []Id{spend.other}, []Id{spend.other}
	world.args.States = func() (ApprovalStates, error) {
		return &testRequesterStates{testApprovalStates: world.states, memberIds: map[Id]Id{spend.laptop: spend.member}}, nil
	}
	request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction("someone@example.com")), nil))
	approval := testQuorumDecision(t, spend, request, spend.other, spend.otherDevice, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE)
	if _, err := world.inbox.Receive(t.Context(), approval); err != nil {
		t.Fatal(err)
	}
	if _, err := world.inbox.ReceiveCancel(t.Context(), world.cancel(request, spend.adminDevice)); err == nil {
		t.Error("a third member's cancel is kept")
	}
	if got := world.status(request.ApprovalId()); got != ApprovalStatusApproved {
		t.Fatalf("after a third member's cancel: %s", got)
	}
	if _, err := world.inbox.ReceiveCancel(t.Context(), world.cancel(request, spend.phone)); err != nil {
		t.Errorf("the requester's member's cancel: %v", err)
	}
	if got := world.status(request.ApprovalId()); got != ApprovalStatusCancelled {
		t.Errorf("after the requester's member's cancel: %s", got)
	}

	net := newTestSpendNet(t)
	states, err := NewConfigSpendState(net.log.State(), false)
	if err != nil {
		t.Fatal(err)
	}
	if memberId, ok := states.requesterMember(net.laptop.sidecarId); !ok || memberId != net.member {
		t.Errorf("the laptop's member: %s, %t", memberId, ok)
	}
	if memberId, ok := states.requesterMember(testConfigId("closes nobody")); ok {
		t.Errorf("an unknown sidecar's member: %s", memberId)
	}
}

// A request that this build cannot read, as one a newer build filed, is shown with the answer its log holds, and not as one
// that still waits: the approver's lists of this build show none of it to answer.
func TestAnAnswerToARequestThisBuildCannotReadShows(t *testing.T) {
	net := newTestSpendNet(t)
	auth := NewRecordAuthView(net.log.State())
	request := testClosesRequest(t, net.laptop.sidecarId, net.timeMs+testConfigHourMs, net.member)
	newer := proto.Clone(request.Request).(*protocol.ApprovalRequest)
	newer.Version = approvalRequestVersion4 + 1
	stored := testRecordStored(t, newer)
	if _, err := ParseStoredApprovalRequest(stored); !errors.Is(err, ErrApprovalVersionUnknown) {
		t.Fatalf("a request of a version no build here knows: %v", err)
	}
	for _, test := range []struct {
		answer *RecordReadEntry
		want   ApprovalStatusState
	}{
		{answer: net.closesDenial(request, net.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE), want: ApprovalStatusDenied},
		{answer: net.closesCancel(request, net.phone, net.phone.sidecarId), want: ApprovalStatusCancelled},
	} {
		approval := &recordProjectionLogApproval{request: newer, stored: stored, closings: []*RecordReadEntry{test.answer}}
		approval.close(auth)
		if row := recordProjectionLogApprovalRow(request.ApprovalId(), approval, time.UnixMilli(net.timeMs)); row.State != test.want {
			t.Errorf("the request reads %s, want %s", row.State, test.want)
		}
	}
}

// While a request lacks an approver that its rule asks, a cancel of any member it asks ends it, from the log or sealed to
// the requester: their lists hold the request no more, so a requester that went on waiting would wait until it expires. A
// stranger's cancel ends nothing, and once the set is whole an approval is its own approver's to take away.
func TestAskedMembersCancelEndsARequestThatLacksAnApprover(t *testing.T) {
	for _, test := range []struct {
		name          string
		approverCount int
		delivered     bool
		stranger      bool
		revoked       bool
		want          ApprovalStatusState
	}{
		{name: "in the log", approverCount: 2, want: ApprovalStatusCancelled},
		{name: "delivered", approverCount: 2, delivered: true, want: ApprovalStatusCancelled},
		{name: "of a device revoked since", approverCount: 2, revoked: true, want: ApprovalStatusCancelled},
		{name: "a stranger's", approverCount: 2, stranger: true, want: ApprovalStatusPending},
		{name: "a stranger's, delivered", approverCount: 2, delivered: true, stranger: true, want: ApprovalStatusPending},
		{name: "after the whole set", approverCount: 1, want: ApprovalStatusApproved},
	} {
		world := newTestDeliveredWorld(t)
		world.states.rule.count = test.approverCount
		approvalId := world.request.ApprovalId()
		if _, err := world.inbox.Receive(t.Context(), world.approve(world.request)); err != nil {
			t.Fatal(err)
		}
		signerId := world.spend.otherDevice
		if test.stranger {
			signerId = world.spend.adminDevice
		}
		cancel := world.cancel(world.request, signerId)
		if test.revoked {
			device := [2]Id{signerId, world.spend.other}
			delete(world.states.approvalCapable, device)
			world.states.formerlyCapable = map[[2]Id]bool{device: true}
		}
		if test.delivered {
			world.deliver(cancel, true)
		} else {
			world.args.Approvals = &testCancelsLog{testApprovalLog: world.log, cancels: [][]byte{cancel}}
		}
		for range 2 {
			world.poll()
			if got := world.status(approvalId); got != test.want {
				t.Errorf("%s: status %s, want %s", test.name, got, test.want)
			}
		}
	}
}

// A person who cancels what a tagged sidecar of theirs asked of an admin alone does so in their own vault, which it does
// not read: the cancel sealed to it ends its wait, as it takes the request off every list. A third member's does not.
func TestDeliveredCancelOfTheRequestersMemberEndsItsWait(t *testing.T) {
	world := newTestDeliveredWorld(t)
	spend := world.spend
	world.states.approvers, world.states.rule.named = []Id{spend.other}, []Id{spend.other}
	world.args.States = func() (ApprovalStates, error) {
		return &testRequesterStates{testApprovalStates: world.states, memberIds: map[Id]Id{spend.laptop: spend.member}}, nil
	}
	world.request = world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction("another@example.com")), nil))
	approvalId := world.request.ApprovalId()
	for _, test := range []struct {
		signerId Id
		want     ApprovalStatusState
	}{
		{signerId: spend.adminDevice, want: ApprovalStatusPending},
		{signerId: spend.phone, want: ApprovalStatusCancelled},
	} {
		world.deliver(world.cancel(world.request, test.signerId), true)
		world.poll()
		if got := world.status(approvalId); got != test.want {
			t.Errorf("after the cancel of %s: %s, want %s", test.signerId, got, test.want)
		}
	}
	// a cancel of another request of the same sidecar says nothing of this one
	other := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction("third@example.com")), nil))
	cancel := world.cancel(world.request, spend.phone)
	world.request = other
	world.deliver(cancel, true)
	world.poll()
	if got := world.status(other.ApprovalId()); got != ApprovalStatusPending {
		t.Errorf("after a cancel of another request: %s", got)
	}
}

// A schedule's approval ends with a cancel of a member who may give one, and not with one a sidecar that writes into the
// vault files in another's name.
func TestScheduleEndsWithItsMembersCancelAlone(t *testing.T) {
	net := newTestSpendNet(t)
	auth := NewRecordAuthView(net.log.State())
	request := testClosesRequest(t, net.laptop.sidecarId, net.timeMs+testConfigHourMs, net.member)
	entries := []*RecordReadEntry{
		testNoticeProjectionRow(RecordKindApproval, net.laptop.sidecarId, 1, request.Bytes),
		net.closesCancel(request, net.otherDevice, net.otherDevice.sidecarId),
		net.closesCancel(request, net.otherDevice, net.phone.sidecarId),
	}
	if programScheduleCancelled(auth, request, entries) {
		t.Error("a colleague's cancel ends the schedule")
	}
	if !programScheduleCancelled(auth, request, append(entries, net.closesCancel(request, net.phone, net.phone.sidecarId))) {
		t.Error("the member's cancel ends nothing")
	}
}

// The approval family's log on a device whose member the request does not ask.
type testNotAskedLog struct {
	*testApproverLog
}

// Refuses a cancel, as this member was not asked.
func (self *testNotAskedLog) FileCancel(ctx context.Context, logId Id, storedSigned []byte) (*RecordEntryRef, error) {
	return nil, ErrRecordApprovalNotAsked
}

// A person whose cancel would close nothing is told so, where the command said it was done.
func TestCancelOfAnothersRequestSaysNotEligible(t *testing.T) {
	world := newTestApproverWorld(t)
	approver := NewApprovalApprover(world.sidecar, &testNotAskedLog{testApproverLog: world.log})
	if err := approver.Cancel(t.Context(), NewId(), SidecarActConfirmed); !errors.Is(err, ErrSidecarApprovalNotEligible) {
		t.Errorf("a cancel that closes nothing: %v", err)
	}
}

// A rule asks two of three members and one approved. A cancel of another ends the request in every list, so it ends where the
// request came from too, which would else wait for a second approval that nobody is asked for. Once two approved, a third's
// cancel takes nothing away.
func TestAskedMembersCancelEndsWhatStillGathers(t *testing.T) {
	approve := protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE
	for _, test := range []struct {
		whole bool
		want  ApprovalStatusState
	}{
		{want: ApprovalStatusCancelled},
		{whole: true, want: ApprovalStatusApproved},
	} {
		world := newTestApprovalWorld(t)
		spend := world.spend
		world.states.rule.count = 2
		world.states.rule.named = []Id{spend.member, spend.other, spend.admin}
		world.states.approvers = world.states.rule.named
		log := &testQuorumAnswers{testApprovalLog: world.log, approvalIdLater: map[Id][][]byte{}}
		world.args.Approvals = log
		stored := world.mailAction("someone@example.com")
		request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil))
		approvalId := request.ApprovalId()
		log.approvalIdLater[approvalId] = [][]byte{testQuorumDecision(t, spend, request, spend.member, spend.phone, approve)}
		if test.whole {
			log.approvalIdLater[approvalId] = append(log.approvalIdLater[approvalId], testQuorumDecision(t, spend, request, spend.other, spend.otherDevice, approve))
		}
		if err := world.inbox.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		if state := world.state(approvalId); len(state.Decisions) == 0 || state.Cancel != nil {
			t.Fatalf("%+v: before the cancel: %d decisions, cancelled %t", test, len(state.Decisions), state.Cancel != nil)
		}
		world.log.approvalIdCancels[approvalId] = world.cancel(request, spend.adminDevice)
		if err := world.inbox.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := world.status(approvalId); got != test.want {
			t.Errorf("%+v: status %s", test, got)
		}
		if test.whole {
			continue
		}
		if err := world.gate.Authorize(t.Context(), world.action(stored), nil); !errors.Is(err, ErrApprovalCancelled) {
			t.Errorf("the action after the cancel: %v", err)
		}
	}
}

// A sidecar that reads no log of its request's is delivered its own member's cancel, whom the request does not ask, before
// anybody decided. Every list holds the request no more, so it stops waiting. A cancel by a member with no part in it, and one
// of another request, change nothing.
func TestRequestersMembersDeliveredCancelEndsItsWait(t *testing.T) {
	for _, test := range []struct {
		name    string
		signer  func(spend *testSpendWorld) Id
		another bool
		want    ApprovalStatusState
	}{
		{name: "its own member", signer: func(spend *testSpendWorld) Id { return spend.phone }, want: ApprovalStatusCancelled},
		{name: "its own member, of another request", signer: func(spend *testSpendWorld) Id { return spend.phone }, another: true, want: ApprovalStatusPending},
		{name: "a third member", signer: func(spend *testSpendWorld) Id { return spend.adminDevice }, want: ApprovalStatusPending},
	} {
		world := newTestDeliveredWorld(t)
		spend := world.spend
		world.states.approvers, world.states.rule.named = []Id{spend.other}, []Id{spend.other}
		world.args.States = func() (ApprovalStates, error) {
			return &testRequesterStates{testApprovalStates: world.states, memberIds: map[Id]Id{spend.laptop: spend.member}}, nil
		}
		world.request = world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction("another@example.com")), nil))
		approvalId := world.request.ApprovalId()
		cancelledId := approvalId
		if test.another {
			cancelledId = NewId()
		}
		world.deliver(testDeliveryCancel(t, spend, cancelledId, test.signer(spend)), true)
		world.poll()
		if got := world.status(approvalId); got != test.want {
			t.Errorf("%s: status %s, want %s", test.name, got, test.want)
		}
	}
}

// The log holds an approval and the cancel that takes it away as the requester first reads either, as after a night asleep or
// where an admin's approval is in the team record and the member's cancel in their vault: no use comes between the two. Another
// asked member's cancel takes the approval from nobody.
func TestCancelReadWithItsApprovalLeavesNoUse(t *testing.T) {
	for _, test := range []struct {
		name   string
		signer func(spend *testSpendWorld) Id
		want   ApprovalStatusState
	}{
		{name: "its approver's", signer: func(spend *testSpendWorld) Id { return spend.otherDevice }, want: ApprovalStatusCancelled},
		{name: "the requester's member's", signer: func(spend *testSpendWorld) Id { return spend.phone }, want: ApprovalStatusCancelled},
		{name: "another asked member's", signer: func(spend *testSpendWorld) Id { return spend.adminDevice }, want: ApprovalStatusApproved},
	} {
		world := newTestApprovalWorld(t)
		spend := world.spend
		world.states.approvers, world.states.rule.named = []Id{spend.other, spend.admin}, []Id{spend.other, spend.admin}
		world.args.States = func() (ApprovalStates, error) {
			return &testRequesterStates{testApprovalStates: world.states, memberIds: map[Id]Id{spend.laptop: spend.member}}, nil
		}
		stored := world.mailAction("someone@example.com")
		request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil))
		approvalId := request.ApprovalId()
		world.log.putDecision(approvalId, testQuorumDecision(t, spend, request, spend.other, spend.otherDevice, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE))
		world.log.approvalIdCancels[approvalId] = world.cancel(request, test.signer(spend))
		if err := world.inbox.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := world.status(approvalId); got != test.want {
			t.Errorf("%s cancel: status %s, want %s", test.name, got, test.want)
		}
		if test.want != ApprovalStatusCancelled {
			continue
		}
		if err := world.gate.Authorize(t.Context(), world.action(stored), nil); !errors.Is(err, ErrApprovalCancelled) {
			t.Errorf("the action after %s cancel: %v", test.name, err)
		}
		if runCount, _ := world.effect.counts(); runCount != 0 {
			t.Errorf("%s cancel: the effect ran %d times", test.name, runCount)
		}
	}
}

// The approval family's log on a device that reads two: the first holds another's request under the approval's id, the
// second the one its member may cancel.
type testNotAskedFirstLog struct {
	*testApproverLog
}

func (self *testNotAskedFirstLog) FileCancel(ctx context.Context, logId Id, storedSigned []byte) (*RecordEntryRef, error) {
	if logId == self.logIds[0] {
		return nil, ErrRecordApprovalNotAsked
	}
	return self.testApproverLog.FileCancel(ctx, logId, storedSigned)
}

// A cancel goes to the log whose request it closes, though a log read before it holds another's under the same id.
func TestCancelGoesOnToTheLogItCloses(t *testing.T) {
	world := newTestApproverWorld(t)
	action, err := NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionDnsSet), DnsName: "app.example", DnsType: "A", DnsValue: "198.51.100.7"})
	if err != nil {
		t.Fatal(err)
	}
	request := world.put(world.requesterId, action, "set it")
	approver := NewApprovalApprover(world.sidecar, &testNotAskedFirstLog{testApproverLog: world.log})
	if err := approver.Cancel(t.Context(), request.ApprovalId(), SidecarActConfirmed); err != nil || len(world.log.cancels) != 1 {
		t.Errorf("%d cancels are filed: %v", len(world.log.cancels), err)
	}
}
