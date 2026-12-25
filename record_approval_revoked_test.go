//go:build !ios_extension

// §16.6 where a device that answered is revoked before the requester used or read its answer: a new approval stands in
// every use the old one would have, a denial or a cancel stands, an approval lapsed in use ends its own request alone,
// an approval that never checked answers for nobody, and the approvers' other devices are told that they are asked again.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Whether the device could approve for the member now or once.
func (self *testSpendFixtureState) onceApprovalCapable(sidecarId Id, memberId Id) bool {
	device := [2]Id{sidecarId, memberId}
	return self.approvalCapable[device] || self.formerlyCapable[device]
}

// The member's phone is revoked: it approves no more, and its key still checks what it signed.
func (self *testApprovalWorld) revokePhone() {
	device := [2]Id{self.spend.phone, self.spend.member}
	delete(self.states.approvalCapable, device)
	self.states.formerlyCapable = map[[2]Id]bool{device: true}
}

// The member's tablet is admitted beside the phone.
func (self *testApprovalWorld) admitTablet() Id {
	self.t.Helper()
	tablet := testConfigId("spend vector tablet")
	self.spend.keys[tablet] = testConfigDeviceKey("spend vector " + tablet.String())
	self.states.identityKeys[tablet] = testIdentityPublicKey(self.spend.keys[tablet])
	self.states.approvalCapable[[2]Id{tablet, self.spend.member}] = true
	return tablet
}

// The member's answer from signerId, one the inbox must keep.
func (self *testApprovalWorld) answers(request *StoredApprovalRequest, signerId Id, uses uint32) []byte {
	self.t.Helper()
	decision := self.decision(request, signerId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, uses)
	if _, err := self.inbox.Receive(self.t.Context(), decision); err != nil {
		self.t.Fatal(err)
	}
	return decision
}

// signerId's cancel of request, its Signed as stored.
func (self *testApprovalWorld) cancel(request *StoredApprovalRequest, signerId Id) []byte {
	self.t.Helper()
	body := testConfigMarshal(self.t, &protocol.ApprovalCancel{ApprovalId: request.Request.GetApprovalId()})
	stored, err := proto.Marshal(&bridge.Signed{
		Body: body, SignerId: signerId.Bytes(), Type: uint32(bridge.SignedType_SIGNED_APPROVAL_CANCEL),
		Signature: testRecordSigningKey(self.spend.keys[signerId]).Sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_CANCEL, body),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return stored
}

// The tablet's approval of a template takes the revoked phone's place in all that is read of it: the uses it has left
// are the tablet's, more or fewer than the phone's, each use spends on the tablet's word alone, and a use whose outcome
// was lost is looked up under that word after a restart, with the tablet revoked by then too.
func TestApprovalGivenAgainCountsInEveryUse(t *testing.T) {
	for _, test := range []struct {
		phoneUses  uint32
		tabletUses uint32
	}{
		{phoneUses: 1, tabletUses: 3},
		{phoneUses: 3, tabletUses: 2},
	} {
		world := newTestApprovalWorld(t)
		template := world.sendTemplate("a@example.com", "b@example.com", "c@example.com", "d@example.com")
		mails := []*StoredCanonicalAction{}
		for _, recipient := range []string{"a", "b", "c", "d"} {
			mails = append(mails, world.mailTo("to "+recipient, recipient+"@example.com"))
		}
		request := world.pendingRequest(world.gate.Authorize(t.Context(), world.askingTemplate(mails[0], template.Bytes, 3), nil))
		world.answers(request, world.spend.phone, test.phoneUses)
		tablet := world.admitTablet()
		world.revokePhone()
		approval := world.answers(request, tablet, test.tabletUses)
		if status, err := world.inbox.Status(request.ApprovalId()); err != nil || status.State != ApprovalStatusApproved || status.Uses != test.tabletUses || len(status.Channels) != 1 {
			t.Fatalf("%+v: approved again: %+v, %v", test, status, err)
		}

		looked := [][]byte{}
		world.lookups[SidecarActionMail] = func(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
			if spend, ok := ApprovalSpendFromContext(ctx); ok {
				looked = spend.Decisions
			}
			return world.effect.lookup(ctx, canonical, effectKey)
		}
		for i, mail := range mails[:test.tabletUses] {
			lost := i == 0
			want := ApprovalOutcomeDone
			if lost {
				world.effect.setAnswer(errors.New("the connection dropped"))
				want = ApprovalOutcomeUncertain
			}
			action := world.action(mail)
			testGateExpectOutcome(t, "a mail on the tablet's word", world.gate.Authorize(t.Context(), action, nil), action, want)
			world.effect.setAnswer(nil)
			if spend, ok := world.effect.spendSeen(); !ok || len(spend.Decisions) != 1 || !bytes.Equal(spend.Decisions[0], approval) {
				t.Errorf("%+v: use %d does not spend on the tablet's word alone", test, i)
			}
		}
		state := world.state(request.ApprovalId())
		for i, reserve := range state.Reserves {
			if len(reserve.SetAside) != 1 {
				t.Errorf("%+v: use %d sets %d approvals aside", test, i, len(reserve.SetAside))
			}
		}
		before := calendarLedgerBeforeOutcome(state, state.Outcomes[len(state.Outcomes)-1])
		if kept, _ := approvalKeptDecisions(before); len(kept) != 1 || !bytes.Equal(kept[0].stored, approval) {
			t.Errorf("%+v: the rows before an outcome hold %d approvals", test, len(kept))
		}
		past := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(mails[test.tabletUses]), nil))
		if past.ApprovalId() == request.ApprovalId() {
			t.Errorf("%+v: a mail past the tablet's uses waits for the approval that has none left", test)
		}

		delete(world.states.approvalCapable, [2]Id{tablet, world.spend.member})
		world.open()
		world.effect.lookupProvesNone = true
		if recorded, err := world.gate.Reconcile(t.Context()); err != nil || recorded != 1 {
			t.Fatalf("%+v: the restart recorded %d outcomes: %v", test, recorded, err)
		}
		if len(looked) != 1 || !bytes.Equal(looked[0], approval) {
			t.Errorf("%+v: the restart looks the lost use up on %d approvals", test, len(looked))
		}
	}
}

// A template used once, whose approver's only device is revoked then, spends no more, and an action it would have
// covered asks a person afresh at once, not only after the approval expired.
func TestApprovalLapsedInUseAsksAfresh(t *testing.T) {
	world := newTestApprovalWorld(t)
	template := world.sendTemplate("a@example.com", "b@example.com")
	first := world.mailTo("the first", "a@example.com")
	request := world.pendingRequest(world.gate.Authorize(t.Context(), world.askingTemplate(first, template.Bytes, 3), nil))
	world.answers(request, world.spend.phone, 3)
	action := world.action(first)
	testGateExpectOutcome(t, "the first mail", world.gate.Authorize(t.Context(), action, nil), action, ApprovalOutcomeDone)

	world.revokePhone()
	second := world.mailTo("the second", "b@example.com")
	own := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(second), nil))
	templated := world.pendingRequest(world.gate.Authorize(t.Context(), world.askingTemplate(second, template.Bytes, 3), nil))
	if own.ApprovalId() == request.ApprovalId() || templated.ApprovalId() == request.ApprovalId() {
		t.Error("an action waits for the approval that lapsed in use")
	}
	if runCount, _ := world.effect.counts(); runCount != 1 {
		t.Errorf("the effect ran %d times", runCount)
	}
}

// A request that a second member's approval holds up once the first one's device is revoked is shown approved by the second
// alone, beside the one channel its status counts.
func TestShownApproversAreThoseThatStand(t *testing.T) {
	world := newTestApprovalWorld(t)
	world.states.rule.named = []Id{world.spend.member, world.spend.other}
	request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction("someone@example.com")), nil))
	world.answers(request, world.spend.phone, 1)
	world.revokePhone()
	if _, err := world.inbox.Receive(t.Context(), testQuorumDecision(t, world.spend, request, world.spend.other, world.spend.otherDevice, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE)); err != nil {
		t.Fatal(err)
	}
	row, err := (&RecordProjection{inbox: world.inbox}).ledgerApprovalRow(t.Context(), request.ApprovalId(), false)
	if err != nil {
		t.Fatal(err)
	}
	if row.State != ApprovalStatusApproved || len(row.Channels) != 1 || !slices.Equal(row.ApproverMemberIds, []Id{world.spend.other}) || row.RunId == nil || *row.RunId != world.runId {
		t.Errorf("the approval is shown as %+v", row)
	}
}

// What a person took away from a device revoked since stays away, though the requester read it only then: a denial, a
// cancel after the phone's own approval, and a cancel of the tablet's. Their lists hold the request no more, so a
// requester that did not take it would wait for nobody. A device that never was the approver's takes nothing away.
func TestRevokedDevicesNoStands(t *testing.T) {
	approve, deny := protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY
	for _, test := range []struct {
		name         string
		verdict      protocol.ApprovalVerdict
		tabletSigned bool
		cancelled    bool
		stranger     bool
		want         ApprovalStatusState
		wantErr      error
	}{
		{name: "a denial", verdict: deny, want: ApprovalStatusDenied, wantErr: ErrApprovalDenied},
		{name: "a stranger's denial", verdict: deny, stranger: true, want: ApprovalStatusPending},
		{name: "its approval, cancelled", verdict: approve, cancelled: true, want: ApprovalStatusCancelled, wantErr: ErrApprovalCancelled},
		{name: "the tablet's approval, cancelled", verdict: approve, tabletSigned: true, cancelled: true, want: ApprovalStatusCancelled, wantErr: ErrApprovalCancelled},
		{name: "the tablet's approval, cancelled by a stranger", verdict: approve, tabletSigned: true, cancelled: true, stranger: true, want: ApprovalStatusApproved},
	} {
		world := newTestApprovalWorld(t)
		world.args.Approvals = &testQuorumAnswers{testApprovalLog: world.log, approvalIdLater: map[Id][][]byte{}}
		log := world.args.Approvals.(*testQuorumAnswers)
		stored := world.mailAction("someone@example.com")
		request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil))
		approvalId := request.ApprovalId()
		signerId := world.spend.phone
		tablet := world.admitTablet()
		if test.tabletSigned {
			signerId = tablet
		}
		log.approvalIdLater[approvalId] = [][]byte{world.decision(request, signerId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, test.verdict, 1)}
		if test.cancelled {
			world.log.approvalIdCancels[approvalId] = world.cancel(request, world.spend.phone)
		}
		world.revokePhone()
		if test.stranger {
			world.states.formerlyCapable = nil
		}
		// a decided approval's cancel is asked for at the poll after the one that kept its decision
		for range 2 {
			if err := world.inbox.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if got := world.status(approvalId); got != test.want {
			t.Errorf("%s: status %s", test.name, got)
		}
		if test.wantErr != nil {
			if err := world.gate.Authorize(t.Context(), world.action(stored), nil); !errors.Is(err, test.wantErr) {
				t.Errorf("%s: %v", test.name, err)
			}
			if runCount, _ := world.effect.counts(); runCount != 0 {
				t.Errorf("%s: the effect ran %d times", test.name, runCount)
			}
		}
	}
}

// An approval in a member's name that the member's device did not sign, or that names other bytes, answers for nobody:
// the member's card stays, and the activation holds the member's own approval alone.
func TestApprovalThatNeverCheckedLeavesItsMemberAsked(t *testing.T) {
	for _, otherBytes := range []bool{false, true} {
		world := newTestQuorumWorld(t)
		world.states.rule.count = 1
		phone := world.spend.phone
		world.states.approvalCapable[[2]Id{phone, world.memberId}] = true
		request := world.put(world.requesterId, testDeliverPublish(t, world.requesterId), "")
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(testQuorumDecision(t, world.spend, request, world.memberId, phone, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), signed); err != nil {
			t.Fatal(err)
		}
		signerKey := world.spend.keys[world.spend.otherDevice]
		body := &protocol.ApprovalDecision{}
		if err := proto.Unmarshal(signed.GetBody(), body); err != nil {
			t.Fatal(err)
		}
		if otherBytes {
			signerKey = world.spend.keys[phone]
			body.RequestSha256 = make([]byte, len(body.GetRequestSha256()))
		}
		forged, err := proto.Marshal(testSpendSignedBy(t, phone, signerKey, body))
		if err != nil {
			t.Fatal(err)
		}
		world.log.decisions = append(world.log.decisions, forged)
		if !world.lists(request.ApprovalId()) {
			t.Fatalf("naming other bytes %t: an approval that does not check took the member's card away", otherBytes)
		}
		if err := world.approve(request); err != nil {
			t.Fatal(err)
		}
		if counts := world.activations(); !slices.Equal(counts, []int{1}) || world.lists(request.ApprovalId()) {
			t.Errorf("naming other bytes %t: once the member approved: activations %v, listed %t", otherBytes, counts, world.lists(request.ApprovalId()))
		}
	}
}

// Under a real log: a denial signed by the phone stands before the phone is revoked and after it, as one by a device of
// another member never does, and an approval stands on no such word. Its cancel closes a request in the record as long,
// and one in its name under another's key never does.
func TestDenialOfARevokedDeviceStandsUnderTheLog(t *testing.T) {
	net := newTestSpendNet(t)
	action := testSpendDnsAction(t, "192.0.2.12")
	signed := func(device testConfigDevice, verdict protocol.ApprovalVerdict) *StoredApprovalDecision {
		body := testSpendDecisionBody(action, NewId(), net.member, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, net.laptop.sidecarId,
			net.log.State().Pin(), net.timeMs+testConfigHourMs)
		body.Decision = uint32(verdict)
		if verdict == protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY {
			body.Uses = 0
		}
		return testSpendParse(t, testSpendSignedBy(t, device.sidecarId, device.key, body))
	}
	denial := signed(net.phone, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY)
	approval := signed(net.phone, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE)
	stranger := signed(net.otherDevice, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY)
	// a cancel of the member's request in the phone's name, by the phone and by another's key
	request := &StoredApprovalRequest{Request: &protocol.ApprovalRequest{Approvers: [][]byte{net.member.Bytes()}, RequesterSidecarId: net.laptop.sidecarId.Bytes()}}
	cancelBy := func(key ed25519.PrivateKey) *RecordReadEntry {
		body := testConfigMarshal(t, &protocol.ApprovalCancel{ApprovalId: NewId().Bytes()})
		stored, err := proto.Marshal(&bridge.Signed{
			Body: body, SignerId: net.phone.sidecarId.Bytes(), Type: uint32(bridge.SignedType_SIGNED_APPROVAL_CANCEL),
			Signature: testRecordSigningKey(key).Sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_CANCEL, body),
		})
		if err != nil {
			t.Fatal(err)
		}
		return &RecordReadEntry{Body: stored, Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(RecordKindApprovalCancel)}}}
	}
	cancel, forgedCancel := cancelBy(net.phone.key), cancelBy(net.otherDevice.key)
	for _, revoked := range []bool{false, true} {
		if revoked {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.phone, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
		}
		auth := NewRecordAuthView(net.log.State())
		if !recordAnswerCloses(auth, request, cancel) || recordAnswerCloses(auth, request, forgedCancel) {
			t.Errorf("the phone revoked %t: its cancel closes a request %t, one another's key signed %t",
				revoked, recordAnswerCloses(auth, request, cancel), recordAnswerCloses(auth, request, forgedCancel))
		}
		state := net.spendState(false)
		if err := approvalVerifyDecision(denial, state, net.laptop.sidecarId); (err != nil) != revoked {
			t.Fatalf("the phone revoked %t: its denial as a live device's: %v", revoked, err)
		}
		if !approvalFormerDenial(denial, state) || approvalFormerDenial(approval, state) || approvalFormerDenial(stranger, state) {
			t.Errorf("the phone revoked %t: the phone's denial stands %t, its approval %t, another member's device's denial %t",
				revoked, approvalFormerDenial(denial, state), approvalFormerDenial(approval, state), approvalFormerDenial(stranger, state))
		}
	}
}

// The requester's log, which hears what waits for its approvers again.
type testAgainLog struct {
	*testQuorumAnswers
	asked []Id
}

// Notes what is asked again.
func (self *testAgainLog) AskAgain(approvalId Id) {
	self.asked = append(self.asked, approvalId)
}

// The approvers' devices are told once that a request waits for them again: where the requester kept the phone's approval
// before the phone was revoked and where it read it only then, and again where the tablet that approved instead is
// revoked too, before any use.
func TestRevokedApproversOtherDevicesAreTold(t *testing.T) {
	for _, keptBefore := range []bool{true, false} {
		world := newTestApprovalWorld(t)
		log := &testAgainLog{testQuorumAnswers: &testQuorumAnswers{testApprovalLog: world.log, approvalIdLater: map[Id][][]byte{}}}
		world.args.Approvals = log
		stored := world.mailAction("someone@example.com")
		request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil))
		approvalId := request.ApprovalId()
		approves := func(signerId Id) {
			log.approvalIdLater[approvalId] = append(log.approvalIdLater[approvalId],
				world.decision(request, signerId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, 1))
		}
		polls := func(name string, want ApprovalStatusState, askedCount int) {
			t.Helper()
			for range 2 {
				if err := world.inbox.Poll(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			if got := world.status(approvalId); got != want || len(log.asked) != askedCount {
				t.Errorf("kept before %t, %s: status %s, told %d times, want %s and %d", keptBefore, name, got, len(log.asked), want, askedCount)
			}
		}
		polls("before any answer", ApprovalStatusPending, 0)
		approves(world.spend.phone)
		if keptBefore {
			polls("the phone's approval", ApprovalStatusApproved, 0)
		}
		tablet := world.admitTablet()
		world.revokePhone()
		polls("the phone revoked", ApprovalStatusPending, 1)
		approves(tablet)
		polls("the tablet's approval", ApprovalStatusApproved, 1)
		delete(world.states.approvalCapable, [2]Id{tablet, world.spend.member})
		polls("the tablet revoked", ApprovalStatusPending, 2)
		if slices.ContainsFunc(log.asked, func(asked Id) bool { return asked != approvalId }) {
			t.Errorf("kept before %t: another request was asked again", keptBefore)
		}
	}
}

// An approval can count for nothing more than once: its phone may approve no more, may again, and then no more. The
// approvers' devices are told each time, and none is told while it counts.
func TestApprovalThatLapsesTwiceIsToldTwice(t *testing.T) {
	world := newTestApprovalWorld(t)
	log := &testAgainLog{testQuorumAnswers: &testQuorumAnswers{testApprovalLog: world.log, approvalIdLater: map[Id][][]byte{}}}
	world.args.Approvals = log
	request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction("someone@example.com")), nil))
	approvalId := request.ApprovalId()
	log.approvalIdLater[approvalId] = [][]byte{
		world.decision(request, world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, 1),
	}
	for i, step := range []struct {
		capable    bool
		want       ApprovalStatusState
		askedCount int
	}{
		{capable: true, want: ApprovalStatusApproved, askedCount: 0},
		{capable: false, want: ApprovalStatusPending, askedCount: 1},
		{capable: true, want: ApprovalStatusApproved, askedCount: 1},
		{capable: false, want: ApprovalStatusPending, askedCount: 2},
	} {
		world.states.approvalCapable[[2]Id{world.spend.phone, world.spend.member}] = step.capable
		for range 2 {
			if err := world.inbox.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if got := world.status(approvalId); got != step.want || len(log.asked) != step.askedCount {
			t.Errorf("step %d, the phone may approve %t: status %s, told %d times, want %s and %d", i, step.capable, got, len(log.asked), step.want, step.askedCount)
		}
	}
}

// An approver whose approval the requester read only once its device was revoked is told too where another's is kept, and
// nobody is told of a request that the log already holds the answer to.
func TestRevokedApproversAreToldOfWhatTheLogLacks(t *testing.T) {
	approve := protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE
	for _, test := range []struct {
		approverCount int
		// the tablet approved in the phone's place before the requester read of the phone
		answered   bool
		want       ApprovalStatusState
		askedCount int
	}{
		{approverCount: 2, want: ApprovalStatusPending, askedCount: 1},
		{approverCount: 2, answered: true, want: ApprovalStatusApproved},
		{approverCount: 1, answered: true, want: ApprovalStatusApproved},
	} {
		world := newTestApprovalWorld(t)
		member, other := world.spend.member, world.spend.other
		world.states.rule.count = test.approverCount
		world.states.rule.named = []Id{member, other}
		world.states.approvers = []Id{member, other}
		log := &testAgainLog{testQuorumAnswers: &testQuorumAnswers{testApprovalLog: world.log, approvalIdLater: map[Id][][]byte{}}}
		world.args.Approvals = log
		request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction("someone@example.com")), nil))
		approvalId := request.ApprovalId()
		approves := func(memberId Id, signerId Id) {
			log.approvalIdLater[approvalId] = append(log.approvalIdLater[approvalId], testQuorumDecision(t, world.spend, request, memberId, signerId, approve))
		}
		polls := func() {
			if err := world.inbox.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if 1 < test.approverCount {
			approves(other, world.spend.otherDevice)
			polls()
			approves(member, world.spend.phone)
		} else {
			approves(member, world.spend.phone)
			polls()
		}
		tablet := world.admitTablet()
		world.revokePhone()
		if test.answered {
			approves(member, tablet)
		}
		polls()
		polls()
		if got := world.status(approvalId); got != test.want || len(log.asked) != test.askedCount {
			t.Errorf("%+v: status %s, told %d times", test, got, len(log.asked))
		}
	}
}
