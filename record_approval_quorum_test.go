//go:build !ios_extension

// §16.6's k approvers while a request gathers them: the request stays on the list of each approver the rule still
// wants, the last one's device files the activation with every approval, two who answer at once leave one activation to
// the watch, and a requester's inbox and gate wait until the set is whole. An approver whose device is revoked before
// its approval was used is asked again, and a request whose grant the network's log holds asks nobody.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An approver log that answers the approvals it holds, as the record does; no requester reads it.
type testQuorumLog struct {
	*testApproverLog
}

// The requests nobody answered, as the record lists them.
func (self *testQuorumLog) Pending(ctx context.Context) ([]*RecordPendingApproval, error) {
	return self.waitingWhere(false), nil
}

// The requests that hold an approval.
func (self *testQuorumLog) approved() ([]*RecordPendingApproval, error) {
	return self.waitingWhere(true), nil
}

// The requests that hold an approval, or those that hold none.
func (self *testQuorumLog) waitingWhere(approved bool) []*RecordPendingApproval {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	waiting := []*RecordPendingApproval{}
	for _, put := range self.pending {
		item := *put
		item.Approvals = self.approvalsWithLock(put.Request.ApprovalId())
		item.Approved = 0 < len(item.Approvals)
		if item.Approved == approved {
			waiting = append(waiting, &item)
		}
	}
	return waiting
}

// The approvals held of approvalId.
func (self *testQuorumLog) approvals(logId Id, approvalId Id) [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.approvalsWithLock(approvalId)
}

// The approving decisions filed for approvalId, in order. Called with stateLock.
func (self *testQuorumLog) approvalsWithLock(approvalId Id) [][]byte {
	approvals := [][]byte{}
	for _, storedSigned := range self.decisions {
		if decision, err := ParseStoredApprovalDecision(storedSigned); err == nil && recordIdOf(decision.Decision.GetApprovalId()) == approvalId {
			approvals = append(approvals, storedSigned)
		}
	}
	return approvals
}

// Never: the requester reads nothing here.
func (self *testQuorumLog) reads(logId Id, sidecarId Id) bool {
	return false
}

// The approval fixture's state, and the grants that the log holds.
type testQuorumStates struct {
	*testApprovalStates
	grantIds [][]byte
}

// Whether the log holds the grant.
func (self *testQuorumStates) holdsGrant(grantId []byte) bool {
	return slices.ContainsFunc(self.grantIds, func(held []byte) bool { return slices.Equal(held, grantId) })
}

// An approving device whose member is one of the two approvers that the governing rule names; the other approves from
// the spend world's other device.
type testQuorumWorld struct {
	*testApproverWorld
	spend  *testSpendWorld
	states *testQuorumStates
	quorum *testQuorumLog
	api    *testDeltaApi
}

// An approver and a second one of another member, over a fake api.
func newTestQuorumWorld(t *testing.T) *testQuorumWorld {
	t.Helper()
	world := &testQuorumWorld{testApproverWorld: newTestApproverWorld(t), spend: newTestSpendWorld(t), api: &testDeltaApi{}}
	api, err := newSidecarApi(world.sidecar.settings, world.api, world.sidecar.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt("a-synthetic-client-token-for-the-quorum-tests")
	world.sidecar.sidecarApi = api
	state := world.spend.state()
	identity := world.sidecar.currentIdentity()
	state.identityKeys[identity.SidecarId] = identity.IdentityPublicKey
	state.approvalCapable[[2]Id{identity.SidecarId, world.memberId}] = true
	state.rule.count = 2
	state.rule.named = []Id{world.memberId, world.spend.other}
	world.states = &testQuorumStates{testApprovalStates: &testApprovalStates{testSpendFixtureState: state}}
	world.quorum = &testQuorumLog{testApproverLog: world.log}
	world.approver = NewApprovalApprover(world.sidecar, world.quorum)
	// this device filed no request of its own, so its inbox has none that a decision of its approver would wake
	t.Cleanup(world.sidecar.InstallGate(&ApprovalGate{
		args:  &ApprovalArgs{States: func() (ApprovalStates, error) { return world.states, nil }},
		inbox: &ApprovalInbox{},
	}))
	return world
}

// memberId's decision on request, signed by its device signerId of the spend world, as stored.
func testQuorumDecision(t *testing.T, spend *testSpendWorld, request *StoredApprovalRequest, memberId Id, signerId Id, verdict protocol.ApprovalVerdict) []byte {
	t.Helper()
	requestSha256 := request.Sha256()
	payloadSha256 := request.Action.PayloadSha256()
	stored, err := proto.Marshal(testSpendSignedBy(t, signerId, spend.keys[signerId], &protocol.ApprovalDecision{
		ApprovalId: request.Request.GetApprovalId(), RequestSha256: requestSha256[:], PayloadSha256: payloadSha256[:],
		Decision: uint32(verdict), Uses: 1, NotAfterMillis: request.Request.GetNotAfterMillis(), ApproverMemberId: memberId.Bytes(),
		Channel: uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE), RequesterSidecarId: request.Request.GetRequesterSidecarId(),
		AuthPin: spend.pin, Version: 1,
	}))
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

// The other approver's approval of request, put in the log as its device files it.
func (self *testQuorumWorld) otherApproves(request *StoredApprovalRequest) {
	self.t.Helper()
	stored := testQuorumDecision(self.t, self.spend, request, self.spend.other, self.spend.otherDevice, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE)
	self.log.stateLock.Lock()
	defer self.log.stateLock.Unlock()
	self.log.decisions = append(self.log.decisions, stored)
}

// Whether this device's list holds approvalId.
func (self *testQuorumWorld) lists(approvalId Id) bool {
	self.t.Helper()
	items, err := self.approver.Pending(self.t.Context())
	if err != nil {
		self.t.Fatal(err)
	}
	return slices.ContainsFunc(items, func(item *SidecarRequestItem) bool { return item.ApprovalId == approvalId })
}

// The approvals each activation posted so far embeds.
func (self *testQuorumWorld) activations() []int {
	self.t.Helper()
	counts := []int{}
	for _, post := range self.api.postsSoFar() {
		signed := &bridge.Signed{}
		activate := &protocol.GrantActivate{}
		if proto.Unmarshal(post, signed) != nil || signed.GetType() != uint32(bridge.SignedType_SIGNED_GRANT_ACTIVATE) || proto.Unmarshal(signed.GetBody(), activate) != nil {
			self.t.Fatal("a post that is no GrantActivate")
		}
		counts = append(counts, len(activate.GetDecisions()))
	}
	return counts
}

// This device's member approves.
func (self *testQuorumWorld) approve(request *StoredApprovalRequest) error {
	return self.approver.Decide(self.t.Context(), request.ApprovalId(), testShownApproval(request), SidecarActConfirmed, nil)
}

// Under a rule that asks two approvers, the first one's device activates nothing and the request stays with the second,
// whose device files one activation with both approvals. Neither is asked again once they answered, and a rule that asks
// one leaves nobody else to ask.
func TestApprovalRequestGathersEveryApproverItsRuleAsks(t *testing.T) {
	world := newTestQuorumWorld(t)
	first := world.put(world.requesterId, testDeliverPublish(t, world.requesterId), "")
	if !world.lists(first.ApprovalId()) {
		t.Fatal("a request nobody answered is not listed")
	}
	if err := world.approve(first); err != nil {
		t.Fatal(err)
	}
	if counts := world.activations(); len(counts) != 0 {
		t.Fatalf("one of two approvers activated the grant: %v", counts)
	}
	if world.lists(first.ApprovalId()) {
		t.Error("a member who answered is asked again")
	}

	second := world.put(world.requesterId, testDeliverPublish(t, world.requesterId), "")
	world.otherApproves(second)
	if !world.lists(second.ApprovalId()) {
		t.Fatal("the second approver is not asked once the first approved")
	}
	if err := world.approve(second); err != nil {
		t.Fatal(err)
	}
	if counts := world.activations(); !slices.Equal(counts, []int{2}) {
		t.Fatalf("the activations' approvals: %v, want one of two", counts)
	}

	world.states.rule.count = 1
	settled := world.put(world.requesterId, testDeliverPublish(t, world.requesterId), "")
	world.otherApproves(settled)
	if world.lists(settled.ApprovalId()) {
		t.Error("a request that one approver settled is still asked of another")
	}
}

// §8.6's admin clause beside a k of 1: a member's approval alone leaves the request with an admin, whose own device
// then activates the grant.
func TestApprovalRequestWaitsForItsAdmin(t *testing.T) {
	world := newTestQuorumWorld(t)
	world.states.rule.count = 1
	world.states.rule.named = []Id{world.spend.other}
	world.states.rule.admins = []Id{world.memberId}
	world.states.rule.adminNeeded = true
	request := world.put(world.requesterId, testDeliverPublish(t, world.requesterId), "")
	world.otherApproves(request)
	if !world.lists(request.ApprovalId()) {
		t.Fatal("the admin is not asked once a member approved")
	}
	if err := world.approve(request); err != nil {
		t.Fatal(err)
	}
	if counts := world.activations(); !slices.Equal(counts, []int{2}) {
		t.Fatalf("the activations' approvals: %v, want one of two", counts)
	}
}

// Two approvers who answer before either reads the other's approval activate nothing themselves: the watch files one
// activation with both, within a turn for each signer, once, whether the post's answer comes or is lost, and none where
// the log holds the grant or where this device approved nothing.
func TestCrossedApprovalsLeaveOneActivation(t *testing.T) {
	for _, answer := range []string{"ok", "lost"} {
		world := newTestQuorumWorld(t)
		approver := func() (*ApprovalApprover, error) { return world.approver, nil }
		watch := newGrantActivationWatch(world.sidecar, nil, approver)
		request := world.put(world.requesterId, testDeliverPublish(t, world.requesterId), "")
		if err := world.approve(request); err != nil {
			t.Fatal(err)
		}
		if left, err := watch.round(t.Context()); left || err != nil || len(world.activations()) != 0 {
			t.Fatalf("%s: one approval of two: left %t, %v, %v", answer, left, err, world.activations())
		}
		world.otherApproves(request)
		world.api.answers = []string{answer}
		rounds := 0
		for left := true; left && rounds < 5; rounds += 1 {
			var err error
			if left, err = watch.round(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if counts := world.activations(); !slices.Equal(counts, []int{2}) || 2 < rounds {
			t.Fatalf("%s: the activations' approvals %v after %d rounds, want one of two", answer, counts, rounds)
		}
		if left, err := watch.round(t.Context()); left || err != nil || len(world.activations()) != 1 {
			t.Errorf("%s: another round: left %t, %v, %v", answer, left, err, world.activations())
		}

		// a restart, before the grant is read back and after
		restarted := newGrantActivationWatch(world.sidecar, nil, approver)
		if answer == "lost" {
			if _, err := restarted.round(t.Context()); err != nil || len(world.activations()) != 1 {
				t.Errorf("a restart beside the pending statement: %v, %v", err, world.activations())
			}
		}
		grantId := AclGrantId(request.ApprovalId(), request.Action.PayloadSha256())
		world.states.grantIds = [][]byte{grantId[:]}
		if left, err := newGrantActivationWatch(world.sidecar, nil, approver).round(t.Context()); left || err != nil || len(world.activations()) != 1 {
			t.Errorf("%s: with the grant held: left %t, %v, %v", answer, left, err, world.activations())
		}
	}

	world := newTestQuorumWorld(t)
	world.states.rule.count = 1
	request := world.put(world.requesterId, testDeliverPublish(t, world.requesterId), "")
	world.otherApproves(request)
	watch := newGrantActivationWatch(world.sidecar, nil, func() (*ApprovalApprover, error) { return world.approver, nil })
	if left, err := watch.round(t.Context()); left || err != nil || len(world.activations()) != 0 {
		t.Errorf("an approval other devices gave: left %t, %v, %v", left, err, world.activations())
	}
}

// The watch looks for an activation once a log it reads holds this device's own approval of a grant's request, in either
// order, and again as another approval joins it; never for entries it read before, for a grant other devices alone
// approved, or for an approval that asks no grant.
func TestActivationWatchFollowsThisDevicesApprovals(t *testing.T) {
	world := newTestQuorumWorld(t)
	log := &recordReadLog{logId: world.vaultId}
	watch := newGrantActivationWatch(world.sidecar, &RecordReader{logs: map[Id]*recordReadLog{world.vaultId: log}}, nil)
	sidecarId := world.sidecar.currentIdentity().SidecarId
	expect := func(name string, want bool, kind RecordKind, body []byte) {
		t.Helper()
		log.ordered = append(log.ordered, &RecordReadEntry{
			LogId: world.vaultId, EntryId: NewId(), Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(kind)}}, Body: body,
		})
		if got := watch.gained(world.vaultId, sidecarId); got != want {
			t.Errorf("%s: %t", name, got)
		}
		if watch.gained(world.vaultId, sidecarId) {
			t.Errorf("%s: read twice", name)
		}
	}
	// the approval of request by this device, then by the other approver
	approvals := func(request *StoredApprovalRequest) ([]byte, []byte) {
		t.Helper()
		if err := world.approve(request); err != nil {
			t.Fatal(err)
		}
		world.otherApproves(request)
		filed := world.quorum.approvals(world.vaultId, request.ApprovalId())
		if len(filed) != 2 {
			t.Fatalf("%d approvals", len(filed))
		}
		return filed[0], filed[1]
	}

	request := world.put(world.requesterId, testDeliverPublish(t, world.requesterId), "")
	own, other := approvals(request)
	expect("a grant's request", false, RecordKindApproval, request.Bytes)
	expect("another device's approval", false, RecordKindApprovalDecision, other)
	expect("this device's approval", true, RecordKindApprovalDecision, own)

	request = world.put(world.requesterId, testDeliverPublish(t, world.requesterId), "")
	own, other = approvals(request)
	expect("an approval read before its request", false, RecordKindApprovalDecision, own)
	expect("the request after it", true, RecordKindApproval, request.Bytes)
	expect("the next approver's", true, RecordKindApprovalDecision, other)

	request = world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.7"), "")
	own, _ = approvals(request)
	expect("a request that asks no grant", false, RecordKindApproval, request.Bytes)
	expect("its approval", false, RecordKindApprovalDecision, own)
}

// An admin answers in the team record, which a member's device does not read. The grant that the approval activated is
// in the network's log, which every device reads, so the member's card goes with it, and a request whose grant is not
// there stays.
func TestRequestWhoseGrantTheNetworkHoldsAsksNobody(t *testing.T) {
	for _, approverCount := range []int{1, 2} {
		world := newTestQuorumWorld(t)
		world.states.rule.count = approverCount
		answered := world.put(world.requesterId, testDeliverPublish(t, world.requesterId), "")
		waiting := world.put(world.requesterId, testDeliverPublish(t, world.requesterId), "")
		if !world.lists(answered.ApprovalId()) || !world.lists(waiting.ApprovalId()) {
			t.Fatalf("%d approvers: a request nobody answered is not listed", approverCount)
		}
		grantId := AclGrantId(answered.ApprovalId(), answered.Action.PayloadSha256())
		world.states.grantIds = append(world.states.grantIds, grantId[:])
		if world.lists(answered.ApprovalId()) {
			t.Errorf("%d approvers: a request whose grant stands is still listed", approverCount)
		}
		if !world.lists(waiting.ApprovalId()) {
			t.Errorf("%d approvers: another request went with it", approverCount)
		}
		if err := world.approve(answered); !errors.Is(err, ErrSidecarApprovalUnknown) {
			t.Errorf("%d approvers: an answer to a request whose grant stands: %v", approverCount, err)
		}
		if counts := world.activations(); len(counts) != 0 {
			t.Errorf("%d approvers: activated again: %v", approverCount, counts)
		}
	}
}

// An approver whose device is revoked while its approval still waits, for the second approver or to be used at all, is
// asked again on the member's other device. The activation embeds the new approval, never the revoked device's.
func TestApproverIsAskedAgainOnceItsDeviceIsRevoked(t *testing.T) {
	for _, test := range []struct {
		approverCount int
		otherApproved bool
		want          []int
	}{
		{approverCount: 2, want: []int{}},
		{approverCount: 2, otherApproved: true, want: []int{2}},
		{approverCount: 1, want: []int{1}},
	} {
		world := newTestQuorumWorld(t)
		world.states.rule.count = test.approverCount
		phone := world.spend.phone
		world.states.approvalCapable[[2]Id{phone, world.memberId}] = true
		request := world.put(world.requesterId, testDeliverPublish(t, world.requesterId), "")
		world.log.decisions = append(world.log.decisions,
			testQuorumDecision(t, world.spend, request, world.memberId, phone, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE))
		if test.otherApproved {
			world.otherApproves(request)
		}
		if world.lists(request.ApprovalId()) {
			t.Fatalf("%+v: a member who answered on the phone is asked again", test)
		}

		delete(world.states.approvalCapable, [2]Id{phone, world.memberId})
		delete(world.states.identityKeys, phone)
		if !world.lists(request.ApprovalId()) {
			t.Fatalf("%+v: with the phone revoked its member is not asked again", test)
		}
		if err := world.approve(request); err != nil {
			t.Fatal(err)
		}
		if counts := world.activations(); !slices.Equal(counts, test.want) {
			t.Errorf("%+v: the activations' approvals: %v", test, counts)
		}
		for _, post := range world.api.postsSoFar() {
			signed, activate := &bridge.Signed{}, &protocol.GrantActivate{}
			if proto.Unmarshal(post, signed) != nil || proto.Unmarshal(signed.GetBody(), activate) != nil {
				t.Fatal("a post that is no GrantActivate")
			}
			if slices.ContainsFunc(activate.GetDecisions(), func(decision *bridge.Signed) bool { return slices.Equal(decision.GetSignerId(), phone.Bytes()) }) {
				t.Errorf("%+v: the activation counts the revoked phone's approval", test)
			}
		}
		if world.lists(request.ApprovalId()) {
			t.Errorf("%+v: a member who answered again is asked a third time", test)
		}
	}
}

// The requester's log, answering every decision in order as the record does.
type testQuorumAnswers struct {
	*testApprovalLog
	approvalIdLater map[Id][][]byte
}

// The first of the decisions.
func (self *testQuorumAnswers) Decision(ctx context.Context, approvalId Id) (*StoredApprovalDecision, error) {
	decisions, err := self.Decisions(ctx, approvalId)
	if err != nil {
		return nil, err
	}
	return decisions[0], nil
}

// Every decision, in the order it was filed.
func (self *testQuorumAnswers) Decisions(ctx context.Context, approvalId Id) ([]*StoredApprovalDecision, error) {
	decisions := []*StoredApprovalDecision{}
	for _, storedSigned := range self.approvalIdLater[approvalId] {
		decision, err := ParseStoredApprovalDecision(storedSigned)
		if err != nil {
			return nil, err
		}
		decisions = append(decisions, decision)
	}
	if len(decisions) == 0 {
		return nil, ErrRecordApprovalPending
	}
	return decisions, nil
}

// A requester whose rule asks two approvers keeps waiting after the first: its approval is pending, its log is still
// asked, a restart included, and its gate answers pending beside the quorum's refusal and runs nothing. The second
// approval makes the set, which spends once; a denial between them refuses; what comes after the whole set changes
// nothing.
func TestRequesterWaitsForEveryApproverItsRuleAsks(t *testing.T) {
	approve, deny := protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY
	for _, denied := range []bool{false, true} {
		world := newTestApprovalWorld(t)
		member, other := world.spend.member, world.spend.other
		world.states.rule.count = 2
		world.states.rule.named = []Id{member, other}
		world.states.approvers = []Id{member, other}
		log := &testQuorumAnswers{testApprovalLog: world.log, approvalIdLater: map[Id][][]byte{}}
		world.args.Approvals = log
		stored := world.mailAction("someone@example.com")
		request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil))
		approvalId := request.ApprovalId()
		put := func(memberId Id, signerId Id, verdict protocol.ApprovalVerdict) {
			t.Helper()
			log.approvalIdLater[approvalId] = append(log.approvalIdLater[approvalId], testQuorumDecision(t, world.spend, request, memberId, signerId, verdict))
		}
		put(member, world.spend.phone, approve)
		for _, restarted := range []bool{false, true} {
			if restarted {
				world.open()
				world.args.Approvals = log
			}
			if err := world.inbox.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := world.status(approvalId); got != ApprovalStatusPending || !world.inbox.waits() {
				t.Fatalf("one of two approvals, restarted %t: status %s, waits %t", restarted, got, world.inbox.waits())
			}
			err := world.gate.Authorize(t.Context(), world.action(stored), nil)
			if waiting := world.pendingRequest(err); waiting.ApprovalId() != approvalId || SpendRefusalCodeOf(err) != SpendRefusalQuorum {
				t.Fatalf("one of two approvals, restarted %t: %v", restarted, err)
			}
		}
		if world.effect.runCount != 0 || world.log.filedCount() != 1 {
			t.Fatalf("one of two approvals ran the effect %d times and filed %d requests", world.effect.runCount, world.log.filedCount())
		}

		if denied {
			put(other, world.spend.otherDevice, deny)
			if err := world.inbox.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := world.gate.Authorize(t.Context(), world.action(stored), nil); !errors.Is(err, ErrApprovalDenied) {
				t.Errorf("approved by one and denied by the other: %v", err)
			}
			continue
		}
		put(other, world.spend.otherDevice, approve)
		put(world.spend.admin, world.spend.adminDevice, deny)
		if err := world.inbox.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := world.status(approvalId); got != ApprovalStatusApproved || world.inbox.waits() {
			t.Errorf("both approvals: status %s, waits %t", got, world.inbox.waits())
		}
		action := world.action(stored)
		if err := world.gate.Authorize(t.Context(), action, nil); err != nil || action.Outcome == nil || action.Outcome.State != ApprovalOutcomeDone || world.effect.runCount != 1 {
			t.Errorf("both approvals: %v, %+v, the effect ran %d times", err, action.Outcome, world.effect.runCount)
		}
	}
}

// An approver's device is revoked before its approval was used, with the other approver still missing, with both there,
// and under a rule that asks one. The requester's approval is pending again, and its gate says so beside what is wrong
// and runs nothing. It goes on asking its log, and the approver's second approval, from another device, makes the set
// without the first.
func TestRequesterWaitsAgainOnceAnApproversDeviceIsRevoked(t *testing.T) {
	approve := protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE
	for _, test := range []struct {
		approverCount int
		// when the other approver answers, neither where the rule asks one
		otherBefore bool
		otherAfter  bool
	}{
		{approverCount: 2, otherAfter: true},
		{approverCount: 2, otherBefore: true},
		{approverCount: 1},
	} {
		world := newTestApprovalWorld(t)
		member, other, phone := world.spend.member, world.spend.other, world.spend.phone
		tablet := testConfigId("spend vector tablet")
		world.spend.keys[tablet] = testConfigDeviceKey("spend vector " + tablet.String())
		world.states.rule.count = test.approverCount
		world.states.rule.named = []Id{member, other}
		world.states.approvers = []Id{member, other}
		log := &testQuorumAnswers{testApprovalLog: world.log, approvalIdLater: map[Id][][]byte{}}
		world.args.Approvals = log
		stored := world.mailAction("someone@example.com")
		request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil))
		approvalId := request.ApprovalId()
		put := func(memberId Id, signerId Id) {
			t.Helper()
			log.approvalIdLater[approvalId] = append(log.approvalIdLater[approvalId], testQuorumDecision(t, world.spend, request, memberId, signerId, approve))
			if err := world.inbox.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		put(member, phone)
		if test.otherBefore {
			put(other, world.spend.otherDevice)
		}

		delete(world.states.approvalCapable, [2]Id{phone, member})
		delete(world.states.identityKeys, phone)
		if test.otherAfter {
			put(other, world.spend.otherDevice)
		}
		err := world.gate.Authorize(t.Context(), world.action(stored), nil)
		if waiting := world.pendingRequest(err); waiting.ApprovalId() != approvalId || SpendRefusalCodeOf(err) != SpendRefusalSigner {
			t.Fatalf("%+v: with the phone revoked: %v", test, err)
		}
		if got := world.status(approvalId); got != ApprovalStatusPending || world.effect.runCount != 0 {
			t.Fatalf("%+v: with the phone revoked: status %s, the effect ran %d times", test, got, world.effect.runCount)
		}

		world.states.identityKeys[tablet] = testIdentityPublicKey(world.spend.keys[tablet])
		world.states.approvalCapable[[2]Id{tablet, member}] = true
		put(member, tablet)
		if got := world.status(approvalId); got != ApprovalStatusApproved || world.inbox.waits() {
			t.Fatalf("%+v: approved again: status %s, waits %t", test, got, world.inbox.waits())
		}
		action := world.action(stored)
		if err := world.gate.Authorize(t.Context(), action, nil); err != nil || action.Outcome == nil || action.Outcome.State != ApprovalOutcomeDone || world.effect.runCount != 1 {
			t.Errorf("%+v: approved again: %v, %+v, the effect ran %d times", test, err, action.Outcome, world.effect.runCount)
		}
	}
}

// A public name asks for an admin among its approvers, and the admin at the asking computer approves with its unlock. The
// requester keeps that approval as it reads its log and runs the action on it alone, where another approver answered
// before as well. One that the rule counts only with others is passed over, and the request goes on waiting.
func TestRequesterTakesAnUnlockWhereItsRuleAsksAnAdmin(t *testing.T) {
	for _, test := range []struct {
		name        string
		count       int
		named       func(world *testSpendWorld) []Id
		otherBefore bool
		runs        bool
	}{
		{name: "the admin alone", count: 1, named: func(world *testSpendWorld) []Id { return []Id{world.member} }, runs: true},
		{name: "after another approver", count: 1, named: func(world *testSpendWorld) []Id { return []Id{world.member, world.other} }, otherBefore: true, runs: true},
		{name: "an admin the rule doesn't name", count: 1, named: func(world *testSpendWorld) []Id { return []Id{world.other} }},
		{name: "one of two", count: 2, named: func(world *testSpendWorld) []Id { return []Id{world.member, world.other} }},
	} {
		world := newTestApprovalWorld(t)
		rule := world.states.rule
		rule.count, rule.named, rule.adminNeeded, rule.admins = test.count, test.named(world.spend), true, []Id{world.spend.member}
		world.states.approvers = []Id{world.spend.member, world.spend.other}
		log := &testQuorumAnswers{testApprovalLog: world.log, approvalIdLater: map[Id][][]byte{}}
		world.args.Approvals = log
		stored := world.mailAction("someone@example.com")
		request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil))
		approvalId := request.ApprovalId()
		put := func(storedSigned []byte) {
			t.Helper()
			log.approvalIdLater[approvalId] = append(log.approvalIdLater[approvalId], storedSigned)
			if err := world.inbox.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if test.otherBefore {
			put(testQuorumDecision(t, world.spend, request, world.spend.other, world.spend.otherDevice, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE))
			if got := world.status(approvalId); got != ApprovalStatusPending {
				t.Fatalf("%s: before the unlock: status %s", test.name, got)
			}
		}
		put(testUnlockDecision(t, world.spend, request))

		want, wantRuns := ApprovalStatusPending, 0
		if test.runs {
			want, wantRuns = ApprovalStatusApproved, 1
		}
		if got := world.status(approvalId); got != want || world.inbox.waits() == test.runs {
			t.Errorf("%s: status %s, waits %t, want %s", test.name, got, world.inbox.waits(), want)
		}
		action := world.action(stored)
		err := world.gate.Authorize(t.Context(), action, nil)
		if world.effect.runCount != wantRuns || (err == nil) != test.runs {
			t.Errorf("%s: %v, the effect ran %d times, want %d", test.name, err, world.effect.runCount, wantRuns)
		}
		if !test.runs && world.pendingRequest(err).ApprovalId() != approvalId {
			t.Errorf("%s: another request was filed", test.name)
		}
		if admitted := approvalUnlockAdmitted(world.states, stored, world.spend.laptop, world.spend.member, world.clock.Now()); (admitted == nil) != test.runs {
			t.Errorf("%s: the computer offers its unlock: %v", test.name, admitted)
		}
	}
}
