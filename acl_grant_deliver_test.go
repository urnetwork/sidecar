//go:build !ios_extension

// §16.8's return of a requested grant to a requester that reads no vault: the approver's device files the activation of
// a tagged or ephemeral sidecar's grant and of nothing else; every verifier takes it from that device; the requester
// finds the approval it embeds in the log it follows, folded or not; and the requester's poll keeps that approval, so
// its action spends once.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A publish of blog.example asked by requester, which seals nothing, so any device renders it whole.
func testDeliverPublish(t *testing.T, requester Id) *StoredCanonicalAction {
	t.Helper()
	return buildTestAction(t, &protocol.CanonicalAction{
		Kind: uint32(SidecarActionPublish), Host: aclGrantFileHost, Port: 443,
		Audience: uint32(protocol.AclAudience_ACL_AUDIENCE_MEMBERS), AppMode: uint32(protocol.AclAppMode_ACL_APP_MODE_HTTP),
		RuleId: testConfigId("deliver rule").Bytes(), Subject: requester.Bytes(),
		GrantDst: []string{"dns:" + aclGrantFileHost, "sock:" + aclGrantFileSocket}, GrantAllow: []string{"publish", "listen"},
	})
}

// The approver's device posts the GrantActivate of a tagged or unconsented ephemeral requester's grant, and of a member
// device's whose request is in the team record, which it does not read, the approval it filed embedded as filed. It posts
// nothing for a denial, for an action that asks no grant or for a device that reads the log itself; a post whose answer
// was lost is kept, and one the network refused says so.
func TestApproverActivatesTheGrantOfARequesterThatReadsNoVault(t *testing.T) {
	cases := []struct {
		name      string
		tagged    bool
		ephemeral bool
		consented bool
		unread    bool
		noGrant   bool
		decision  string
		answer    string
		posts     int
		err       error
	}{
		{name: "a tagged requester", tagged: true, ephemeral: true, decision: SidecarDecisionApprove, answer: "ok", posts: 1},
		{name: "an ephemeral requester no member consented to", ephemeral: true, decision: SidecarDecisionApprove, answer: "ok", posts: 1},
		{name: "an ephemeral device of the member", ephemeral: true, consented: true, decision: SidecarDecisionApprove},
		{name: "a device of the member", consented: true, decision: SidecarDecisionApprove},
		{name: "a device of the member that does not read the log", consented: true, unread: true, decision: SidecarDecisionApprove, answer: "ok", posts: 1},
		{name: "a denial in a log its device does not read", consented: true, unread: true, decision: SidecarDecisionDeny},
		{name: "an action that asks no grant in a log its device does not read", consented: true, unread: true, noGrant: true, decision: SidecarDecisionApprove},
		{name: "a denial", tagged: true, decision: SidecarDecisionDeny},
		{name: "an action that asks no grant", tagged: true, noGrant: true, decision: SidecarDecisionApprove},
		{name: "a post whose answer was lost", tagged: true, decision: SidecarDecisionApprove, answer: "lost", posts: 1},
		{name: "a post the network refused", tagged: true, decision: SidecarDecisionApprove, answer: "refused", posts: 1, err: ErrApprovalNotActivated},
	}
	for _, c := range cases {
		world := newTestApproverWorld(t)
		deltaApi := &testDeltaApi{answers: []string{c.answer}}
		api, err := newSidecarApi(world.sidecar.settings, deltaApi, world.sidecar.clock.Now)
		if err != nil {
			t.Fatal(err)
		}
		api.SetByJwt("a-synthetic-client-token-for-the-deliver-tests")
		world.sidecar.sidecarApi = api
		requester := &AclSidecar{Row: &bridge.SidecarRow{SidecarId: world.requesterId.Bytes()}, Ephemeral: c.ephemeral}
		if c.tagged {
			requester.TagIds = []Id{testConfigId("deliver tag")}
		} else {
			requester.MemberId = world.memberId
		}
		world.authority.stateLock.Lock()
		world.authority.sidecars[world.requesterId] = requester
		if c.consented {
			world.authority.consents[[2]Id{world.requesterId, world.memberId}] = true
		}
		world.authority.stateLock.Unlock()
		action := testDeliverPublish(t, world.requesterId)
		if c.noGrant {
			action = testApproverDnsSet(t, "198.51.100.7")
		}
		if c.unread {
			world.approver = NewApprovalApprover(world.sidecar, &testQuorumLog{testApproverLog: world.log})
		}
		request := world.put(world.requesterId, action, "")

		err = world.approver.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: c.decision, RequestSha256: request.Sha256Hex()}, SidecarActConfirmed, nil)
		if !errors.Is(err, c.err) || (c.err == nil && err != nil) {
			t.Errorf("%s: %v, want %v", c.name, err, c.err)
		}
		if world.decisionCount() != 1 {
			t.Errorf("%s: %d decisions filed", c.name, world.decisionCount())
			continue
		}
		posts := deltaApi.postsSoFar()
		if len(posts) != c.posts {
			t.Errorf("%s: %d statements posted, want %d", c.name, len(posts), c.posts)
			continue
		}
		for _, post := range posts {
			signed := &bridge.Signed{}
			activate := &protocol.GrantActivate{}
			if err := proto.Unmarshal(post, signed); err != nil {
				t.Fatal(err)
			}
			if err := proto.Unmarshal(signed.GetBody(), activate); err != nil {
				t.Fatal(err)
			}
			grantId := AclGrantId(request.ApprovalId(), action.PayloadSha256())
			if signed.GetType() != uint32(bridge.SignedType_SIGNED_GRANT_ACTIVATE) || recordIdOf(signed.GetSignerId()) != world.sidecar.currentIdentity().SidecarId ||
				!bytes.Equal(activate.GetGrantId(), grantId[:]) || !bytes.Equal(activate.GetCanonicalAction(), action.Bytes) || len(activate.GetDecisions()) != 1 {
				t.Fatalf("%s: posted %v", c.name, activate)
			}
			embedded, err := ParseSignedApprovalDecision(activate.GetDecisions()[0])
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(embedded.Bytes, world.lastDecision().Bytes) {
				t.Errorf("%s: the activation embeds another decision than the one filed", c.name)
			}
		}
	}
}

// A tagged worker's forward to its sponsor's device, activated by that device under §16.6's own spend check: the log
// takes it, the worker's reach follows, and the worker reads the sponsor's approval back from the log it follows.
func TestLogTakesAGrantItsApproverActivates(t *testing.T) {
	net := newTestSpendNet(t)
	net.log.settings.AclSpendCheck = NewSpendCheck(nil)
	worker := net.otherWorker("deliver worker")
	ruleId := testConfigId("deliver directory rule").Bytes()
	net.withDirectoryRule(ruleId)
	grant := testSpendGrantAction(t, ruleId, worker.sidecarId, aclTestDst(net.otherDevice.sidecarId))
	approvalId := NewId()
	decision := net.deviceDecision(net.otherDevice, grant, approvalId, net.other, worker.sidecarId)
	grantId := AclGrantId(approvalId, grant.PayloadSha256())
	engine := NewAclEngine(worker.sidecarId, nil, nil, nil)
	if engine.holdsGrant(grantId[:]) || net.log.grantApprovals(grantId[:]) != nil {
		t.Fatal("a grant held before any state or activation")
	}

	net.mustPost(net.otherDevice, bridge.SignedType_SIGNED_GRANT_ACTIVATE, testSpendGrantActivate(net.header(), grant, decision))
	if err := engine.Install(net.acl(), nil); err != nil {
		t.Fatal(err)
	}
	if !engine.holdsGrant(grantId[:]) {
		t.Error("the worker's engine does not hold the grant its sponsor activated")
	}
	if !net.acl().Reach(AclSidecarSubject(worker.sidecarId), AclSidecarSubject(net.otherDevice.sidecarId), time.UnixMilli(net.timeMs)).Allowed {
		t.Error("the activated grant does not reach")
	}
	approvals := net.log.grantApprovals(grantId[:])
	if len(approvals) != 1 {
		t.Fatalf("%d approvals in the log, want one", len(approvals))
	}
	if read, err := ParseStoredApprovalDecision(approvals[0]); err != nil || !bytes.Equal(read.Bytes, decision.Bytes) {
		t.Errorf("the approval read back: %v", err)
	}
	another := AclGrantId(NewId(), grant.PayloadSha256())
	if net.log.grantApprovals(another[:]) != nil {
		t.Error("another grant's approvals answered")
	}
}

// Once a base folds the activation, its approvals are read from the records the base's head holds, the same bytes.
func TestActivationApprovalsOutliveTheirFold(t *testing.T) {
	net := newTestBridgeGrantNet(t)
	grantId := net.activate("delivered", net.routeGrantAction(&protocol.CanonicalActionDetail{Cidrs: []string{"192.168.7.0/25"}}, net.timeMs+60*60*1000, nil))
	kept := net.log.grantApprovals(grantId)
	if len(kept) != 1 {
		t.Fatalf("%d approvals in the log, want one", len(kept))
	}
	net.foldLedger(net.n, nil)
	folded := configHeadGrantApprovals(net.grantViewOf(net.log, true).head, grantId)
	if len(folded) != 1 || !bytes.Equal(folded[0], kept[0]) {
		t.Errorf("%d approvals in the head's records", len(folded))
	}
	if configHeadGrantApprovals(net.grantViewOf(net.log, true).head, testConfigId("no grant").Bytes()) != nil {
		t.Error("another grant's approvals answered")
	}

	// the requester's client reads them there once its log has dropped the entry with the bases since
	net.foldLedger(net.n, nil)
	if net.log.grantApprovals(grantId) != nil {
		t.Fatal("the log still keeps the activation")
	}
	heads := &aclTestHeadReader{head: net.heads[net.log.State().Base().GetConfigVersion()], read: make(chan struct{}, 1)}
	client := &ConfigClient{args: &ConfigClientArgs{Heads: heads}}
	client.configLog.Store(net.log)
	client.keptState.Store(net.log.State())
	if approvals := client.grantApprovals(t.Context(), grantId); len(approvals) != 1 || !bytes.Equal(approvals[0], kept[0]) {
		t.Errorf("%d approvals once the log dropped the entry", len(approvals))
	}
}

// The approval log of a requester that reads no vault: it files, and reads nothing back.
type testDepositOnlyLog struct {
	*testApprovalLog
}

// Nothing: this requester reads no answer back.
func (self *testDepositOnlyLog) Decision(ctx context.Context, approvalId Id) (*StoredApprovalDecision, error) {
	return nil, ErrRecordApprovalUndeliverable
}

// Refused: this requester's record is not its own to change.
func (self *testDepositOnlyLog) Cancels(ctx context.Context, approvalId Id) ([][]byte, error) {
	return nil, ErrRecordApprovalUndeliverable
}

// The approvals of the activations a test's log holds, by approval.
type testActivations map[Id][][]byte

// The approvals set for approvalId, whatever the action.
func (self testActivations) ActivationApprovals(ctx context.Context, approvalId Id, action *StoredCanonicalAction) [][]byte {
	return self[approvalId]
}

// A requester that reads no vault waits while its network's log holds no activation of its request, keeps no approval
// there that does not verify, and with the approver's spends its action once.
func TestPollTakesTheApprovalAnActivationEmbeds(t *testing.T) {
	world := newTestApprovalWorld(t)
	world.args.Approvals = &testDepositOnlyLog{testApprovalLog: world.log}
	stored := world.mailAction("someone@example.com")
	request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil))
	expect := func(name string, want ApprovalStatusState) {
		t.Helper()
		if err := world.inbox.Poll(t.Context()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := world.status(request.ApprovalId()); got != want {
			t.Errorf("%s: status %s, want %s", name, got, want)
		}
	}
	expect("with no activations to read", ApprovalStatusPending)
	activations := testActivations{}
	world.args.Activations = activations
	expect("before the activation", ApprovalStatusPending)

	forged := &bridge.Signed{}
	if err := proto.Unmarshal(world.approve(request), forged); err != nil {
		t.Fatal(err)
	}
	forged.Signature[0] ^= 1
	forgedBytes, err := proto.Marshal(forged)
	if err != nil {
		t.Fatal(err)
	}
	activations[request.ApprovalId()] = [][]byte{forgedBytes}
	expect("with an approval that does not verify", ApprovalStatusPending)

	activations[request.ApprovalId()] = [][]byte{world.approve(request)}
	expect("with the approver's approval", ApprovalStatusApproved)
	for range 2 {
		action := world.action(stored)
		if err := world.gate.Authorize(t.Context(), action, nil); err != nil {
			t.Fatal(err)
		}
		if action.Outcome == nil || action.Outcome.State != ApprovalOutcomeDone {
			t.Errorf("the outcome: %+v", action.Outcome)
		}
	}
	if world.effect.runCount != 1 {
		t.Errorf("the effect ran %d times", world.effect.runCount)
	}
}

// A device that stopped after it filed its approval, or whose activation the network refused, files the activation once
// its logs are read again, a restart included, and no more once the network's log holds the grant.
func TestApprovedGrantIsActivatedAfterARestart(t *testing.T) {
	for _, refused := range []bool{false, true} {
		world := newTestQuorumWorld(t)
		world.states.rule.count = 1
		request := world.put(world.requesterId, testDeliverPublish(t, world.requesterId), "")
		posted := 0
		if refused {
			world.api.answers = []string{"refused"}
			if err := world.approve(request); !errors.Is(err, ErrApprovalNotActivated) {
				t.Fatalf("a refused activation: %v", err)
			}
			posted = 1
		} else {
			// a log that says nothing of its approvals files the decision alone, as a device that stopped there did
			stopped := NewApprovalApprover(world.sidecar, world.log)
			if err := stopped.Decide(t.Context(), request.ApprovalId(), testShownApproval(request), SidecarActConfirmed, nil); err != nil {
				t.Fatal(err)
			}
		}
		if counts := world.activations(); len(counts) != posted {
			t.Fatalf("refused %t: before the restart the activations' approvals are %v", refused, counts)
		}
		watch := newGrantActivationWatch(world.sidecar, nil, func() (*ApprovalApprover, error) { return world.approver, nil })
		if left, err := watch.round(t.Context()); left || err != nil || len(world.activations()) != posted+1 {
			t.Fatalf("refused %t: after the restart: left %t, %v, %v", refused, left, err, world.activations())
		}
		grantId := AclGrantId(request.ApprovalId(), request.Action.PayloadSha256())
		world.states.grantIds = [][]byte{grantId[:]}
		again := newGrantActivationWatch(world.sidecar, nil, func() (*ApprovalApprover, error) { return world.approver, nil })
		if left, err := again.round(t.Context()); left || err != nil || len(world.activations()) != posted+1 {
			t.Errorf("refused %t: with the grant held: left %t, %v, %v", refused, left, err, world.activations())
		}
	}
}

// A requester that reads its member's vault finds no admin's decision there, which is in the team record. It takes the
// approval from the activation its network's log holds.
func TestPollTakesAnActivationWhileItsOwnLogHoldsNoDecision(t *testing.T) {
	world := newTestApprovalWorld(t)
	activations := testActivations{}
	world.args.Activations = activations
	stored := world.mailAction("someone@example.com")
	request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil))
	if err := world.inbox.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := world.status(request.ApprovalId()); got != ApprovalStatusPending {
		t.Fatalf("before the activation: %s", got)
	}
	activations[request.ApprovalId()] = [][]byte{world.approve(request)}
	if err := world.inbox.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := world.status(request.ApprovalId()); got != ApprovalStatusApproved {
		t.Fatalf("after the activation: %s", got)
	}
	if err := world.gate.Authorize(t.Context(), world.action(stored), nil); err != nil || world.effect.runCount != 1 {
		t.Errorf("the next call: %v, the effect ran %d times", err, world.effect.runCount)
	}
}

// An authority whose log is held at a feature this release lacks, which an update or the network's next base ends.
func testHeldAuthority() SidecarAuthority {
	client := &ConfigClient{}
	client.startFork.Store(&ConfigForkError{UpgradeRequired: AuthFeatureAgentRepos})
	return &ConfigAuthority{client: client}
}

// The approver fixture's clock, which notes each wait that is set and never ends one.
type testActivationClock struct {
	*identityTestClock
	// the waits set and not stopped
	waits map[int]time.Duration
	count int
}

// Notes the wait and never ends it; stopping it forgets it.
func (self *testActivationClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	self.count += 1
	number := self.count
	self.waits[number] = timeout
	return func() bool {
		delete(self.waits, number)
		return true
	}
}

// A device that may sign nothing for a while, suspended, its log held or its store locked, goes on looking for the
// activation that its approval left, after a wait that doubles up to its limit, and files it once it may again. One whose
// request has expired by then looks no more.
func TestOwedActivationOutlastsWhatKeepsItsDeviceFromIt(t *testing.T) {
	for _, keptBy := range []string{"a suspension", "a held log", "a locked store"} {
		world := newTestQuorumWorld(t)
		world.states.rule.count = 1
		mcpSettings := world.sidecar.settings.Mcp
		mcpSettings.ApprovalActivateRetryWait, mcpSettings.ApprovalActivateRetryLimit = 10*time.Minute, 15*time.Minute
		clock := &testActivationClock{identityTestClock: world.sidecar.clock.(*identityTestClock), waits: map[int]time.Duration{}}
		world.sidecar.clock = clock
		var approverErr error
		keeps := func(kept bool) {
			switch keptBy {
			case "a suspension":
				world.authority.stateLock.Lock()
				defer world.authority.stateLock.Unlock()
				world.authority.consents[[2]Id{world.sidecar.currentIdentity().SidecarId, world.memberId}] = !kept
			case "a held log":
				if kept {
					world.sidecar.setAuthority(testHeldAuthority())
				} else {
					world.sidecar.setAuthority(world.authority)
				}
			default:
				approverErr = nil
				if kept {
					approverErr = ErrSidecarStoreLocked
				}
			}
		}
		request := world.put(world.requesterId, testDeliverPublish(t, world.requesterId), "")
		world.api.answers = []string{"refused"}
		if err := world.approve(request); !errors.Is(err, ErrApprovalNotActivated) {
			t.Fatalf("%s: a refused activation: %v", keptBy, err)
		}
		watch := newGrantActivationWatch(world.sidecar, nil, func() (*ApprovalApprover, error) { return world.approver, approverErr })
		round := func(name string, posted int, waits ...time.Duration) {
			t.Helper()
			left, err := watch.round(t.Context())
			if left || err != nil || len(world.activations()) != posted {
				t.Fatalf("%s, %s: left %t, %v, %d posts, want %d", keptBy, name, left, err, len(world.activations()), posted)
			}
			if got := slices.Collect(maps.Values(clock.waits)); !slices.Equal(got, waits) {
				t.Fatalf("%s, %s: the next round is after %v, want %v", keptBy, name, got, waits)
			}
		}
		keeps(true)
		round("the first round", 1, 10*time.Minute)
		round("the round after", 1, 15*time.Minute)
		keeps(false)
		round("once it may sign", 2, 10*time.Minute)
		if keptBy == "a locked store" {
			// which says nothing of a request that expired either
			continue
		}
		keeps(true)
		round("kept from it again", 2, 10*time.Minute)
		world.log.stateLock.Lock()
		world.log.pending = nil
		world.log.stateLock.Unlock()
		round("past the request's end", 2)
	}
}

// An activation the network goes on refusing is filed again by the running device, after a wait that doubles up to its
// limit, and with nothing asked in between; no more once the log holds the grant or the request has expired.
func TestRefusedActivationIsFiledAgain(t *testing.T) {
	for _, expires := range []bool{false, true} {
		world := newTestQuorumWorld(t)
		world.states.rule.count = 1
		mcpSettings := world.sidecar.settings.Mcp
		mcpSettings.ApprovalActivateRetryWait, mcpSettings.ApprovalActivateRetryLimit = 10*time.Minute, 15*time.Minute
		clock := &testActivationClock{identityTestClock: world.sidecar.clock.(*identityTestClock), waits: map[int]time.Duration{}}
		world.sidecar.clock = clock
		request := world.put(world.requesterId, testDeliverPublish(t, world.requesterId), "")
		world.api.answers = []string{"refused", "refused", "refused", "refused"}
		if err := world.approve(request); !errors.Is(err, ErrApprovalNotActivated) {
			t.Fatalf("a refused activation: %v", err)
		}
		watch := newGrantActivationWatch(world.sidecar, nil, func() (*ApprovalApprover, error) { return world.approver, nil })
		round := func(name string, posted int, waits ...time.Duration) {
			t.Helper()
			left, err := watch.round(t.Context())
			if left || err != nil || len(world.activations()) != posted {
				t.Fatalf("expires %t, %s: left %t, %v, %d posts, want %d", expires, name, left, err, len(world.activations()), posted)
			}
			if got := slices.Collect(maps.Values(clock.waits)); !slices.Equal(got, waits) {
				t.Fatalf("expires %t, %s: the next round is after %v, want %v", expires, name, got, waits)
			}
		}
		round("the first round", 2, 10*time.Minute)
		clock.advance(10*time.Minute - time.Second)
		round("before its wait has passed", 2, time.Second)
		clock.advance(time.Second)
		round("after its wait", 3, 15*time.Minute)
		clock.advance(10 * time.Minute)
		round("before the longest wait has passed", 3, 5*time.Minute)
		clock.advance(5 * time.Minute)
		round("after the longest wait", 4, 15*time.Minute)
		if expires {
			// the request's hour is over, and its log lists it no more
			world.log.stateLock.Lock()
			world.log.pending = nil
			world.log.stateLock.Unlock()
		} else {
			grantId := AclGrantId(request.ApprovalId(), request.Action.PayloadSha256())
			world.states.grantIds = [][]byte{grantId[:]}
		}
		clock.advance(15 * time.Minute)
		round("with nothing owed", 4)
	}
}
