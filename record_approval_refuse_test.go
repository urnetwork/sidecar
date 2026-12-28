//go:build !ios_extension

// The person's no to what this computer's own agent asks (ApprovalApprover.refuseOwn): given in an app or by
// `ur approve --deny`, on any host it takes no unlock and no key, and it lasts as an approver's denial does. The same act
// of the same run and agent is refused and not filed again, after a restart too, and no later yes opens it. A request
// that was taken back or ran out refuses nothing, and neither does a cancel in the log. No program writes such a no.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A computer whose agent asks through the gate, and whose person answers there.
type testRefuseWorld struct {
	*testApprovalWorld
	person *testApproverWorld
}

func newTestRefuseWorld(t *testing.T) *testRefuseWorld {
	t.Helper()
	person := newTestApproverWorld(t)
	person.approver.unlockStates = func() (ApprovalStates, error) { return nil, errors.New("no policy") }
	world := &testRefuseWorld{testApprovalWorld: newTestApprovalWorld(t), person: person}
	// one computer of one member asks and answers, at one time
	hostId := person.sidecar.currentIdentity().SidecarId
	person.memberId = world.spend.member
	person.authority.stateLock.Lock()
	person.authority.sidecars[hostId] = &AclSidecar{Row: &bridge.SidecarRow{SidecarId: hostId.Bytes(), MemberId: person.memberId.Bytes()}, MemberId: person.memberId}
	person.authority.consents[[2]Id{hostId, person.memberId}] = true
	person.authority.stateLock.Unlock()
	// its cancels are signed under the id it has here
	world.spend.keys[hostId] = world.spend.keys[world.spend.laptop]
	world.spend.laptop = hostId
	world.clock.at = person.sidecar.clock.Now()
	world.spend.nowMs = world.clock.at.UnixMilli()
	world.restart()
	return world
}

func (self *testRefuseWorld) restart() {
	self.open()
	self.t.Cleanup(self.person.sidecar.InstallGate(self.gate))
}

// The request that recipient's mail waits on, in the log its person reads.
func (self *testRefuseWorld) ask(recipient string) *StoredApprovalRequest {
	self.t.Helper()
	request := self.pendingRequest(self.gate.Authorize(self.t.Context(), self.action(self.mailAction(recipient)), nil))
	self.show(request)
	return request
}

// Puts request in the log its person reads.
func (self *testRefuseWorld) show(request *StoredApprovalRequest) {
	self.person.log.stateLock.Lock()
	defer self.person.log.stateLock.Unlock()
	self.person.log.pending = append(self.person.log.pending,
		&RecordPendingApproval{LogId: self.person.vaultId, EntryId: NewId(), Request: request, RaisedAt: self.clock.Now()})
}

func (self *testRefuseWorld) deny(host ApprovalHost, request *StoredApprovalRequest) error {
	return self.person.approver.ForHost(host).Decide(self.t.Context(), request.ApprovalId(),
		&SidecarRequestDecision{Decision: SidecarDecisionDeny, RequestSha256: request.Sha256Hex()}, SidecarActConfirmed,
		func(countersignedBytes []byte) (*bridge.WebAuthnEvidence, error) {
			self.t.Error("a no asked for a key")
			return nil, errors.New("asked")
		})
}

// Windows' and Linux' app (app remote), ur with no key and with one (daemon), and a phone or a browser (app local).
func TestAPersonsNoOnTheAskingComputerLasts(t *testing.T) {
	for _, c := range []struct {
		name string
		host ApprovalHost
		key  bool
	}{{name: "windows and linux", host: ApprovalHostAppRemote, key: false}, {name: "windows and linux with a key", host: ApprovalHostAppRemote, key: true},
		{name: "ur", host: ApprovalHostDaemon, key: false}, {name: "ur with a key", host: ApprovalHostDaemon, key: true}, {name: "phone and browser", host: ApprovalHostAppLocal, key: true}} {
		t.Log(c.name)
		world := newTestRefuseWorld(t)
		if c.key {
			addTestPresenceKey(t, world.person.authority)
			world.person.authority.stateLock.Lock()
			world.person.authority.liveKeys[len(world.person.authority.liveKeys)-1].MemberId = world.person.memberId.Bytes()
			world.person.authority.stateLock.Unlock()
		}
		request := world.ask("someone@example.com")
		if err := world.deny(c.host, request); err != nil {
			t.Fatal(err)
		}
		if world.person.decisionCount() != 0 || len(world.person.log.cancels) != 1 {
			t.Errorf("%d decisions, %d cancels", world.person.decisionCount(), len(world.person.log.cancels))
		}
		filed := world.log.filedCount()
		refused := func(when string) {
			t.Helper()
			if err := world.gate.Authorize(t.Context(), world.action(world.mailAction("someone@example.com")), nil); !errors.Is(err, ErrApprovalDenied) {
				t.Errorf("%s, the same act: %v", when, err)
			}
			if got := world.status(request.ApprovalId()); got != ApprovalStatusDenied {
				t.Errorf("%s, the request is %s", when, got)
			}
		}
		refused("refused")
		world.restart()
		refused("after a restart")
		// its cancel went out once, and the poll has nothing left to tell
		if err := world.inbox.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		if told := world.log.withdrawnIds(); len(told) != 0 {
			t.Errorf("told again of %v", told)
		}
		// a yes that comes later opens nothing
		if _, err := world.inbox.Receive(t.Context(), world.approveOn(request, false, 1)); err != nil {
			t.Fatal(err)
		}
		refused("after a later yes")
		if _, effects := world.effect.counts(); effects != 0 || world.log.filedCount() != filed {
			t.Errorf("%d effects, %d filed after the no", effects, world.log.filedCount()-filed)
		}
		// the no is to this act of this run alone
		world.ask("other@example.com")
		again := world.action(world.mailAction("someone@example.com"))
		other := testConfigId("approval world other agent")
		again.AgentId = &other
		world.pendingRequest(world.gate.Authorize(t.Context(), again, nil))
	}
}

// A log that doesn't take the cancel leaves the no standing, and hears of it at a later poll.
func TestANoStandsWhileItsLogIsAway(t *testing.T) {
	world := newTestRefuseWorld(t)
	request := world.ask("someone@example.com")
	approver := world.person.approver.ForHost(ApprovalHostAppRemote)
	approver.log = &testAwayApproverLog{ApproverLog: world.person.log}
	if err := approver.Decide(t.Context(), request.ApprovalId(),
		&SidecarRequestDecision{Decision: SidecarDecisionDeny, RequestSha256: request.Sha256Hex()}, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	world.restart()
	if err := world.gate.Authorize(t.Context(), world.action(world.mailAction("someone@example.com")), nil); !errors.Is(err, ErrApprovalDenied) {
		t.Errorf("the same act: %v", err)
	}
	for range 2 {
		if err := world.inbox.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.restart()
	}
	if told := world.log.withdrawnIds(); !slices.Equal(told, []Id{request.ApprovalId()}) {
		t.Errorf("told of %v, want %s once", told, request.ApprovalId())
	}
}

// Files no cancel.
type testAwayApproverLog struct {
	ApproverLog
}

func (self *testAwayApproverLog) FileCancel(ctx context.Context, logId Id, storedSigned []byte) (*RecordEntryRef, error) {
	return nil, errors.New("away")
}

// What the asking agent took back, what ran out, and what the person took off the list without a no say nothing of a later
// request.
func TestOnlyTheNoRefusesALaterRequest(t *testing.T) {
	for _, c := range []struct {
		name string
		end  func(world *testRefuseWorld, request *StoredApprovalRequest)
		want ApprovalStatusState
	}{
		{name: "taken back", want: ApprovalStatusCancelled, end: func(world *testRefuseWorld, request *StoredApprovalRequest) {
			if err := world.inbox.Withdraw(world.runId, world.agentId, request.ApprovalId(), false); err != nil {
				t.Fatal(err)
			}
			// a no that comes after it changes nothing about it
			if err := world.deny(ApprovalHostAppRemote, request); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "ran out", want: ApprovalStatusExpired, end: func(world *testRefuseWorld, request *StoredApprovalRequest) {
			func() {
				world.clock.stateLock.Lock()
				defer world.clock.stateLock.Unlock()
				world.clock.at = time.UnixMilli(request.Request.GetNotAfterMillis()).Add(time.Minute)
			}()
			if kept, err := world.inbox.refuse(request); kept || err != nil {
				t.Errorf("a no to what ran out: %t, %v", kept, err)
			}
		}},
	} {
		world := newTestRefuseWorld(t)
		request := world.ask("someone@example.com")
		c.end(world, request)
		if got := world.status(request.ApprovalId()); got != c.want {
			t.Errorf("%s: the request is %s", c.name, got)
		}
		world.restart()
		anew := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction("someone@example.com")), nil))
		if anew.ApprovalId() == request.ApprovalId() {
			t.Errorf("%s: the old request answered", c.name)
		}
	}
	world := newTestRefuseWorld(t)
	request := world.ask("someone@example.com")
	if err := world.person.approver.Cancel(t.Context(), request.ApprovalId(), SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if got := world.status(request.ApprovalId()); got == ApprovalStatusDenied {
		t.Error("a cancel stands as a no")
	}
}

// A no on one screen while the yes to the same request is used: the act is done and the person is told that the no came too
// late, or it is refused and never runs. No cancel is filed over an act that ran.
func TestANoAgainstAUse(t *testing.T) {
	ran, refused := 0, 0
	check := func(world *testRefuseWorld, request *StoredApprovalRequest, useErr error, denyErr error) {
		t.Helper()
		_, effects := world.effect.counts()
		status, cancels := world.status(request.ApprovalId()), len(world.person.log.cancels)
		switch {
		case effects == 1 && useErr == nil && errors.Is(denyErr, ErrApprovalUsed) && errors.Is(denyErr, ErrSidecarApprovalUnknown) &&
			status == ApprovalStatusSpent && cancels == 0 && world.state(request.ApprovalId()).Cancel == nil:
			ran += 1
		case effects == 0 && (errors.Is(useErr, ErrApprovalDenied) || errors.Is(useErr, ErrApprovalCancelled)) && denyErr == nil &&
			status == ApprovalStatusDenied && cancels == 1:
			refused += 1
		default:
			t.Fatalf("%d effects, the use %v, the no %v, the request %s, %d cancels", effects, useErr, denyErr, status, cancels)
		}
	}
	use := func(world *testRefuseWorld, stored *StoredCanonicalAction) error {
		return world.gate.Authorize(t.Context(), world.action(stored), nil)
	}
	for _, first := range []string{"the use", "the no"} {
		world := newTestRefuseWorld(t)
		stored := world.mailAction("someone@example.com")
		request := world.approved(stored)
		world.show(request)
		var useErr, denyErr error
		if first == "the use" {
			useErr = use(world, stored)
			denyErr = world.deny(ApprovalHostAppRemote, request)
		} else {
			denyErr = world.deny(ApprovalHostAppRemote, request)
			useErr = use(world, stored)
		}
		check(world, request, useErr, denyErr)
	}
	if ran != 1 || refused != 1 {
		t.Fatalf("one after the other: %d ran, %d refused", ran, refused)
	}
	for range 60 {
		world := newTestRefuseWorld(t)
		stored := world.mailAction("someone@example.com")
		request := world.approved(stored)
		world.show(request)
		var group sync.WaitGroup
		start := make(chan struct{})
		var useErr, denyErr error
		group.Go(func() { <-start; useErr = use(world, stored) })
		group.Go(func() { <-start; denyErr = world.deny(ApprovalHostAppRemote, request) })
		close(start)
		group.Wait()
		check(world, request, useErr, denyErr)
	}
	t.Logf("%d ran, %d refused", ran, refused)

	// a template in use: the person is told so, and what it has left ends with a cancel, as before
	world := newTestRefuseWorld(t)
	request, _ := world.approvedTemplate(world.mailTemplate("a@example.com", "b@example.com"), 3)
	world.show(request)
	if err := use(world, world.mailAction("a@example.com")); err != nil {
		t.Fatal(err)
	}
	if err := world.deny(ApprovalHostAppRemote, request); !errors.Is(err, ErrApprovalUsed) || len(world.person.log.cancels) != 1 {
		t.Errorf("a template in use: %v, %d cancels", err, len(world.person.log.cancels))
	}
}

// The no is the person's: not an unconfirmed call's, not a program's, not one to other bytes under the same id, and the
// ledger takes none for a request it doesn't hold.
func TestNoProgramWritesTheNo(t *testing.T) {
	world := newTestRefuseWorld(t)
	request := world.ask("someone@example.com")
	approver := world.person.approver.ForHost(ApprovalHostAppRemote)
	deny := &SidecarRequestDecision{Decision: SidecarDecisionDeny, RequestSha256: request.Sha256Hex()}
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		if err := approver.Decide(t.Context(), request.ApprovalId(), deny, origin, nil); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("origin %d: %v", origin, err)
		}
	}
	if err := approver.Decide(withSidecarProgramCaller(t.Context()), request.ApprovalId(), deny, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActMode) {
		t.Errorf("a program: %v", err)
	}
	if err := approver.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionDeny}, SidecarActConfirmed, nil); !errors.Is(err, ErrApprovalNotShown) {
		t.Errorf("a no to nothing shown: %v", err)
	}
	other := proto.Clone(request.Request).(*protocol.ApprovalRequest)
	other.Summary = "other words"
	stored, err := proto.MarshalOptions{Deterministic: true}.Marshal(other)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := ParseStoredApprovalRequest(stored)
	if err != nil {
		t.Fatal(err)
	}
	unknown := world.person.put(world.spend.laptop, testApproverDnsSet(t, "198.51.100.7"), "")
	for name, shown := range map[string]*StoredApprovalRequest{"other bytes": changed, "never asked here": unknown} {
		if kept, err := world.inbox.refuse(shown); kept || err != nil {
			t.Errorf("%s: %t, %v", name, kept, err)
		}
	}
	if got := world.status(request.ApprovalId()); got != ApprovalStatusPending || world.state(request.ApprovalId()).Cancel != nil {
		t.Errorf("the request is %s", got)
	}
	if world.person.decisionCount() != 0 || len(world.person.log.cancels) != 0 {
		t.Error("something was filed")
	}
}
