//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// Every line a Sidecar logs, joined.
type testApprovalHostLog struct {
	Logger
	stateLock sync.Mutex
	lines     []string
}

func newTestApprovalHostLog() *testApprovalHostLog {
	return &testApprovalHostLog{Logger: NewNoopLogger()}
}

func (self *testApprovalHostLog) add(format string, args ...any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lines = append(self.lines, fmt.Sprintf(format, args...))
}

func (self *testApprovalHostLog) Infof(format string, args ...any)    { self.add(format, args...) }
func (self *testApprovalHostLog) Warningf(format string, args ...any) { self.add(format, args...) }
func (self *testApprovalHostLog) Errorf(format string, args ...any)   { self.add(format, args...) }

func (self *testApprovalHostLog) all() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.lines)
}

// An enrolled Sidecar with a follower over its network's own log, as one that is about to stand.
func newTestApprovalHost(t *testing.T) (*Sidecar, *SidecarConfigFollower, *AclEngine, *ConfigClient) {
	t.Helper()
	net := newTestConfigNet(t)
	instance, _, _ := enrolledInstance(t)
	enrollTestNetwork(t, instance, net.networkId)
	device := net.owner.sidecarId
	owner := &Sidecar{instance: instance, networkId: &net.networkId, settings: validSidecarSettings(), log: newTestApprovalHostLog(), clock: RealClock{}}
	owner.identity = &SidecarIdentity{SidecarId: device, NetworkId: net.networkId, ClientId: NewId(), Generation: 1, IdentityPublicKey: net.owner.publicKey()}
	config := &ConfigClient{}
	config.configLog.Store(net.log)
	engine := NewAclEngine(device, nil, nil, nil)
	rows, err := config.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Install(rows, nil); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	follower := &SidecarConfigFollower{
		sidecar: owner, state: NewMonitorValue(SidecarConfigFollowerStanding), client: config, aclEngine: engine, ctx: ctx, cancel: cancel,
		clock: owner.clock, log: owner.log,
	}
	owner.configFollower.Store(follower)
	return owner, follower, engine, config
}

// A follower's host has the gate with its authority and no longer: a grant's kinds can be asked, a kind no part here
// does is still refused by its reason, and with the authority gone every kind is. It is the same on ur.io's page.
func TestAFollowersHostHasTheGateWithItsAuthority(t *testing.T) {
	owner, follower, engine, config := newTestApprovalHost(t)
	refused := func(when string) {
		t.Helper()
		for _, kind := range SidecarOutwardKinds() {
			if err := owner.OutwardActionReady(kind); !errors.Is(err, ErrSidecarGateDenied) || SidecarRefusalIdOf(err) != SidecarRefusalNotReady {
				t.Fatalf("%s, kind %d: %v", when, kind, err)
			}
		}
	}
	refused("before")
	for range 2 {
		gone := 0
		remove, serve := follower.hostApprovals(engine, config, func() {
			if err := owner.OutwardActionReady(SidecarActionForward); !errors.Is(err, ErrSidecarGateDenied) {
				t.Errorf("the gate outlived its authority: %v", err)
			}
			gone += 1
		})
		done := make(chan struct{})
		go func() {
			defer close(done)
			serve()
		}()
		for _, kind := range []SidecarActionKind{SidecarActionForward, SidecarActionAccessRequest} {
			if err := owner.OutwardActionReady(kind); err != nil {
				t.Fatalf("kind %d: %v", kind, err)
			}
		}
		if err := owner.OutwardActionReady(SidecarActionPublish); !errors.Is(err, ErrApprovalNoLookup) || SidecarRefusalIdOf(err) != SidecarRefusalNotReady {
			t.Fatalf("a kind that nothing here does: %v", err)
		}
		if err := owner.OutwardActionReady(SidecarActionKind(99)); !errors.Is(err, ErrSidecarActionInvalid) {
			t.Fatalf("no kind: %v", err)
		}
		remove()
		<-done
		if gone != 1 {
			t.Fatalf("the authority went %d times", gone)
		}
		refused("after")
	}
}

// With the gate come the lookups of the network's zone, from its own client, so a write there that a person approved can
// be spent; with it they go. A device with no such client asks for none.
func TestAFollowersHostLooksUpWritesToItsZone(t *testing.T) {
	kinds := []SidecarActionKind{SidecarActionDnsSet, SidecarActionDnsDelete}
	owner, follower, engine, config := newTestApprovalHost(t)
	remove, _ := follower.hostApprovals(engine, config, func() {})
	for _, kind := range kinds {
		if err := owner.OutwardActionReady(kind); !errors.Is(err, ErrApprovalNoLookup) {
			t.Fatalf("with no client, kind %d: %v", kind, err)
		}
	}
	remove()
	owner.sidecarApi = newTestSidecarApi(t, answerWith(503, `{}`))
	remove, _ = follower.hostApprovals(engine, config, func() {})
	for _, kind := range kinds {
		if err := owner.OutwardActionReady(kind); err != nil {
			t.Fatalf("kind %d: %v", kind, err)
		}
	}
	remove()
	for _, kind := range kinds {
		if owner.effectLookup(kind) != nil {
			t.Fatalf("kind %d is still looked up", kind)
		}
	}
}

// A host that starts before its network is known, as with a locked store, has neither the gate nor the zone's lookups:
// the gate's own next try brings both, with no new start.
func TestAFollowersHostLooksUpItsZoneOnceItsNetworkIsKnown(t *testing.T) {
	owner, follower, engine, config := newTestApprovalHost(t)
	owner.sidecarApi = newTestSidecarApi(t, answerWith(503, `{}`))
	clock := &testApprovalPollClock{recordTestClock: newRecordTestClock(), armed: make(chan testApprovalPollWait, 16)}
	owner.settings.Clock, owner.clock, follower.clock = clock, clock, clock
	awaitArmed := func(what string) testApprovalPollWait {
		t.Helper()
		select {
		case wait := <-clock.armed:
			return wait
		case <-time.After(30 * time.Second):
			t.Fatalf("%s waits for nothing", what)
			return testApprovalPollWait{}
		}
	}
	networkId := owner.networkId
	owner.networkId = nil
	remove, serve := follower.hostApprovals(engine, config, func() {})
	defer remove()
	if err := owner.OutwardActionReady(SidecarActionDnsSet); !errors.Is(err, ErrSidecarGateDenied) {
		t.Fatalf("with its network unknown: %v", err)
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		serve()
	}()
	defer func() {
		follower.cancel()
		<-served
	}()
	try := awaitArmed("a host without its network")
	func() {
		owner.stateLock.Lock()
		defer owner.stateLock.Unlock()
		owner.networkId = networkId
	}()
	try.due <- clock.Now()
	// once the gate stands its inbox runs, and arms its first poll
	awaitArmed("the gate's inbox")
	for _, kind := range []SidecarActionKind{SidecarActionDnsSet, SidecarActionDnsDelete, SidecarActionForward} {
		if err := owner.OutwardActionReady(kind); err != nil {
			t.Fatalf("kind %d, its network known: %v", kind, err)
		}
	}
}

// A gate that the host installed itself is kept, over the follower's coming and going.
func TestAFollowersHostKeepsAGateThatStands(t *testing.T) {
	owner, follower, engine, config := newTestApprovalHost(t)
	own := &testRecordingGate{}
	defer owner.InstallGate(own)()
	remove, serve := follower.hostApprovals(engine, config, func() {})
	serve()
	if owner.gate() != SidecarGate(own) {
		t.Fatal("the host's own gate was replaced")
	}
	remove()
	if owner.gate() != SidecarGate(own) {
		t.Fatal("the host's own gate went with the follower")
	}
}

// A use that an earlier run left open and whose end nothing can tell: the app's host stands all the same, does nothing
// itself, and the use stays spent for any other action.
func TestAnAppsHostLeavesAnUnseenUseSpent(t *testing.T) {
	world := newTestApprovalWorld(t)
	template := world.mailTemplate("a@example.com", "b@example.com", "c@example.com")
	request, decision := world.approvedTemplate(template, 2)
	world.reserveDirect(request, world.mailAction("a@example.com"))
	world.lookups[SidecarActionMail] = func(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
		return nil, errors.New("a@example.com: the server is away")
	}

	world.open()
	hosted := &hostedApprovals{gate: world.gate, log: newTestApprovalHostLog(), ctx: t.Context()}
	hosted.reconcile()
	if runs, _ := world.effect.counts(); runs != 0 {
		t.Fatalf("the reconcile did the act itself %d times", runs)
	}
	second := world.action(world.mailAction("b@example.com"))
	testGateExpectOutcome(t, "the use that is left", world.gate.Authorize(t.Context(), second, nil), second, ApprovalOutcomeDone)
	third := world.action(world.mailAction("c@example.com"))
	if err := world.gate.Authorize(t.Context(), third, testGateSigned(t, decision)); !errors.Is(err, ErrApprovalSpent) {
		t.Fatalf("another action took a use whose end nobody knows: %v", err)
	}
}

// Each refusal has its one reason, and the log holds that and the kind alone.
func TestARefusedActionIsLoggedByItsKindAndReason(t *testing.T) {
	owner, _, _ := newIdentityTestSidecar(t)
	log := newTestApprovalHostLog()
	owner.log = log
	for _, row := range []struct {
		answer error
		want   string
	}{
		{answer: ErrApprovalDenied, want: SidecarRefusalDenied},
		{answer: ErrApprovalExpired, want: SidecarRefusalExpired},
		{answer: ErrApprovalSpent, want: SidecarRefusalSpent},
		{answer: ErrApprovalCancelled, want: SidecarRefusalCancelled},
		{answer: ErrApprovalNoState, want: SidecarRefusalNotReady},
		{answer: ErrApprovalNoLookup, want: SidecarRefusalNotReady},
		{answer: ErrApprovalRefused, want: SidecarRefusalRefused},
		{answer: ErrSpendRefused, want: SidecarRefusalRefused},
		{answer: ErrSidecarGateDenied, want: SidecarRefusalRefused},
	} {
		remove := owner.InstallGate(&testRecordingGate{answer: fmt.Errorf("someone@example.com: %w", row.answer)})
		before := len(log.all())
		action := testSidecarAction(t, SidecarActionForward)
		err := owner.Authorize(t.Context(), action, nil)
		remove()
		if !errors.Is(err, row.answer) || SidecarRefusalIdOf(err) != row.want {
			t.Fatalf("%v reads %q, want %q", err, SidecarRefusalIdOf(err), row.want)
		}
		lines := log.all()[before:]
		if want := fmt.Sprintf("[approval]an action of kind %d was refused: %s", SidecarActionForward, row.want); len(lines) != 1 || lines[0] != want {
			t.Fatalf("logged %q, want %q", lines, want)
		}
	}
	// no gate at all, and a wait and an effect's own failure, which are no refusals
	if err := owner.Authorize(t.Context(), testSidecarAction(t, SidecarActionForward), nil); SidecarRefusalIdOf(err) != SidecarRefusalNotReady {
		t.Fatalf("no gate: %v", err)
	}
	before := len(log.all())
	for _, answer := range []error{&ApprovalPendingError{ApprovalId: NewId()}, errors.New("the server is away"), nil} {
		remove := owner.InstallGate(&testRecordingGate{answer: answer})
		err := owner.Authorize(t.Context(), testSidecarAction(t, SidecarActionForward), nil)
		remove()
		if !errors.Is(err, answer) || SidecarRefusalIdOf(err) != "" {
			t.Fatalf("%v reads %q", err, SidecarRefusalIdOf(err))
		}
	}
	if lines := log.all()[before:]; len(lines) != 0 {
		t.Fatalf("logged %q", lines)
	}
}

// Which cores host it: a native app's and the full page's, never a page that only reads its network.
func TestWhichReplicasHostTheGate(t *testing.T) {
	for _, row := range []struct {
		name                            string
		browserSignIn, pageConfigWrites bool
		want                            bool
	}{
		{name: "a native app", want: true},
		{name: "a full page", browserSignIn: true, pageConfigWrites: true, want: true},
		{name: "a page that reads", browserSignIn: true, want: false},
	} {
		if hosts := memberReplicaHostsApprovals(row.browserSignIn, row.pageConfigWrites); hosts != row.want {
			t.Errorf("%s: %t", row.name, hosts)
		}
	}
}

// Owner decision 1423. As a device goes over to another store its replica is closed and opened again, and the next one
// hosts the gate as the one before. An app's trusts the first genesis as a browser's sign-in does, and was opened again as
// one: from its first join on it hosted no gate, so its person's every outward act was refused (HOME-9).
func TestTheGateIsHostedAgainAfterAStoreJoin(t *testing.T) {
	for _, host := range []struct{ child, page bool }{{}, {child: true}, {page: true}} {
		synctest.Test(t, func(t *testing.T) {
			instance, enrollment := newTestEnrolledInstance(t)
			anchor := [32]byte{1}
			if err := persistSidecarAnchor(enrollment.secrets, &SidecarAnchor{GenesisSha256: anchor[:], Source: SidecarAnchorInvite}); err != nil {
				t.Fatal(err)
			}
			policy := SidecarForegroundSettings{ForegroundOnly: true, InitiallyPaused: true}
			local, _, _ := openForegroundTestInstance(t, instance, &enrollment.networkId, policy)
			awaitSidecarStatus(t, local, atStatus(SidecarStateOffline, 1))
			record, ok := local.networkRecordOf(enrollment.networkId)
			if !ok {
				t.Fatal("the device has no network record")
			}
			record.Child = host.child
			if err := instance.RecordNetwork(record); err != nil {
				t.Fatal(err)
			}
			replica, err := local.openMemberReplicaWithPageWriter(t.Context(), host.page, host.page)
			if err != nil {
				t.Fatal(err)
			}
			if !replica.follower.args.HostApprovals {
				t.Fatalf("%+v: the first replica hosts no gate", host)
			}
			if err := local.retireMemberReplicaForJoin(replica)(); err != nil {
				t.Fatal(err)
			}
			next := local.MemberReplica()
			if next == nil || next == replica {
				t.Fatalf("%+v: no replica was opened again", host)
			}
			if !next.follower.args.HostApprovals || next.trustFirstUse != replica.trustFirstUse || next.pageConfigWrites != host.page {
				t.Errorf("%+v: the next replica hosts the gate %t, trusts the first genesis %t and not %t", host,
					next.follower.args.HostApprovals, next.trustFirstUse, replica.trustFirstUse)
			}
		})
	}
}
