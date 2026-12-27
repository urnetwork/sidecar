//go:build !sidecar_http && !js && !ios_extension

// What an app asks of the authorization log while another follow has it, as the follower's own of a store that hangs does
// for up to FollowTimeout (60 s): a call that has a limit of its own, as an app's 30 s, ends within it, and one that reads
// only what this device kept waits for nothing.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Runs call, which must answer while the test holds the log's follow.
func testConfigFollowHeld(t *testing.T, what string, call func() error) error {
	t.Helper()
	answered := make(chan error, 1)
	go func() {
		answered <- call()
	}()
	select {
	case err := <-answered:
		return err
	case <-time.After(testScaled(10 * time.Second)):
		t.Errorf("%s waits for another's follow", what)
		return nil
	}
}

// Every call that reads the log first ends with its own limit, and one that read nothing leaves no word of the log
// behind: no failed follow that a status shows and a wait for the log's first read counts.
func TestConfigFollowsEndWithTheirCallsWhileAnotherHasTheLog(t *testing.T) {
	world := newTestConfigClientWorld(t)
	owner, client := testServiceSettingsSidecar(t, world, "owner laptop", world.net.ownerMemberId)
	if err := client.CatchUp(t.Context()); err != nil {
		t.Fatal(err)
	}
	ended, end := context.WithCancel(t.Context())
	end()
	func() {
		client.followLock.Lock()
		defer client.followLock.Unlock()
		for _, call := range []struct {
			what string
			run  func() error
			want error
		}{
			{what: "another device's approval", run: func() error {
				_, err := owner.PreviewDeviceAdmission(ended, Id{})
				return err
			}, want: ErrDeviceAdmissionTarget},
			{what: "a member's removal", run: func() error {
				_, err := owner.PlanMemberRevokeWithKeys(ended, testConfigId("nobody"))
				return err
			}, want: ErrMemberPlanBehind},
			{what: "a follow", run: func() error { return client.CatchUp(ended) }, want: context.Canceled},
			{what: "a follow for a peer's position", run: func() error {
				return client.FetchAuth(ended, &bridge.AuthPin{Version: world.net.n})
			}, want: context.Canceled},
		} {
			if err := testConfigFollowHeld(t, call.what, call.run); !errors.Is(err, call.want) {
				t.Errorf("%s: %v, want %v", call.what, err, call.want)
			}
		}
	}()
	if err := client.FollowError(); err != nil {
		t.Errorf("calls that read nothing left word of the log: %v", err)
	}
	if err := client.CatchUp(t.Context()); err != nil {
		t.Errorf("a follow after them: %v", err)
	}
}

// The list of devices, with the times they were admitted, and the plan of a stolen one's revocation read what this device
// kept, and so does the proof of the log that another device of the team asks for: they are needed most while the log's
// holder is away.
func TestDevicesShowAndAreRevokedWhileAFollowHasTheLog(t *testing.T) {
	world := newTestConfigClientWorld(t)
	stolen := world.net.device("owner phone", world.net.ownerMemberId)
	world.net.admitDevice(world.net.owner, stolen, 0)
	admittedAt := world.net.timeMs
	owner, client := testServiceSettingsSidecar(t, world, "owner laptop", world.net.ownerMemberId)
	owner.clock = &identityTestClock{current: time.UnixMilli(world.net.timeMs).UTC()}
	client.followLock.Lock()
	defer client.followLock.Unlock()

	if err := testConfigFollowHeld(t, "the list of devices", func() error {
		devices, err := owner.Devices()
		for _, device := range devices {
			if device.SidecarId == stolen.sidecarId && device.AdmittedAt.UnixMilli() == admittedAt {
				return err
			}
		}
		return errors.Join(err, errors.New("the phone or its time is not in it"))
	}); err != nil {
		t.Errorf("the list of devices: %v", err)
	}
	if err := testConfigFollowHeld(t, "the proof for a peer", func() error {
		proof, err := client.AuthProof(1)
		if err == nil && uint64(len(proof)) != client.Pin().GetVersion()-1 {
			err = errors.New("the proof does not reach this device's pin")
		}
		return err
	}); err != nil {
		t.Errorf("the proof for a peer: %v", err)
	}
	if err := testConfigFollowHeld(t, "a stolen device's plan", func() error {
		plan, err := owner.PreviewDeviceRevoke(t.Context(), stolen.sidecarId, DeviceRevokeCompromise, time.UnixMilli(admittedAt), 0)
		if err == nil && (plan.SinceN == 0 || plan.SinceTime.UnixMilli() < admittedAt) {
			err = errors.New("the plan does not start at the loss")
		}
		return err
	}); err != nil {
		t.Errorf("a stolen device's plan: %v", err)
	}
}

// The bridges' state is compiled and judged from the kept entries and a base's kept rows, which wait for no follow either.
func TestBridgesReadTheKeptLogWhileAFollowHasIt(t *testing.T) {
	client := newTestConfigOldLoss(t).client
	client.followLock.Lock()
	defer client.followLock.Unlock()
	log := client.Log()
	keptFrom, n := log.keptFrom, log.Pin().GetVersion()
	if err := testConfigFollowHeld(t, "the bridges' read of the entries", func() error {
		reads := client.BridgeEntries(1, n+1)
		if uint64(len(reads)) != n-keptFrom+1 || reads[0].N != keptFrom || reads[len(reads)-1].N != n {
			return fmt.Errorf("%d entries, want those from %d through %d", len(reads), keptFrom, n)
		}
		if last := client.BridgeEntries(n, n); len(last) != 1 || last[0].N != n {
			return fmt.Errorf("the entry at %d reads as %d entries", n, len(last))
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
	if err := testConfigFollowHeld(t, "the read of the newest base's rows", func() error {
		if rows, kept := client.keptBaseRows([32]byte(log.State().Base().GetRowsSha256())); !kept || len(rows) == 0 {
			return errors.New("the newest base's rows are not kept")
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
}

// A follow of client under way, whose page the test applies entry by entry, as a page does whose later base waits for a
// head from a store that hangs. The returned publish keeps what was applied since and tells of it, as the page's end does.
func testConfigFollowUnderWay(t *testing.T, world *testConfigClientWorld, client *ConfigClient) (apply func(n uint64), publish func()) {
	t.Helper()
	client.followLock.Lock()
	t.Cleanup(client.followLock.Unlock)
	log := client.Log()
	before, verdicts := log.State(), []ConfigVerdict{}
	apply = func(n uint64) {
		t.Helper()
		verdict, err := log.Apply(world.net.entries[n-1], world.net.source)
		if err != nil || !verdict.Accepted() {
			t.Fatalf("entry %d: %v, %v", n, verdict.Refusal, err)
		}
		verdicts = append(verdicts, verdict)
	}
	publish = func() {
		t.Helper()
		if err := client.publish(log, before, verdicts, 0); err != nil {
			t.Fatal(err)
		}
		before, verdicts = log.State(), nil
	}
	return apply, publish
}

// What a follow applied is the bridges' only once the client kept it, which the end of its page does (12.2.5's rule;
// QD-669): a device role keeps its pin, and a device that restarts with one past its log's opens no provider until a
// follow reaches the store that hangs.
func TestTheBridgesTakeOnlyWhatTheClientKept(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	kept := world.net.n
	world.net.mustPost(world.host, bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.net.revocation(world.peer, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	n := world.net.n
	apply, publish := testConfigFollowUnderWay(t, world.testConfigClientWorld, world.client)
	apply(n)
	component := world.component()
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	env, end := world.generation()
	defer end()
	if err := component.Attach(env); err != nil {
		t.Fatal(err)
	}
	world.events.waitFor(t, "the provider", func(event string) bool { return event == "provider" })
	if _, pin := world.store.keptEntries(t); pin != kept {
		t.Fatalf("the store holds pin %d, not %d", pin, kept)
	}
	if pin := world.sink.Decision().Pin.GetVersion(); pin != kept {
		t.Errorf("the device role stands at %d, past the client's store at %d", pin, kept)
	}
	publish()
	revoke := fmt.Sprintf("revoke %s %x at %d", bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.peer.sidecarId.Bytes(), n)
	world.events.waitFor(t, "the revocation once it is kept", func(event string) bool { return event == revoke })
	world.events.waitFor(t, "a state at the revocation", func(event string) bool { return strings.HasPrefix(event, fmt.Sprintf("state %d of ", n)) })
}

// A device that refused a recovery applies the log past it only with its reversal, and nothing acts on a state between
// (DESIGN 7.9): where the pages end between the two, no bridge is compiled there and no entry of it is held, until the
// reversal's page brings all of them.
func TestTheBridgesActOnNoStateBeforeARefusedRecoverysReversal(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	kept := world.net.n
	component := world.component()
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	world.events.waitFor(t, "the first state", func(event string) bool { return strings.HasPrefix(event, "state ") })
	world.net.mustPost(world.host, bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.net.revocation(world.peer, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	between := world.net.n
	reversal := world.net.mustPost(world.host, bridge.SignedType_SIGNED_BRIDGE_EGRESS,
		world.net.bridgeEgress(world.host.sidecarId, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, nil)).Pin
	apply, publish := testConfigFollowUnderWay(t, world.testConfigClientWorld, world.client)
	fork := &ConfigForkError{N: between, Reason: "a recovery refused in a test"}
	log := world.client.Log()
	log.stopAtFork(fork)
	log.passRefused(fork, reversal)

	apply(between)
	publish()
	for range 2 {
		// the loop takes what the callback left it in the turn after a request's
		if err := component.onRun(component.compileNow); err != nil {
			t.Fatal(err)
		}
	}
	revoke := fmt.Sprintf("revoke %s %x at %d", bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.peer.sidecarId.Bytes(), between)
	if pin := world.sink.Decision().Pin.GetVersion(); pin != kept || world.events.index(func(event string) bool { return event == revoke }) != -1 {
		t.Errorf("the device role stands at %d, not %d, before the reversal: %v", pin, kept, world.events.list())
	}
	apply(reversal.GetVersion())
	publish()
	world.events.waitFor(t, "the revocation with the reversal", func(event string) bool { return event == revoke })
	world.events.waitFor(t, "a state at the reversal", func(event string) bool {
		return strings.HasPrefix(event, fmt.Sprintf("state %d of ", reversal.GetVersion()))
	})
}

// A log that stopped, as one that refuses a recovery does until that is reversed, for days perhaps, answers every wait
// at once: a gate whose device role is ahead of it asks again at an interval, and alarms as for any other lag.
func TestTheGateAsksAStoppedLogAtAnInterval(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	pin := &bridge.AuthPin{Version: world.net.n + 1, Chain: make([]byte, 32)}
	world.sink.decision = BridgeSinkDecision{State: BridgeSinkEnforcing, Pin: pin, StatePin: pin}
	world.client.Log().stopAtFork(&ConfigForkError{N: world.net.n + 1, Reason: "a recovery refused in a test"})
	// none of the client's own waits, which the same clock counts
	world.settings.CompileRetryInterval = 7 * time.Second
	component := world.component()
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	env, end := world.generation()
	defer end()
	if err := component.Attach(env); err != nil {
		t.Fatal(err)
	}
	alarmed := 0
	for timeout := range world.clock.armed {
		if timeout == world.settings.CompileRetryInterval {
			break
		}
		if timeout == world.settings.CatchUpAlarmTimeout {
			alarmed += 1
		}
		if 1 < alarmed {
			t.Fatal("the gate asks a stopped log again and again")
		}
	}
	world.clock.Advance(world.settings.CatchUpAlarmTimeout)
	world.events.waitFor(t, "catch_up_waiting", func(event string) bool { return event == "alarm "+string(SidecarBridgeAlarmCatchUpWaiting) })
}

// A device that starts while a follow of a store that hangs has the log, for up to FollowTimeout, serves from what it
// kept: its bridges hold the denials there and open, and a stolen device is refused as soon.
func TestTheGateOpensWhileAFollowHasTheLog(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	restoredAt := world.net.n
	n := world.post(world.host, bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.net.revocation(world.peer, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	pin := &bridge.AuthPin{Version: restoredAt, Chain: make([]byte, 32)}
	world.sink.decision = BridgeSinkDecision{State: BridgeSinkEnforcing, Pin: pin, StatePin: pin}
	world.client.followLock.Lock()
	defer world.client.followLock.Unlock()
	component := world.component()
	if err := testConfigFollowHeld(t, "the device role", func() error { return component.SetDeviceRole(world.sink) }); err != nil {
		t.Fatal(err)
	}
	env, end := world.generation()
	defer end()
	if err := testConfigFollowHeld(t, "the gate", func() error { return component.Attach(env) }); err != nil {
		t.Fatal(err)
	}
	world.events.waitFor(t, "the provider", func(event string) bool { return event == "provider" })
	revoke := fmt.Sprintf("revoke %s %x at %d", bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.peer.sidecarId.Bytes(), n)
	if world.events.index(func(event string) bool { return event == revoke }) == -1 {
		t.Errorf("the revocation in the kept log is not held: %v", world.events.list())
	}
}

// The approvals of a grant are read from the entries kept while another follow has the log: the requester's poll asks for
// them, and its run waits.
func TestGrantApprovalsAreReadWhileAFollowHasTheLog(t *testing.T) {
	net := newTestBridgeGrantNet(t)
	grantId := net.activate("read in a follow", net.routeGrantAction(&protocol.CanonicalActionDetail{Cidrs: []string{"192.168.7.0/25"}}, net.timeMs+60*60*1000, nil))
	client := &ConfigClient{args: &ConfigClientArgs{}}
	client.configLog.Store(net.log)
	client.followLock.Lock()
	defer client.followLock.Unlock()
	if err := testConfigFollowHeld(t, "the approvals of a grant", func() error {
		if approvals := client.grantApprovals(t.Context(), grantId); len(approvals) != 1 {
			return fmt.Errorf("%d approvals, want one", len(approvals))
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
}

// The answers sealed to a device are read from what it kept, while another follow has the log for up to FollowTimeout: the
// person approved, and the run waits. None is lost to a page under way whose bases drop its entry before the page is kept.
func TestDeliveriesAreReadWhileAFollowHasTheLog(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	requester := net.admitMemberDevice("requester")
	delivery := aclTestDelivery(requester.sidecarId, 4)
	delivery.Header = net.header()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_APPROVAL_DELIVERY, delivery)
	delivered := net.n
	world.publish()
	client := world.client(nil)
	world.caughtUp(client)
	for version := uint64(2); version <= 3; version += 1 {
		if verdict := net.fold(net.owner, net.n, version); !verdict.Accepted() {
			t.Fatal(verdict.Refusal)
		}
	}
	world.publish()
	apply, publish := testConfigFollowUnderWay(t, world, client)
	read := func(what string, wantCount int, wantThrough uint64) {
		t.Helper()
		if err := testConfigFollowHeld(t, what, func() error {
			deliveries, through, err := client.approvalDeliveries(t.Context(), requester.sidecarId, 0)
			if err == nil && (len(deliveries) != wantCount || through != wantThrough || 0 < len(deliveries) && deliveries[0].n != delivered) {
				err = fmt.Errorf("%d deliveries through %d, want %d through %d", len(deliveries), through, wantCount, wantThrough)
			}
			return err
		}); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	read("the deliveries kept", 1, delivered)
	for n := delivered + 1; n <= net.n; n += 1 {
		apply(n)
	}
	if first := client.Log().keptEntries()[0].n; first <= delivered {
		t.Fatalf("the log keeps its entries from %d, so the page dropped nothing", first)
	}
	read("the deliveries as a page drops their entries", 0, 0)
	publish()
	read("the deliveries a base folded", 1, net.n)
}
