//go:build !ios_extension && !sidecar_http

// An enclave's daemon following its egress mode (enclave_egress_follow.go) and its destination under auto
// (enclave_egress_window.go), on fakes: the rows and the file read each pass, the tun and the table as a plan leaves them,
// a clock the test moves, and links the test opens and ends. Every wait is on a channel.

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A plan's tun that takes modes, over the plain one's record of its routes.
type testEnclaveEgressModeTun struct {
	*testEnclaveEgressTun
	mode EnclaveEgressMode
	// the gate closed under the mode, as a bridge whose rules moved does
	moved bool
	fails error
	// runs as a mode opens, before it fails or holds, as the bridge's change callbacks do; nil for nothing
	opening func() error
}

// Leaves the mode, as the plain tun does.
func (self *testEnclaveEgressModeTun) SetDefaultEgress(ctx context.Context, on bool) error {
	self.mode, self.moved = EnclaveEgressNone, false
	return self.testEnclaveEgressTun.SetDefaultEgress(ctx, on)
}

// Takes the mode once opening has run, or fails to open it.
func (self *testEnclaveEgressModeTun) SetEgressMode(ctx context.Context, mode EnclaveEgressMode) error {
	opens := mode == EnclaveEgressAuto || mode == EnclaveEgressExits
	if opens && self.opening != nil {
		if err := self.opening(); err != nil {
			return err
		}
	}
	if self.fails != nil && opens {
		return self.fails
	}
	self.mode, self.moved = mode, false
	return self.testEnclaveEgressTun.SetDefaultEgress(ctx, opens)
}

// Whether mode is set and the tun has not moved since.
func (self *testEnclaveEgressModeTun) EgressModeStands(mode EnclaveEgressMode) bool {
	return self.mode == mode && !self.moved
}

// What a follower's passes read, and the plan they apply to.
type testEnclaveEgressFollow struct {
	specs    []*BridgeLedgerEgress
	specsErr error
	file     *EnclaveSettingsFile
	fileErr  error
	tun      *testEnclaveEgressModeTun
	plan     *EnclaveEgressPlan
	firewall *EnclaveHostFirewall
	follower *EnclaveEgressFollower
}

// A follower of enclaveId's agents over a plan with none applied, as the daemon's join leaves it.
func newTestEnclaveEgressFollow(t *testing.T, enclaveId Id, incarnationId Id, indexer bool) *testEnclaveEgressFollow {
	t.Helper()
	_, tun, _, firewall, _ := newTestEnclaveEgressPlan(t)
	test := &testEnclaveEgressFollow{
		file: &EnclaveSettingsFile{Version: 1, EnclaveId: enclaveId, Role: "agents"}, firewall: firewall,
		tun: &testEnclaveEgressModeTun{testEnclaveEgressTun: tun, mode: EnclaveEgressNone},
	}
	plan, err := NewEnclaveEgressPlan(&EnclaveEgressPlanArgs{Tun: test.tun, Firewall: firewall})
	if err != nil {
		t.Fatal(err)
	}
	test.plan = plan
	if err := plan.Apply(t.Context(), &EnclaveEgressState{Mode: EnclaveEgressNone}); err != nil {
		t.Fatal(err)
	}
	args := &EnclaveEgressFollowerArgs{
		EnclaveId: enclaveId, IncarnationId: incarnationId, Plan: plan,
		Specs: func(ctx context.Context) ([]*BridgeLedgerEgress, error) {
			return slices.Clone(test.specs), test.specsErr
		},
	}
	if !indexer {
		args.File = func(ctx context.Context) (*EnclaveSettingsFile, error) { return test.file, test.fileErr }
	}
	if test.follower, err = NewEnclaveEgressFollower(args); err != nil {
		t.Fatal(err)
	}
	return test
}

// Runs one pass, and holds the mode in force to want in the plan, the tun and the table alike.
func (self *testEnclaveEgressFollow) pass(t *testing.T, when string, want EnclaveEgressMode, fails bool) {
	t.Helper()
	if err := self.follower.Pass(t.Context()); (err != nil) != fails || fails && !errors.Is(err, ErrEnclaveEgressNotApplied) {
		t.Fatalf("%s: the pass answered %v", when, err)
	}
	if (self.follower.Failure() != nil) != fails {
		t.Fatalf("%s: the failure kept: %v", when, self.follower.Failure())
	}
	if applied, ok := self.plan.Applied(); ok && applied.Mode != want || !ok && want != EnclaveEgressNone {
		t.Fatalf("%s: applied %+v, %t, want %s", when, applied, ok, want)
	}
	if installed, err := self.firewall.Installed(); err != nil || installed.Mode != want {
		t.Fatalf("%s: the table: %+v, %v", when, installed, err)
	}
	if on := want == EnclaveEgressAuto || want == EnclaveEgressExits; self.tun.isOn() != on || self.tun.mode != want {
		t.Fatalf("%s: the tun's default routes on %t at %s, want %s", when, self.tun.isOn(), self.tun.mode, want)
	}
	if report := self.follower.Report(); report.Mode != want || (report.Reason != "") != fails {
		t.Fatalf("%s: it says %+v of itself, want %s", when, report, want)
	}
}

// The mode follows the rows and the file, each change applied at the next pass; whatever does not read or does not
// apply leaves none at once, a mode that stood before included; and a pass that finds its mode standing changes
// nothing, while one whose bridge closed under it opens it again.
func TestEnclaveEgressFollowerClosesOnAnyFailure(t *testing.T) {
	const auto, exits, none, direct = EnclaveEgressAuto, EnclaveEgressExits, EnclaveEgressNone, EnclaveEgressDirect
	enclaveId, incarnationId, exitId := NewEnclaveId(), NewId(), NewId()
	exitRow := &BridgeLedgerEgress{Subject: EnclaveIdTagAtom(enclaveId), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, ExitSidecarIds: []Id{exitId}}
	noneRow := &BridgeLedgerEgress{Subject: EnclaveTagAtom(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE}
	test := newTestEnclaveEgressFollow(t, enclaveId, incarnationId, false)

	test.fileErr = errors.New("the vault has no key yet")
	test.pass(t, "before the vault opens", none, true)
	test.fileErr = nil
	if report := test.follower.Report(); report.Reason != EnclaveEgressReasonUnread {
		t.Fatalf("a choice that can't be read is told as %+v", report)
	}
	test.pass(t, "with nothing set", auto, false)
	test.tun.log.take()
	test.pass(t, "with nothing changed", auto, false)
	if events := test.tun.log.take(); len(events) != 0 {
		t.Fatalf("a pass that found its mode standing did %v", events)
	}
	test.tun.moved = true
	test.pass(t, "after its bridge closed under it", auto, false)
	if test.tun.moved {
		t.Fatal("a mode that no longer stood was left so")
	}
	// what it says is what holds, not what was applied last
	test.tun.moved = true
	if report := test.follower.Report(); *report != (EnclaveEgressReport{}) {
		t.Fatalf("between two modes it says %+v", report)
	}
	test.tun.moved = false

	test.specsErr = errors.New("the config does not read")
	test.pass(t, "with rows that do not read", none, true)
	test.specsErr = nil
	test.pass(t, "with rows that read again", auto, false)
	test.file = nil
	test.pass(t, "with no file", none, true)
	test.file = &EnclaveSettingsFile{Version: 1, EnclaveId: enclaveId, Role: "agents", Egress: "none"}
	test.pass(t, "made with none", none, false)
	test.specs = []*BridgeLedgerEgress{exitRow}
	test.pass(t, "under a row's exit", exits, false)
	if report := test.follower.Report(); report.Exit != "sidecar:"+hex.EncodeToString(exitId.Bytes()) {
		t.Fatalf("under an exit it says %+v", report)
	}
	if route, err := test.plan.EnclaveEgressRoute(); err != nil || route.Exit != "sidecar:"+hex.EncodeToString(exitId.Bytes()) {
		t.Fatalf("a fetch's route: %+v, %v", route, err)
	}
	test.specs = []*BridgeLedgerEgress{exitRow, noneRow}
	test.pass(t, "under the network's none", none, false)
	test.specs = nil
	test.file.Egress, test.file.EgressOffEffectKey = string(direct), hex.EncodeToString(make([]byte, 32))
	test.file.Incarnations = []*EnclaveProvisionState{{Incarnation: 1, SidecarId: &incarnationId}}
	test.pass(t, "with an approved direct", direct, false)
	next := NewId()
	test.file.Incarnations = append(test.file.Incarnations, &EnclaveProvisionState{Incarnation: 2, SidecarId: &next})
	test.pass(t, "with a direct of another incarnation", none, true)
	test.file.Incarnations = nil
	test.pass(t, "with a direct of no incarnation", none, true)
	test.file.Incarnations = []*EnclaveProvisionState{{Incarnation: 1, SidecarId: &incarnationId}}
	test.pass(t, "with its own direct again", direct, false)
	test.fileErr = errors.New("the vault went away")
	test.pass(t, "with a direct that no longer reads", none, true)

	test.fileErr = nil
	test.file = &EnclaveSettingsFile{Version: 1, EnclaveId: enclaveId, Role: "agents", Egress: "auto"}
	test.tun.fails = errors.New("no such device")
	test.pass(t, "with a tun that fails", none, true)
	if report := test.follower.Report(); report.Reason != EnclaveEgressReasonNotApplied {
		t.Fatalf("a choice that can't be applied is told as %+v", report)
	}
	test.tun.fails = nil
	test.pass(t, "with a tun that works again", auto, false)

	// the indexer's role reads no file: a row's exit alone opens it
	indexer := newTestEnclaveEgressFollow(t, enclaveId, incarnationId, true)
	indexer.pass(t, "an indexer with no row", none, false)
	indexer.specs = []*BridgeLedgerEgress{exitRow}
	indexer.pass(t, "an indexer under a row's exit", exits, false)
	indexer.specs = nil
	indexer.pass(t, "an indexer whose row went", none, false)
}

// Run passes at once, at a wake and at its interval, and leaves none in force as it ends.
func TestEnclaveEgressFollowerRuns(t *testing.T) {
	enclaveId := NewEnclaveId()
	test := newTestEnclaveEgressFollow(t, enclaveId, NewId(), false)
	reads := make(chan struct{})
	args := *test.follower.args
	args.Clock = newTestEnclaveEgressClock()
	args.Specs = func(ctx context.Context) ([]*BridgeLedgerEgress, error) {
		select {
		case reads <- struct{}{}:
		case <-ctx.Done():
		}
		return nil, ctx.Err()
	}
	follower, err := NewEnclaveEgressFollower(&args)
	if err != nil {
		t.Fatal(err)
	}
	clock := args.Clock.(*testEnclaveEgressClock)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		follower.Run(ctx)
	}()
	<-reads
	if wait := <-clock.waits; wait.timeout != follower.settings.FollowInterval {
		t.Fatalf("waits %s after a pass that stood", wait.timeout)
	}
	follower.Wake()
	<-reads
	wait := <-clock.waits
	close(wait.fire)
	<-reads
	<-clock.waits
	if applied, ok := test.plan.Applied(); !ok || applied.Mode != EnclaveEgressAuto {
		t.Fatalf("in force while it runs: %+v", applied)
	}
	cancel()
	<-done
	if applied, ok := test.plan.Applied(); !ok || applied.Mode != EnclaveEgressNone || test.tun.isOn() {
		t.Fatalf("in force once it ended: %+v, routes on %t", applied, test.tun.isOn())
	}
}

// A mode that does not apply is tried again each RetryInterval and no sooner, though each try moves the bridge, whose
// callback wakes the follower; and once it applies, a wake brings the next pass at once again (§11.8).
func TestEnclaveEgressFollowerPacesItsRetries(t *testing.T) {
	test := newTestEnclaveEgressFollow(t, NewEnclaveId(), NewId(), false)
	synctest.Test(t, func(t *testing.T) {
		args := *test.follower.args
		var file atomic.Pointer[EnclaveSettingsFile]
		file.Store(test.file)
		args.File = func(ctx context.Context) (*EnclaveSettingsFile, error) { return file.Load(), nil }
		follower, err := NewEnclaveEgressFollower(&args)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		const tries = 4
		var passes atomic.Int64
		var applies atomic.Bool
		test.tun.opening = func() error {
			if applies.Load() {
				return nil
			}
			if tries < passes.Add(1) {
				// a follower that never waits would keep the bubble's clock from moving
				cancel()
			}
			follower.Wake()
			return errors.New("no such device")
		}
		start, done := time.Now(), make(chan struct{})
		go func() {
			defer close(done)
			follower.Run(ctx)
		}()
		for try := 1; try <= tries; try += 1 {
			synctest.Wait()
			if passes.Load() != int64(try) || follower.Failure() == nil || test.tun.isOn() {
				t.Fatalf("%d tries within %s, %v", passes.Load(), time.Since(start), follower.Failure())
			}
			if try < tries {
				<-RealClock{}.After(follower.settings.RetryInterval)
			}
		}
		applies.Store(true)
		<-RealClock{}.After(follower.settings.RetryInterval)
		synctest.Wait()
		if applied, ok := test.plan.Applied(); !ok || applied.Mode != EnclaveEgressAuto || follower.Failure() != nil {
			t.Fatalf("once it applies: %+v, %v", applied, follower.Failure())
		}
		at := time.Now()
		file.Store(&EnclaveSettingsFile{Version: 1, EnclaveId: args.EnclaveId, Role: "agents", Egress: "none"})
		follower.Wake()
		synctest.Wait()
		if applied, ok := test.plan.Applied(); !ok || applied.Mode != EnclaveEgressNone || time.Since(at) != 0 {
			t.Fatalf("a wake after a pass that stood, %s later: %+v", time.Since(at), applied)
		}
		cancel()
		<-done
	})
}

// One wait on a testEnclaveEgressClock, which ends as the test closes fire.
type testEnclaveEgressWait struct {
	timeout time.Duration
	fire    chan time.Time
}

// A clock whose waits a test takes in turn and ends itself.
type testEnclaveEgressClock struct {
	RealClock
	waits chan *testEnclaveEgressWait
}

// A clock with no wait yet.
func newTestEnclaveEgressClock() *testEnclaveEgressClock {
	return &testEnclaveEgressClock{waits: make(chan *testEnclaveEgressWait, 16)}
}

// Hands the wait to the test, which ends it.
func (self *testEnclaveEgressClock) After(timeout time.Duration) <-chan time.Time {
	wait := &testEnclaveEgressWait{timeout: timeout, fire: make(chan time.Time)}
	self.waits <- wait
	return wait.fire
}

// One link the test opened: what it was sent, its exit and its end.
type testEnclaveAutoLink struct {
	receive connect.ReceivePacketFunction
	source  connect.TransferPath
	exit    *connect.MonitorValue[Id]
	sent    chan connect.TransferPath
	modes   chan connectprotocol.ProvideMode
	ended   chan struct{}
	closed  chan struct{}
	// closed once the destination sends over it: the opener asks when it ends as it first holds it
	held chan struct{}
}

// The path of the link's own client.
func (self *testEnclaveAutoLink) Source() connect.TransferPath { return self.source }

// Public, as an exit provides.
func (self *testEnclaveAutoLink) ProvideMode() connectprotocol.ProvideMode {
	return connectprotocol.ProvideMode_Public
}

// Notes who sent and in which mode, and gives the packet's buffer back.
func (self *testEnclaveAutoLink) SendPacket(source connect.TransferPath, provideMode connectprotocol.ProvideMode, packet []byte, timeout time.Duration) bool {
	self.sent <- source
	self.modes <- provideMode
	connect.MessagePoolReturn(packet)
	return true
}

// The exit the test set last, and the change of it.
func (self *testEnclaveAutoLink) Exit() (Id, string, bool, <-chan struct{}) {
	exitId, changed := self.exit.Get()
	return exitId, "", exitId != (Id{}), changed
}

// Says that somebody holds the link, and answers its end.
func (self *testEnclaveAutoLink) Done() <-chan struct{} {
	close(self.held)
	return self.ended
}

// Says that the link was closed.
func (self *testEnclaveAutoLink) Close() { close(self.closed) }

// Links the test hands out in turn, a nil one failing to open.
type testEnclaveAutoLinks struct {
	opens chan *testEnclaveAutoLink
}

// The test's next link, or the failure to open one.
func (self *testEnclaveAutoLinks) OpenLink(ctx context.Context, args *SidecarEgressLinkArgs, receive connect.ReceivePacketFunction) (SidecarEgressLink, error) {
	select {
	case link := <-self.opens:
		if link == nil {
			return nil, errors.New("no client generation")
		}
		link.receive = receive
		return link, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Under auto a packet goes out by the public exit's link alone, from the link's own source in its own mode and never
// the tun's, only once the link names its exit; a link that ends or never opened refuses it, the next opening after the
// interval; and once closed nothing goes out and the link has closed.
func TestEnclaveEgressAutoSendsOnlyThroughItsLink(t *testing.T) {
	clock := newTestEnclaveEgressClock()
	links := &testEnclaveAutoLinks{opens: make(chan *testEnclaveAutoLink)}
	received := make(chan []byte, 1)
	auto := newEnclaveEgressWindow(t.Context(), nil, links, func(source connect.TransferPath, provideMode connectprotocol.ProvideMode, ipPath *connect.IpPath, packet []byte) {
		received <- packet
	}, clock, nil)
	defer auto.Close()
	newLink := func() *testEnclaveAutoLink {
		return &testEnclaveAutoLink{source: connect.SourceId(connect.Id(NewId())), exit: connect.NewMonitorValue(Id{}), sent: make(chan connect.TransferPath, 1),
			modes: make(chan connectprotocol.ProvideMode, 1), ended: make(chan struct{}), closed: make(chan struct{}), held: make(chan struct{})}
	}
	tunSource := connect.SourceId(connect.Id(NewId()))
	send := func() bool {
		packet := connect.MessagePoolGet(20)
		if auto.SendPacket(tunSource, connectprotocol.ProvideMode_Network, packet, time.Second) {
			return true
		}
		connect.MessagePoolReturn(packet)
		return false
	}
	if send() {
		t.Fatal("a packet went out before any link opened")
	}
	links.opens <- nil
	if wait := <-clock.waits; wait.timeout != auto.settings.AutoOpenInterval {
		t.Fatalf("waits %s after a link that failed to open", wait.timeout)
	} else {
		close(wait.fire)
	}
	first := newLink()
	links.opens <- first
	<-first.held
	if send() {
		t.Fatal("a packet went out before the link named its exit")
	}
	first.exit.Set(NewId())
	if !send() {
		t.Fatal("a packet was refused by a link that stands")
	}
	if source, mode := <-first.sent, <-first.modes; source != first.source || mode != connectprotocol.ProvideMode_Public {
		t.Fatalf("a packet left from %v in %v", source, mode)
	}
	reply := []byte{0x45}
	first.receive(connect.TransferPath{}, connectprotocol.ProvideMode_Public, nil, reply)
	if packet := <-received; &packet[0] != &reply[0] {
		t.Fatal("the exit's reply did not reach the tun")
	}
	close(first.ended)
	<-first.closed
	if send() {
		t.Fatal("a packet went out after the link's generation ended")
	}
	close((<-clock.waits).fire)
	second := newLink()
	second.exit.Set(NewId())
	links.opens <- second
	<-second.held
	if !send() {
		t.Fatal("a packet was refused by the next link")
	}
	auto.Close()
	<-second.closed
	if send() || auto.Ready() {
		t.Fatal("a packet went out after the close")
	}
	if sentCount, refusedCount := auto.Counts(); sentCount != 2 || refusedCount != 4 {
		t.Fatalf("%d sent and %d refused", sentCount, refusedCount)
	}

	if _, err := (&Sidecar{}).OpenEnclaveEgressWindow(nil); !errors.Is(err, ErrEnclaveEgressNotApplied) {
		t.Fatalf("a destination with nowhere to answer: %v", err)
	}
}

// An incarnation's egress as its daemon follows it (Run), in §11.8's order: the row in force, none and direct from the
// sponsor's file, direct never past a requirement, and none at once wherever a part can't be read.
func TestEnclaveEgressIsFollowed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const auto, exits, none = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE
		enclaveId, incarnationId, exitId := NewEnclaveId(), NewId(), NewId()
		test := newTestEnclaveEgressFollow(t, enclaveId, incarnationId, false)
		fileOf := func(mode EnclaveEgressMode, effectKey string) *EnclaveSettingsFile {
			return &EnclaveSettingsFile{Version: 1, EnclaveId: enclaveId, Role: "agents", Egress: string(mode), EgressOffEffectKey: effectKey,
				Incarnations: []*EnclaveProvisionState{{Incarnation: 1, SidecarId: &incarnationId}}}
		}
		direct := fileOf(EnclaveEgressDirect, strings.Repeat("ab", 32))
		test.fileErr = errors.New("not reached yet")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			test.follower.Run(ctx)
		}()
		synctest.Wait()
		inForce := func(what string, want EnclaveEgressMode) {
			t.Helper()
			applied, ok := test.plan.Applied()
			if installed, err := test.firewall.Installed(); !ok || applied.Mode != want || err != nil || installed.Mode != want {
				t.Fatalf("%s: %+v %v, want %s", what, applied, ok, want)
			}
		}
		inForce("the settings never read", EnclaveEgressNone)
		turn := test.follower.settings.FollowInterval + time.Second
		for _, step := range []struct {
			what   string
			change func()
			want   EnclaveEgressMode
		}{
			{what: "no row and auto in the file", change: func() { test.file, test.fileErr = fileOf(EnclaveEgressAuto, ""), nil }, want: EnclaveEgressAuto},
			{what: "its own tag's row", change: func() {
				test.specs = []*BridgeLedgerEgress{{Subject: EnclaveIdTagAtom(enclaveId), Mode: none}}
			}, want: EnclaveEgressNone},
			{what: "the network's row before it", change: func() {
				test.specs = append(test.specs, &BridgeLedgerEgress{Subject: EnclaveTagAtom(), Mode: exits, ExitSidecarIds: []Id{exitId}})
			}, want: EnclaveEgressExits},
			{what: "the incarnation's row before both", change: func() {
				test.specs = append(test.specs, &BridgeLedgerEgress{Subject: incarnationId, Mode: auto})
			}, want: EnclaveEgressAuto},
			{what: "direct, as approved", change: func() { test.file = direct }, want: EnclaveEgressDirect},
			{what: "the settings unread for a moment", change: func() { test.fileErr = errors.New("offline") }, want: EnclaveEgressNone},
			{what: "the settings unread for long", change: func() {}, want: EnclaveEgressNone},
			{what: "read again", change: func() { test.fileErr = nil }, want: EnclaveEgressDirect},
			{what: "direct with no approval's key", change: func() { test.file = fileOf(EnclaveEgressDirect, "") }, want: EnclaveEgressAuto},
			{what: "a requirement on a row that isn't the first", change: func() {
				test.file = direct
				test.specs[1].RequireDefaultEgress = true
			}, want: EnclaveEgressAuto},
			{what: "none in the file before every row but its own", change: func() { test.file = fileOf(EnclaveEgressNone, "") }, want: EnclaveEgressNone},
			{what: "auto again", change: func() { test.file = fileOf(EnclaveEgressAuto, "") }, want: EnclaveEgressAuto},
			{what: "the config unread", change: func() { test.specsErr = errors.New("behind") }, want: EnclaveEgressNone},
			{what: "read again", change: func() { test.specsErr = nil }, want: EnclaveEgressAuto},
		} {
			// the follower waits between two passes here, so nothing of it reads what changes
			step.change()
			time.Sleep(turn)
			synctest.Wait()
			inForce(step.what, step.want)
		}
		cancel()
		<-done
		inForce("the daemon's end", EnclaveEgressNone)
	})
}
