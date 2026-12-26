// §7.9's restore row at a device (§6.4's rollback; DESIGN 22's FS-140): a log only grows, so a holder that names a tip
// below this device's pin was rolled back. The device takes nothing of it, stands where it stood, and raises head_alarm
// rollback once the holder, asked again, still says so. A holder that is behind for a moment, answers nothing, or is
// too old to name a tip raises none.

package sidecar

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A net's world, its log at least three entries long.
func newTestConfigRollbackWorld(t *testing.T) *testConfigClientWorld {
	world := newTestConfigClientWorld(t)
	for _, name := range []string{"a", "b", "c"} {
		world.net.admitMember(world.net.owner, testConfigId(name), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	}
	world.publish()
	return world
}

// The same with a device standing at the net's tip.
func newTestConfigRollback(t *testing.T) (*testConfigClientWorld, *ConfigClient) {
	world := newTestConfigRollbackWorld(t)
	client := world.client(nil)
	world.caughtUp(client)
	return world, client
}

// A holder that answers no page while an error is set, wrapping the one it answers through otherwise.
type testConfigCutProjection struct {
	reader ConfigProjectionReader

	stateLock sync.Mutex
	err       error
}

// Answers err to every read from now on, or pages again for nil.
func (self *testConfigCutProjection) cutWith(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.err = err
}

// The error while one is set, else the page of the reader behind it.
func (self *testConfigCutProjection) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.err
	}()
	if err != nil {
		return nil, err
	}
	return self.reader.ReadConfigProjection(ctx, after)
}

// Runs one follow, which must end as want says, nil for well.
func testConfigRollbackFollow(t *testing.T, client *ConfigClient, want error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testScaled(30*time.Second))
	defer cancel()
	if err := client.CatchUp(ctx); !errors.Is(err, want) {
		t.Fatalf("a follow: %v, want %v", err, want)
	}
}

var errTestConfigHolderAway = errors.New("the test's holder is away")

// Pages as a device's store serves them, which the native follower marks.
type testConfigHolderProjection struct {
	reader ConfigProjectionReader
	// the store does not answer
	away atomic.Bool
}

// The reader's page marked as a holder's, or the holder's absence.
func (self *testConfigHolderProjection) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	if self.away.Load() {
		return nil, errTestConfigHolderAway
	}
	projection, err := self.reader.ReadConfigProjection(ctx, after)
	if projection != nil {
		projection.byHolder = true
	}
	return projection, err
}

// Fails unless the rollbacks raised so far each name the pin held and then the tip served, in order.
func testConfigRollbackAlarms(t *testing.T, world *testConfigClientWorld, held uint64, served ...uint64) {
	t.Helper()
	world.stateLock.Lock()
	defer world.stateLock.Unlock()
	raised := 0
	for _, event := range world.events {
		if event.Kind != SidecarEventHeadAlarm {
			continue
		}
		if event.HeadAlarm != SidecarHeadAlarmRollback || event.SidecarId != nil {
			t.Fatalf("another alarm: %+v", event)
		}
		mine, theirs := &bridge.AuthPin{}, &bridge.AuthPin{}
		if err := errors.Join(proto.Unmarshal(event.Evidence[0], mine), proto.Unmarshal(event.Evidence[1], theirs)); err != nil {
			t.Fatal(err)
		}
		if len(served) <= raised || mine.GetVersion() != held || theirs.GetVersion() != served[raised] || len(theirs.GetChain()) != 32 {
			t.Fatalf("rollback %d names %d held and %d served, want %d and %v", raised, mine.GetVersion(), theirs.GetVersion(), held, served)
		}
		raised += 1
	}
	if raised != len(served) {
		t.Fatalf("%d rollbacks raised, want %d", raised, len(served))
	}
}

// Moves the clock by each wait the follower arms within the minute, until it raised an alarm. One wait may not do: the
// follower reads the clock before it arms its wait, so a wait armed as the clock moves begins after the move.
func testConfigAskedAgain(t *testing.T, world *testConfigClientWorld, client *ConfigClient, raised <-chan struct{}) {
	t.Helper()
	bound := time.After(testScaled(30 * time.Second))
	for {
		select {
		case <-raised:
			return
		case armed := <-world.clock.armed:
			if 0 < armed && armed <= client.settings.RollbackConfirmInterval {
				world.clock.Advance(armed)
			}
		case <-bound:
			t.Fatal("the follower did not ask the holder again within the minute")
		}
	}
}

// A holder rolled back below the pin of a device that stands on its log: the device keeps its state, asks again a
// minute on by itself, and alarms once with both pins, whatever it reads after, until the holder falls lower still or
// reaches the pin and is rolled back again. Nothing stops: the holder's word is no fork.
func TestConfigClientAlarmsOnceForAHolderRolledBack(t *testing.T) {
	world := newTestConfigRollbackWorld(t)
	tip := world.net.n
	raised := make(chan struct{}, 8)
	client := world.clientWith(nil, func(args *ConfigClientArgs) {
		emit := args.Emit
		args.Emit = func(event SidecarEvent) {
			emit(event)
			raised <- struct{}{}
		}
	})
	world.caughtUp(client)

	world.projection.endBefore(tip)
	testConfigRollbackFollow(t, client, nil)
	testConfigRollbackAlarms(t, world, tip)
	// the follower waits the minute, not its hour
	testConfigAskedAgain(t, world, client, raised)
	testConfigRollbackAlarms(t, world, tip, tip-1)
	if client.Pin().GetVersion() != tip || client.Fork() != nil || !client.WithheldSince().IsZero() {
		t.Fatalf("the device stands at %d, fork %v, withheld since %v", client.Pin().GetVersion(), client.Fork(), client.WithheldSince())
	}

	// once for the state, however often it is read
	world.clock.Advance(client.settings.RollbackConfirmInterval)
	testConfigRollbackFollow(t, client, nil)
	testConfigRollbackAlarms(t, world, tip, tip-1)
	// lower still is another
	world.projection.endBefore(tip - 1)
	testConfigRollbackFollow(t, client, nil)
	testConfigRollbackAlarms(t, world, tip, tip-1, tip-2)

	// the log is whole again, and rolled back anew
	world.projection.endBefore(0)
	testConfigRollbackFollow(t, client, nil)
	world.projection.endBefore(tip)
	testConfigRollbackFollow(t, client, nil)
	testConfigRollbackAlarms(t, world, tip, tip-1, tip-2)
	world.clock.Advance(client.settings.RollbackConfirmInterval)
	testConfigRollbackFollow(t, client, nil)
	testConfigRollbackAlarms(t, world, tip, tip-1, tip-2, tip-1)
}

// A holder behind the pin for a moment and then current raises nothing, then or later, and neither does one that reads
// behind twice within the minute.
func TestConfigClientRaisesNothingForAHolderBehindForAMoment(t *testing.T) {
	world, client := newTestConfigRollback(t)
	tip := world.net.n
	world.projection.endBefore(tip)
	testConfigRollbackFollow(t, client, nil)
	world.clock.Advance(client.settings.RollbackConfirmInterval / 2)
	testConfigRollbackFollow(t, client, nil)
	world.projection.endBefore(0)
	testConfigRollbackFollow(t, client, nil)
	world.clock.Advance(2 * client.settings.RollbackConfirmInterval)
	testConfigRollbackFollow(t, client, nil)
	testConfigRollbackAlarms(t, world, tip)
	// a later moment is judged by itself
	world.projection.endBefore(tip)
	testConfigRollbackFollow(t, client, nil)
	world.projection.endBefore(0)
	testConfigRollbackFollow(t, client, nil)
	testConfigRollbackAlarms(t, world, tip)
}

// A holder too old to name a tip on a page with no entry answers one below the pin and one at it alike, so it raises
// nothing, however long it answers so.
func TestConfigClientRaisesNothingForAHolderThatNamesNoTip(t *testing.T) {
	world, client := newTestConfigRollback(t)
	tip := world.net.n
	world.projection.stateLock.Lock()
	world.projection.tipUnnamed = true
	world.projection.stateLock.Unlock()
	world.projection.endBefore(tip)
	for range 3 {
		testConfigRollbackFollow(t, client, nil)
		world.clock.Advance(2 * client.settings.RollbackConfirmInterval)
	}
	testConfigRollbackAlarms(t, world, tip)
	if client.Pin().GetVersion() != tip {
		t.Fatalf("the device moved to %d", client.Pin().GetVersion())
	}
}

// A holder that answers no page, cut off or restarting, says nothing of its log: only its next page does, and a page
// that reaches the pin ends what an earlier one began.
func TestConfigClientRaisesNothingForAHolderCutOff(t *testing.T) {
	world := newTestConfigRollbackWorld(t)
	tip := world.net.n
	cut := errors.New("the holder is away")
	reader := &testConfigCutProjection{reader: world.projection}
	client := world.clientWith(nil, func(args *ConfigClientArgs) {
		args.Projection = reader
	})
	world.caughtUp(client)
	world.projection.endBefore(tip)
	testConfigRollbackFollow(t, client, nil)
	reader.cutWith(cut)
	world.clock.Advance(2 * client.settings.RollbackConfirmInterval)
	testConfigRollbackFollow(t, client, cut)
	testConfigRollbackAlarms(t, world, tip)
	world.projection.endBefore(0)
	reader.cutWith(nil)
	testConfigRollbackFollow(t, client, nil)
	testConfigRollbackAlarms(t, world, tip)
}

// A holder's pages, which while bare hold none of the entries up to the tip they name.
type testConfigBareProjection struct {
	reader ConfigProjectionReader
	bare   atomic.Bool
}

func (self *testConfigBareProjection) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	projection, err := self.reader.ReadConfigProjection(ctx, after)
	if projection != nil && self.bare.Load() {
		projection.Entries, projection.Rows, projection.More = nil, nil, false
	}
	return projection, err
}

// A device that kept its pin and no log to stand on starts on the holder's log, which ends below the pin: the start is
// refused each time, the device stands nowhere, and the tip served is the evidence, with the entries up to it or without.
func TestConfigClientAlarmsForARollbackAStartMeets(t *testing.T) {
	for _, bare := range []bool{false, true} {
		world := newTestConfigRollbackWorld(t)
		tip := world.net.n
		pinAlone := DefaultConfigClientSettings()
		pinAlone.RetainedEntryByteCount = 1
		before := world.client(pinAlone)
		world.caughtUp(before)
		before.Close()
		world.projection.endBefore(tip)
		holder := &testConfigBareProjection{}
		holder.bare.Store(bare)
		client := world.clientWith(pinAlone, func(args *ConfigClientArgs) {
			holder.reader = args.Projection
			args.Projection = holder
		})
		testConfigRollbackFollow(t, client, ErrConfigBelowPin)
		world.clock.Advance(client.settings.RollbackConfirmInterval)
		testConfigRollbackFollow(t, client, ErrConfigBelowPin)
		testConfigRollbackFollow(t, client, ErrConfigBelowPin)
		testConfigRollbackAlarms(t, world, tip, tip-1)
		if client.State() != nil || client.Fork() != nil {
			t.Fatalf("the device stands at %d, fork %v", client.Pin().GetVersion(), client.Fork())
		}
		holder.bare.Store(false)
		world.projection.endBefore(0)
		testConfigRollbackFollow(t, client, nil)
		if client.Pin().GetVersion() != tip {
			t.Fatalf("the device stands at %d once the log is whole", client.Pin().GetVersion())
		}
		testConfigRollbackAlarms(t, world, tip, tip-1)
	}
}

// A device's store that moved ends its log below a hint from a peer that went over first. The device counts the hint
// against the store only when the log still ends below it a minute on, which it asks by itself, and then alarms once;
// api, which holds one log for good, has no such minute.
func TestConfigClientAsksAHolderAgainBeforeAHintAlarms(t *testing.T) {
	hint := func(client *ConfigClient, n uint64) {
		ended, end := context.WithCancel(context.Background())
		end()
		if _, err := client.WaitFor(ended, n); !errors.Is(err, context.Canceled) {
			t.Fatalf("a hint of %d: %v", n, err)
		}
	}
	world := newTestConfigRollbackWorld(t)
	raised := make(chan struct{}, 8)
	client := world.clientWith(nil, func(args *ConfigClientArgs) {
		args.Projection = &testConfigHolderProjection{reader: args.Projection}
		emit := args.Emit
		args.Emit = func(event SidecarEvent) {
			emit(event)
			raised <- struct{}{}
		}
	})
	world.caughtUp(client)
	stands := func(why string, alarms int, withheld bool) {
		t.Helper()
		if raised := world.headAlarms(SidecarHeadAlarmWithheld); raised != alarms || client.WithheldSince().IsZero() == withheld {
			t.Fatalf("%s: %d withheld alarms, withheld since %v, want %d and %t", why, raised, client.WithheldSince(), alarms, withheld)
		}
	}

	hint(client, world.net.n+1)
	testConfigRollbackFollow(t, client, nil)
	stands("a hint past the log's end", 0, false)
	// what it names arrives, as from the store that the log went on in
	world.net.admitMember(world.net.owner, testConfigId("d"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.publish()
	testConfigRollbackFollow(t, client, nil)
	world.clock.Advance(2 * client.settings.RollbackConfirmInterval)
	testConfigRollbackFollow(t, client, nil)
	stands("a hint that was reached", 0, false)

	for drained := false; !drained; {
		select {
		case <-world.clock.armed:
		default:
			drained = true
		}
	}
	hint(client, world.net.n+1)
	testConfigRollbackFollow(t, client, nil)
	stands("another hint past the log's end", 0, false)
	testConfigAskedAgain(t, world, client, raised)
	stands("a hint the holder never reaches", 1, true)
	testConfigRollbackFollow(t, client, nil)
	stands("the same hint read again", 1, true)

	// api has no such minute
	direct := world.client(nil)
	world.caughtUp(direct)
	hint(direct, world.net.n+1)
	testConfigRollbackFollow(t, direct, nil)
	if raised := world.headAlarms(SidecarHeadAlarmWithheld); raised != 2 || direct.WithheldSince().IsZero() {
		t.Fatalf("api that ends below a hint: %d withheld alarms, withheld since %v", raised, direct.WithheldSince())
	}
}

// The minute a device's store has for a hint runs from the first read that ended below one. Neither a log that grows without
// reaching the newest hint, nor a newer hint, nor a read that fails begins it anew, so nothing is kept back for longer.
func TestConfigClientsMinuteForAHolderIsNotBegunAnew(t *testing.T) {
	world := newTestConfigRollbackWorld(t)
	holder := &testConfigHolderProjection{}
	client := world.clientWith(nil, func(args *ConfigClientArgs) {
		holder.reader = args.Projection
		args.Projection = holder
	})
	world.caughtUp(client)
	hint := func(n uint64) {
		t.Helper()
		ended, end := context.WithCancel(context.Background())
		end()
		if _, err := client.WaitFor(ended, n); !errors.Is(err, context.Canceled) {
			t.Fatalf("a hint of %d: %v", n, err)
		}
	}
	minute, first := client.settings.RollbackConfirmInterval, world.net.n
	hint(first + 2)
	testConfigRollbackFollow(t, client, nil)
	for i, label := range []string{"d", "e", "f"} {
		world.clock.Advance(minute / 4)
		// one entry comes, and the hints are two ahead of it again
		world.net.admitMember(world.net.owner, testConfigId(label), bridge.MemberRole_MEMBER_ROLE_MEMBER)
		world.publish()
		hint(first + uint64(i) + 3)
		holder.away.Store(true)
		testConfigRollbackFollow(t, client, errTestConfigHolderAway)
		holder.away.Store(false)
		testConfigRollbackFollow(t, client, nil)
		if raised := world.headAlarms(SidecarHeadAlarmWithheld); raised != 0 {
			t.Fatalf("%d quarters of the minute on: %d withheld alarms", i+1, raised)
		}
	}
	world.clock.Advance(minute / 4)
	testConfigRollbackFollow(t, client, nil)
	if raised := world.headAlarms(SidecarHeadAlarmWithheld); raised != 1 || client.WithheldSince().IsZero() {
		t.Fatalf("a minute on: %d withheld alarms, withheld since %v", raised, client.WithheldSince())
	}
}

// The follower's own follow of a store that hangs may hold the log long past the call of one who asks for its end, as a
// person's removal of a member does: the answer comes as their call ends.
func TestConfigClientNewestStateEndsWithItsCall(t *testing.T) {
	world := newTestConfigRollbackWorld(t)
	client := world.clientWith(nil, func(*ConfigClientArgs) {})
	world.caughtUp(client)
	client.followLock.Lock()
	defer client.followLock.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	answered := make(chan error, 1)
	go func() {
		_, err := client.newestState(ctx)
		answered <- err
	}()
	select {
	case err := <-answered:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("a call that ended: %v", err)
		}
	case <-time.After(testScaled(10 * time.Second)):
		t.Error("the call ended, and its wait for the log goes on")
	}
}

// What the log lacks is told only at its end: never from a device's store whose log ends below this device's own, or
// below what a hint named, though neither alarms yet, and still from an older one that names no tip.
func TestConfigClientNewestStateIsTheLogsEnd(t *testing.T) {
	world := newTestConfigRollbackWorld(t)
	client := world.clientWith(nil, func(args *ConfigClientArgs) {
		args.Projection = &testConfigHolderProjection{reader: args.Projection}
	})
	world.caughtUp(client)
	tip := world.net.n
	newest := func(why string, want error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), testScaled(30*time.Second))
		defer cancel()
		state, err := client.newestState(ctx)
		if !errors.Is(err, want) || want == nil && (state == nil || state.n != tip) {
			t.Errorf("%s: %v, want %v", why, err, want)
		}
	}
	newest("the whole log", nil)
	world.projection.endBefore(tip)
	newest("a store below this device's log", ErrConfigClientWithheld)
	world.projection.endBefore(0)
	newest("the store at its end again", nil)
	func() {
		world.projection.stateLock.Lock()
		defer world.projection.stateLock.Unlock()
		world.projection.tipUnnamed = true
	}()
	newest("an older store, which names no tip", nil)
	client.noteHint(tip + 1)
	newest("a store below a hint", ErrConfigClientWithheld)
	if !client.WithheldSince().IsZero() {
		t.Error("the hint alarmed at once")
	}
}

// The test's clock, which moves on by the minute right after check's second reading of it, where check is the method that
// looks at the holder's log.
type testConfigPassingClock struct {
	*testConfigClock
	check string
	// the readings of check still to come before the clock moves, none before the test sets them
	left atomic.Int64
}

// The time, before the move it may start.
func (self *testConfigPassingClock) Now() time.Time {
	now := self.testConfigClock.Now()
	stack := make([]byte, 64*1024)
	if strings.Contains(string(stack[:runtime.Stack(stack, false)]), "."+self.check+".") && self.left.Add(-1) == 0 {
		self.Advance(DefaultConfigClientSettings().RollbackConfirmInterval)
	}
	return now
}

// The minute a holder's log has ends just after the follower looked at it, short of the minute, and before the follower
// sets its next wait: it asks the holder again at once and alarms, where it waited out its hour.
func TestConfigClientAsksAHolderAgainWhoseMinuteEndsAsItLooks(t *testing.T) {
	for _, check := range []string{"checkWithheld", "checkRollback"} {
		world := newTestConfigRollbackWorld(t)
		tip := world.net.n
		raised := make(chan struct{}, 8)
		clock := &testConfigPassingClock{testConfigClock: world.clock, check: check}
		client := world.clientWith(nil, func(args *ConfigClientArgs) {
			args.Clock = clock
			args.Projection = &testConfigHolderProjection{reader: args.Projection}
			emit := args.Emit
			args.Emit = func(event SidecarEvent) {
				emit(event)
				raised <- struct{}{}
			}
		})
		world.caughtUp(client)
		// the first look begins the minute, and the second, which the first asks for, is the one it ends after
		clock.left.Store(2)
		if check == "checkRollback" {
			world.projection.endBefore(tip)
			client.requestFollow()
		} else {
			client.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Version: tip + 1})
		}
		select {
		case <-raised:
		case <-time.After(testScaled(30 * time.Second)):
			t.Fatalf("%s: the follower did not ask the holder again at once", check)
		}
		if check == "checkRollback" {
			testConfigRollbackAlarms(t, world, tip, tip-1)
		} else if alarms := world.headAlarms(SidecarHeadAlarmWithheld); alarms != 1 {
			t.Fatalf("%d withheld alarms, want 1", alarms)
		}
	}
}
