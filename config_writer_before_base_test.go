//go:build !sidecar_http && !js

package sidecar_test

// A removal that lands while the config's writer plans a base, and a base that is held for it.

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A removal that lands while a base is planned is seen before the base goes on: the writer asks again at the tip it plans
// at next, and a base held there publishes nothing. The save lands once nothing holds it.
func TestABaseIsAskedAboutAgainAtTheTipARemovalMovedItTo(t *testing.T) {
	world := newTestWriterWorld(t)
	world.started()
	client := world.client()
	world.caughtUp(client)
	heads := world.tipMovedHeads()
	var late *bridge.AuthPin
	heads.beforeRead = func(ctx context.Context, read int) {
		if read == 1 {
			late = world.landAndApply(ctx, client, "late")
		}
	}
	asked := []uint64{}
	owed := true
	settings := sidecar.DefaultConfigWriterSettings()
	settings.Clock = world.clock
	settings.Random = func() float64 { return 0.5 }
	settings.Log = sidecar.NewNoopLogger()
	// the hold itself is what this asks about, not how long a save waits for its end
	settings.HeldBaseWait = 0
	writer, err := sidecar.NewConfigWriter(world.ctx, &sidecar.ConfigWriterArgs{
		SidecarId: world.owner.sidecarId, Sign: world.owner.sign(), Client: client, Heads: heads, Publisher: world.publisher(), Settings: settings,
		BeforeBase: func(ctx context.Context, state *sidecar.ConfigState, own bool) error {
			if own {
				t.Error("a person's save is asked about as the loop's own")
			}
			asked = append(asked, state.Pin().GetVersion())
			if late != nil && owed {
				return sidecar.ErrConfigBaseMovedOwed
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writer.Close)
	headBefore, baseBefore, start := world.heads.Version(), client.State().Base().GetVersion(), client.State().Pin().GetVersion()
	edits := 0
	if _, err := writer.SaveHead(testTipMovedSaveContext(world.ctx), testTipMovedEdit(&edits)); !errors.Is(err, sidecar.ErrConfigBaseMovedOwed) {
		t.Fatalf("the save over what is owed: %v", err)
	}
	if late == nil || !slices.Equal(asked, []uint64{start, late.GetVersion()}) {
		t.Fatalf("asked at %v, the removal at %v", asked, late)
	}
	if state := world.caughtUp(client); world.heads.Version() != headBefore || state.Base().GetVersion() != baseBefore {
		t.Fatalf("a held base left the head at %d and the base at %d", world.heads.Version(), state.Base().GetVersion())
	}
	owed = false
	pin, err := writer.SaveHead(testTipMovedSaveContext(world.ctx), testTipMovedEdit(&edits))
	if err != nil || pin.GetVersion() != late.GetVersion()+1 {
		t.Fatalf("the save once nothing is owed: %v at %d", err, pin.GetVersion())
	}
}

// A publisher that runs before once ahead of the first base it takes.
type testHeldPublisher struct {
	sidecar.ConfigBasePublisher
	once   sync.Once
	before func(ctx context.Context)
	// runs with each base it takes
	each func()
}

// Runs each before every publication, and before once ahead of the first.
func (self *testHeldPublisher) PublishConfigBase(ctx context.Context, publish *sidecar.ConfigBasePublish) (*bridge.AuthPin, error) {
	if self.each != nil {
		self.each()
	}
	self.once.Do(func() { self.before(ctx) })
	return self.ConfigBasePublisher.PublishConfigBase(ctx, publish)
}

// A writer of the owner's over client on clock, whose loop looks each checkInterval and whose bases beforeBase is asked
// about.
func (self *testWriterWorld) heldWriter(client *sidecar.ConfigClient, publisher sidecar.ConfigBasePublisher, clock *sidecartest.FakeClock, checkInterval time.Duration, beforeBase func(own bool) error) (*sidecar.ConfigWriter, *sidecar.ConfigWriterSettings) {
	self.t.Helper()
	settings := sidecar.DefaultConfigWriterSettings()
	settings.Clock = clock
	settings.CheckInterval = checkInterval
	settings.Random = func() float64 { return 0.5 }
	settings.Log = sidecar.NewNoopLogger()
	writer, err := sidecar.NewConfigWriter(self.ctx, &sidecar.ConfigWriterArgs{
		SidecarId: self.owner.sidecarId, Sign: self.owner.sign(), Client: client, Heads: self.heads.For(self.owner.sidecarId, self.owner.key),
		Publisher: publisher, Settings: settings,
		BeforeBase: func(ctx context.Context, state *sidecar.ConfigState, own bool) error { return beforeBase(own) },
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(writer.Close)
	return writer, settings
}

// Returns once a wait until at is pending on clock, or ctx ends.
func testAwaitWait(ctx context.Context, clock *sidecartest.FakeClock, at time.Time) error {
	for {
		pending, added := clock.WatchTimers()
		if slices.Contains(pending, at) {
			return nil
		}
		select {
		case <-added:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// A person's save whose head is pushed already as a removal lands under its base waits for what is owed, and lands once
// nothing is: the head is not left with no base, and the edit is made once.
func TestAPersonsSaveWaitsWhileItsBaseIsHeld(t *testing.T) {
	world := newTestWriterWorld(t)
	world.started()
	client := world.client()
	world.caughtUp(client)
	ctx, cancel := context.WithTimeout(world.ctx, sidecar.ScaledForTest(30*time.Second))
	defer cancel()
	clock := sidecartest.NewFakeClock(world.clock.Now())
	var late atomic.Pointer[bridge.AuthPin]
	var owed atomic.Bool
	owed.Store(true)
	publisher := &testHeldPublisher{ConfigBasePublisher: world.publisher(), before: func(ctx context.Context) {
		late.Store(world.landAndApply(ctx, client, "late"))
	}}
	writer, settings := world.heldWriter(client, publisher, clock, time.Hour, func(own bool) error {
		if late.Load() != nil && owed.Load() {
			return sidecar.ErrConfigBaseMovedOwed
		}
		return nil
	})
	headBefore, edits := world.heads.Version(), 0
	type saved struct {
		pin *bridge.AuthPin
		err error
	}
	done := make(chan saved, 1)
	go func() {
		pin, err := writer.SaveHead(ctx, testTipMovedEdit(&edits))
		done <- saved{pin: pin, err: err}
	}()
	for try := range 3 {
		if err := testAwaitWait(ctx, clock, clock.Now().Add(settings.HeldBaseRetryWait)); err != nil {
			select {
			case save := <-done:
				t.Fatalf("the held save ended: %v at %d", save.err, save.pin.GetVersion())
			default:
				t.Fatal(err)
			}
		}
		if version := world.heads.Version(); version != headBefore+1 {
			t.Fatalf("the save pushed the head to %d, from %d", version, headBefore)
		}
		owed.Store(try < 2)
		clock.Advance(settings.HeldBaseRetryWait)
	}
	select {
	case save := <-done:
		if save.err != nil || save.pin.GetVersion() != late.Load().GetVersion()+1 {
			t.Fatalf("the save once nothing is owed: %v at %d", save.err, save.pin.GetVersion())
		}
	case <-ctx.Done():
		t.Fatal("the save still waits though nothing is owed")
	}
	if state := world.caughtUp(client); edits != 1 || world.heads.Version() != headBefore+1 || state.Base().GetConfigVersion() != headBefore+1 {
		t.Errorf("%d edits, the head at %d, which the newest base names at %d", edits, world.heads.Version(), state.Base().GetConfigVersion())
	}
}

// A save that waits for a held base spends nothing of the request it is asked in, whose bound is shorter than the hold: the
// bound stands still while the hold is asked about and between the tries, and runs for the save's own work.
func TestAHeldSaveSpendsNothingOfItsRequest(t *testing.T) {
	world := newTestWriterWorld(t)
	world.started()
	client := world.client()
	world.caughtUp(client)
	testCtx, cancel := context.WithTimeout(world.ctx, sidecar.ScaledForTest(30*time.Second))
	defer cancel()
	clock := sidecartest.NewFakeClock(world.clock.Now())
	// how many waits stand the request's bound still
	var paused atomic.Int64
	ctx := sidecar.WithRequestPause(testCtx, func() func() {
		paused.Add(1)
		return func() { paused.Add(-1) }
	})
	var owed atomic.Bool
	owed.Store(true)
	publisher := &testHeldPublisher{ConfigBasePublisher: world.publisher(), before: func(ctx context.Context) {}, each: func() {
		if paused.Load() != 0 {
			t.Error("the save's own base is published outside its request's bound")
		}
	}}
	writer, settings := world.heldWriter(client, publisher, clock, time.Hour, func(own bool) error {
		if paused.Load() != 1 {
			t.Error("the stores are asked within the request's bound")
		}
		if owed.Load() {
			return sidecar.ErrConfigBaseMovedOwed
		}
		return nil
	})
	done := make(chan error, 1)
	go func() {
		edits := 0
		_, err := writer.SaveHead(ctx, testTipMovedEdit(&edits))
		done <- err
	}()
	if err := testAwaitWait(testCtx, clock, clock.Now().Add(settings.HeldBaseRetryWait)); err != nil {
		t.Fatal(err)
	}
	if paused.Load() != 1 {
		t.Error("the wait between the tries runs the request's bound")
	}
	owed.Store(false)
	clock.Advance(settings.HeldBaseRetryWait)
	select {
	case err := <-done:
		if err != nil || paused.Load() != 0 {
			t.Errorf("the save: %v, with %d waits left", err, paused.Load())
		}
	case <-testCtx.Done():
		t.Error("the save waits on though nothing is owed")
	}
}

// What stays owed holds a save for HeldBaseWait and no longer, and a caller who gives up waits no more: each reads why.
func TestAHeldSaveEndsWithTheReason(t *testing.T) {
	for _, gaveUp := range []bool{false, true} {
		world := newTestWriterWorld(t)
		world.started()
		client := world.client()
		world.caughtUp(client)
		testCtx, cancel := context.WithTimeout(world.ctx, sidecar.ScaledForTest(30*time.Second))
		defer cancel()
		clock := sidecartest.NewFakeClock(world.clock.Now())
		writer, settings := world.heldWriter(client, world.publisher(), clock, time.Hour, func(own bool) error { return sidecar.ErrConfigBaseMovedOwed })
		ctx, giveUp := context.WithCancel(testCtx)
		defer giveUp()
		done := make(chan error, 1)
		go func() {
			edits := 0
			_, err := writer.SaveHead(ctx, testTipMovedEdit(&edits))
			done <- err
		}()
		start, tries := clock.Now(), 0
		for clock.Now().Sub(start) < settings.HeldBaseWait {
			if err := testAwaitWait(testCtx, clock, clock.Now().Add(settings.HeldBaseRetryWait)); err != nil {
				t.Fatalf("after %d tries: %v", tries, err)
			}
			tries += 1
			if gaveUp && tries == 2 {
				giveUp()
				break
			}
			clock.Advance(settings.HeldBaseRetryWait)
		}
		select {
		case err := <-done:
			if !errors.Is(err, sidecar.ErrConfigBaseMovedOwed) || errors.Is(err, context.Canceled) != gaveUp {
				t.Errorf("given up %v: %v", gaveUp, err)
			}
		case <-testCtx.Done():
			t.Errorf("given up %v: the save waits on after %s", gaveUp, clock.Now().Sub(start))
		}
	}
}

// A pending head whose base is held is looked at again each CheckInterval, not without a pause until the hold is over,
// and gets its base then.
func TestAHeldPendingBaseIsTriedAtEachLook(t *testing.T) {
	world := newTestWriterWorld(t)
	world.started()
	client := world.client()
	world.caughtUp(client)
	store := world.heads.For(world.owner.sidecarId, world.owner.key)
	head, version, _, err := store.CurrentConfigHead(world.ctx)
	if err != nil {
		t.Fatal(err)
	}
	next, err := head.WithFile(sidecar.ConfigHeadPolicyPath, testTipMovedPolicy)
	if err != nil {
		t.Fatal(err)
	}
	push, err := store.PrepareConfigHead(world.ctx, next, version)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CommitConfigHead(world.ctx, push); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(world.ctx, sidecar.ScaledForTest(30*time.Second))
	defer cancel()
	clock := sidecartest.NewFakeClock(world.clock.Now())
	var tries atomic.Int64
	var owed atomic.Bool
	owed.Store(true)
	_, settings := world.heldWriter(client, world.publisher(), clock, time.Minute, func(own bool) error {
		if !own {
			t.Error("the loop's own base is asked about as a person's")
		}
		if owed.Load() {
			tries.Add(1)
			return sidecar.ErrConfigBaseMovedOwed
		}
		return nil
	})
	look := func() {
		t.Helper()
		if err := clock.AwaitDeadline(ctx, clock.Now().Add(settings.CheckInterval)); err != nil {
			t.Fatalf("the loop does not wait for its next look, %d bases tried: %v", tries.Load(), err)
		}
	}
	look()
	for clock.Now().Sub(world.clock.Now()) < settings.PendingHeadTimeout {
		clock.Advance(settings.CheckInterval)
		look()
	}
	for want := range int64(3) {
		if tries.Load() != want+1 {
			t.Fatalf("%d bases tried by look %d past the timeout", tries.Load(), want+1)
		}
		clock.Advance(settings.CheckInterval)
		look()
	}
	owed.Store(false)
	clock.Advance(settings.CheckInterval)
	if _, err := client.WaitFor(ctx, 2); err != nil {
		t.Fatal(err)
	}
	if base := client.State().Base(); base.GetConfigVersion() != version+1 {
		t.Errorf("the pending head's base: %v", base)
	}
}

// Refuses the first bases with an answer of api's.
type testLimitedPublisher struct {
	sidecar.ConfigBasePublisher
	refusals []error
	tries    atomic.Int64
}

func (self *testLimitedPublisher) PublishConfigBase(ctx context.Context, base *sidecar.ConfigBasePublish) (*bridge.AuthPin, error) {
	if try := int(self.tries.Add(1)); try <= len(self.refusals) {
		return nil, self.refusals[try-1]
	}
	return self.ConfigBasePublisher.PublishConfigBase(ctx, base)
}

// A person changes a second thing within the minute in which api takes one base of a network. The save waits as long as
// api says and lands, with its edit made once and its head pushed once. A refusal for the day is answered at once.
func TestASaveWaitsForTheNetworksNextBase(t *testing.T) {
	const wait = 40 * time.Second
	limited := func(wait time.Duration) error {
		return &sidecar.SidecarApiError{Route: "POST /network/config/projection", Status: http.StatusTooManyRequests, Code: "rate_limited", RetryAfterMs: uint32(wait / time.Millisecond)}
	}
	for _, given := range []struct {
		name  string
		wait  time.Duration
		lands bool
	}{{"a minute's", wait, true}, {"the day's", 20 * time.Hour, false}} {
		world := newTestWriterWorld(t)
		world.started()
		client := world.client()
		world.caughtUp(client)
		ctx, cancel := context.WithTimeout(world.ctx, sidecar.ScaledForTest(30*time.Second))
		clock := sidecartest.NewFakeClock(world.clock.Now())
		publisher := &testLimitedPublisher{ConfigBasePublisher: world.publisher(), refusals: []error{limited(given.wait)}}
		writer, _ := world.heldWriter(client, publisher, clock, time.Hour, func(own bool) error { return nil })
		headBefore, edits := world.heads.Version(), 0
		done := make(chan error, 1)
		go func() {
			_, err := writer.SaveHead(ctx, testTipMovedEdit(&edits))
			done <- err
		}()
		if given.lands {
			if err := testAwaitWait(ctx, clock, clock.Now().Add(given.wait)); err != nil {
				t.Fatal(err)
			}
			clock.Advance(given.wait)
		}
		select {
		case err := <-done:
			limit := (*sidecar.SidecarApiError)(nil)
			if given.lands && err != nil || !given.lands && !errors.As(err, &limit) {
				t.Errorf("%s limit: the save answers %v", given.name, err)
			}
		case <-ctx.Done():
			t.Errorf("%s limit: the save waits on", given.name)
		}
		tries := int64(1)
		if given.lands {
			tries = 2
		}
		if edits != 1 || world.heads.Version() != headBefore+1 || publisher.tries.Load() != tries {
			t.Errorf("%s limit: %d edits, the head %d past the one before, %d bases", given.name, edits, world.heads.Version()-headBefore, publisher.tries.Load())
		}
		cancel()
	}
}
