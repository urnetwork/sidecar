//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A hosted Sidecar's config ref whose reads and pushes meet what a test says first, nil for nothing.
type testOwedRef struct {
	sidecar.ConfigHeadRef
	stateLock sync.Mutex
	read      func(ctx context.Context) error
	push      func(ctx context.Context) error
}

func (self *testOwedRef) meets(read func(ctx context.Context) error, push func(ctx context.Context) error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.read, self.push = read, push
}

func (self *testOwedRef) CurrentConfigHead(ctx context.Context) (*sidecar.ConfigHead, uint64, [sha256.Size]byte, error) {
	self.stateLock.Lock()
	read := self.read
	self.stateLock.Unlock()
	if read != nil {
		if err := read(ctx); err != nil {
			return nil, 0, [sha256.Size]byte{}, err
		}
	}
	return self.ConfigHeadRef.CurrentConfigHead(ctx)
}

func (self *testOwedRef) CommitConfigHead(ctx context.Context, push *sidecar.ConfigHeadPush) error {
	self.stateLock.Lock()
	meet := self.push
	self.stateLock.Unlock()
	if meet != nil {
		if err := meet(ctx); err != nil {
			return err
		}
	}
	return self.ConfigHeadRef.CommitConfigHead(ctx, push)
}

// The owner's hosted device in ur daemon's shape, which is about to remove the owner's first device, on a config ref a
// test can take away.
type testOwedWorld struct {
	*configFollowWorld
	t       *testing.T
	network *sidecartest.AdmissionNet
	ref     *testOwedRef
	running *sidecar.Sidecar
	client  *sidecar.ConfigClient
	// K_sock before the removal
	made *protocol.SocketKeyFile
	plan sidecar.Id
}

func newTestOwedWorld(t *testing.T) *testOwedWorld {
	t.Helper()
	follow := newConfigFollowWorld(t, 1, nil)
	world := &testOwedWorld{configFollowWorld: follow, t: t, network: follow.networks[0], ref: &testOwedRef{}}
	follow.wrapHeads = func(running *sidecar.Sidecar, heads sidecar.ConfigHeadReader) sidecar.ConfigHeadReader {
		world.ref.ConfigHeadRef = &testBlockFollowHeads{ConfigHeadReader: heads, world: follow, running: running}
		return &testCarryConfirmedHeads{ConfigHeadReader: heads, ref: world.ref}
	}
	world.running = follow.host(world.network, nil)
	world.client = follow.standing(world.running, world.network)
	testCarryConfirmedOnly(t, world.client)
	world.made = world.file()
	plan, err := world.running.PreviewDeviceRevoke(world.ctx, world.network.Owner().SidecarId, sidecar.DeviceRevokeLost, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	world.plan = plan.PlanId
	return world
}

// K_sock in the head the newest base names.
func (self *testOwedWorld) file() *protocol.SocketKeyFile {
	self.t.Helper()
	return testSocketKeyFileOf(self.t, testCarryBaseHead(self.t, self.configFollowWorld, self.network, self.client.State()))
}

// Fails unless the removal at entry stands at this device.
func (self *testOwedWorld) removed(entry *bridge.AuthPin) {
	self.t.Helper()
	if entry == nil {
		self.t.Fatal("the removal answered no entry")
	}
	if self.client.State().SidecarRow(self.network.Owner().SidecarId).GetRevokedAt() != entry.GetVersion() {
		self.t.Fatal("the removed device still stands")
	}
}

// Fails unless K_sock was drawn again once since the removal.
func (self *testOwedWorld) rotated() {
	self.t.Helper()
	file := self.file()
	if bytes.Equal(file.GetCurrentKey(), self.made.GetCurrentKey()) || !bytes.Equal(file.GetPreviousKey(), self.made.GetCurrentKey()) {
		self.t.Fatal("the key the removed device held was not drawn again")
	}
}

// A device is removed while no config head can be saved: the config repo's store is away, or another writer's head lands
// first each time. The removal answers without an error and stands, and the key is owed: it is the old one still, and the
// next head this device saves, a setting's, draws it again.
func testARemovalOwesTheSocketKey(t *testing.T, meets func(ref *testOwedRef)) {
	t.Helper()
	world := newTestOwedWorld(t)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	meets(world.ref)
	entry, _, err := world.running.RevokeDevice(ctx, world.plan, nil, nil)
	if err != nil {
		t.Fatalf("the removal failed for its head: %v", err)
	}
	world.removed(entry)
	if !bytes.Equal(world.file().GetCurrentKey(), world.made.GetCurrentKey()) {
		t.Fatal("a head was saved")
	}

	world.ref.meets(nil, nil)
	on := true
	if _, err := world.running.SaveServiceSettings(ctx, &sidecar.ServiceSettingsChange{MailStrict: &on}, sidecar.SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	world.rotated()
}

func TestARemovalStandsAndOwesTheSocketKeyWhileTheStoreIsAway(t *testing.T) {
	testARemovalOwesTheSocketKey(t, func(ref *testOwedRef) {
		away := func(ctx context.Context) error { return sidecar.ErrEvsHolderOffline }
		ref.meets(away, away)
	})
}

func TestARemovalStandsAndOwesTheSocketKeyWhereAnotherHeadLandsFirst(t *testing.T) {
	testARemovalOwesTheSocketKey(t, func(ref *testOwedRef) {
		ref.meets(nil, func(ctx context.Context) error {
			return fmt.Errorf("%w: another writer's landed first", sidecar.ErrConfigHeadConflict)
		})
	})
}

// The config repo's store takes the read and never answers. The removal's answer comes once RevocationAnswerWait is over,
// with the removal in force; the save goes on, and draws the key again once the store answers. On the code before, the
// answer waited for the save's own end, a minute or more.
func TestARemovalAnswersWhileItsHeadIsStillBeingSaved(t *testing.T) {
	world := newTestOwedWorld(t)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	reached, answers := make(chan struct{}), make(chan struct{})
	var once sync.Once
	world.ref.meets(func(ctx context.Context) error {
		once.Do(func() { close(reached) })
		select {
		case <-answers:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}, nil)
	type answer struct {
		entry *bridge.AuthPin
		err   error
	}
	clock, wait := world.net.Clock(), sidecar.DefaultConfigWriterSettings().RevocationAnswerWait
	end := clock.Now().Add(wait)
	timersAt := func(timers []time.Time) int {
		return len(slices.DeleteFunc(timers, func(at time.Time) bool { return !at.Equal(end) }))
	}
	before := timersAt(clock.PendingTimers())
	answered := make(chan answer, 1)
	go func() {
		entry, _, err := world.running.RevokeDevice(ctx, world.plan, nil, nil)
		answered <- answer{entry: entry, err: err}
	}()
	select {
	case <-reached:
	case early := <-answered:
		t.Fatalf("the removal answered before its head was looked at: %v", early.err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// the save looks at the head once this device applied the removal. Others read it as well, and may before that and
	// before the answer's wait begins
	for state := world.client.State(); state.SidecarRow(world.network.Owner().SidecarId).GetRevokedAt() == 0; {
		var err error
		if state, err = world.client.WaitPast(ctx, state.Pin().GetVersion()); err != nil {
			t.Fatalf("the removal never stood at this device: %v", err)
		}
	}
	for {
		timers, added := clock.WatchTimers()
		if before < timersAt(timers) {
			break
		}
		select {
		case <-added:
		case <-ctx.Done():
			t.Fatal("the answer's wait never began")
		}
	}
	clock.Advance(wait)
	var removal answer
	select {
	case removal = <-answered:
	case <-ctx.Done():
		t.Fatal("the removal still waits for its head")
	}
	if removal.err != nil {
		t.Fatal(removal.err)
	}
	world.removed(removal.entry)

	close(answers)
	for n := removal.entry.GetVersion() + 1; world.client.State().Base().GetVersion() < removal.entry.GetVersion(); n += 1 {
		if _, err := world.client.WaitFor(ctx, n); err != nil {
			t.Fatalf("no head came after the store answered: %v", err)
		}
	}
	world.rotated()
}
