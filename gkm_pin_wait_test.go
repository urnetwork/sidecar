//go:build !sidecar_http

// A key made at a log entry that a device has yet to read (gkm_pin_wait.go; §10.9's judged row): a removal's rotation by
// another device reaches gkm's readers before the entry it was made at reaches them.

package sidecar_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A device whose log is one entry behind: a member was removed there, and another device rotated the repo at it.
type gkmPinBehindWorld struct {
	*gkmFlowWorld
	device *gkmFlowDevice
	// the entry the device has yet to read, and the generation made at it
	tip        *sidecartest.FakeGkmAuthView
	generation uint64
	// each entry the device's client asked its log for
	asked chan uint64
}

// The world of kind with device, made by admit and holding the generation before the removal unless empty is set. await
// answers what the client asks its log.
func newGkmPinBehindWorld(t *testing.T, kind protocol.RepoKind, admit func(world *gkmFlowWorld) *gkmFlowDevice, take func(device *gkmFlowDevice) error,
	await func(world *gkmPinBehindWorld, ctx context.Context) error) *gkmPinBehindWorld {
	t.Helper()
	flows := newGkmEngineWorld(t, kind)
	world := &gkmPinBehindWorld{gkmFlowWorld: flows, device: admit(flows), generation: 3, asked: make(chan uint64, 8)}
	world.stateFor()
	world.advance(time.Minute)
	a := world.flows[world.a]
	if _, err := a.client.RotateRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	world.device.awaitPin = func(ctx context.Context, n uint64) error {
		world.asked <- n
		return await(world, ctx)
	}
	world.device.restart()
	if take != nil {
		if err := take(world.device); err != nil {
			t.Fatalf("the generation before the removal: %v", err)
		}
	}
	world.advance(time.Minute)
	world.revoke(world.x)
	world.tip = world.stateFor(world.device.gkmWorldDevice)
	if key, err := a.client.EnsureWritable(world.ctx, world.repoId); err != nil || key.Generation() != world.generation {
		t.Fatalf("the removal's rotation: %v", err)
	}
	return world
}

// An agent that writes the repo.
func gkmPinBehindWriter(world *gkmFlowWorld) *gkmFlowDevice {
	return world.admitAgent("behind", true)
}

// The newest key, which the device holds from here on.
func gkmPinBehindTake(device *gkmFlowDevice) error {
	key, err := device.client.CurrentRepoKey(device.world.ctx, device.world.repoId)
	if err == nil && key.Generation() != 2 {
		err = fmt.Errorf("generation %d", key.Generation())
	}
	return err
}

// A write, a read, a first key, a person's rotation and a deposit that meet the key a removal brought ask the log for the
// entry it was made at and go on under it, whether the log's state reaches the key client before the log says so or
// after. Nothing is judged before, so nothing is alarmed.
func TestKeyCallsWaitForTheEntryAKeyWasMadeAt(t *testing.T) {
	cases := []struct {
		name  string
		kind  protocol.RepoKind
		admit func(world *gkmFlowWorld) *gkmFlowDevice
		take  func(device *gkmFlowDevice) error
		// the generation the call answers
		call func(world *gkmPinBehindWorld) (uint64, error)
		want uint64
	}{
		{name: "a write", kind: protocol.RepoKind_REPO_KIND_GENERAL, admit: gkmPinBehindWriter, take: gkmPinBehindTake, want: 3,
			call: func(world *gkmPinBehindWorld) (uint64, error) {
				key, err := world.device.client.EnsureWritable(world.ctx, world.repoId)
				if err != nil {
					return 0, err
				}
				return key.Generation(), nil
			}},
		{name: "a read of what the new key sealed", kind: protocol.RepoKind_REPO_KIND_GENERAL, admit: gkmPinBehindWriter, take: gkmPinBehindTake, want: 3,
			call: func(world *gkmPinBehindWorld) (uint64, error) {
				key, err := world.device.client.RepoKey(world.ctx, world.repoId, 3)
				if err != nil {
					return 0, err
				}
				return key.Generation(), nil
			}},
		{name: "a first key", kind: protocol.RepoKind_REPO_KIND_GENERAL, admit: gkmPinBehindWriter, want: 3,
			call: func(world *gkmPinBehindWorld) (uint64, error) {
				key, err := world.device.client.CurrentRepoKey(world.ctx, world.repoId)
				if err != nil {
					return 0, err
				}
				return key.Generation(), nil
			}},
		{name: "a person's rotation", kind: protocol.RepoKind_REPO_KIND_GENERAL, admit: gkmPinBehindWriter, take: func(device *gkmFlowDevice) error {
			return gkmPinBehindTake(device)
		}, want: 4,
			call: func(world *gkmPinBehindWorld) (uint64, error) {
				// it holds the key and has yet to read the entry, as after a restart from a log kept before it
				if err := world.device.client.TestHoldGeneration(world.repoId, world.groupId, world.storedGeneration(world.tip, 3), world.keyOf(3)); err != nil {
					return 0, err
				}
				key, err := world.device.client.RotateRepo(world.ctx, world.repoId)
				if err != nil {
					return 0, err
				}
				return key.Generation(), nil
			}},
		{name: "a deposit", kind: protocol.RepoKind_REPO_KIND_MAILBOX, admit: func(world *gkmFlowWorld) *gkmFlowDevice {
			return world.flow(world.admit("depositor", sidecar.NewId()))
		}, want: 3,
			call: func(world *gkmPinBehindWorld) (uint64, error) {
				key, err := world.device.client.DropKey(world.ctx, world.repoId)
				if err != nil {
					return 0, err
				}
				return key.Generation, nil
			}},
	}
	for _, c := range cases {
		for _, after := range []bool{false, true} {
			name := fmt.Sprintf("%s, the state given after the log said so %t", c.name, after)
			world := newGkmPinBehindWorld(t, c.kind, c.admit, c.take, func(world *gkmPinBehindWorld, ctx context.Context) error {
				if after {
					go world.device.client.AuthAdvanced(world.tip)
				} else {
					world.device.client.AuthAdvanced(world.tip)
				}
				return nil
			})
			generation, err := c.call(world)
			if err != nil || generation != c.want {
				t.Fatalf("%s: generation %d, %v", name, generation, err)
			}
			close(world.asked)
			asked := []uint64{}
			for n := range world.asked {
				asked = append(asked, n)
			}
			if len(asked) != 1 || asked[0] != world.tip.Pin().GetVersion() {
				t.Errorf("%s: the log was asked for %v, want %d once", name, asked, world.tip.Pin().GetVersion())
			}
			if len(world.device.alarms) != 0 {
				t.Errorf("%s: it alarmed %+v", name, world.device.alarms[0])
			}
		}
	}
}

// The repo's key of generation as a holder of it reads it.
func (self *gkmPinBehindWorld) keyOf(generation uint64) *sidecar.EvsRepoKey {
	self.t.Helper()
	key, err := self.flows[self.a].client.RepoKey(self.ctx, self.repoId, generation)
	if err != nil {
		self.t.Fatal(err)
	}
	return key
}

// A log that does not come within the bound, one that says why it cannot, and a caller that gives up: the write ends with
// the entry it needs and the one that was read, holding and pinning nothing of the later key, and the same write lands
// once the log is read.
func TestAWriteWhoseLogDoesNotComeSaysWhatItNeeds(t *testing.T) {
	refused := errors.New("api did not answer")
	timeout := sidecar.DefaultGkmSettings().AuthPinWaitTimeout
	for _, c := range []struct {
		name  string
		await func(world *gkmPinBehindWorld, ctx context.Context) error
		// ends the wait
		end    func(world *gkmPinBehindWorld, giveUp func())
		words  string
		gaveUp bool
	}{
		{name: "the bound", words: "did not come within 1m0s",
			await: func(world *gkmPinBehindWorld, ctx context.Context) error {
				<-ctx.Done()
				return ctx.Err()
			},
			end: func(world *gkmPinBehindWorld, giveUp func()) { world.advance(timeout) }},
		{name: "the log says so but gives no state", words: "did not come within 1m0s",
			await: func(world *gkmPinBehindWorld, ctx context.Context) error { return nil },
			end:   func(world *gkmPinBehindWorld, giveUp func()) { world.advance(timeout) }},
		{name: "a refused log", words: refused.Error(),
			await: func(world *gkmPinBehindWorld, ctx context.Context) error { return refused },
			end:   func(world *gkmPinBehindWorld, giveUp func()) {}},
		{name: "a caller that gives up", words: context.Canceled.Error(), gaveUp: true,
			await: func(world *gkmPinBehindWorld, ctx context.Context) error {
				<-ctx.Done()
				return ctx.Err()
			},
			end: func(world *gkmPinBehindWorld, giveUp func()) { giveUp() }},
	} {
		world := newGkmPinBehindWorld(t, protocol.RepoKind_REPO_KIND_GENERAL, gkmPinBehindWriter, gkmPinBehindTake, c.await)
		device, needs := world.device, world.tip.Pin().GetVersion()
		ctx, giveUp := context.WithCancel(world.ctx)
		defer giveUp()
		until := world.clock.Now().Add(timeout)
		done := make(chan error, 1)
		go func() {
			_, err := device.client.EnsureWritable(ctx, world.repoId)
			done <- err
		}()
		select {
		case n := <-world.asked:
			if n != needs {
				t.Fatalf("%s: the log was asked for %d, want %d", c.name, n, needs)
			}
		case err := <-done:
			t.Fatalf("%s: the write asked no log: %v", c.name, err)
		}
		if c.words != refused.Error() {
			// the bound stands before the log is asked
			if pending := world.clock.PendingTimers(); !slices.ContainsFunc(pending, until.Equal) {
				t.Fatalf("%s: the wait has no bound at %s: %v", c.name, until, pending)
			}
		}
		c.end(world, giveUp)
		err := <-done
		var behind *sidecar.GkmLogBehindError
		if !errors.As(err, &behind) || !errors.Is(err, sidecar.ErrGkmAuthAhead) || behind.Needs != needs || behind.Read != needs-1 {
			t.Fatalf("%s: %v", c.name, err)
		}
		if errors.Is(err, context.Canceled) != c.gaveUp {
			t.Errorf("%s: whether the caller ended it: %v", c.name, err)
		}
		if words := err.Error(); !strings.Contains(words, c.words) || strings.Contains(words, "auth pin") ||
			!strings.Contains(words, fmt.Sprintf("made at entry %d and this device has read to entry %d", needs, needs-1)) {
			t.Errorf("%s: its words: %q", c.name, words)
		}
		if _, pinned, err := device.client.TestPins(world.repoId); err != nil || pinned != 2 {
			t.Errorf("%s: pinned %d, %v", c.name, pinned, err)
		}
		if _, _, held, err := device.client.TestHeldGeneration(world.repoId, 3); err != nil || held {
			t.Errorf("%s: it holds the key it could not judge: %v", c.name, err)
		}
		device.client.AuthAdvanced(world.tip)
		if key, err := device.client.EnsureWritable(world.ctx, world.repoId); err != nil || key.Generation() != 3 {
			t.Errorf("%s: the same write once the log is read: %v", c.name, err)
		}
		if len(device.alarms) != 0 {
			t.Errorf("%s: it alarmed %+v", c.name, device.alarms[0])
		}
	}
}

// A generation whose maker joined the network at an entry this device has yet to read is not judged by a state that does
// not know its maker: with no log to ask it waits and alarms nobody, and once the log is read the same key is taken.
func TestAKeyOfADeviceAdmittedAheadOfTheLogIsNotRefused(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	behind := gkmPinBehindWriter(world)
	world.stateFor()
	world.advance(time.Minute)
	if _, err := world.flows[world.a].client.RotateRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if err := gkmPinBehindTake(behind); err != nil {
		t.Fatalf("the generation before: %v", err)
	}
	newcomer := world.admitAgent("newcomer", true)
	tip := world.stateFor(behind.gkmWorldDevice)
	if err := world.flows[world.a].client.DeliverLate(world.ctx, world.repoId, gkmHintRecipient(newcomer.gkmWorldDevice)); err != nil {
		t.Fatalf("the newcomer's first key: %v", err)
	}
	if err := gkmPinBehindTake(newcomer); err != nil {
		t.Fatalf("the newcomer's first key: %v", err)
	}
	world.advance(time.Minute)
	if key, err := newcomer.client.RotateRepo(world.ctx, world.repoId); err != nil || key.Generation() != 3 {
		t.Fatalf("the newcomer's rotation: %v", err)
	}

	if _, err := behind.client.EnsureWritable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmAuthAhead) {
		t.Errorf("a key of a maker this state does not know, pinned above it: %v", err)
	}
	if len(behind.alarms) != 0 {
		t.Errorf("it alarmed %+v", behind.alarms[0])
	}
	behind.client.AuthAdvanced(tip)
	if key, err := behind.client.EnsureWritable(world.ctx, world.repoId); err != nil || key.Generation() != 3 {
		t.Errorf("the key once the log is read: %v", err)
	}
	if len(behind.alarms) != 0 {
		t.Errorf("it alarmed %+v once the log was read", behind.alarms[0])
	}
}

// A sync that a rotation's hint started ends at the entry the rotation was made at, which this device has yet to read,
// and no hint comes again: once the log brings the entry, after the sync or while it runs, the device takes the key by
// itself, with nobody asking for it.
func TestASyncThatMetAKeyAheadOfTheLogRunsAgainAtItsEntry(t *testing.T) {
	for _, during := range []bool{false, true} {
		world := newGkmPinBehindWorld(t, protocol.RepoKind_REPO_KIND_GENERAL, gkmPinBehindWriter, gkmPinBehindTake,
			func(world *gkmPinBehindWorld, ctx context.Context) error {
				return errors.New("a hint's sync asked the log")
			})
		device := world.device
		ctx, cancel := context.WithCancel(world.ctx)
		defer cancel()
		hints, err := sidecar.NewGkmHints(ctx, &sidecar.GkmHintsArgs{Clock: world.clock})
		if err != nil {
			t.Fatal(err)
		}
		defer hints.Close()
		device.client.AttachHints(ctx, hints)
		held, taken := device.client.RepoKeyHeld(world.repoId)
		if !held {
			t.Fatal("the device holds no key from before the removal")
		}
		if during {
			// the sync has read the state it runs at
			world.store.plantHook("behind", "Generations", func() { device.client.AuthAdvanced(world.tip) })
		}
		if err := device.client.SyncRepo(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmAuthAhead) {
			t.Fatalf("during %t: a sync a moment ahead of the log: %v", during, err)
		}
		if !during {
			if key, err := device.client.CurrentRepoKey(world.ctx, world.repoId); err != nil || key.Generation() != 2 {
				t.Fatalf("the key before the entry was read: %v", err)
			}
			device.client.AuthAdvanced(world.tip)
		}
		select {
		case <-taken:
		case <-time.After(10 * time.Second):
			t.Fatalf("during %t: no sync took the key once the log reached the entry it was made at", during)
		}
		if key, err := device.client.CurrentRepoKey(world.ctx, world.repoId); err != nil || key.Generation() != world.generation {
			t.Errorf("during %t: the key once the entry was read: %v", during, err)
		}
		if len(world.asked) != 0 || len(device.alarms) != 0 {
			t.Errorf("during %t: it asked the log %d times and alarmed %d times", during, len(world.asked), len(device.alarms))
		}
	}
}
