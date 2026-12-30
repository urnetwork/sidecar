//go:build !ios_extension && !sidecar_http

// When a member's browsers last ran, as a device's own group client reads it from gkm: a browser that signed a key of
// late is live, one that signed none for stale_leaf_days is stale, and nothing that gkm can't prove makes one stale.

package sidecar_test

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A state that answers stale_leaf_days, over a fixture's.
type gkmDaysView struct {
	sidecar.GkmAuthView
	days uint32
}

func (self gkmDaysView) StaleLeafDays() (uint32, bool) { return self.days, 0 < self.days }

func (self gkmDaysView) At(pin *bridge.AuthPin) (sidecar.GkmAuthView, error) {
	at, err := self.GkmAuthView.At(pin)
	if err != nil {
		return nil, err
	}
	return gkmDaysView{GkmAuthView: at, days: self.days}, nil
}

// The use the client answers for one browser, nil for none.
func gkmWorkerUseOf(t *testing.T, world *gkmFlowWorld, reader *gkmFlowDevice, worker *gkmWorldDevice) *sidecar.SidecarWorkerUse {
	t.Helper()
	uses, err := reader.client.WorkerUses(world.ctx, []sidecar.Id{worker.id})
	if err != nil {
		t.Fatal(err)
	}
	for _, use := range uses {
		if use.WorkerId != worker.id {
			t.Fatalf("a use of %s, which nobody asked for", use.WorkerId)
		}
		return use
	}
	return nil
}

// Gives the reader the world's state with stale_leaf_days, which the fixture's own view doesn't answer.
func gkmWorkerUseState(world *gkmFlowWorld, reader *gkmFlowDevice, days uint32) {
	reader.client.AuthAdvanced(gkmDaysView{GkmAuthView: world.state(), days: days})
}

// A browser is stale from the first moment that its newest key is stale_leaf_days old, and live again with a new one.
func TestABrowserIsStaleOnceItSignedNoKeyFor90Days(t *testing.T) {
	world := newGkmFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	reader, browser := world.flow(world.a), world.flow(world.p)
	gkmWorkerUseState(world, reader, 90)
	made := world.now

	use := gkmWorkerUseOf(t, world, reader, world.p)
	if use == nil || use.Stale || !use.LastChange.Equal(made.Truncate(time.Millisecond)) {
		t.Fatalf("a browser that runs: %+v, its key made at %s", use, made)
	}
	// past the key's own end, which only keeps others from sealing to it
	world.advance(90*24*time.Hour - time.Second)
	if use := gkmWorkerUseOf(t, world, reader, world.p); use == nil || use.Stale {
		t.Fatalf("a browser closed for less than 90 days: %+v", use)
	}
	world.advance(time.Second)
	if use := gkmWorkerUseOf(t, world, reader, world.p); use == nil || !use.Stale {
		t.Fatalf("a browser closed for 90 days: %+v", use)
	}
	browser.publishReaderKey()
	if use := gkmWorkerUseOf(t, world, reader, world.p); use == nil || use.Stale {
		t.Fatalf("a browser that was opened again: %+v", use)
	}
}

// A network that set fewer days than a browser that runs may be from its next key calls none closed that runs: it takes 14.
func TestNoNetworkCallsABrowserThatRunsClosed(t *testing.T) {
	world := newGkmFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	reader := world.flow(world.a)
	world.flow(world.p)
	gkmWorkerUseState(world, reader, 1)
	for _, each := range []struct {
		advance time.Duration
		stale   bool
	}{{7 * 24 * time.Hour, false}, {7*24*time.Hour - time.Second, false}, {time.Second, true}} {
		world.advance(each.advance)
		if use := gkmWorkerUseOf(t, world, reader, world.p); use == nil || use.Stale != each.stale || use.StaleDays != 14 {
			t.Fatalf("after %s more: %+v", each.advance, use)
		}
	}
}

// What gkm doesn't hold or can't prove is no answer, so that nobody is removed for it, and a network whose state gives
// no stale_leaf_days calls nobody stale.
func TestABrowserIsNotStaleWithoutProof(t *testing.T) {
	world := newGkmFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	reader := world.flow(world.a)
	world.flow(world.p)
	world.advance(200 * 24 * time.Hour)

	gkmWorkerUseState(world, reader, 0)
	if use := gkmWorkerUseOf(t, world, reader, world.p); use == nil || use.Stale {
		t.Fatalf("a state without stale_leaf_days: %+v", use)
	}
	gkmWorkerUseState(world, reader, 90)
	if use := gkmWorkerUseOf(t, world, reader, world.p); use == nil || !use.Stale {
		t.Fatalf("a browser closed for 200 days: %+v", use)
	}
	own := world.store.readerKeys[world.p.id]
	// another device's key, which a store could put in its place
	world.store.readerKeys[world.p.id] = world.store.readerKeys[world.b.id]
	if use := gkmWorkerUseOf(t, world, reader, world.p); use != nil {
		t.Fatalf("a key that another device signed: %+v", use)
	}
	delete(world.store.readerKeys, world.p.id)
	if use := gkmWorkerUseOf(t, world, reader, world.p); use != nil {
		t.Fatalf("no key: %+v", use)
	}

	// a browser that is held back can't sign a key, and one that is out already needs no second removal
	world.store.readerKeys[world.p.id] = own
	world.p.row.ParkedAt = uint64(world.now.UnixMilli())
	gkmWorkerUseState(world, reader, 90)
	if use := gkmWorkerUseOf(t, world, reader, world.p); use != nil && use.Stale {
		t.Fatalf("a parked browser: %+v", use)
	}
}
