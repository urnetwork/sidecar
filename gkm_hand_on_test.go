//go:build !sidecar_http

package sidecar_test

// A repo key handed on by a device about to leave (gkm_hand_on.go).

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A device about to leave hands its key on: not known to be held elsewhere while the one other reader has published no
// ReaderKey to deliver to, then delivered to it and known. A repo whose claim already reached another reader needs
// nothing.
func TestHandOnRepoKeyTellsWhenAnotherReaderHoldsIt(t *testing.T) {
	world := newGkmFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.holdAll()
	a := world.flows[world.a]
	world.stateFor()
	if handed, err := a.client.HandOnRepoKey(world.ctx, world.repoId); err != nil || !handed {
		t.Fatalf("a key its claim gave the other readers: %t %v", handed, err)
	}

	for _, device := range world.devices {
		if device != world.a {
			world.drop(device)
		}
	}
	joiner := world.admit("joiner")
	world.grant(false, joiner)
	world.stateFor()
	if handed, _ := a.client.HandOnRepoKey(world.ctx, world.repoId); handed {
		t.Fatal("a key the only other reader has no ReaderKey for counts as handed on")
	}

	world.flow(joiner)
	view := world.stateFor()
	if handed, err := a.client.HandOnRepoKey(world.ctx, world.repoId); err != nil || !handed {
		t.Fatalf("a key the other reader can take: %t %v", handed, err)
	}
	if deliveries := world.deliveriesTo(view, 1, joiner); len(deliveries) != 1 {
		t.Errorf("gkm holds %d deliveries to the other reader", len(deliveries))
	}
}

// A device about to leave asks for no longer than the person's review of the sign-out waits. A sync of the same repo under
// way may be without gkm's answer for as long as gkm likes, so neither the hand-on nor a read of the repo's generations
// waits for it past its caller's end.
func TestHandOnRepoKeyWaitsNoLongerThanItsCaller(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	leaving := world.flows[world.c]
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	called, resume := make(chan struct{}), make(chan struct{})
	world.store.plantHook(leaving.label, "LatestMigrationForm", func() {
		close(called)
		<-resume
	})
	var work sync.WaitGroup
	defer func() {
		close(resume)
		work.Wait()
	}()
	work.Go(func() { _ = leaving.client.SyncRepo(ctx, world.repoId) })
	select {
	case <-called:
	case <-ctx.Done():
		t.Fatal("the sync did not reach GKM")
	}

	ended, end := context.WithCancel(ctx)
	end()
	answers := make(chan error, 2)
	work.Go(func() {
		handed, err := leaving.client.HandOnRepoKey(ended, world.repoId)
		if handed {
			t.Error("a key counts as handed on by a call that did nothing")
		}
		answers <- err
	})
	work.Go(func() { answers <- leaving.client.ReadGenerations(ended, world.repoId).Err })
	for range 2 {
		select {
		case err := <-answers:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("a caller that gave up: %v", err)
			}
		case <-ctx.Done():
			t.Fatal("a caller that gave up still waits for the sync")
		}
	}
}
