//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A member device's whole part in a hosted network's site loss (storage_recover_network.go): the log first, nothing
// more until api has written it back, then the config repo and the base that resumes the log, and no second base once
// one stands. LIFE-5 runs the same with api, gkm and evs whole.

package sidecar_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Publishes bases, and keeps the repo each publish's calls may ask the restore's scope for.
type testRestoreScopePublisher struct {
	sidecar.ConfigBasePublisher
	repoIds []sidecar.Id
}

func (self *testRestoreScopePublisher) PublishConfigBase(ctx context.Context, base *sidecar.ConfigBasePublish) (*bridge.AuthPin, error) {
	self.repoIds = append(self.repoIds, sidecar.EvsRestoreScopeForTest(ctx))
	return self.ConfigBasePublisher.PublishConfigBase(ctx, base)
}

// A device's part of a network's re-seed, in order: nothing starts from a hook, and no later step goes before the log
// is back and evs has the config repo in its place.
func TestReseedNetworkSendsADevicesPart(t *testing.T) {
	world := newTestWriterWorld(t)
	world.started()
	client := world.client()
	world.caughtUp(client)
	publisher := &testRestoreScopePublisher{ConfigBasePublisher: world.publisher()}
	world.writer(world.owner, client, publisher, 0, sidecartest.NewFakeClock(world.clock.Now()))
	device := sidecar.NewReseedNetworkTestDevice(t, client, world.owner.sidecarId)
	tip := client.Pin().GetVersion()

	// a hook starts none of it
	if _, err := device.Reseed(world.ctx, sidecar.SidecarActHook); !errors.Is(err, sidecar.ErrStorageRefused) {
		t.Fatalf("a hook's re-seed: %v", err)
	}
	if steps := device.Steps(); len(steps) != 0 {
		t.Fatalf("a refused re-seed asked %v", steps)
	}

	// another member's device is still to agree: the run and the config repo's pushes went, and nothing after them
	device.Answer(0, false)
	result, err := device.Reseed(world.ctx, sidecar.SidecarActConfirmed)
	if err != nil || !result.LogWaiting || result.Whole() || result.Resumed != nil {
		t.Fatalf("before the log is back: %+v, %v", result, err)
	}
	if steps := device.Steps(); !slices.Equal(steps, []string{"upload with pushes"}) {
		t.Fatalf("before the log is back it asked %v", steps)
	}

	// the log is back and evs refuses the config repo its place: no base resumes a log whose head is still lost
	device.Answer(tip, true)
	device.AnswerPlace(http.StatusForbidden)
	result, err = device.Reseed(world.ctx, sidecar.SidecarActConfirmed)
	if err != nil || result.LogWaiting || result.Whole() || result.Resumed != nil || len(result.Repos) != 1 || result.Repos[0].Err == nil {
		t.Fatalf("a refused place: %+v, %v", result, err)
	}
	if steps := device.Steps(); !slices.Equal(steps, []string{"upload with pushes", "place"}) {
		t.Fatalf("a refused place asked %v", steps)
	}
	if at := client.Pin().GetVersion(); at != tip {
		t.Fatalf("the log went on to %d behind a refused place, from %d", at, tip)
	}

	// run again: the repo is placed, its group re-formed around its activation, evs says what it holds of the repo, which
	// is nothing, each version goes back in order, and the base lands at the next position
	device.AnswerPlace(0)
	result, err = device.Reseed(world.ctx, sidecar.SidecarActConfirmed)
	if err != nil || result.ResumeErr != nil || !result.Whole() || result.Resumed.GetVersion() != tip+1 {
		t.Fatalf("the re-seed: %+v, resumed %v %v, %v", result, result.Resumed, result.ResumeErr, err)
	}
	// until that base lands evs refuses this device every scope of the config repo but the one its restore grants
	if !slices.Equal(publisher.repoIds, []sidecar.Id{world.repoId}) {
		t.Fatalf("the base that resumes the log went out under the restore's scope of %v, want the config repo %s", publisher.repoIds, world.repoId)
	}
	want := []string{"upload with pushes", "place", "reform", "activate", "reform", "refs", "drops"}
	for range device.MirrorVersion {
		want = append(want, "reseed")
	}
	want = append(want, "reseed end")
	if steps := device.Steps(); !slices.Equal(steps, want) {
		t.Fatalf("the re-seed asked %v, want %v", steps, want)
	}

	// api names no tip once a base has resumed the log: this device publishes no second one
	device.Answer(0, true)
	result, err = device.Reseed(world.ctx, sidecar.SidecarActConfirmed)
	if err != nil || result.Resumed != nil || result.ResumeErr != nil {
		t.Fatalf("a run after the log resumed: %+v, %v", result, err)
	}
	if at := client.Pin().GetVersion(); at != tip+1 {
		t.Fatalf("a run after the log resumed left it at %d, want %d", at, tip+1)
	}
}
