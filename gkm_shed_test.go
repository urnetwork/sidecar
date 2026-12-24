//go:build !sidecar_http

// §11.13: gkm's write budget sheds a write under load with a 429 and writes nothing of it, so the flow that sent it
// waits and sends the same bytes again. Before, one shed delivery failed the creation of a repo with "gkm refused: 429"
// (TIER-30).

package sidecar_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Has gkm shed every delivery in each of the next count uploads by the device labelled label.
func (self *gkmFlowWorld) shedWraps(label string, count int) {
	var shed func()
	shed = func() {
		if 0 < count {
			count -= 1
			self.store.refuseItemsOnce(label, "UploadWraps", http.StatusTooManyRequests)
			self.store.plantHook(label, "UploadWraps", shed)
		}
	}
	self.store.plantHook(label, "UploadWraps", shed)
}

// Runs flow and moves the clock past waitCount waits of it for what gkm shed, no shorter than ShedRetryWait. Answers
// what the flow came to.
func (self *gkmFlowWorld) afterShed(waitCount int, flow func() error) error {
	self.t.Helper()
	timers := len(self.clock.PendingTimers())
	ended := make(chan error, 1)
	ctx, cancel := context.WithCancel(self.t.Context())
	go func() {
		defer cancel()
		ended <- flow()
	}()
	for range waitCount {
		if self.clock.AwaitTimers(ctx, timers+1) != nil {
			// it ended and did not wait
			break
		}
		self.clock.Advance(sidecar.DefaultGkmSettings().ShedRetryWait - time.Millisecond)
		if len(self.clock.PendingTimers()) <= timers {
			self.t.Error("what gkm shed went again too early")
		}
		self.clock.Advance(time.Millisecond)
	}
	return <-ended
}

// A group's creation shed whole, and its first delivery shed after it, each go again, and the repo's key stands.
func TestGkmCreateGroupSendsAgainWhatGkmShed(t *testing.T) {
	world, _ := newGkmCreateWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.store.refuseOnce("CreateGroup", http.StatusTooManyRequests)
	world.shedWraps("a", 1)
	var key *sidecar.EvsRepoKey
	if err := world.afterShed(2, func() (err error) {
		key, err = world.flows[world.a].client.CreateGroup(world.ctx, world.createArgs())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if key.Generation() != 1 || world.store.callCount("CreateGroup") != 2 || world.store.callCount("UploadWraps") != 2 || len(world.store.wrapPaths(key.GroupId(), 1)) != 1 {
		t.Errorf("generation %d after %d creations and %d uploads, with the wraps %v", key.Generation(),
			world.store.callCount("CreateGroup"), world.store.callCount("UploadWraps"), world.store.wrapPaths(key.GroupId(), 1))
	}
}

// A gkm process that was given no share of the write budget sheds for up to three of its intervals (HOME-8, two mailboxes
// made at once beside a third). A creation waits that out, and ends with the refusal where gkm goes on shedding.
func TestGkmCreateGroupWaitsOutAProcessWithoutAShare(t *testing.T) {
	world, _ := newGkmCreateWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	create := func() error {
		_, err := world.flows[world.a].client.CreateGroup(world.ctx, world.createArgs())
		return err
	}
	sendCount := sidecar.DefaultGkmSettings().CreateShedSendCount
	world.store.refuseTimes("CreateGroup", http.StatusTooManyRequests, sendCount)
	if err := world.afterShed(sendCount-1, create); !sidecar.IsGkmStatus(err, http.StatusTooManyRequests) || world.store.callCount("CreateGroup") != sendCount {
		t.Fatalf("a creation gkm shed %d times: %v", world.store.callCount("CreateGroup"), err)
	}
	// three intervals of 5 s
	world.store.refuseTimes("CreateGroup", http.StatusTooManyRequests, 3)
	if err := world.afterShed(3, create); err != nil || world.store.callCount("CreateGroup") != sendCount+4 {
		t.Fatalf("a creation gkm shed for 15 s, after %d sends in all: %v", world.store.callCount("CreateGroup"), err)
	}
}

// A rotation whose deliveries gkm sheds at every send ends with that refusal, nothing claimed and the draft kept. The
// next try lands.
func TestGkmRotateEndsWithTheRefusalWhereGkmShedsEverySend(t *testing.T) {
	world := newGkmFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.holdAll()
	b := world.flows[world.b]
	world.revoke(world.x)
	world.stateFor()
	rotate := func() error {
		_, err := b.client.RotateRepo(world.ctx, world.repoId)
		return err
	}
	sendCount := sidecar.DefaultGkmSettings().RotateStageSendCount
	world.shedWraps("b", sendCount)
	if err := world.afterShed(sendCount-1, rotate); !sidecar.IsGkmStatus(err, http.StatusTooManyRequests) {
		t.Fatalf("a rotation gkm shed %d times: %v", sendCount, err)
	}
	if world.store.callCount("ClaimGeneration") != 0 || !b.client.TestHasRotateDraft(world.repoId) {
		t.Fatalf("%d claims, the draft kept: %t", world.store.callCount("ClaimGeneration"), b.client.TestHasRotateDraft(world.repoId))
	}
	if err := rotate(); err != nil || world.store.newestGeneration(world.groupId) != 2 {
		t.Fatalf("the next try, with gkm at generation %d: %v", world.store.newestGeneration(world.groupId), err)
	}
}

// A late delivery gkm shed goes again and reaches the agent that waits for it.
func TestGkmDeliverLateSendsAgainWhatGkmShed(t *testing.T) {
	world := newGkmFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.holdAll()
	agent := world.admit("agent", sidecar.NewId())
	world.grant(false, agent)
	state := world.stateFor()
	world.flow(agent)
	world.shedWraps("b", 1)
	if err := world.afterShed(1, func() error {
		return world.flows[world.b].client.DeliverLate(world.ctx, world.repoId, gkmHintRecipient(agent))
	}); err != nil {
		t.Fatal(err)
	}
	if delivered := len(world.deliveriesTo(state, 1, agent)); delivered != 1 {
		t.Errorf("%d deliveries stand", delivered)
	}
}
