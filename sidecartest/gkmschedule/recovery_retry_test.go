package gkmschedule

// The wraps of a new recovery code while gkm hasn't read of the code yet (v0): the device that bound it tries again within
// seconds, each time after twice as long, and not only at the next entry of the log or an hour on, since a first code opens
// nothing until its wraps stand. On the world's clock, which only the test moves; the hint intake has a clock of its own that
// stands still, so no resync hides a try.

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/gkmservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A writer whose hint intake is attached, over its member's repo and the config repo, and gkm's 409 to every call about
// recovery wraps while it refuses.
type recoveryRetryWorld struct {
	*FsKeysWorld
	t       *testing.T
	writer  *FsKeysDevice
	refuses atomic.Bool
	// the calls refused
	count atomic.Int64
}

func newRecoveryRetryWorld(t *testing.T) *recoveryRetryWorld {
	t.Helper()
	world := NewFsKeysWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	ctx, cancel := context.WithTimeout(world.Ctx, time.Minute)
	t.Cleanup(cancel)
	world.Ctx = ctx
	world.Reconfigure(func(settings *gkmservice.GkmServiceSettings) { settings.DraftMls = false })
	writer := world.AddMember("writer", false)
	world.Grant(true, writer)
	world.Creator(writer)
	world.Admin(writer)
	world.ConfigWriters(writer)
	world.Advance()
	world.Publish()
	world.CreateConfig(writer)
	world.Create(writer)
	hints, err := sidecar.NewGkmHints(ctx, &sidecar.GkmHintsArgs{Clock: sidecartest.NewFakeClock(world.Clock.Now())})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hints.Close)
	retry := &recoveryRetryWorld{FsKeysWorld: world, t: t, writer: writer}
	retry.refuses.Store(true)
	writer.Transport.Respond = retry.respond
	writer.Client.AttachHints(ctx, hints)
	return retry
}

func (self *recoveryRetryWorld) respond(request *http.Request) *http.Response {
	if !self.refuses.Load() || !strings.HasPrefix(request.URL.Path, "/gkm/recovery/") {
		return nil
	}
	self.count.Add(1)
	return &http.Response{StatusCode: http.StatusConflict, Header: http.Header{}, Body: http.NoBody, Request: request}
}

// Waits until the next try waits delay from now.
func (self *recoveryRetryWorld) awaitWait(delay time.Duration) {
	self.t.Helper()
	at := self.Clock.Now().Add(delay)
	for {
		pending, added := self.Clock.WatchTimers()
		if slices.ContainsFunc(pending, at.Equal) {
			return
		}
		select {
		case <-added:
		case <-self.Ctx.Done():
			self.t.Fatalf("no try waits %s, only %v from %v", delay, pending, self.Clock.Now())
		}
	}
}

func (self *recoveryRetryWorld) until(what string, is func() bool) {
	self.t.Helper()
	for !is() {
		select {
		case <-self.Ctx.Done():
			self.t.Fatalf("never: %s", what)
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// Waits until the code opens keys of both repos, and the pass that wrapped them is over.
func (self *recoveryRetryWorld) awaitWraps(binding *FsKeysRecoveryBinding) {
	self.t.Helper()
	self.until("the wraps of "+binding.Label+" stand", func() bool {
		return self.RecoveryReach(binding, self.GroupId) != 0 && self.RecoveryReach(binding, self.ConfigGroupId) != 0
	})
	if err := self.writer.Client.CompleteRecoveryBinding(self.Ctx, binding.KeySha256); err != nil {
		self.t.Fatalf("the wraps of %s: %v", binding.Label, err)
	}
}

func TestANewRecoveryCodesWrapsAreTriedAgainSoon(t *testing.T) {
	world := newRecoveryRetryWorld(t)
	wait := sidecar.DefaultGkmSettings().RecoveryRetryInterval

	// a first code, which the log holds and gkm hasn't read of
	first := world.BindRecovery("first", world.writer)
	world.Advance()
	world.awaitWait(wait)
	delay := wait
	for range 3 {
		tried := world.count.Load()
		world.Clock.Advance(delay)
		delay *= 2
		world.awaitWait(delay)
		if world.count.Load() == tried {
			t.Fatal("the wait was over and gkm wasn't asked")
		}
	}
	if world.RecoveryReach(first, world.GroupId) != 0 {
		t.Fatal("a refused wrap stands")
	}

	// gkm has read of it, and nothing but the wait's end says so
	world.refuses.Store(false)
	world.Clock.Advance(delay)
	world.awaitWraps(first)

	// another code's tries start over
	world.refuses.Store(true)
	second := world.RebindRecovery("second", world.writer, false)
	world.Advance()
	world.awaitWait(wait)
	world.refuses.Store(false)
	world.Clock.Advance(wait)
	world.awaitWraps(second)
}

// The tries end where the resyncs' own take over, so a code whose wraps only another device can write costs few calls
// more than before; and the next wake still tries.
func TestARecoveryCodesTriesEndAtTheResync(t *testing.T) {
	world := newRecoveryRetryWorld(t)
	settings := sidecar.DefaultGkmSettings()
	binding := world.BindRecovery("first", world.writer)
	world.Advance()
	delay := settings.RecoveryRetryInterval
	tried := world.count.Load()
	for ; delay < settings.ResyncInterval; delay *= 2 {
		world.awaitWait(delay)
		tried = world.count.Load()
		world.Clock.Advance(delay)
	}
	world.until("the last try", func() bool { return tried < world.count.Load() })
	// waits for that try's end
	if err := world.writer.Client.CompleteRecoveryBinding(world.Ctx, binding.KeySha256); err == nil {
		t.Fatal("refused wraps count as complete")
	}
	last := world.Clock.Now()

	world.refuses.Store(false)
	world.Advance()
	world.awaitWraps(binding)
	if pending := world.Clock.PendingTimers(); slices.ContainsFunc(pending, last.Add(delay).Equal) {
		t.Fatalf("a try waited %s, past the resync", delay)
	}
}
