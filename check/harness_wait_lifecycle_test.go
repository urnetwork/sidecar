//go:build sidecar_check

// Check transport waits and teardown order against the registered lifecycle.
package check

import (
	"go/parser"
	"go/token"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest/harnesswaits"
)

// Extra receives, changes to the channel and joins before cancellation
// must fail, even in a previously accepted arm.
func TestHarnessWaitsRejectExtraTransportAndTeardown(t *testing.T) {
	const tail = "select { case <-ctx.Done(): return; case <-changed: }"
	const role = "func (self *harnessWatchSender) tail()"
	const closeReview = "func (self *harnessStepReviews) close()"
	const control = "func (self *harnessDaemonRemote) control()"
	const write = "select {case <-ctx.Done(): case <-self.closed: case self.busy <- struct{}{}: defer func(){ <-self.busy }()}"
	const stream = "func (self *HarnessRemoteSession) callStream()"
	const closeOwner = "func (self *Harness) Close()"
	const joinOwner = "self.stateLock.Lock(); if self.closeDone != nil { done := self.closeDone; self.stateLock.Unlock(); <-done; return }; " +
		"done := make(chan struct{}); self.closeDone = done; self.closed = true; " +
		"agents := []*harnessAgent{}; for _, agent := range self.agents { agents = append(agents, agent) }; " +
		"self.stateLock.Unlock(); defer close(done)"
	const closeComponent = "func (self *sidecarHarness) close()"
	const retire = "if self.removeDeliveryLookup != nil { self.removeDeliveryLookup() }"
	const joinComponent = "<-self.stopHarness(); " + retire
	const drain = "func (self *Sidecar) drainHarnessClaims(ctx context.Context)"
	const seal = "component, err := sidecarComputeComponent[sidecarHarness](self, harnessComponentName); if err != nil { return }; " +
		"claims := component.harness.sessionClaims; drained := claims.seal(); if drained == nil { return }; "
	const budget = "wait, cancel := context.WithCancel(ctx); defer cancel(); " +
		"stop := claims.clock.AfterFunc(claims.settings.SessionClaimTimeout, cancel); defer stop(); "
	const release = "select { case <-drained: case <-wait.Done(): case <-self.ctx.Done(): }"
	const joinClaims = seal + budget + "component.stopHarness(); " + release
	for _, trial := range []struct {
		file, method, body string
		want               int
	}{
		{file: "harness_remote_watch_receive.go", method: role, body: tail},
		{file: "harness_remote_watch_receive.go", method: role, body: tail + "; " + tail, want: 2},
		{file: "harness_remote_watch_receive.go", method: role, body: tail + "; <-changed", want: 1},
		{file: "harness_remote_watch_receive.go", method: role, body: strings.Replace(tail, "changed:", "changed: <-changed", 1), want: 1},
		{file: "harness_remote_watch_receive.go", method: role, body: strings.Replace(tail, "changed", "other", 1), want: 2},
		{file: "harness_remote_watch_receive.go", method: strings.Replace(role, "harnessWatchSender", "other", 1), body: tail, want: 2},
		{file: "harness_remote_session.go", method: stream, body: write},
		{file: "harness_remote_session.go", method: stream, body: write + "; <-self.busy", want: 1},
		{file: "harness_remote_session.go", method: stream, body: strings.Replace(write, "<-self.busy", "<-other", 1), want: 3},
		{file: "harness_remote_daemon.go", method: control, body: "go func(){ <-key.done; cancel() }()"},
		{file: "harness_remote_daemon.go", method: control, body: "<-key.done; cancel()", want: 1},
		{file: "harness_remote_daemon.go", method: control, body: "go func(){ <-key.done; <-key.done; cancel() }()", want: 2},
		{file: "harness_step_review.go", method: closeReview, body: "self.cancel(); self.active.Wait()"},
		{file: "harness_step_review.go", method: closeReview, body: "self.active.Wait(); self.cancel()", want: 1},
		{file: "harness_step_review.go", method: closeReview, body: "self.cancel(); self.active.Wait(); self.active.Wait()", want: 1},
		{file: "harness.go", method: closeOwner, body: joinOwner},
		{file: "harness.go", method: closeOwner, body: strings.Replace(joinOwner, "self.stateLock.Unlock(); <-done", "<-done; self.stateLock.Unlock()", 1), want: 1},
		{file: "harness.go", method: closeOwner, body: strings.Replace(joinOwner, "done := self.closeDone", "done := task", 1), want: 1},
		{file: "harness.go", method: closeOwner, body: strings.Replace(joinOwner, "self.closeDone = done", "self.closeDone = other", 1), want: 1},
		{file: "harness.go", method: closeOwner, body: strings.Replace(joinOwner, "agents :=", "done = make(chan struct{}); agents :=", 1), want: 1},
		{file: "harness.go", method: closeOwner, body: strings.Replace(joinOwner, "defer close(done)", "close(done)", 1), want: 1},
		{file: "harness.go", method: closeOwner, body: joinOwner + "; <-done", want: 1},
		{file: "harness_component.go", method: closeComponent, body: joinComponent},
		{file: "harness_component.go", method: closeComponent, body: retire + "; <-self.stopHarness()", want: 1},
		{file: "harness_component.go", method: closeComponent, body: joinComponent + "; <-self.stopHarness()", want: 1},
		{file: "harness_component.go", method: drain, body: joinClaims},
		{file: "harness_component.go", method: strings.Replace(drain, "*Sidecar", "*task", 1), body: joinClaims, want: 3},
		{file: "harness_component.go", method: drain, body: "ctx = context.Background(); " + joinClaims, want: 3},
		{file: "harness_component.go", method: drain, body: joinClaims + "; " + release, want: 6},
		{file: "harness_component.go", method: drain, body: strings.Replace(joinClaims, "claims.seal()", "task", 1), want: 3},
		{file: "harness_component.go", method: drain, body: strings.Replace(joinClaims, "WithCancel(ctx)", "WithCancel(other)", 1), want: 3},
		{file: "harness_component.go", method: drain, body: strings.Replace(joinClaims, "SessionClaimTimeout", "other", 1), want: 3},
		{file: "harness_component.go", method: drain, body: seal + budget + release + "; component.stopHarness()", want: 3},
		{file: "harness_component.go", method: drain, body: strings.Replace(joinClaims, "case <-self.ctx.Done():", "", 1), want: 2},
		{file: "harness_component.go", method: drain, body: strings.Replace(joinClaims, "<-drained:", "<-drained: <-task;", 1), want: 1},
		{file: "harness_cache_pause.go", method: "func (self *Harness) renewWhileWaiting()", body: "work.Wait()", want: 1},
		{file: "harness_attempts.go", method: "func (self *harnessAgent) parallelAttempts()", body: "select {case <-ctx.Done(): case <-item.idle:}", want: 2},
	} {
		fset := token.NewFileSet()
		source := "package sidecar\n" + trial.method + "{" + trial.body + "}"
		file, err := parser.ParseFile(fset, trial.file, source, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := harnesswaits.BlockingFindings(trial.file, fset, file); len(got) != trial.want {
			t.Fatalf("%s found %v, want %d", source, got, trial.want)
		}
	}
}
