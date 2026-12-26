//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The clock that ends a template's wait for its person.

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A clock whose waits end as they are set, and which stands then where each would have ended.
type templateTapClock struct {
	*templateTestClock
}

// Moves to the wait's end and runs function there.
func (self *templateTapClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	self.Advance(timeout)
	function()
	return func() bool { return false }
}

// The approval's clock, on which no pause may be set. One that is set there ends at once and is counted, so a wait on the
// wrong clock is told and doesn't hang.
type templateTapGateClock struct {
	Clock

	pauseCount int
}

// Counts the pause and ends it.
func (self *templateTapGateClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	self.pauseCount += 1
	function()
	return func() bool { return false }
}

// The pause limit runs on the schedule's clock, not on the approval's (DESIGN-COMPUTE §41.12, K-86): a request nobody
// answered ends the wait there, and an answer already given counts however late the schedule's clock is.
func TestTemplateTapWaitsOnTheSchedulesClock(t *testing.T) {
	const pause = 48 * time.Hour
	for name, one := range map[string]struct {
		answer func(world *testApprovalWorld, request *StoredApprovalRequest) []byte
		want   error
	}{
		"nobody": {want: errTemplateUnanswered},
		"yes":    {answer: (*testApprovalWorld).approve},
		"no": {want: errTemplateDeclined, answer: func(world *testApprovalWorld, request *StoredApprovalRequest) []byte {
			return world.decision(request, world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, 0)
		}},
	} {
		func() {
			defer nameTestCase(t, name)()
			world := newTestApprovalWorld(t)
			request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction("dana@example.org")), nil))
			if one.answer != nil {
				world.log.putDecision(request.ApprovalId(), one.answer(world, request))
				if err := world.inbox.Poll(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			began, asked := time.Date(2026, 12, 14, 6, 0, 0, 0, time.UTC), world.clock.Now()
			clock := &templateTapClock{templateTestClock: &templateTestClock{now: began}}
			gateClock := &templateTapGateClock{Clock: world.gate.args.Clock}
			world.gate.args.Clock = gateClock
			host := &templatePullHost{args: templatePullHostArgs{pauseLimit: pause, clock: clock}}
			err := host.answered(t.Context(), world.gate, request.ApprovalId(), began.Add(pause))
			if gateClock.pauseCount != 0 {
				t.Fatalf("the pause was set on the approval's clock, and the wait ended with %v", err)
			}
			if !errors.Is(err, one.want) || one.want == nil && err != nil {
				t.Fatalf("the wait ended with %v, want %v", err, one.want)
			}
			if waited := clock.Now().Sub(began); waited != pause || !world.clock.Now().Equal(asked) {
				t.Fatalf("the wait was set for %s of the schedule's clock, and the approval's moved to %s", waited, world.clock.Now())
			}
		}()
	}
}
