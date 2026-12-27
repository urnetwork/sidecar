//go:build !ios_extension

// Owner decision 1482: the person's no to what they pressed themselves ends that request alone. The press that waited on it
// hears the no, and the next press files a new request, which needs a yes of its own. An agent's act, one in a run or with
// what a page's text chose, a Go app's, and one that nobody pressed are refused as before.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// recipient's mail as the person's own act in an app or ur, outside every run.
func (self *testApprovalWorld) pressed(recipient string) *SidecarAction {
	self.t.Helper()
	action := self.action(self.mailAction(recipient))
	action.RunId, action.AgentId = nil, nil
	return action
}

// The no of another device, read from the log.
func (self *testApprovalWorld) phoneDenies(request *StoredApprovalRequest) {
	self.t.Helper()
	self.log.putDecision(request.ApprovalId(), self.decision(request, self.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE,
		protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, 0))
	if err := self.inbox.Poll(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
}

// A no from a phone and one on the asking computer; a caller that names what it waited on, as ur does, and one that can't.
func TestAPersonsNoEndsTheirOwnRequestAlone(t *testing.T) {
	const recipient = "someone@example.com"
	for _, here := range []bool{false, true} {
		for _, says := range []bool{false, true} {
			name := map[bool]string{false: "a phone's no", true: "a no here"}[here] + map[bool]string{false: ", the caller doesn't say", true: ", the caller says"}[says]
			t.Run(name, func(t *testing.T) {
				var world *testApprovalWorld
				deny := func(request *StoredApprovalRequest) { world.phoneDenies(request) }
				if here {
					asking := newTestRefuseWorld(t)
					world = asking.testApprovalWorld
					deny = func(request *StoredApprovalRequest) {
						asking.show(request)
						if err := asking.deny(ApprovalHostAppRemote, request); err != nil {
							t.Fatal(err)
						}
					}
				} else {
					world = newTestApprovalWorld(t)
				}
				press := func(waited ...*StoredApprovalRequest) error {
					ctx := WithPersonStart(t.Context(), SidecarActionMail)
					if says {
						ids := []Id{}
						for _, request := range waited {
							ids = append(ids, request.ApprovalId())
						}
						ctx = WithPersonWaits(ctx, ids...)
					}
					return world.gate.Authorize(ctx, world.pressed(recipient), nil)
				}
				waits := func(when string, request *StoredApprovalRequest, err error) {
					t.Helper()
					if got := world.pendingRequest(err); got.ApprovalId() != request.ApprovalId() {
						t.Fatalf("%s: waits on another request", when)
					}
				}
				first := world.pendingRequest(press())
				waits("asked again while it waits", first, press(first))
				deny(first)
				if err := press(first); !errors.Is(err, ErrApprovalDenied) {
					t.Fatalf("the press that waited on it: %v", err)
				}
				world.clock.advance(time.Second)
				second := world.pendingRequest(press())
				if second.ApprovalId() == first.ApprovalId() || world.status(first.ApprovalId()) != ApprovalStatusDenied {
					t.Fatalf("the next press waits on %s, the first is %s", second.ApprovalId(), world.status(first.ApprovalId()))
				}
				waits("asked again", second, press(second))
				// what no one pressed, and what waits yet, take nothing from it
				if err := world.gate.Authorize(t.Context(), world.pressed(recipient), nil); !errors.Is(err, ErrApprovalDenied) {
					t.Fatalf("the same act that nobody pressed: %v", err)
				}
				world.open()
				waits("after a restart", second, press())
				if runs, _ := world.effect.counts(); runs != 0 {
					t.Fatalf("it ran %d times without a yes", runs)
				}
				world.phoneApproves(second)
				action := world.pressed(recipient)
				testGateExpectOutcome(t, "after the yes", world.gate.Authorize(WithPersonStart(t.Context(), SidecarActionMail), action, nil), action, ApprovalOutcomeDone)
				if runs, _ := world.effect.counts(); runs != 1 || world.status(first.ApprovalId()) != ApprovalStatusDenied {
					t.Fatalf("it ran %d times, and the first is %s", runs, world.status(first.ApprovalId()))
				}
			})
		}
	}
}

// Each act that is no press of the person's hears the no each time, and files nothing.
func TestANoStandsForWhatThePersonDidNotPress(t *testing.T) {
	press := WithPersonStart(t.Context(), SidecarActionMail)
	unchanged := func(action *SidecarAction, runId Id, agentId Id) {}
	for name, test := range map[string]struct {
		ctx  context.Context
		edit func(action *SidecarAction, runId Id, agentId Id)
		// what only the later act has
		later func(action *SidecarAction)
	}{
		"nobody pressed":              {ctx: t.Context(), edit: unchanged},
		"another act was pressed":     {ctx: WithPersonStart(t.Context(), SidecarActionListen), edit: unchanged},
		"a Go app":                    {ctx: withSidecarProgramCaller(press), edit: unchanged},
		"a run":                       {ctx: press, edit: func(action *SidecarAction, runId Id, agentId Id) { action.RunId = &runId }},
		"an agent":                    {ctx: press, edit: func(action *SidecarAction, runId Id, agentId Id) { action.AgentId = &agentId }},
		"an agent in a run":           {ctx: press, edit: func(action *SidecarAction, runId Id, agentId Id) { action.RunId, action.AgentId = &runId, &agentId }},
		"what a page's text chose":    {ctx: press, edit: func(action *SidecarAction, runId Id, agentId Id) { action.readerTarget = true }},
		"what may have been done yet": {ctx: press, edit: unchanged, later: func(action *SidecarAction) { action.earlier = &ApprovalEarlierAct{} }},
	} {
		t.Run(name, func(t *testing.T) {
			world := newTestApprovalWorld(t)
			act := func() *SidecarAction {
				action := world.pressed("someone@example.com")
				test.edit(action, world.runId, world.agentId)
				return action
			}
			request := world.pendingRequest(world.gate.Authorize(test.ctx, act(), nil))
			world.phoneDenies(request)
			filed := world.log.filedCount()
			for range 2 {
				for _, ctx := range []context.Context{test.ctx, WithPersonWaits(test.ctx)} {
					action := act()
					if test.later != nil {
						test.later(action)
					}
					if err := world.gate.Authorize(ctx, action, nil); !errors.Is(err, ErrApprovalDenied) {
						t.Fatalf("after the no: %v", err)
					}
				}
				world.open()
			}
			if world.log.filedCount() != filed {
				t.Fatal("it asked again")
			}
		})
	}
	// the person's answer in a run is that run's
	runId := NewId()
	if inRun := withPersonStartInRun(t.Context(), runId, SidecarActionMail); personPresses(inRun, &SidecarAction{Kind: SidecarActionMail, RunId: &runId}, false) {
		t.Error("an answer in a run counts as a press outside it")
	}
	if waits := personWaits(WithPersonWaits(t.Context())); waits == nil || !slices.Equal(waits, []Id{}) {
		t.Errorf("a press that waited on nothing says %v", waits)
	}
}
