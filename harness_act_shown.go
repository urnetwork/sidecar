//go:build !ios_extension && !sidecar_http

// "Stop asking in this session" from another device of the person's (owner decision 1310; DESIGN-COMPUTE §7.10). There the person sees one
// request, which says that a device was offline when the session went on. So they name that request, and what it stands for is asked about no
// more: all that the run knew of that device as it asked last. What became known since, and any other device, still are.

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// The request isn't one that an open run here asked with, or it told of no device that was away.
var ErrHarnessAwayNotShown = errors.New("no session that is open here asked about a device that was offline by this request")

// Keeps what the request approvalId, which tells the person of a device that was away, stands for. A call that asks again finds its request
// as long as that waits and says the same, and then it stands for what is known by now.
func (self *harnessOpenActs) show(approvalId Id, awayIds []Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.shownIds == nil {
		self.shownIds = map[Id][]Id{}
	}
	self.shownIds[approvalId] = awayIds
}

// Which devices that were away the request told the person of, and whether it told of any.
func (self *harnessOpenActs) shownBy(approvalId Id) (awayIds []Id, ok bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	awayIds, ok = self.shownIds[approvalId]
	return awayIds, ok
}

// What deviceId may have done while it was away, in whichever runs of the session have it.
func (self *harnessAgent) awayIdsOf(deviceId Id) []Id {
	ids := []Id{}
	for _, agent := range self.sessionAgents() {
		for _, act := range agent.run.openActs.awayActs() {
			if act.deviceId == deviceId {
				ids = append(ids, act.id)
			}
		}
	}
	return ids
}

// StopAskingAwayActs for the device that the request approvalId told the person of, and for no more than was known of it then. Said twice
// it is done once. Never for an agent.
func (self *Harness) StopAskingAwayShown(ctx context.Context, approvalId Id) error {
	agents := func() []*harnessAgent {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		agents := []*harnessAgent{}
		for _, agent := range self.agents {
			if agent.run != nil {
				agents = append(agents, agent)
			}
		}
		return agents
	}()
	for _, agent := range agents {
		if awayIds, ok := agent.run.openActs.shownBy(approvalId); ok {
			return self.stopAskingAway(ctx, agent, func(act *harnessOpenAct) bool { return slices.Contains(awayIds, act.id) })
		}
	}
	return ErrHarnessAwayNotShown
}
