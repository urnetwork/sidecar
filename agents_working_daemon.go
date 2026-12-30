//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// agents.working: whether an agent is at work on any of the member's devices, and whether one waits for the person
// (agents_working.go), which an app over this daemon asks once a second while it shows Bot's icon. One watch a network answers from memory: it starts at the first
// ask and ends once nobody has asked for agentsWorkingKeepInterval. The answer holds nothing an agent wrote, so it
// taints no run.

package sidecar

import (
	"context"
	"fmt"
	"sync"
	"time"
)

const DaemonMethodAgentsWorking = "agents.working"

// How long a watch goes on without an ask.
const agentsWorkingKeepInterval = 10 * time.Second

// agents.working's params.
type DaemonAgentsWorkingParams struct {
	Network string `json:"network,omitempty"`
}

// agents.working's answer: false until the watch's first read, which the next ask finds done.
type DaemonAgentsWorkingReply struct {
	Working bool `json:"working"`
	// An agent waits for the person: the dot on Bot's icon.
	NeedsYou bool `json:"needs_you,omitempty"`
}

// The watches agents.working asks, one a Sidecar. Safe for concurrent use.
type daemonAgentsWorkingHub struct {
	// starts a watch of the Sidecar's agents
	watch func(sidecar *Sidecar, changed func(now AgentsWorking)) (stop func())
	clock func(sidecar *Sidecar) Clock

	stateLock sync.Mutex
	kept      map[*Sidecar]*daemonAgentsWorking
}

// One watch and what it said last.
type daemonAgentsWorking struct {
	now     AgentsWorking
	stop    func()
	askedAt time.Time
	// drops the check that ends it
	stopKeep func() bool
}

// A hub that keeps one watch for each sidecar, shared by the calls that ask for it.
func newDaemonAgentsWorkingHub() *daemonAgentsWorkingHub {
	return &daemonAgentsWorkingHub{
		watch: (*Sidecar).WatchAgentsWorking,
		clock: func(sidecar *Sidecar) Clock { return sidecar.settings.ClockOrReal() },
		kept:  map[*Sidecar]*daemonAgentsWorking{},
	}
}

// The method.
func (self *daemonAgentsWorkingHub) method() *DaemonMethod {
	return &DaemonMethod{
		Name:    DaemonMethodAgentsWorking,
		Network: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if err := decodeDaemonAgentsParams(call, &DaemonAgentsWorkingParams{}); err != nil {
				return nil, err
			}
			if call.Sidecar == nil {
				return nil, fmt.Errorf("%w: no network's sidecar", ErrDaemonAgentsParams)
			}
			now := self.ask(call.Sidecar)
			return &DaemonAgentsWorkingReply{Working: now.Working, NeedsYou: now.NeedsYou}, nil
		},
	}
}

// What the Sidecar's watch said last, which this ask keeps going.
func (self *daemonAgentsWorkingHub) ask(sidecar *Sidecar) AgentsWorking {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	clock := self.clock(sidecar)
	kept := self.kept[sidecar]
	if kept == nil {
		kept = &daemonAgentsWorking{}
		self.kept[sidecar] = kept
		kept.stop = self.watch(sidecar, func(now AgentsWorking) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			kept.now = now
		})
	} else {
		kept.stopKeep()
	}
	kept.askedAt = clock.Now()
	kept.stopKeep = clock.AfterFunc(agentsWorkingKeepInterval, func() { self.end(sidecar, kept) })
	return kept.now
}

// Ends a watch that nobody asked. An ask that came meanwhile keeps it.
func (self *daemonAgentsWorkingHub) end(sidecar *Sidecar, kept *daemonAgentsWorking) {
	now := self.clock(sidecar).Now()
	ended := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.kept[sidecar] != kept || now.Sub(kept.askedAt) < agentsWorkingKeepInterval {
			return false
		}
		delete(self.kept, sidecar)
		return true
	}()
	if ended {
		// it waits for the call that tells an answer, which takes the lock
		kept.stop()
	}
}
