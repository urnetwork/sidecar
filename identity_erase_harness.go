//go:build !ios_extension && !sidecar_http

// The sessions of a deleted account's network at its erase (identity_erase.go).

package sidecar

import "context"

// Ends each session of the network this Sidecar just left and removes the folders workspaces.json says the person had
// erased, those of sessions closed long ago too. The Harness itself goes on, for a network this Sidecar may join later.
// False when ctx ended first; what is left goes at the next start.
func (self *Sidecar) endErasedSessions(ctx context.Context) bool {
	component, err := sidecarComputeComponent[sidecarHarness](self, harnessComponentName)
	if err != nil {
		// no Harness ran here, and the first one that does takes the folders
		return true
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		component.harness.endErasedRuns()
	}()
	select {
	case <-ended:
		return true
	case <-ctx.Done():
		return false
	}
}

// See Sidecar.endErasedSessions.
func (self *Harness) endErasedRuns() {
	agents := func() []*harnessAgent {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		agents := []*harnessAgent{}
		for _, agent := range self.agents {
			agents = append(agents, agent)
		}
		return agents
	}()
	for _, agent := range agents {
		agent.Close()
		agent.waitWorkClosed()
	}
	self.sweepWorkspacesOf(context.Background(), true)
}
