//go:build !ios_extension && !sidecar_http

// The sessions of a deleted account's network at its erase (identity_erase.go).

package sidecar

import "context"

// Ends each session of the network this Sidecar just left and removes the folders workspaces.json says the person had
// erased, those of sessions closed long ago too. The Harness itself goes on, for a network this Sidecar may join later.
// ctx's error when it ended first, and errSessionFolderLeft where a folder didn't go: what is left goes at the next start.
func (self *Sidecar) endErasedSessions(ctx context.Context) error {
	component, err := sidecarComputeComponent[sidecarHarness](self, harnessComponentName)
	if err != nil {
		// no Harness ran here, and the first one that does takes the folders
		return nil
	}
	ended := make(chan error, 1)
	go func() {
		ended <- component.harness.endErasedRuns()
	}()
	select {
	case err := <-ended:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// See Sidecar.endErasedSessions.
func (self *Harness) endErasedRuns() error {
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
	if !self.sweepWorkspacesOf(context.Background(), true) {
		return errSessionFolderLeft
	}
	return nil
}
