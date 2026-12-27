//go:build !ios_extension && !sidecar_http

// The app's host as the Harness reads it (DESIGN-COMPUTE §7.5's workspace, §7.6's delivery, §6.5, §20.7; HARN-M11-10):
// where an app's local agents make their workspaces, whether the app is a phone, whose workspace cap is the phone's,
// and whether it is in the foreground. The apps implement it through the sdk (sdk/sidecar_harness.go), which adapts the
// app's lifecycle to it; a desktop daemon sets none and is always in the foreground.
//
//   - Workspaces: an agent that starts while a host is set makes its workspace in the host's directory, under the
//     phone's cap on a phone (HarnessSettings.WorkspacePhoneByteCount), else the desktop's.
//   - Foreground: while the host says the app is in the background, the loop starts no model call and no tool call:
//     each running agent settles backgrounded at its next item boundary, keeping what it left (harness_turn.go), and
//     HostForegroundChanged takes each such agent up again, from where it left, once the app is back. An agent whose
//     run is still ending then takes itself up as it ends (endRun).
//   - Reopening: on a phone the runs held open come back once the app has set its host, since only then the Harness
//     knows where their workspaces stand and under which cap, whatever asked for the Harness before the app did.
//   - keep: false details reach the app's listeners in memory only: the Harness journals none of them
//     (harness_tools_run.go), and the sdk writes nothing of an event to the app's storage.
//
// Safe for concurrent use.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"runtime"
	"time"
)

// The app's host (§7.5, §6.5).
type HarnessHost interface {
	// The directory local agents' workspaces are made in where the instance has none of its own in its state, "" for the
	// OS temp directory (HarnessArgs.WorkspaceState).
	WorkspaceDirectory() string
	// Whether the app runs on a phone, whose workspace cap is the phone's.
	Mobile() bool
	// Whether the app is in the foreground now, or works on with the OS's leave: agents answer only then.
	Foreground() bool
}

// A host that knows the time zone the person lives in (§35.5). On a phone only the app does: Go keeps no local zone
// there, so the process itself reads every wall time as UTC.
type HarnessZoneHost interface {
	// The person's zone now, nil where the app has not told it.
	TimeZone() *time.Location
}

// The host as the Harness holds it.
type harnessHostSlot struct {
	host HarnessHost
}

// Sets the app's host, nil taking it away: agents started from now on make their workspaces where it says, and every
// agent reads the foreground from it at each item boundary.
func (self *Harness) SetHost(host HarnessHost) {
	if host == nil {
		self.host.Store(nil)
		return
	}
	self.host.Store(&harnessHostSlot{host: host})
	self.hostOnce.Do(func() { close(self.hostSet) })
}

// Whether this build's Harness always has an app for its host: a phone's, whose directory for temporary files may be
// none it can write to.
func harnessLegHosted() bool {
	return runtime.GOOS == "android" || runtime.GOOS == "ios"
}

// Reopen where the workspaces' place is known: with hosted, once the app has set its host.
func (self *Harness) reopenHosted(ctx context.Context, hosted bool) ([]HarnessAgent, error) {
	if hosted {
		select {
		case <-self.hostSet:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return self.Reopen(ctx)
}

// The host set, or nil.
func (self *Harness) appHost() HarnessHost {
	slot := self.host.Load()
	if slot == nil {
		return nil
	}
	return slot.host
}

// The zone the person means by a wall time, as in "by 5 pm": the app's where its host knows one, else the Harness's
// own. Nil keeps the clock's.
func (self *Harness) personZone() *time.Location {
	if host, ok := self.appHost().(HarnessZoneHost); ok {
		if zone := host.TimeZone(); zone != nil {
			return zone
		}
	}
	return self.deadlineZone
}

// Whether the loop may start an item now: the host's foreground where one is set, else the foreground source's, and
// always on a desktop with neither.
func (self *Harness) inForeground() bool {
	if host := self.appHost(); host != nil {
		return host.Foreground()
	}
	return self.foreground == nil || self.foreground.Foreground()
}

// Where an agent starting now makes its workspace, and its cap: the device's own state, else the host's directory, else
// the Harness's own; and the phone's cap on a phone, else the leg's (the browser's on the js legs, whose workspace is
// memory).
func (self *Harness) workspaceArgs() *harnessWorkspaceArgs {
	host := self.appHost()
	if host == nil {
		parent := cmp.Or(self.workspaceState, self.workspaceParent)
		return &harnessWorkspaceArgs{Clock: self.clock, Parent: parent, CapByteCount: self.workspaceCap, Owner: self.workspaceOwner(),
			RecountInterval: self.settings.WorkspaceRecountInterval,
			volume:          harnessVolumeObserver{rate: &self.workspaceRate, parent: parent, clock: self.clock}}
	}
	args := &harnessWorkspaceArgs{Clock: self.clock, Parent: cmp.Or(self.workspaceState, host.WorkspaceDirectory(), self.workspaceParent),
		CapByteCount: harnessLegWorkspaceByteCount(self.settings), RecountInterval: self.settings.WorkspaceRecountInterval, Owner: self.workspaceOwner()}
	if host.Mobile() {
		args.CapByteCount = self.settings.WorkspacePhoneByteCount
	}
	args.volume = harnessVolumeObserver{rate: &self.workspaceRate, parent: args.Parent, clock: self.clock}
	return args
}

// Whether it is known where the workspaces stand: in this device's own state, or where an app that runs agents says.
func (self *Harness) workspacesPlaced() bool {
	return self.workspaceState != "" || !harnessLegHosted() || self.appHost() != nil
}

// Whose the workspaces made now are, the zero value for nobody's.
func (self *Harness) workspaceOwner() harnessWorkspaceOwner {
	if self.owners == nil {
		return harnessWorkspaceOwner{}
	}
	owners := self.owners()
	if owners == nil {
		return harnessWorkspaceOwner{}
	}
	return owners.owner
}

// Tells the Harness the app's foreground state changed: back in the foreground, each agent paused at an item boundary
// takes up its run again from where it left (§6.5, §20.7); in the background nothing is started, and each running
// agent pauses at its own next boundary.
func (self *Harness) HostForegroundChanged(ctx context.Context) {
	if !self.inForeground() {
		// the person may go on with these on another device now, and the app isn't held up
		self.beside(self.restIdle)
		return
	}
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
		if !agent.foreground() {
			continue
		}
		// a run that is still ending reads the foreground once more when it has ended
		if err := agent.Resume(ctx); err != nil && !errors.Is(err, ErrHarnessAgentRunning) && self.log != nil {
			self.log.Warningf("[harness]an agent did not resume in the foreground: %v", err)
		}
	}
}

// The open agents, in no order: what an app's view of the Harness lists (sdk/sidecar_harness.go).
func (self *Harness) Agents() []HarnessAgent {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	agents := []HarnessAgent{}
	for _, agent := range self.agents {
		if !agent.isClosed() {
			agents = append(agents, agent)
		}
	}
	return agents
}

// The canonical name agent's next call runs on, "" for an agent this Harness did not start.
func HarnessAgentModel(agent HarnessAgent) string {
	inner, ok := agent.(*harnessAgent)
	if !ok {
		return ""
	}
	return inner.currentModel()
}

// The task type chosen for this session. An older session without a choice leaves it empty.
func HarnessAgentTask(agent HarnessAgent) string {
	if inner, ok := agent.(*harnessAgent); ok && inner.spec != nil {
		return inner.spec.Task
	}
	return ""
}

// The strength the run started with, or empty for an agent from another host.
func HarnessAgentStrength(agent HarnessAgent) HarnessStrength {
	if inner, ok := agent.(*harnessAgent); ok {
		return inner.contextStrength()
	}
	return ""
}

// The immutable measurements the run started with. The result is a detached copy. A model switch,
// a catalog refresh or a caller changing its local copy cannot alter the run's controls.
func HarnessAgentSettings(agent HarnessAgent) *HarnessModelSettings {
	if inner, ok := agent.(*harnessAgent); ok && inner.controls.MeasuredOn != "" {
		return inner.controls.clone()
	}
	return nil
}

// The tokens agent's context holds now, estimated as Pi does, and its model's window: what an app's session pill and
// its Compact screen show (DESIGN-UI.md's T1, T11). Zeroes for an agent this Harness did not start.
func HarnessAgentContext(ctx context.Context, agent HarnessAgent) (int64, int64) {
	inner, ok := agent.(*harnessAgent)
	if !ok {
		return 0, 0
	}
	tokens := func() int64 {
		inner.stateLock.Lock()
		defer inner.stateLock.Unlock()
		tokens := int64(0)
		for _, node := range inner.contextNodes {
			tokens += node.tokens
		}
		return tokens
	}()
	window := int64(0)
	if resolution, err := inner.harness.modelEntry(ctx, inner.currentModel()); err == nil {
		window = resolution.Entry.ContextWindow
	}
	return tokens, window
}
