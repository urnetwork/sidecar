//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Hook coverage (§16.6's taint row, D-MCP-5): a run whose hooks lapse is tainted and its coverage names the gap, so a
// removed or broken hook takes outward actions away rather than reopening them:
//
//	unbound      an MCP call while no hook event has bound the session: its placeholder is tainted, missed_event
//	quiet        a bound session's call with no hook event under its harness process within Ingest.HookLapseTimeout
//	             either side of it: the call's members tainted, missed_event, checked on the clock that far after the
//	             call
//	config       a harness config hash changed, checked at each run's start and SessionStart, and again at an event or
//	             a call once Ingest.ConfigCheckInterval has passed: the members tainted, config_changed; with no check
//	             installed every config reads changed until MCP-M3-16 seals hashes, the closed direction
//	payload      a payload past Ingest.PayloadByteCount, or one its adapter cannot read: the event is missed, so the
//	             hook's harness process's runs are tainted with an oversize or hook_failure gap (I-9's "lacks full hook
//	             coverage"), never an error to the harness
//	unknown      an event of a name the adapter's version does not read (HookEvent.Unknown): missed, so the run's
//	             members are tainted with a missed_event gap; the event still binds
//	untaken      an event no daemon took, by the note its hook left (hook_note.go): missed, so the run's members are
//	             tainted with a missed_event gap before anything else runs in it
//	drift        a payload naming a field its event's pinned schema does not (HookEvent.Drifted): what was read may not
//	             be all it meant, so the members are tainted with a hook_failure gap; the event still binds (MCP-M3-28)
//
// A web tool's taint is fsynced before the hook's ack, and a failure fails the ack (§16.6's write-ahead row); while the
// network is Locked it goes to this process's memory where the run is known and then to the spool, fsynced, and so does
// the taint of an event missed or misread then, by the payload, unknown and drift rows: what it meant may have been a
// web tool. Time is the server's Clock.

package mcp

import (
	"context"
	"errors"
	"time"

	"github.com/urnetwork/sidecar"
)

// One hook event, read: its run bound and caught up, a web tool's taint fsynced, the coverage rules run and its paths
// held, each before the answer. While the network is Locked only an event's taint is kept, in the spool.
func (self *RunBinder) ingestEvent(ctx context.Context, network McpNetwork, networkId sidecar.Id, adapter HookAdapter,
	caller mcpCallerProcess, event *HookEvent, payload []byte) error {
	now := self.server.clock.Now()
	if network.Status().State == sidecar.SidecarStateLocked {
		event.locked = true
		if err := self.ingestLocked(ctx, network, caller, event, now); err != nil {
			return err
		}
		if capture := self.server.hookCapture(); capture != nil {
			capture(ctx, &HookCaptured{Network: network, NetworkId: networkId, Event: event, Payload: payload, Locked: true})
		}
		event.noteAttachedNow(ctx)
		return nil
	}
	if err := self.applyWaiting(ctx, network); err != nil {
		return err
	}
	runs, err := network.Runs()
	if err != nil {
		return err
	}
	index, err := self.indexFor(ctx, runs)
	if err != nil {
		return err
	}
	isNew, previous := func() (bool, sidecar.ProcessIdentity) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		bound, known := index.sessionRunIds[runSessionKey{harness: event.Harness, sessionId: event.SessionId}]
		return !known, index.runProcesses[bound]
	}()
	if !isNew && hookFileCaller(self.server.processes, event, previous, caller.harness) {
		event.fileCaller = previous
	}
	runId, err := self.bindEvent(ctx, network, runs, index, adapter, caller, event)
	if err != nil {
		return err
	}
	if caller.harness.Known() {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			index.processHookTimes[caller.harness] = now
		}()
	}
	if runId == (sidecar.Id{}) {
		event.noteAttachedNow(ctx)
		return nil
	}
	members := self.members(index, runId, caller)
	if event.WebTool {
		if err := errors.Join(self.taintMembers(ctx, runs, members, sidecar.RunTaintWebTool), taintBeside(ctx, network, caller, sidecar.RunTaintWebTool)); err != nil {
			return err
		}
	}
	if event.Unknown || event.Drifted {
		// a missed or misread event: a lapse in the run's coverage, never an error to the harness (D-MCP-5)
		code := sidecar.RecordCoverageGapHookFailure
		if event.Unknown {
			code = sidecar.RecordCoverageGapMissedEvent
		}
		if err := self.taintMembers(ctx, runs, members, sidecar.RunTaintCoverageLapse); err != nil {
			return err
		}
		if err := runs.AddGap(ctx, runId, code); err != nil {
			return err
		}
	}
	force := isNew || event.Kind == HookEventSessionStart
	if err := self.checkConfig(ctx, runs, index, members, caller.harness, event.Harness, event.Cwd, force); err != nil {
		return err
	}
	if event.Kind == HookEventPreToolUse {
		// the captures before it first, whose scans read the files as the last tool left them: this call's tool starts
		// at the answer, whether or not it names a path
		if done := self.server.hooks.followers.newest(restorePointKey{networkId: networkId, runId: runId}); done != nil {
			// `ur hook` waits only so long and then lets the tool begin
			if err := waitFollower(ctx, done); err != nil {
				self.server.log.Warningf("[mcp]a PreToolUse did not wait for the captures before it: %s", err)
				self.server.hookOvertaken(ctx, network, networkId, runId, done)
			}
		}
		holds := func() HookHolds {
			self.server.hooks.stateLock.Lock()
			defer self.server.hooks.stateLock.Unlock()
			return self.server.hooks.holds
		}()
		if holds != nil {
			if err := holds(ctx, network, networkId, runId, event); err != nil {
				self.server.log.Warningf("[mcp]a PreToolUse's paths were not held: %s", err)
			}
		}
	}
	capture := self.server.hookCapture()
	if capture == nil {
		event.noteAttachedNow(ctx)
		return nil
	}
	// after the ack's preconditions: its own failures are the capture's gaps, never the hook's
	captureNow := func(ctx context.Context, isFollowing bool) {
		if err := capture(ctx, &HookCaptured{Network: network, NetworkId: networkId, RunId: runId, Event: event, Payload: payload, IsFollowing: isFollowing}); err != nil {
			self.server.log.Warningf("[mcp]a hook event was not captured: %s", err)
			event.attached = nil
		} else if event.attached != nil {
			event.attached.taint = func(ctx context.Context) error {
				return errors.Join(self.taintMembers(ctx, runs, self.members(index, runId, caller), sidecar.RunTaintUntrustedData),
					taintBeside(ctx, network, caller, sidecar.RunTaintUntrustedData))
			}
			event.attached.private = func(ctx context.Context) error {
				errs := []error{}
				for _, member := range self.members(index, runId, caller) {
					for _, mark := range sidecar.HarnessMarkPrivate.Names() {
						errs = append(errs, runs.Mark(ctx, member, mark))
					}
				}
				return errors.Join(errs...)
			}
		}
		event.noteAttachedNow(ctx)
	}
	followers := &self.server.hooks.followers
	key := restorePointKey{networkId: networkId, runId: runId}
	if self.server.captureFollows(network, event, isNew) &&
		followers.follow(key, int64(len(payload)), self.server.hookFollowLimit(), func() { captureNow(context.WithoutCancel(ctx), true) }) {
		return nil
	}
	// in its place among the run's captures, however long the hook itself waits
	_ = followers.wait(context.WithoutCancel(ctx), key)
	captureNow(ctx, false)
	return nil
}

// Notes the event for its harness's attached session, where the hook asked for that.
func (self *HookEvent) noteAttachedNow(ctx context.Context) {
	if self.noteAttached != nil {
		self.noteAttached(ctx)
	}
}

// A hook event while network is Locked: its run files cannot be read or written, so a web tool's taint, or a missed or
// misread event's, goes into this process's memory for each member the index names and then to the spool, fsynced,
// naming the run where the index knew it; the event otherwise binds nothing until unlock.
func (self *RunBinder) ingestLocked(ctx context.Context, network McpNetwork, caller mcpCallerProcess, event *HookEvent, now time.Time) error {
	runId := sidecar.Id{}
	members := []sidecar.Id{}
	runs, err := network.Runs()
	if err == nil {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			index, ok := self.storeIndexes[runs]
			if !ok {
				return
			}
			if caller.harness.Known() {
				index.processHookTimes[caller.harness] = now
			}
			runId = index.sessionRunIds[runSessionKey{harness: event.Harness, sessionId: event.SessionId}]
		}()
		if index, ok := func() (*runIndex, bool) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			index, ok := self.storeIndexes[runs]
			return index, ok
		}(); ok {
			members = self.members(index, runId, caller)
		}
	}
	reasons := []sidecar.RunTaintReason{}
	if event.WebTool {
		reasons = append(reasons, sidecar.RunTaintWebTool)
	}
	if event.Unknown || event.Drifted {
		// its gap is counted with the other events seen while Locked, once the run binds (Ingest.noteLockedEvent)
		reasons = append(reasons, sidecar.RunTaintCoverageLapse)
	}
	for _, reason := range reasons {
		self.taintLockedMembers(ctx, runs, members, reason)
		if err := self.spoolTaint(network, runId, &hookSpooledTaint{
			Version:   hookSpooledTaintVersion,
			Harness:   event.Harness,
			SessionId: event.SessionId,
			Ancestors: caller.ancestors,
			Reason:    reason,
			Process:   caller.harness,
			Cwd:       event.Cwd,
		}); err != nil {
			return err
		}
	}
	return nil
}

// Taints members in this process's memory while their files refuse a write, which each Taint's error says and no caller
// needs: before the spool takes the record, so a full spool or a failed fsync leaves the runs tainted here, since the
// harness passes over a hook that fails and the tool runs all the same.
func (self *RunBinder) taintLockedMembers(ctx context.Context, runs *sidecar.RunStore, members []sidecar.Id, reason sidecar.RunTaintReason) {
	for _, member := range members {
		runs.Taint(ctx, member, reason)
	}
}

// Counts a coverage gap on every run of a hook's harness process, as a payload no adapter could read is, and taints
// each, since the event is missed and a run that lacks full hook coverage loses its outward actions (I-9). While the
// network is Locked both wait in the spool, as a web tool's taint does. Nothing while the process is unknown, since no
// run can be named.
func (self *RunBinder) gapProcess(ctx context.Context, network McpNetwork, caller mcpCallerProcess, code string) error {
	if !caller.harness.Known() {
		return nil
	}
	if network.Status().State == sidecar.SidecarStateLocked {
		return self.gapProcessLocked(ctx, network, caller, code)
	}
	runs, err := network.Runs()
	if err != nil {
		return err
	}
	index, err := self.indexFor(ctx, runs)
	if err != nil {
		return err
	}
	errs := []error{}
	for _, runId := range self.processRuns(index, caller.harness) {
		errs = append(errs, runs.Taint(ctx, runId, sidecar.RunTaintCoverageLapse), runs.AddGap(ctx, runId, code))
	}
	return errors.Join(errs...)
}

// gapProcess while network is Locked: the taint in this process's memory for each run of the harness process the index
// names, then the taint and the gap in the spool, fsynced, for that process's runs once the files read again.
func (self *RunBinder) gapProcessLocked(ctx context.Context, network McpNetwork, caller mcpCallerProcess, code string) error {
	if runs, err := network.Runs(); err == nil {
		index, ok := func() (*runIndex, bool) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			index, ok := self.storeIndexes[runs]
			return index, ok
		}()
		if ok {
			self.taintLockedMembers(ctx, runs, self.processRuns(index, caller.harness), sidecar.RunTaintCoverageLapse)
		}
	}
	return self.spoolTaint(network, sidecar.Id{}, &hookSpooledTaint{
		Version:   hookSpooledTaintVersion,
		Ancestors: []sidecar.ProcessIdentity{caller.harness},
		Reason:    sidecar.RunTaintCoverageLapse,
		Process:   caller.harness,
		Gap:       code,
	})
}

// A call of an unbound session: a coverage lapse, so its placeholder is tainted, fsynced, before anything runs.
func (self *RunBinder) unboundCall(ctx context.Context, runs *sidecar.RunStore, call *McpCall) error {
	if err := runs.Taint(ctx, call.RunId, sidecar.RunTaintCoverageLapse); err != nil {
		return err
	}
	return runs.AddGap(ctx, call.RunId, "missed_event")
}

// A call of a bound session: its config checked when due, and a check set HookLapseTimeout on, which taints the
// call's members unless a hook event under the harness process came within that either side of the call.
func (self *RunBinder) boundCall(ctx context.Context, runs *sidecar.RunStore, index *runIndex, call *McpCall) error {
	session := call.Session
	process := session.caller.harness
	if err := self.checkConfig(ctx, runs, index, call.members, process, session.hello.Harness, session.hello.Cwd, false); err != nil {
		return err
	}
	callTime := self.server.clock.Now()
	timeout := self.server.settings.Ingest.HookLapseTimeout
	members := call.members
	self.server.clock.AfterFunc(timeout, func() {
		lapsed := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			hookTime, ok := index.processHookTimes[process]
			return !ok || hookTime.Before(callTime.Add(-timeout))
		}()
		if !lapsed {
			return
		}
		ctx := context.Background()
		if err := self.taintMembers(ctx, runs, members, sidecar.RunTaintCoverageLapse); err != nil {
			self.server.log.Warningf("[mcp]a coverage lapse's taint was not written: %s", err)
		}
		runs.AddGap(ctx, members[0], "missed_event")
	})
	return nil
}

// Checks a harness's config hashes when force says to or ConfigCheckInterval has passed since the process's last
// check, and taints members, config_changed, on a change, an error, or no check installed.
func (self *RunBinder) checkConfig(ctx context.Context, runs *sidecar.RunStore, index *runIndex, members []sidecar.Id,
	process sidecar.ProcessIdentity, harness string, cwd string, force bool) error {
	if len(members) == 0 {
		return nil
	}
	now := self.server.clock.Now()
	due, check := func() (bool, HarnessConfigCheck) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		checked, ok := index.processConfigTimes[process]
		due := force || !ok || !now.Before(checked.Add(self.server.settings.Ingest.ConfigCheckInterval))
		if due && process.Known() {
			index.processConfigTimes[process] = now
		}
		return due, self.configCheck
	}()
	if !due {
		return nil
	}
	changed := true
	if check != nil {
		checkChanged, err := check(ctx, harness, cwd)
		changed = checkChanged || err != nil
	}
	if !changed {
		return nil
	}
	if err := self.taintMembers(ctx, runs, members, sidecar.RunTaintConfigChanged); err != nil {
		return err
	}
	return runs.AddGap(ctx, members[0], "config_changed")
}
