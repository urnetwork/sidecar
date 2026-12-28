//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The daemon's run bindings (§16.6's rejoin and monotone rows, §16.7's How; plan-MCP-taint-new-session; RECORD.md
// section 4.3), one index per network's run store, rebuilt from its run files at first use, so a daemon's restart
// rejoins as a first start does:
//
//	process     a hook's or relay's harness process is the nearest of its ancestors that is no shell, by pid and
//	            start time, so a reused pid is another process; a new run keeps its hook's
//	members     a caller's runs are every run whose harness process is among its ancestors, its own harness
//	            process's included, so a process a harness spawns, a forger slipping one between the harness and its
//	            `ur hook` among them, stays under that harness's taint: plan-MCP-taint-new-session's union, at every
//	            depth
//	event       a hook event binds to its run by (harness, session_id); a run whose file is gone is written anew,
//	            tainted, with every mark, run_file_missing (RECORD.md's binding row); a resume in another process moves the run there
//	new run     a session never seen opens one: a SessionStart reporting a fresh start untainted; one reporting a
//	            resume, or any first event of a harness that reports starts, tainted, since this daemon holds none of
//	            its history; any event of a caller with no live harness ancestor, a fresh start among them, tainted,
//	            since no harness process answers for what it reports (owner decision 448); a harness that reports none
//	            opens one at its first event; and every new run starts with its members' taint, fsynced
//	MCP session joins its relay's harness process's runs, found through the peer pid's ancestry, acting in the newest;
//	            until a hook opens one there it is unbound, under a placeholder run id the store never saw, which
//	            reads tainted, and a call made then is a coverage lapse (hook_coverage.go)
//	monotone    a run's taint is written to all its caller's members, each fsynced, and a call or event first
//	            catches its run up to any member's taint; binding carries a placeholder's recorded taint to the runs it
//	            joins, so a session never moves to a less tainted state; SessionEnd clears nothing
//	beside      the runs above a caller that the daemon's other networks hold are tainted, marked and caught up from as
//	            well (hook_bind_beside.go)
//
// While a network is Locked its run files cannot be read or written, so a taint goes to this process's memory and then
// to the spool, fsynced, naming the run where the index knows it and the session and harness process besides, and the
// first call or event after unlock applies every such record before anything else runs. A record of a session no run
// holds yet opens its run, tainted, since the session's next event would open one that knows nothing of it.
//
// Safe for concurrent use. Each index's bindLock orders binds on its store and is held across their fsyncs, never
// across a call out; stateLock guards the maps alone.

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// A spooled taint's format version.
const hookSpooledTaintVersion = 1

// What stops a replay at the first capture record, which is another producer's to drain.
var errHookSpoolCapture = errors.New("a capture record: not the binder's to drain")

// A (harness, session_id) pair.
type runSessionKey struct {
	harness   string
	sessionId string
}

// A hook's or a relay's place in the process tree.
type mcpCallerProcess struct {
	// the nearest ancestor that is no shell; zero when the ancestry could not be read
	harness sidecar.ProcessIdentity
	// its program's name
	program string
	// every ancestor, the caller itself first
	ancestors []sidecar.ProcessIdentity
}

// One run store's bindings.
type runIndex struct {
	// one bind at a time on this store, held across its fsyncs
	bindLock sync.Mutex

	// the rest under RunBinder.stateLock
	loaded        bool
	sessionRunIds map[runSessionKey]sidecar.Id
	processRunIds map[sidecar.ProcessIdentity][]sidecar.Id
	runProcesses  map[sidecar.Id]sidecar.ProcessIdentity
	// the newest hook event under each harness process, and its newest config check (hook_coverage.go)
	processHookTimes   map[sidecar.ProcessIdentity]time.Time
	processConfigTimes map[sidecar.ProcessIdentity]time.Time
}

// One MCP session's binding in one network.
type mcpSessionBinding struct {
	// the run the session acts in while unbound, which no store saw
	placeholderRunId sidecar.Id
	bound            bool
	// the run last given the version that the session's harness told of itself; zero for none
	versionRunId sidecar.Id
}

// Whether a harness's config changed since `ur install` sealed its hashes (MCP-M3-16's HarnessConfigHashes),
// for a session working in cwd. An error reads changed.
type HarnessConfigCheck func(ctx context.Context, harness string, cwd string) (changed bool, err error)

// The hash of the entries `ur install` sealed for a harness's session in cwd (HarnessConfigHashes.ConfigSha256), which
// the run's context entries carry. An error where no seal holds.
type HarnessConfigSha256 func(harness string, cwd string) ([]byte, error)

// The daemon's run bindings, shared by its hook method and its MCP sessions.
type RunBinder struct {
	server *McpServer

	stateLock    sync.Mutex
	storeIndexes map[*sidecar.RunStore]*runIndex
	// the run stores of the networks whose spool holds no taint taken while Locked that this process has not applied. A
	// network is known by its run store, one for each Sidecar, as in storeIndexes: the daemon answers a new McpNetwork at
	// each call, and a hook's is another one still
	replayDoneStores map[*sidecar.RunStore]bool
	// the taints of no run this process knew that each network's spool did not take, by its run store, until a replay
	// applies them: they stand nowhere else, where a known run's stands in its store's memory
	unspooledTaints map[*sidecar.RunStore][]*hookSpooledTaint
	// how many taints each network was given to spool, by which a replay tells that one came while it ran
	spoolTaintCounts map[*sidecar.RunStore]int
	// where the instance's hooks leave notes of events no daemon took (hook_note.go), nil for nowhere
	hookNotes *HookNotes
	// nil reads every config changed, the closed direction until MCP-M3-16 seals hashes
	configCheck HarnessConfigCheck
	// nil leaves the context entries without a config hash
	configSha256 HarnessConfigSha256

	// one pass over the hook notes at a time, and, under it, the notes this process counted whose files stand still
	hookNoteLock sync.Mutex
	countedNotes map[string]bool
}

// A binder for server.
func newRunBinder(server *McpServer) *RunBinder {
	return &RunBinder{
		server:           server,
		storeIndexes:     map[*sidecar.RunStore]*runIndex{},
		replayDoneStores: map[*sidecar.RunStore]bool{},
		unspooledTaints:  map[*sidecar.RunStore][]*hookSpooledTaint{},
		spoolTaintCounts: map[*sidecar.RunStore]int{},
		countedNotes:     map[string]bool{},
	}
}

// Sets what checks a harness's config hashes (MCP-M3-16). Nil reads every config changed.
func (self *RunBinder) SetConfigCheck(check HarnessConfigCheck) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.configCheck = check
}

// Sets what reads the config hash a run's context entries carry. Nil leaves them without one.
func (self *RunBinder) SetConfigSha256(read HarnessConfigSha256) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.configSha256 = read
}

// The config hash of harness's session in cwd, nil where nothing is installed for it or nothing reads one.
func (self *RunBinder) contextConfigSha256(harness string, cwd string) []byte {
	read := func() HarnessConfigSha256 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.configSha256
	}()
	if read == nil {
		return nil
	}
	hash, err := read(harness, cwd)
	if err != nil {
		// the check beside it reads the same seals and taints the run
		return nil
	}
	return hash
}

// The place of a session's or a hook's peer, by the pid the system reports. Empty when the system names no peer, its
// ancestry cannot be read or its process has ended, whoever has the pid now; the hello's own pid is the caller's word,
// and no rule takes it.
func (self *RunBinder) callerProcessOf(hello *sidecar.DaemonHello) mcpCallerProcess {
	if hello.PeerPid <= 0 {
		return mcpCallerProcess{}
	}
	caller := self.callerProcessOfPid(int(hello.PeerPid))
	if len(caller.ancestors) == 0 || !hello.PeerIs(caller.ancestors[0]) {
		return mcpCallerProcess{}
	}
	return caller
}

// The place of a pid.
func (self *RunBinder) callerProcessOfPid(pid int) mcpCallerProcess {
	return callerProcessIn(self.server.processes, pid, self.server.settings.Ingest)
}

// The same as processes read pid, in the hook's own process too (hook_note.go).
func callerProcessIn(processes sidecar.ProcessTable, pid int, ingest *sidecar.SidecarIngestSettings) mcpCallerProcess {
	ancestors, err := sidecar.ProcessAncestors(processes, pid, ingest.AncestorDepthCount)
	if err != nil {
		return mcpCallerProcess{}
	}
	caller := mcpCallerProcess{}
	for _, ancestor := range ancestors {
		caller.ancestors = append(caller.ancestors, ancestor.Identity)
	}
	if harness := sidecar.HarnessProcessOf(ancestors, ingest.ShellNames); harness != nil {
		caller.harness, caller.program = harness.Identity, hookProgramName(harness.Name)
	}
	return caller
}

// runs' index, built from its files on first use. An error when they cannot be listed, Locked among the reasons.
func (self *RunBinder) indexFor(ctx context.Context, runs *sidecar.RunStore) (*runIndex, error) {
	index := func() *runIndex {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		index, ok := self.storeIndexes[runs]
		if !ok {
			index = &runIndex{
				sessionRunIds:      map[runSessionKey]sidecar.Id{},
				processRunIds:      map[sidecar.ProcessIdentity][]sidecar.Id{},
				runProcesses:       map[sidecar.Id]sidecar.ProcessIdentity{},
				processHookTimes:   map[sidecar.ProcessIdentity]time.Time{},
				processConfigTimes: map[sidecar.ProcessIdentity]time.Time{},
			}
			self.storeIndexes[runs] = index
		}
		return index
	}()
	loaded := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return index.loaded
	}()
	if loaded {
		return index, nil
	}
	index.bindLock.Lock()
	defer index.bindLock.Unlock()
	files, err := runs.List(ctx)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if index.loaded {
		return index, nil
	}
	for _, file := range files {
		key := runSessionKey{harness: file.Harness}
		process := sidecar.ProcessIdentity{Pid: file.ProcessId, StartMillis: file.ProcessStartMillis}
		for _, sessionId := range file.SessionIds {
			key.sessionId = sessionId
			self.addRunWithLock(index, file.RunId, key, process)
		}
		if len(file.SessionIds) == 0 {
			// a gateway call's run that named no session is its harness process's alone (hook_bind_gateway.go)
			self.addProcessRunWithLock(index, file.RunId, process)
		}
	}
	index.loaded = true
	return index, nil
}

// Notes a run in the index, with its session and harness process.
func (self *RunBinder) addRunWithLock(index *runIndex, runId sidecar.Id, key runSessionKey, process sidecar.ProcessIdentity) {
	index.sessionRunIds[key] = runId
	if process.Known() && !slices.Contains(index.processRunIds[process], runId) {
		index.processRunIds[process] = append(index.processRunIds[process], runId)
		index.runProcesses[runId] = process
	}
}

// The runs of a harness process, oldest first.
func (self *RunBinder) processRuns(index *runIndex, process sidecar.ProcessIdentity) []sidecar.Id {
	if !process.Known() {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(index.processRunIds[process])
}

// runId first, then every run whose harness process is among caller's ancestors: the runs one taint reaches.
func (self *RunBinder) members(index *runIndex, runId sidecar.Id, caller mcpCallerProcess) []sidecar.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	members := []sidecar.Id{}
	if runId != (sidecar.Id{}) {
		members = append(members, runId)
	}
	for _, ancestor := range caller.ancestors {
		for _, member := range index.processRunIds[ancestor] {
			if !slices.Contains(members, member) {
				members = append(members, member)
			}
		}
	}
	return members
}

// Taints every member, each fsynced (D-MCP-16): the first by reason, the others by inherited. Every member is tried;
// the answer joins their failures.
func (self *RunBinder) taintMembers(ctx context.Context, runs *sidecar.RunStore, members []sidecar.Id, reason sidecar.RunTaintReason) error {
	errs := []error{}
	for i, member := range members {
		memberReason := reason
		if 0 < i {
			memberReason = sidecar.RunTaintInherited
		}
		errs = append(errs, runs.Taint(ctx, member, memberReason))
	}
	return errors.Join(errs...)
}

// Catches members up to each other and to the runs above caller in other networks: when any reads tainted, each member
// that holds no taint yet is tainted, inherited, fsynced. So a run reads the taint of every harness above its caller
// before anything acts in it. A member whose own taint's write failed is written again: it reads tainted here already, so
// a failure refuses nothing and is tried at the next event or call.
func (self *RunBinder) syncMembers(ctx context.Context, network sidecar.GatewayRunNetwork, runs *sidecar.RunStore, members []sidecar.Id,
	caller mcpCallerProcess) error {
	behind := []sidecar.Id{}
	for _, member := range members {
		if !runs.TaintRecorded(member) {
			behind = append(behind, member)
		} else if err := runs.RewriteTaint(ctx, member); err != nil {
			self.server.log.Warningf("[mcp]a taint whose write failed is still not written: %s", err)
		}
	}
	if len(behind) == 0 || !slices.ContainsFunc(members, runs.Tainted) && !besideTainted(ctx, network, caller) {
		return nil
	}
	errs := []error{}
	for _, member := range behind {
		errs = append(errs, runs.Taint(ctx, member, sidecar.RunTaintInherited))
	}
	return errors.Join(errs...)
}

// Binds a hook event to its run, opening or rewriting one as the table above says, catches it up to its caller's
// members, and answers its id. Zero, and nothing bound, for an event that names no session.
func (self *RunBinder) bindEvent(ctx context.Context, network sidecar.GatewayRunNetwork, runs *sidecar.RunStore, index *runIndex,
	adapter HookAdapter, caller mcpCallerProcess, event *HookEvent) (sidecar.Id, error) {
	if event.SessionId == "" {
		return sidecar.Id{}, nil
	}
	index.bindLock.Lock()
	defer index.bindLock.Unlock()
	key := runSessionKey{harness: event.Harness, sessionId: event.SessionId}
	runId, known, process := func() (sidecar.Id, bool, sidecar.ProcessIdentity) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		runId, known := index.sessionRunIds[key]
		return runId, known, index.runProcesses[runId]
	}()
	if known {
		if err := self.rejoin(ctx, runs, index, runId, process, caller.harness, key, event); err != nil {
			return sidecar.Id{}, err
		}
		return runId, self.syncMembers(ctx, network, runs, self.members(index, runId, caller), caller)
	}
	run := &sidecar.RunFile{
		RunId:              sidecar.NewId(),
		Harness:            event.Harness,
		SessionIds:         []string{event.SessionId},
		Worktree:           event.Cwd,
		ProcessId:          caller.harness.Pid,
		ProcessStartMillis: caller.harness.StartMillis,
	}
	taint := func(reason sidecar.RunTaintReason) {
		run.Tainted = true
		if !slices.Contains(run.TaintReasons, reason) {
			run.TaintReasons = append(run.TaintReasons, reason)
		}
	}
	switch {
	case !caller.harness.Known():
		// no live harness ancestor: a resume under a harness process moves this run there, so an untainted one would
		// open that session's outward actions on the word of a process that left the harness's tree
		taint(sidecar.RunTaintCoverageLapse)
		run.Gaps = append(run.Gaps, sidecar.RecordCoverageGapMissedEvent)
	case event.Kind == HookEventSessionStart && event.Start == HookStartFresh:
	case event.Kind == HookEventSessionStart, adapter.ReportsSessionStart():
		// a resume, or a session whose start this daemon missed: none of its history is here
		taint(sidecar.RunTaintCoverageLapse)
		run.Gaps = append(run.Gaps, "missed_event")
	}
	if slices.ContainsFunc(self.members(index, sidecar.Id{}, caller), runs.Tainted) || besideTainted(ctx, network, caller) {
		taint(sidecar.RunTaintInherited)
	}
	if err := runs.Create(ctx, run); err != nil {
		return sidecar.Id{}, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.addRunWithLock(index, run.RunId, key, caller.harness)
	return run.RunId, nil
}

// A known session's event: its run's file written anew, tainted and with every mark, when it is gone, and the run moved to the harness
// process now running it, as a resume in another process does.
func (self *RunBinder) rejoin(ctx context.Context, runs *sidecar.RunStore, index *runIndex, runId sidecar.Id,
	process sidecar.ProcessIdentity, harnessProcess sidecar.ProcessIdentity, key runSessionKey, event *HookEvent) error {
	if !harnessProcess.Known() {
		// an event from outside every harness, as a hook whose harness is gone, moves its session's run nowhere
		harnessProcess = process
	}
	file, err := runs.Get(runId)
	if errors.Is(err, sidecar.ErrSidecarStoreAbsent) {
		err = runs.CreateLost(ctx, &sidecar.RunFile{
			RunId:              runId,
			Harness:            event.Harness,
			SessionIds:         []string{event.SessionId},
			Worktree:           event.Cwd,
			ProcessId:          harnessProcess.Pid,
			ProcessStartMillis: harnessProcess.StartMillis,
		})
		if err != nil && !errors.Is(err, sidecar.ErrRunExists) {
			return err
		}
		if process != harnessProcess {
			self.moveRun(index, runId, key, harnessProcess)
		}
		return nil
	}
	if err != nil {
		// a file that does not read: the run reads tainted, and the members catch up to it
		return runs.Taint(ctx, runId, sidecar.RunTaintFileMissing)
	}
	if !slices.Contains(file.SessionIds, event.SessionId) {
		// a taint wrote the lost file anew before any event of the session could
		if err := runs.Rejoin(ctx, runId, event.Harness, event.SessionId, event.Cwd); err != nil {
			return err
		}
	}
	if !harnessProcess.Known() {
		return nil
	}
	filed := sidecar.ProcessIdentity{Pid: file.ProcessId, StartMillis: file.ProcessStartMillis}
	if filed != harnessProcess {
		// a resume in another process, or the file a taint wrote anew, which names none: after a restart the ancestry rules
		// know the process by the file alone
		if err := runs.SetProcess(ctx, runId, harnessProcess); err != nil {
			return err
		}
	}
	if process != harnessProcess {
		self.moveRun(index, runId, key, harnessProcess)
	}
	return nil
}

// Files a run under a harness process in the index, and under no other.
func (self *RunBinder) moveRun(index *runIndex, runId sidecar.Id, key runSessionKey, process sidecar.ProcessIdentity) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if old, ok := index.runProcesses[runId]; ok {
		index.processRunIds[old] = slices.DeleteFunc(index.processRunIds[old], func(other sidecar.Id) bool { return other == runId })
		delete(index.runProcesses, runId)
	}
	self.addRunWithLock(index, runId, key, process)
}

// A session's binding in a network, made on first use with a fresh placeholder.
func (self *McpSession) bindingFor(networkId sidecar.Id) *mcpSessionBinding {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	binding, ok := self.networkIdBindings[networkId]
	if !ok {
		binding = &mcpSessionBinding{placeholderRunId: sidecar.NewId()}
		self.networkIdBindings[networkId] = binding
	}
	return binding
}

// Readies a call's run before any tool runs: a Locked taint applied first, the session bound where a hook has opened
// a run of its relay's harness process, the call's run chosen and caught up to its members, and the coverage rules
// run (hook_coverage.go). An error refuses the call, since its taint cannot be known.
func (self *RunBinder) readyCall(ctx context.Context, call *McpCall) error {
	if err := self.applyWaiting(ctx, call.Network); err != nil {
		return err
	}
	runs, err := call.Network.Runs()
	if err != nil {
		return err
	}
	if call.Session.outside != nil {
		return self.outsideCall(ctx, runs, call)
	}
	index, err := self.indexFor(ctx, runs)
	if err != nil {
		return err
	}
	session := call.Session
	binding := session.bindingFor(call.NetworkId)
	processRuns := self.processRuns(index, session.caller.harness)
	bound := func() bool {
		session.stateLock.Lock()
		defer session.stateLock.Unlock()
		if len(processRuns) == 0 {
			// its run went on in another harness process, and no session of this one's has started since
			binding.bound = false
		}
		return binding.bound
	}()
	if !bound && 0 < len(processRuns) {
		// what the session took while unbound comes with it
		if runs.TaintRecorded(binding.placeholderRunId) {
			members := self.members(index, processRuns[len(processRuns)-1], session.caller)
			if err := self.taintMembers(ctx, runs, members, sidecar.RunTaintInherited); err != nil {
				return err
			}
		}
		func() {
			session.stateLock.Lock()
			defer session.stateLock.Unlock()
			binding.bound = true
		}()
		bound = true
	}
	if !bound {
		// the placeholder reads tainted by itself, and its unknown id is no taint for the runs above it to take; an
		// untrusted read still reaches them, through Taint
		call.RunId = binding.placeholderRunId
		call.members = self.members(index, call.RunId, session.caller)
		return self.unboundCall(ctx, runs, call)
	}
	call.RunId = processRuns[len(processRuns)-1]
	call.members = self.members(index, call.RunId, session.caller)
	if err := self.syncMembers(ctx, call.Network, runs, call.members, session.caller); err != nil {
		return err
	}
	session.noteHarnessVersion(ctx, runs, binding, call.RunId)
	return self.boundCall(ctx, runs, index, call)
}

// Notes on a call's run the version that the session's harness told of itself, for an agent's report of a failure alone,
// which without it names the harness and no version. One connection serves every session its harness starts, so each run
// is given it at its first call. A failure refuses nothing, and the next call tries again.
func (self *McpSession) noteHarnessVersion(ctx context.Context, runs *sidecar.RunStore, binding *mcpSessionBinding, runId sidecar.Id) {
	version := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if binding.versionRunId == runId {
			return ""
		}
		return self.harnessVersion
	}()
	if version == "" || runs.SetHarnessVersion(ctx, runId, version) != nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	binding.versionRunId = runId
}

// Taints the call's run write-ahead (D-MCP-16), and every run of a harness above its session, in whichever hosted
// network, each fsynced: what a tool runs before it returns untrusted data, failing the call when it fails.
func (self *McpCall) Taint(ctx context.Context, reason sidecar.RunTaintReason) error {
	runs, err := self.Network.Runs()
	if err != nil {
		return err
	}
	members := self.members
	if len(members) == 0 {
		members = []sidecar.Id{self.RunId}
	}
	return errors.Join(self.Session.server.binder.taintMembers(ctx, runs, members, reason), taintBeside(ctx, self.Network, self.Session.caller, reason))
}

// Whether the call's run is tainted: true when its store cannot answer, and for an unbound session's placeholder.
func (self *McpCall) Tainted() bool {
	runs, err := self.Network.Runs()
	if err != nil {
		return true
	}
	return runs.Tainted(self.RunId)
}

// The run a control-mode caller acts in, its SidecarAction.RunId: the newest run of the nearest of its ancestors that
// is a run's harness process, caught up to its members' taint, so an agent's shell cannot run an outward command
// outside its run's taint. A taint taken while Locked is applied first, as before a call or an event: such a command may
// be the first thing after the unlock. Nil for none: an app, or a command a person typed outside any harness. An error where pid's
// process has ended, since nobody can say which it was.
func (self *RunBinder) RunForPid(ctx context.Context, network McpNetwork, pid int) (*sidecar.Id, error) {
	if err := self.applyWaiting(ctx, network); err != nil {
		return nil, err
	}
	runs, err := network.Runs()
	if err != nil {
		return nil, err
	}
	index, err := self.indexFor(ctx, runs)
	if err != nil {
		return nil, err
	}
	caller := self.callerProcessOfPid(pid)
	if len(caller.ancestors) == 0 || !sidecar.DaemonPeerStands(ctx, caller.ancestors[0]) {
		return nil, sidecar.ErrProcessUnknown
	}
	for _, ancestor := range caller.ancestors {
		processRuns := self.processRuns(index, ancestor)
		if len(processRuns) == 0 {
			continue
		}
		runId := processRuns[len(processRuns)-1]
		if err := self.syncMembers(ctx, network, runs, self.members(index, runId, caller), caller); err != nil {
			return nil, err
		}
		return &runId, nil
	}
	return nil, nil
}

// The agent whose installed relay is open under the caller's harness, as the label `ur install` gave it: the one label
// the relays of the nearest ancestor that is a harness's process carry. Empty where none is open or two differ; open
// says which of the two it is. It attributes a command an agent's shell runs and grants nothing (owner decision 47).
func (self *RunBinder) AgentForPid(pid int) (label string, open bool) {
	labels := map[sidecar.ProcessIdentity]map[string]bool{}
	for _, session := range self.server.Sessions() {
		harness, agent := session.caller.harness, session.Agent()
		if !harness.Known() {
			continue
		}
		if labels[harness] == nil {
			labels[harness] = map[string]bool{}
		}
		if agent != nil {
			labels[harness][agent.Label] = true
		}
	}
	for _, ancestor := range self.callerProcessOfPid(pid).ancestors {
		named, ok := labels[ancestor]
		if !ok {
			continue
		}
		if len(named) == 1 {
			for label := range named {
				return label, true
			}
		}
		return "", true
	}
	return "", false
}

// A taint taken while a network is Locked, as the spool keeps it: the session and the hook's ancestry, which a replay
// resolves to runs once the files read again, beside the run the record names where the index knew it.
type hookSpooledTaint struct {
	Version   int                       `json:"version"`
	Harness   string                    `json:"harness"`
	SessionId string                    `json:"session_id"`
	Ancestors []sidecar.ProcessIdentity `json:"ancestors"`
	Reason    sidecar.RunTaintReason    `json:"reason"`
	// the hook's harness process and working directory, for the run a replay opens; absent in a record from before the
	// fields
	Process sidecar.ProcessIdentity `json:"process,omitzero"`
	Cwd     string                  `json:"cwd,omitempty"`
	// a coverage gap to count for each run the record taints, as a payload no adapter could read is; absent for none,
	// and in a record from before the field
	Gap string `json:"gap,omitempty"`
}

// The taint's reason, untrusted data for a record from before the field.
func (self *hookSpooledTaint) reason() sidecar.RunTaintReason {
	if self.Reason == "" {
		return sidecar.RunTaintUntrustedData
	}
	return self.Reason
}

// Whether other says of the same session and process what this one does. Their ancestors differ by the hook's own process
// alone, which no run is of.
func (self *hookSpooledTaint) same(other *hookSpooledTaint) bool {
	return self.Harness == other.Harness && self.SessionId == other.SessionId && self.Reason == other.Reason &&
		self.Gap == other.Gap && self.Process == other.Process && self.Process.Known()
}

// Spools a taint, fsynced, while network is Locked: the ack's precondition (§16.6's write-ahead row), applied at the
// next replay. One the spool does not take fails the ack, and one that names no run is applied at this process's next
// replay all the same: the harness passes over a hook that fails, so what it reported ran.
func (self *RunBinder) spoolTaint(network McpNetwork, runId sidecar.Id, spooled *hookSpooledTaint) error {
	err := func() error {
		spool, err := network.Spool()
		if err != nil {
			return err
		}
		encoded, err := json.Marshal(spooled)
		if err != nil {
			return err
		}
		return spool.Append(&sidecar.SpoolRecord{Kind: sidecar.SpoolRecordTaint, RunId: runId, Bytes: encoded})
	}()
	runs, runsErr := network.Runs()
	if runsErr != nil {
		// a network with no run store, one not enrolled, has no spool either; what a spool took waits in it
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err != nil && runId == (sidecar.Id{}) && !slices.ContainsFunc(self.unspooledTaints[runs], spooled.same) {
		self.unspooledTaints[runs] = append(self.unspooledTaints[runs], spooled)
	}
	self.spoolTaintCounts[runs] += 1
	delete(self.replayDoneStores, runs)
	return err
}

// Applies the taints the spool beside runs did not take, each let go once its runs hold it.
func (self *RunBinder) applyUnspooledTaints(ctx context.Context, network McpNetwork, runs *sidecar.RunStore, index *runIndex) error {
	for {
		unspooled := func() *hookSpooledTaint {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if taints := self.unspooledTaints[runs]; 0 < len(taints) {
				return taints[0]
			}
			return nil
		}()
		if unspooled == nil {
			return nil
		}
		if err := self.taintBesideSpooled(ctx, network, unspooled); err != nil {
			return err
		}
		if _, err := self.applySpooledTaint(ctx, runs, index, sidecar.Id{}, unspooled); err != nil {
			return err
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.unspooledTaints[runs] = slices.DeleteFunc(self.unspooledTaints[runs], func(other *hookSpooledTaint) bool { return other == unspooled })
			if len(self.unspooledTaints[runs]) == 0 {
				delete(self.unspooledTaints, runs)
			}
		}()
	}
}

// Applies every taint the network's spool holds before anything else runs, and then those it did not take, once after
// each start and after each taint spooled while Locked; the drain stops at the first capture, another producer's. A
// network with no spool, one not enrolled, spooled nothing. One given to the spool while the drain ran, by a hook that
// read the network Locked just before, waits for the next replay. The answer is an error when a taint did not apply,
// which refuses what waited on it.
func (self *RunBinder) replaySpooledTaint(ctx context.Context, network McpNetwork) error {
	runs, err := network.Runs()
	if errors.Is(err, sidecar.ErrSidecarStoreLocked) {
		return nil
	}
	if err != nil {
		return err
	}
	done, spoolTaintCount := func() (bool, int) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.replayDoneStores[runs], self.spoolTaintCounts[runs]
	}()
	if done {
		return nil
	}
	spool, err := network.Spool()
	if err == nil {
		index, indexErr := self.indexFor(ctx, runs)
		if indexErr != nil {
			return indexErr
		}
		err = spool.Drain(ctx, self.spoolTaintHandler(ctx, network, runs, index))
		if errors.Is(err, errHookSpoolCapture) {
			err = nil
		}
		if err == nil {
			err = self.applyUnspooledTaints(ctx, network, runs, index)
		}
	} else if errors.Is(err, sidecar.ErrSidecarStoreLocked) {
		err = nil
	}
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.spoolTaintCounts[runs] == spoolTaintCount && len(self.unspooledTaints[runs]) == 0 {
		self.replayDoneStores[runs] = true
	}
	return nil
}

// Has running's record apply the taints its spool took while Locked, as a replay does, whichever of the two comes first
// after the unlock. The replay stops at the first capture and the record's drain at the first taint nobody applies, so
// without this a spool that held both would never empty, and the record would seal nothing more. A host calls it once
// for each Sidecar beside the server.
func (self *RunBinder) TakeSpooledTaint(running *sidecar.Sidecar) {
	running.SetSpoolTaintHandler(func(id sidecar.SpoolRecordId, record *sidecar.SpoolRecord) error {
		apply, err := self.SpoolTaintHandler(context.Background(), running)
		if err != nil {
			return err
		}
		return apply(id, record)
	})
}

// The taint handler RECORD-M3-02's SidecarRecord.SetSpoolHandlers takes, which applies the binder's spooled taint as a
// replay does. An error when the network's runs cannot be read.
func (self *RunBinder) SpoolTaintHandler(ctx context.Context, network McpNetwork) (func(id sidecar.SpoolRecordId, record *sidecar.SpoolRecord) error, error) {
	runs, err := network.Runs()
	if err != nil {
		return nil, err
	}
	index, err := self.indexFor(ctx, runs)
	if err != nil {
		return nil, err
	}
	return self.spoolTaintHandler(ctx, network, runs, index), nil
}

// The handler a drain hands taint records to: each applied to the run it names, its session's run and every run of
// the hook's ancestry, each fsynced. A capture record stops the drain, since it is not the binder's.
func (self *RunBinder) spoolTaintHandler(ctx context.Context, network McpNetwork, runs *sidecar.RunStore, index *runIndex) func(id sidecar.SpoolRecordId, record *sidecar.SpoolRecord) error {
	return func(id sidecar.SpoolRecordId, record *sidecar.SpoolRecord) error {
		if record.Kind != sidecar.SpoolRecordTaint {
			return errHookSpoolCapture
		}
		spooled := &hookSpooledTaint{}
		if err := json.Unmarshal(record.Bytes, spooled); err != nil || spooled.Version != hookSpooledTaintVersion {
			// no run can be named from it: what it named reads tainted only if its run's file says so
			return nil
		}
		if err := self.taintBesideSpooled(ctx, network, spooled); err != nil {
			return err
		}
		_, err := self.applySpooledTaint(ctx, runs, index, record.RunId, spooled)
		return err
	}
}

// Has a taint taken while Locked reach the runs above its hook in the daemon's other networks too (hook_bind_beside.go).
func (self *RunBinder) taintBesideSpooled(ctx context.Context, network McpNetwork, spooled *hookSpooledTaint) error {
	err := taintBeside(ctx, network, mcpCallerProcess{ancestors: spooled.Ancestors}, spooled.reason())
	var lost *sidecar.NetworkKeysLostError
	if errors.As(err, &lost) {
		// it would hold up every call of this network; the other's run catches up from this one's when it acts
		self.server.log.Warningf("[mcp]a taint taken while locked did not reach another network's run: %s", err)
		return nil
	}
	return err
}

// Applies one taint taken while Locked: to runId where the index knew it, else to its session's run, which it opens
// where none stands, and to every run of the hook's ancestry, each fsynced. The answer is the runs it reached, its
// session's first.
func (self *RunBinder) applySpooledTaint(ctx context.Context, runs *sidecar.RunStore, index *runIndex, runId sidecar.Id, spooled *hookSpooledTaint) ([]sidecar.Id, error) {
	reason := spooled.reason()
	if runId == (sidecar.Id{}) {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			runId = index.sessionRunIds[runSessionKey{harness: spooled.Harness, sessionId: spooled.SessionId}]
		}()
	}
	members := self.members(index, runId, mcpCallerProcess{ancestors: spooled.Ancestors})
	if runId == (sidecar.Id{}) && (spooled.SessionId != "" || len(members) == 0 && spooled.Process.Known()) {
		opened, err := self.openSpooledRun(ctx, runs, index, spooled, reason)
		if err != nil {
			return nil, err
		}
		members = append([]sidecar.Id{opened}, members...)
	}
	if err := self.taintMembers(ctx, runs, members, reason); err != nil {
		return nil, err
	}
	if spooled.Gap != "" {
		for _, member := range members {
			self.addSpooledGap(ctx, runs, member, spooled.Gap)
		}
	}
	return members, nil
}

// Opens the run of a spooled taint no run answers for, tainted by reason: its session's, or for a record that names no
// session its harness process's alone. Its retention starts at once, since a session that never comes back never ends.
func (self *RunBinder) openSpooledRun(ctx context.Context, runs *sidecar.RunStore, index *runIndex, spooled *hookSpooledTaint, reason sidecar.RunTaintReason) (sidecar.Id, error) {
	index.bindLock.Lock()
	defer index.bindLock.Unlock()
	key := runSessionKey{harness: spooled.Harness, sessionId: spooled.SessionId}
	runId, known := func() (sidecar.Id, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		runId, known := index.sessionRunIds[key]
		return runId, known && spooled.SessionId != ""
	}()
	if known {
		return runId, nil
	}
	run := &sidecar.RunFile{
		RunId:              sidecar.NewId(),
		Harness:            spooled.Harness,
		SessionIds:         []string{},
		Worktree:           spooled.Cwd,
		Tainted:            true,
		TaintReasons:       []sidecar.RunTaintReason{reason},
		ProcessId:          spooled.Process.Pid,
		ProcessStartMillis: spooled.Process.StartMillis,
	}
	if spooled.SessionId != "" {
		run.SessionIds = append(run.SessionIds, spooled.SessionId)
	}
	if err := runs.Create(ctx, run); err != nil {
		return sidecar.Id{}, err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if spooled.SessionId != "" {
			self.addRunWithLock(index, run.RunId, key, spooled.Process)
		} else {
			self.addProcessRunWithLock(index, run.RunId, spooled.Process)
		}
	}()
	if err := runs.Covered(ctx, run.RunId, 0, 0, self.server.clock.Now().UnixMilli()); err != nil {
		self.server.log.Warningf("[mcp]a run opened from the spool has no retention: %s", err)
	}
	return run.RunId, nil
}

// Notes a gap taken while Locked on a run, once: a taint record comes again until the spool's captures are drained.
// The taint is on disk by now, so a gap that is not counted refuses nothing that waits on the replay.
func (self *RunBinder) addSpooledGap(ctx context.Context, runs *sidecar.RunStore, runId sidecar.Id, gap string) {
	run, err := runs.Get(runId)
	if err == nil && slices.ContainsFunc(run.Gaps, func(counted string) bool {
		code, _, ok := sidecar.RecordCoverageGapParse(counted)
		return ok && code == gap
	}) {
		return
	}
	if err == nil {
		err = runs.AddGap(ctx, runId, gap)
	}
	if err != nil {
		self.server.log.Warningf("[mcp]a gap taken while Locked was not counted: %s", err)
	}
}

// Ends a session's bindings: a placeholder that holds a file starts its retention, so the sweep removes it in time.
func (self *McpSession) close() {
	self.runEnds()
	self.server.attached.closeSession(context.Background(), self)
	self.stateLock.Lock()
	humanRuns := self.humanRuns
	self.humanRuns = nil
	self.stateLock.Unlock()
	for ids := range humanRuns {
		if network, ok := self.server.daemon.Network(ids[0]); ok {
			if host, ok := network.(interface{ EndHumanInput(sidecar.Id) }); ok {
				host.EndHumanInput(ids[1])
			}
		}
	}
	bindings := func() map[sidecar.Id]*mcpSessionBinding {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.launchesClosed = true
		self.launches = nil
		return self.networkIdBindings
	}()
	for networkId, binding := range bindings {
		network, ok := self.server.daemon.Network(networkId)
		if !ok {
			continue
		}
		runs, err := network.Runs()
		if err != nil {
			continue
		}
		// no file answers ErrRunUnknown, and nothing is kept
		runs.Covered(context.Background(), binding.placeholderRunId, 0, 0, self.server.clock.Now().UnixMilli())
	}
}
