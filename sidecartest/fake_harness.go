//go:build !js && !ios && !android && !sdk_mobile_bind

// sidecartest.FakeHarness (MCP-M3-15): a harness that runs hooks and MCP sessions the way Claude Code, Codex and
// Cursor do, over a FakeProcessTable, so the run rules' ancestry (§16.7; plan-MCP-taint-new-session) runs against a
// process tree a test builds, pid reuse and shells included. Pinned real harnesses are external (MCP-M3-28); this is
// their stand-in.
//
// A hook runs as a harness runs one: `ur hook` in a shell the harness spawned, its payload the harness's own JSON for
// the event, handed to a FakeHookSink, the daemon's hook.event in process, with the hello the daemon would read, its
// PeerPid the hook process's. An MCP session's hello is `ur mcp` spawned by the harness itself. A forger is any
// process a test spawns under the harness, which sends what it likes.
//
// A test that dials a daemon's real socket is itself the caller, with the pid and the start that the system gives. Its
// table is NewFakeProcessTableOfThisProcess, which holds that process as it is and every other one older.
//
// Every value is synthetic: session ids, paths under /tmp/sidecartest, hosts under .example. Safe for concurrent use.

package sidecartest

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"

	"github.com/urnetwork/sidecar"
)

// A process tree a test builds: pid 1 first, each spawn a fresh pid unless a test asks for one again, each start time
// later than any before, so a reused pid is another process. Safe for concurrent use.
type FakeProcessTable struct {
	stateLock       sync.Mutex
	clock           Clock
	nextPid         int
	lastStartMillis int64
	// this process as the system has it, unknown in a table of a clock's alone
	own          sidecar.ProcessIdentity
	pidProcesses map[int]*sidecar.ProcessInfo
}

// A table holding the system's first process, pid 1, on clock's time.
func NewFakeProcessTable(clock Clock) *FakeProcessTable {
	self := &FakeProcessTable{clock: clock, nextPid: 100, pidProcesses: map[int]*sidecar.ProcessInfo{}}
	self.SpawnPid(1, 0, "launchd")
	return self
}

// How long before this process the first of NewFakeProcessTableOfThisProcess's others starts: room for a million spawns.
const fakeProcessTableOwnLeadMillis = 1000 * 1000

// A table for a test whose own process calls over a real socket, where a daemon keeps the pid and the start that the
// system gives of it (sidecar.DaemonPeerStands): SpawnPid of os.Getpid() puts this process there with its real start,
// and every other process, pid 1 first, starts before it, each later than the one before, since no process is older than
// its parent. An error where the system tells no start of this process.
func NewFakeProcessTableOfThisProcess() (*FakeProcessTable, error) {
	own, err := sidecar.SystemProcessTable().Process(os.Getpid())
	if err != nil {
		return nil, err
	}
	if !own.Identity.Known() {
		return nil, sidecar.ErrProcessUnknown
	}
	self := &FakeProcessTable{
		nextPid: 100, own: own.Identity, lastStartMillis: own.Identity.StartMillis - fakeProcessTableOwnLeadMillis,
		pidProcesses: map[int]*sidecar.ProcessInfo{},
	}
	self.SpawnPid(1, 0, "launchd")
	return self, nil
}

// The process of pid, or sidecar.ErrProcessUnknown.
func (self *FakeProcessTable) Process(pid int) (*sidecar.ProcessInfo, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	process, ok := self.pidProcesses[pid]
	if !ok {
		return nil, sidecar.ErrProcessUnknown
	}
	copied := *process
	return &copied, nil
}

// A new process of name under parentPid, at a fresh pid.
func (self *FakeProcessTable) Spawn(parentPid int, name string) *sidecar.ProcessInfo {
	self.stateLock.Lock()
	for {
		self.nextPid += 1
		if _, taken := self.pidProcesses[self.nextPid]; !taken {
			break
		}
	}
	pid := self.nextPid
	self.stateLock.Unlock()
	return self.SpawnPid(pid, parentPid, name)
}

// A new process of name under parentPid at pid, which replaces any process there: the system handing a pid out again.
func (self *FakeProcessTable) SpawnPid(pid int, parentPid int, name string) *sidecar.ProcessInfo {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	startMillis := self.startMillis(pid)
	process := &sidecar.ProcessInfo{
		Identity:  sidecar.ProcessIdentity{Pid: pid, StartMillis: startMillis},
		ParentPid: parentPid,
		Name:      name,
	}
	self.pidProcesses[pid] = process
	copied := *process
	return &copied
}

// The process that runs at pid, under parentPid, with the start that the system gives of it: a program that the test
// started itself and that calls over a real socket (sidecar.DaemonPeerStands). For a table around the test's own process
// (NewFakeProcessTableOfThisProcess), whose every other process is older. An error where the system tells no start of it.
func (self *FakeProcessTable) SpawnStarted(pid int, parentPid int, name string) (*sidecar.ProcessInfo, error) {
	started, err := sidecar.SystemProcessTable().Process(pid)
	if err != nil {
		return nil, err
	}
	if !started.Identity.Known() {
		return nil, sidecar.ErrProcessUnknown
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	process := &sidecar.ProcessInfo{Identity: started.Identity, ParentPid: parentPid, Name: name}
	self.pidProcesses[pid] = process
	copied := *process
	return &copied, nil
}

// The start of a process spawned now at pid, with stateLock held.
func (self *FakeProcessTable) startMillis(pid int) int64 {
	if self.own.Known() {
		if pid == self.own.Pid {
			return self.own.StartMillis
		}
		if self.own.StartMillis <= self.lastStartMillis+1 {
			panic("more spawns than a table around the test's own process has room for")
		}
		self.lastStartMillis += 1
		return self.lastStartMillis
	}
	self.lastStartMillis = max(self.clock.Now().UnixMilli(), self.lastStartMillis+1)
	return self.lastStartMillis
}

// Ends pid's process. Its children keep their parent's pid, as Windows leaves them.
func (self *FakeProcessTable) Exit(pid int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.pidProcesses, pid)
}

// What hands a hook's payload to the daemon: its hook.event, in process.
type FakeHookSink func(hello *sidecar.DaemonHello, payload []byte) error

// One kind of FakeHarness, how its payloads, sessions and tool calls read, which each kind registers from its own file's
// init (fake_harness_<kind>.go), so each new harness adds a file. Its process is named as `ur hook` names it.
type fakeHarnessKind struct {
	// Sets a payload's common fields, its event's name among them.
	payload func(payload map[string]any, sessionId string, cwd string, event string)
	// A session's start of source: its event and the fields beside the common ones.
	sessionStart func(source string) (string, map[string]any)
	// A session's end of reason: its event and the fields beside the common ones.
	sessionEnd func(reason string) (string, map[string]any)
	// A tool call's hook before (pre) or after the tool runs: its event and the fields beside the common ones.
	toolPayload func(sessionId string, pre bool, toolName string, toolInput map[string]any) (string, map[string]any)
}

// The kinds, keyed by `ur hook`'s argument, populated during package initialization.
var fakeHarnessKinds = map[string]*fakeHarnessKind{}

// Registers one kind from its file's init.
func registerFakeHarnessKind(harness string, kind *fakeHarnessKind) {
	if _, exists := fakeHarnessKinds[harness]; exists {
		panic("duplicate fake harness kind " + harness)
	}
	fakeHarnessKinds[harness] = kind
}

// One harness process and the hooks and sessions it runs.
type FakeHarness struct {
	harness string
	kind    *fakeHarnessKind
	table   *FakeProcessTable
	cwd     string
	sink    FakeHookSink
	process *sidecar.ProcessInfo
}

// A harness of kind harness, its process spawned under parentPid (a terminal's shell, say), working in cwd, its hooks
// handed to sink. A kind no file registers runs nameless, its payloads in Claude Code's shape.
func NewFakeHarness(table *FakeProcessTable, parentPid int, harness string, cwd string, sink FakeHookSink) *FakeHarness {
	kind, ok := fakeHarnessKinds[harness]
	name := harness
	if !ok {
		kind = fakeHarnessKinds[FakeHarnessClaudeCode]
		name = ""
	}
	return &FakeHarness{harness: harness, kind: kind, table: table, cwd: cwd, sink: sink, process: table.Spawn(parentPid, name)}
}

// The harness process.
func (self *FakeHarness) Process() *sidecar.ProcessInfo {
	copied := *self.process
	return &copied
}

// The harness process exits.
func (self *FakeHarness) Exit() {
	self.table.Exit(self.process.Identity.Pid)
}

// A process the harness's agent runs through a shell, such as a ur command: a shell under the harness, the process
// under it. The caller exits it.
func (self *FakeHarness) ShellChild(name string) *sidecar.ProcessInfo {
	shell := self.table.Spawn(self.process.Identity.Pid, "bash")
	return self.table.Spawn(shell.Identity.Pid, name)
}

// The hello an MCP relay the harness spawned sends: `ur mcp`, a child of the harness, as the daemon reads it.
func (self *FakeHarness) RelayHello(agent string) *sidecar.DaemonHello {
	relay := self.table.Spawn(self.process.Identity.Pid, "ur")
	return &sidecar.DaemonHello{
		Mode:    sidecar.DaemonModeMcp,
		Version: sidecar.Version,
		Harness: self.harness,
		Agent:   agent,
		Cwd:     self.cwd,
		Pid:     int64(relay.Identity.Pid),
		PeerPid: int64(relay.Identity.Pid),
	}
}

// Runs one hook as the harness does: a shell under the harness running `ur hook`, the payload handed to the sink with
// the hook process's hello, then both exit. The sink's answer is the hook's.
func (self *FakeHarness) Hook(payload []byte) error {
	shell := self.table.Spawn(self.process.Identity.Pid, "sh")
	hook := self.table.Spawn(shell.Identity.Pid, "ur")
	defer self.table.Exit(shell.Identity.Pid)
	defer self.table.Exit(hook.Identity.Pid)
	return self.sink(self.hookHello(hook), payload)
}

// Runs a hook from a process of the test's, as a forger under the harness would: same payload form, any process.
func (self *FakeHarness) HookFrom(process *sidecar.ProcessInfo, payload []byte) error {
	return self.sink(self.hookHello(process), payload)
}

// A hook process's hello, as the daemon reads it.
func (self *FakeHarness) hookHello(process *sidecar.ProcessInfo) *sidecar.DaemonHello {
	return &sidecar.DaemonHello{
		Mode:    sidecar.DaemonModeHook,
		Version: sidecar.Version,
		Harness: self.harness,
		Cwd:     self.cwd,
		Pid:     int64(process.Identity.Pid),
		PeerPid: int64(process.Identity.Pid),
	}
}

// The harness's payload for an event of sessionId, with fields beside its common ones, in its kind's shape: Claude
// Code and Codex share one (fake_harness_claude.go); Cursor's names its session conversation_id and its directory
// workspace_roots (fake_harness_grok.go); Antigravity's is camelCase, its event hookEventName (fake_harness_agy.go);
// Copilot CLI's spells its session sessionId and its event hookEventName (fake_harness_copilot.go).
func (self *FakeHarness) Payload(sessionId string, event string, fields map[string]any) []byte {
	payload := map[string]any{}
	self.kind.payload(payload, sessionId, self.cwd, event)
	for name, value := range fields {
		payload[name] = value
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		panic(fmt.Sprintf("a fake harness payload: %s", err))
	}
	return encoded
}

// A SessionStart of source: startup, resume, clear or compact, in the kind's own event. Claude Code's, Codex's and
// Cursor's name a model; Gemini CLI's and Copilot CLI's name none, and Antigravity's model is in every payload.
func (self *FakeHarness) SessionStart(sessionId string, source string) error {
	event, fields := self.kind.sessionStart(source)
	return self.Hook(self.Payload(sessionId, event, fields))
}

// A SessionEnd of reason, in the kind's own event: Cursor's stop, Copilot CLI's sessionEnd, the others' SessionEnd.
func (self *FakeHarness) SessionEnd(sessionId string, reason string) error {
	event, fields := self.kind.sessionEnd(reason)
	return self.Hook(self.Payload(sessionId, event, fields))
}

// A tool call's hook before (pre) or after the tool runs, in the harness's own events: Claude Code's and Codex's
// PreToolUse and PostToolUse, Cursor's MCP, shell and file-edit events. An MCP tool of ur's is mcp__ur__<tool>.
func (self *FakeHarness) ToolCall(sessionId string, pre bool, toolName string, toolInput map[string]any) error {
	return self.Hook(self.ToolPayload(sessionId, pre, toolName, toolInput))
}

// ToolCall's payload.
func (self *FakeHarness) ToolPayload(sessionId string, pre bool, toolName string, toolInput map[string]any) []byte {
	event, fields := self.kind.toolPayload(sessionId, pre, toolName, toolInput)
	return self.Payload(sessionId, event, fields)
}
