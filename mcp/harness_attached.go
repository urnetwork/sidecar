//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// An external session is an offer only after both sides of the binding
// arrive. Hook payloads never supply a relay, and clientInfo alone never
// opens a session. Ambiguous process or network bindings are unusable.

package mcp

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"time"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/urnetwork/sidecar"
)

// A PID alone does not identify the same process after a restart.
type mcpAttachedKey struct {
	network sidecar.Id
	process sidecar.ProcessIdentity
	binary  string
}

// Only the daemon holds these bindings. A relay can end before its hooks
// do and SessionStart can precede initialization of its MCP client.
type mcpAttachedBindings struct {
	// Each command is bound to one live relay and one confirmed installation.
	commands *attachedSessionCommands
	// The sessions started here for runs, whose hooks only record them.
	own          attachedOwnSessions
	observations map[*sidecar.AttachedHarnessRelay]*attachedObservationQueue
	watchers     map[<-chan struct{}]*attachedWatchConnection
	queue        *sidecar.HarnessSessionQueue
	stateLock    sync.Mutex
	hosts        map[sidecar.Id]*sidecar.AttachedHarnessHost
	relays       map[*McpSession]*sidecar.AttachedHarnessRelay
	starts       map[mcpAttachedKey]*sidecar.AttachedHarnessHook
}

// The two MCP handshake revisions represent clientInfo in different places.
func attachedClientInfo(method string, request gomcp.Request) (string, string) {
	if !gomcp.HasParams(request) {
		return "", ""
	}
	if method == "initialize" {
		init, ok := request.GetParams().(*gomcp.InitializeParams)
		if !ok || init == nil || init.ClientInfo == nil {
			return "", ""
		}
		return init.ClientInfo.Name, init.ClientInfo.Version
	}
	meta := request.GetParams().GetMeta()
	client, _ := meta[gomcp.MetaKeyClientInfo].(map[string]any)
	name, _ := client["name"].(string)
	version, _ := client["version"].(string)
	return name, version
}

// Pin the ordinary MCP handshake to the caller read from the peer. A
// missing word on an old installation preserves its ordinary tools only.
func (self *McpServer) attachHandshake(ctx context.Context, session *McpSession, method string, request gomcp.Request, answer gomcp.Result) {
	hello := &session.hello
	if hello.Harness == "" || hello.Agent == "" || session.agentErr != nil || session.agent == nil || session.agent.Label != hello.Agent ||
		!session.caller.harness.Known() || session.caller.harness.StartMillis <= 0 {
		return
	}
	name, version := attachedClientInfo(method, request)
	if !sidecar.AttachedHarnessClient(hello.Harness, name) || version == "" {
		self.attached.closeSession(ctx, session)
		return
	}
	session.setHarnessVersion(version, self.settings.Ingest.ContextHarnessVersionByteCount)
	networkId, err := self.daemon.ResolveNetwork(hello, "")
	self.attached.noteUnselected(session, err)
	if err != nil {
		return
	}
	key := mcpAttachedKey{network: networkId, process: session.caller.harness, binary: hello.Harness}
	bindings := &self.attached
	var observation *attachedObservation
	bindings.stateLock.Lock()
	defer func() {
		bindings.stateLock.Unlock()
		if observation != nil {
			observation.start(ctx, self.settings.Ingest.HookExitTimeout)
		}
	}()
	if session.attachedClosed {
		return
	}
	if old := bindings.relays[session]; old != nil {
		if old.Client != name || old.Version != version || old.NetworkId != networkId {
			bindings.remove(ctx, session)
		}
		return
	}
	network, ok := self.daemon.Network(networkId)
	if !ok {
		return
	}
	source, ok := network.(interface {
		NewAttachedHarnessHost() (*sidecar.AttachedHarnessHost, error)
	})
	if !ok {
		return
	}
	host := bindings.hosts[networkId]
	if host == nil {
		host, err = source.NewAttachedHarnessHost()
		if err != nil {
			return
		}
		if bindings.hosts == nil {
			bindings.hosts = map[sidecar.Id]*sidecar.AttachedHarnessHost{}
		}
		if bindings.queue == nil {
			bindings.queue = sidecar.NewHarnessSessionQueue(nil)
		}
		if err := host.BindQueue(bindings.queue); err != nil {
			return
		}
		bindings.hosts[networkId] = host
	}
	if bindings.relays == nil {
		bindings.relays = map[*McpSession]*sidecar.AttachedHarnessRelay{}
	}
	for other, relay := range bindings.relays {
		if relay.Process == key.process && relay.Binary == key.binary {
			bindings.remove(ctx, other)
			session.attachedClosed = true
			delete(bindings.starts, key)
			return
		}
	}
	relay := &sidecar.AttachedHarnessRelay{NetworkId: networkId, Binary: key.binary, Agent: hello.Agent,
		Client: name, Version: version, Process: key.process}
	relay.Current, session.attachedEnd = attachedRelayLifetime(self.processes, key)
	if method == "initialize" {
		relay.Channel = self.claudeNotifier(session, request, answer, relay)
	}
	bindings.relays[session] = relay
	if event := bindings.starts[key]; event != nil {
		delete(bindings.starts, key)
		observation = bindings.observe(host, relay, event, self.settings.Ingest)
	}
}

// A hook's PID is neither fresh evidence of a live process nor a
// replacement for the daemon's authenticated stdio binding.
func attachedRelayLifetime(processes sidecar.ProcessTable, key mcpAttachedKey) (func() bool, context.CancelFunc) {
	binding, closeBinding := context.WithCancel(context.Background())
	return func() bool {
		if binding.Err() != nil || processes == nil || !key.process.Known() || key.process.StartMillis <= 0 || key.network == (sidecar.Id{}) || key.binary == "" {
			return false
		}
		process, err := processes.Process(key.process.Pid)
		return err == nil && process != nil && process.Identity == key.process &&
			strings.TrimSuffix(strings.ToLower(filepath.Base(process.Name)), ".exe") == key.binary && binding.Err() == nil
	}, closeBinding
}

// Drop the relay before a later hook can publish it again.
func (self *mcpAttachedBindings) remove(ctx context.Context, session *McpSession) {
	session.attachedClosed = true
	if session.attachedEnd != nil {
		session.attachedEnd()
		session.attachedEnd = nil
	}
	relay := self.relays[session]
	if relay != nil {
		delete(self.relays, session)
		if queue := self.observations[relay]; queue != nil {
			queue.end()
			delete(self.observations, relay)
		}
		self.hosts[relay.NetworkId].CloseRelay(ctx, relay)
	}
}

// Both a contradictory handshake and the end of stdio withdraw this pipe.
func (self *mcpAttachedBindings) closeSession(ctx context.Context, session *McpSession) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.remove(ctx, session)
}

// What event says of the session it came from, on the process and the network that key names.
func attachedHookOf(key mcpAttachedKey, event *HookEvent, payload []byte) *sidecar.AttachedHarnessHook {
	hook := &sidecar.AttachedHarnessHook{NetworkId: key.network, Process: key.process, Binary: event.Harness, Session: event.SessionId,
		Model: event.Model, Permission: event.PermissionMode, End: event.Kind == HookEventSessionEnd,
		Notification: event.Kind == HookEventNotification && event.Harness == "copilot",
		Start:        event.Kind == HookEventSessionStart && event.Start == HookStartFresh,
		Idle: event.Kind == HookEventSessionStart || event.Kind == HookEventStop && event.HarnessEvent != "SubagentStop" ||
			event.Kind == HookEventNotification && ingestPayloadString(payload, "notification_type") == "idle_prompt"}
	if event.attached != nil && event.attached.run.networkId == key.network && event.attached.run.runId != (sidecar.Id{}) {
		hook.RecordStart = event.attached.start
		// Grok and Codex lack SessionStart. Ingest has admitted the first
		// captured event under the same no-start rule as hook_bind.
		if (event.Harness == "grok" || event.Harness == "codex") && !hook.End && event.Model != "" && event.Cwd != "" && !event.Unknown && !event.Drifted {
			hook.FirstCapture = true
		}
	} else if event.locked && !hook.Start && !hook.End && !event.Unknown && !event.Drifted {
		// A locked network's run cannot take the event, which binds nothing. A
		// session bound before stays, offered to nobody until the unlock, unless
		// the event is its end.
		hook.Locked = true
	} else if !hook.End {
		// A drifted or unbound event cannot establish or renew a task route,
		// nor can a session's start that no run took. Withdraw any preceding
		// offer on that binding.
		hook.Start = false
		hook.End = true
	}
	if field := mcpHarnesses[event.Harness].versionField; field != "" {
		hook.Version = ingestPayloadString(payload, field)
	}
	if event.Cwd != "" {
		hook.Project = filepath.Base(event.Cwd)
		if filepath.IsAbs(event.Cwd) && filepath.Clean(event.Cwd) == event.Cwd {
			hook.Directory = event.Cwd
		}
	}
	if hook.Start || hook.FirstCapture {
		hook.Paths = []string{"hook"}
	}
	return hook
}

// A hook and its relay must resolve independently to the same network. Do
// not use the most recent MCP tool's network or a network from the payload.
// The hook is held no longer than wait.
func (self *McpServer) noteAttached(ctx context.Context, networkId sidecar.Id, hello *sidecar.DaemonHello, caller mcpCallerProcess, event *HookEvent, payload []byte, wait time.Duration) {
	if event.SessionId == "" || event.Harness != hello.Harness || !caller.harness.Known() || caller.harness.StartMillis <= 0 {
		return
	}
	key := mcpAttachedKey{network: networkId, process: caller.harness, binary: event.Harness}
	if self.attached.own.note(attachedOwnKey{network: networkId, binary: event.Harness, session: event.SessionId}, caller.harness, event) {
		return
	}
	hook := attachedHookOf(key, event, payload)
	bindings := &self.attached
	var observation *attachedObservation
	bindings.stateLock.Lock()
	defer func() {
		bindings.stateLock.Unlock()
		if observation != nil {
			observation.start(ctx, wait)
		}
	}()
	for _, relay := range bindings.relays {
		if relay.Process == key.process && relay.Binary == key.binary && relay.NetworkId == networkId {
			observation = bindings.observe(bindings.hosts[networkId], relay, hook, self.settings.Ingest)
			return
		}
	}
	if hook.End {
		delete(bindings.starts, key)
	}
	if !hook.Start && !hook.FirstCapture {
		return
	}
	if bindings.starts == nil {
		bindings.starts = map[mcpAttachedKey]*sidecar.AttachedHarnessHook{}
	}
	bindings.starts[key] = hook
	settings := sidecar.DefaultAttachedHarnessSettings()
	if self.settings.Skill != nil {
		settings = &self.settings.Skill.Attached
	}
	self.clock.AfterFunc(settings.WatchTimeout, func() {
		bindings.stateLock.Lock()
		defer bindings.stateLock.Unlock()
		if bindings.starts[key] == hook {
			delete(bindings.starts, key)
		}
	})
}
