//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Only the authenticated daemon reads the command's full process tree.
// This path never opens a terminal or accepts a claimed origin.
package sidecar

import (
	"context"
	"slices"
)

// One private control operation. An older daemon must refuse this
// method before either the CLI or the daemon offers a command.
const DaemonMethodSshRun = "ssh.run_command"

// An exact noninteractive command. The CLI sends a spelling for the
// review. It selects no authority, login, provider, key or timeout.
type DaemonSshRunParams struct {
	Network string `json:"network,omitempty"`
	Tool    string `json:"tool"`
	Host    string `json:"host"`
	Command string `json:"command"`
}

// A request for an independent terminal review is never a grant.
// Only a completed operation can carry any untrusted bytes.
type DaemonSshRunReply struct {
	NeedsTerminal bool           `json:"needs_terminal,omitempty"`
	Result        *SshExecResult `json:"result,omitempty"`
}

// Pin every process between the observed peer and the top of its tree.
// The usual ancestry walk may return a prefix when a parent is gone.
func sshProcessChain(table ProcessTable, pid, depth int) []ProcessIdentity {
	if table == nil || pid <= 1 || depth < 1 {
		return nil
	}
	tree, err := ProcessAncestors(table, pid, depth)
	if err != nil || len(tree) == 0 {
		return nil
	}
	var chain []ProcessIdentity
	for _, node := range tree {
		if node == nil || node.Identity.Pid != pid || node.Identity.StartMillis <= 0 || node.ParentPid < 0 {
			return nil
		}
		chain = append(chain, node.Identity)
		pid = node.ParentPid
	}
	if pid > 1 {
		return nil
	}
	return chain
}

// A missing or unreadable run cannot establish the absence of an
// agent. A second matching run cannot be discarded to pick a less
// restrictive one. This rule also covers older sessions of the peer.
func (self *RunStore) sshRun(ctx context.Context, chain []ProcessIdentity) (Id, error) {
	if self == nil || len(chain) == 0 || ctx.Err() != nil {
		return Id{}, ErrSshCommandRefused
	}
	entries, err := self.store.List("")
	if err != nil {
		return Id{}, err
	}
	var run Id
	for _, entry := range entries {
		id, err := ParseId(entry.Name)
		if err != nil || runFileName(id) != entry.Name {
			continue
		}
		file, err := self.Get(id)
		if err != nil || file == nil || id == (Id{}) || ctx.Err() != nil {
			return Id{}, ErrSshCommandRefused
		}
		for _, node := range chain {
			if file.ProcessId != node.Pid {
				continue
			}
			if file.ProcessStartMillis <= 0 {
				return Id{}, ErrSshCommandRefused
			}
			if file.ProcessStartMillis != node.StartMillis {
				continue
			}
			if run != (Id{}) {
				return Id{}, ErrSshCommandRefused
			}
			run = id
		}
	}
	return run, nil
}

// A live binding rechecks the process, local enrollment and binder
// index together. Synchronizing the binder carries taint forward.
type sshRunDaemon struct {
	hosted func() []DaemonNetwork
	bound  func(context.Context, *Sidecar, int) (*Id, error)
	table  ProcessTable
	depth  int
}

// Do not trust the hello's pid, harness or label for this decision.
// Carry the registration id as attribution only.
func (self *sshRunDaemon) actor(ctx context.Context, call *DaemonCall, chain []ProcessIdentity) (Id, bool) {
	if self == nil || self.hosted == nil || self.bound == nil || call == nil || call.Hello == nil ||
		call.SessionDone == nil || call.Hello.Mode != DaemonModeControl || call.Hello.fromContainer || call.Confirmed ||
		call.Sidecar == nil || call.NetworkId == (Id{}) || len(chain) == 0 || int64(chain[0].Pid) != call.Hello.PeerPid || ctx.Err() != nil {
		return Id{}, false
	}
	pid := chain[0].Pid
	if !slices.Equal(chain, sshProcessChain(self.table, pid, self.depth)) {
		return Id{}, false
	}
	select {
	case <-call.SessionDone:
		return Id{}, false
	default:
	}
	var run Id
	found := false
	for _, network := range self.hosted() {
		if network.Sidecar == nil || network.NetworkId == (Id{}) {
			return Id{}, false
		}
		id := network.Sidecar.NetworkId()
		if id == nil || *id != network.NetworkId {
			return Id{}, false
		}
		store, err := network.Sidecar.Runs()
		if err != nil || store == nil {
			return Id{}, false
		}
		selected, err := store.sshRun(ctx, chain)
		if err != nil {
			return Id{}, false
		}
		if *id != call.NetworkId {
			if selected != (Id{}) {
				return Id{}, false
			}
			continue
		}
		if found || network.Sidecar != call.Sidecar {
			return Id{}, false
		}
		found = true
		run = selected
	}
	if !found {
		return Id{}, false
	}
	active, err := self.bound(ctx, call.Sidecar, pid)
	if err != nil || (active == nil) != (run == (Id{})) || active != nil && *active != run {
		return Id{}, false
	}
	select {
	case <-call.SessionDone:
		return Id{}, false
	default:
	}
	return run, ctx.Err() == nil && slices.Equal(chain, sshProcessChain(self.table, pid, self.depth))
}

// A successful checked action has an outcome on the same sidecar and
// agent. There is no acting as the person even with tty confirmation.
func sshRunApproval(ctx context.Context, core *Sidecar, req *HarnessAuthorizeRequest, tool string, run, agent Id) (*SidecarOutcome, error) {
	if req == nil {
		return nil, nil
	}
	if core == nil || req.Action == nil || req.Action.Action == nil || req.Kind != SidecarActionTaintedSend || req.Uses != 1 || req.Effect == nil ||
		req.Action.Action.GetTool() != tool || req.Action.Action.GetKind() != uint32(req.Kind) || run == (Id{}) || agent == (Id{}) {
		return nil, ErrSshCommandRefused
	}
	action, err := NewSidecarAction(req.Action, req.PolicyRisk, req.AgentAskedRisk, &run, &agent)
	if err != nil {
		return nil, err
	}
	action.Uses, action.Effect = req.Uses, req.Effect
	if err := core.Authorize(ctx, action, nil); err != nil {
		return nil, err
	}
	return action.Outcome, nil
}

// Stop before preparing an effect if this process needs the person's
// independent path. A missing reply or uncertain command is final.
func (self *sshRunDaemon) handle(ctx context.Context, call *DaemonCall) (any, error) {
	var in DaemonSshRunParams
	if call == nil || call.Hello == nil || !sshControlFields(call.Params, &in, "network", "tool", "host", "command") ||
		in.Network != call.Network || in.Tool != "ur ssh" && in.Tool != "ur enclave ssh" || in.Host == "" || in.Command == "" {
		return nil, ErrSshCommandRefused
	}
	pid := int(call.Hello.PeerPid)
	chain := sshProcessChain(self.table, pid, self.depth)
	run, ok := self.actor(ctx, call, chain)
	if !ok {
		return nil, ErrSshCommandRefused
	}
	if run == (Id{}) {
		return &DaemonSshRunReply{NeedsTerminal: true}, nil
	}
	if call.Agent == nil || call.Agent.Id == nil || *call.Agent.Id == (Id{}) {
		return nil, ErrSshCommandRefused
	}
	agent := *call.Agent.Id
	live := func(ctx context.Context) bool {
		now, ok := self.actor(ctx, call, chain)
		return ok && now == run && call.Agent != nil && call.Agent.Id != nil && *call.Agent.Id == agent
	}
	tools, err := call.Sidecar.EnclaveTools(ctx, run, agent, live, func(ctx context.Context, reason RunTaintReason) error {
		if reason != RunTaintUntrustedData || !live(ctx) {
			return ErrSshCommandRefused
		}
		return call.Sidecar.TaintAncestorRuns(ctx, pid)
	})
	if err != nil {
		return nil, err
	}
	cmd, err := tools.PrepareSshExec(ctx, in.Tool, SshExecInput{Host: in.Host, Command: in.Command}, nil)
	if err != nil {
		return nil, err
	}
	outcome, err := sshRunApproval(ctx, call.Sidecar, cmd.Approval(), in.Tool, run, agent)
	if err != nil {
		return nil, err
	}
	result, err := cmd.Finish(ctx, outcome)
	if err != nil {
		return nil, err
	}
	if result == nil || !live(ctx) {
		return nil, ErrSshCommandRefused
	}
	return &DaemonSshRunReply{Result: result}, nil
}

// Register on the ordinary desktop daemon only. The same binder sees
// each agent's shell calls and MCP sessions.
func (self *Daemon) SshRunMethod(ingest *SidecarIngestSettings, bound func(context.Context, *Sidecar, int) (*Id, error)) *DaemonMethod {
	host := &sshRunDaemon{hosted: self.Sidecars, bound: bound, table: SystemProcessTable(), depth: ingest.AncestorDepthCount}
	return &DaemonMethod{Name: DaemonMethodSshRun, Network: true, Handler: host.handle}
}
