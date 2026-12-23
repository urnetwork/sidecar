//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// ur bash at the daemon (DESIGN-COMPUTE §37.16). The daemon reads who calls from the process tree, never from the
// caller: a command from inside a run is that run's, with its taint and its kind 24, and one from the person's own
// terminal is the person's.
package sidecar

import (
	"context"
)

var (
	errHumanBashCaller = &humanEnclaveRefusal{reason: "ur can't tell which run this command comes from, so it runs nothing"}
	errHumanBashKept   = &humanEnclaveRefusal{reason: "the command ran in your enclave, but ur can no longer tell which run asked for it, so its output is kept back"}
	errHumanBashAgent  = &humanEnclaveRefusal{reason: "this run names no agent, so its command runs nowhere; name one in the project's .ur"}
)

// What humanBash reads of its caller beyond ur ssh's rules.
type humanBashDaemon struct {
	*sshRunDaemon
	// The label of the agent whose relay is open under the process's harness, empty where two differ, and whether any
	// is open there at all.
	agent func(pid int) (label string, open bool)
}

// Whether the process is under a harness that has ur's relay open, though no run of it is recorded, as where its hooks
// are not installed or not yet trusted. Its command can be an agent's, so it never counts as the person's own.
func (self *humanBashDaemon) unrecorded(pid int) bool {
	if self.agent == nil {
		return false
	}
	_, open := self.agent(pid)
	return open
}

// The agent an attached run's command is attributed to: its session's own, by its hello or its project's .ur, else its
// harness's relay's. It grants nothing the run hasn't.
func (self *humanBashDaemon) agentOf(call *DaemonCall) (Id, error) {
	if call.Agent != nil && call.Agent.Id != nil && *call.Agent.Id != (Id{}) {
		return *call.Agent.Id, nil
	}
	if call.Agent != nil || self.agent == nil {
		return Id{}, errHumanBashAgent
	}
	label, _ := self.agent(int(call.Hello.PeerPid))
	named, err := ParseSidecarAgent(label)
	if err != nil {
		return Id{}, errHumanBashAgent
	}
	id, err := call.Sidecar.ResolveAgentId(named.Label)
	if err != nil || id == (Id{}) {
		return Id{}, errHumanBashAgent
	}
	return id, nil
}

// Whether params name an enclave of the person's to run in, before anyone is asked to confirm a command. A host of the
// core's own answers for itself when it begins.
func (self *Sidecar) humanBashPlace(ctx context.Context, params *HumanBashParams) error {
	if _, ok := self.host.(HumanEnclaveHost); ok {
		return nil
	}
	_, err := (&humanEnclaveDevice{core: self, person: true}).name(ctx, params.Enclave)
	return err
}

// Runs one command for the process that called. A caller whose run can't be read gets nothing run.
func (self *humanBashDaemon) humanBash(ctx context.Context, call *DaemonCall) (any, error) {
	var in HumanBashParams
	if call == nil || call.Hello == nil || call.Sidecar == nil || !sshControlFields(call.Params, &in, "network", "enclave", "command") || in.Network != call.Network {
		return nil, ErrHumanInputField
	}
	found, err := humanStandIns(in.Command)
	if err != nil {
		return nil, ErrHumanInputField
	}
	// Whose the call is stands apart from whether the person confirmed it.
	asked := *call
	asked.Confirmed = false
	pid := int(call.Hello.PeerPid)
	chain := sshProcessChain(self.table, pid, self.depth)
	run, ok := self.actor(ctx, &asked, chain)
	if !ok || run == (Id{}) && self.unrecorded(pid) {
		return nil, errHumanBashCaller
	}
	same := func() bool {
		now, ok := self.actor(ctx, &asked, chain)
		return ok && now == run
	}
	agent := Id{}
	if run == (Id{}) {
		if err := call.Sidecar.humanBashPlace(ctx, &in); err != nil {
			return nil, err
		}
		if len(found) == 0 && !call.Confirmed {
			return &DaemonHumanBashReply{NeedsTerminal: true}, nil
		}
	} else {
		if agent, err = self.agentOf(call); err != nil {
			return nil, err
		}
		// every run above this process reads what comes back
		runs, err := call.Sidecar.Runs()
		if err != nil {
			return nil, ErrHumanInputEnclave
		}
		if err := taintAncestorRunsOn(ctx, runs, self.table, call.Sidecar.settings.Ingest, pid); err != nil {
			return nil, ErrHumanInputEnclave
		}
		if !same() {
			return nil, errHumanBashCaller
		}
	}
	result, err := call.Sidecar.HumanBash(ctx, &in, run, agent)
	if err != nil {
		return nil, err
	}
	if !same() {
		return nil, errHumanBashKept
	}
	return &DaemonHumanBashReply{HumanBashResult: *result}, nil
}

// Register on the desktop daemon beside SshRunMethod, with the same binder. agent answers the label of the relay open
// under a process's harness and whether one is open, and may be nil. A dialog or an approval can outlast a request, so
// the call ends with its caller's session instead.
func (self *Daemon) HumanBashMethod(ingest *SidecarIngestSettings, bound func(context.Context, *Sidecar, int) (*Id, error), agent func(pid int) (string, bool)) *DaemonMethod {
	host := &humanBashDaemon{sshRunDaemon: &sshRunDaemon{hosted: self.Sidecars, bound: bound, table: SystemProcessTable(), depth: ingest.AncestorDepthCount}, agent: agent}
	return &DaemonMethod{Name: HumanBashMethod, Network: true, Long: true, Handler: host.humanBash}
}
