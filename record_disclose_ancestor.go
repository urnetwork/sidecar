//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Whether a control-mode caller runs under a harness, for the acts RECORD.md gives to a person alone: a disclosure,
// an opening and an export that needs a confirmation (sections 9 and 11's who rows). A caller is under a harness
// when a run file's harness process is among its ancestors, as Sidecar.TaintAncestorRuns reads it: a run's of any
// network the daemon hosts, since a harness may run under another one than the call names. So it is too when a harness's
// program or a harness's mark is (agent_mark.go), also of a harness that ur's hooks do not reach. A caller whose ancestry
// cannot be read up to its top (toldProcessAncestors), or whose process has ended, is taken as under one: the closed
// reading, since a refusal costs a person one more try from a terminal and a pass would let a prompt-injected agent's
// shell build a packet. That nothing of a harness is found never says that a person asks (§16.6).

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
)

// The names harnesses run under. node runs Claude Code from npm.
func HarnessProgramNames() []string {
	return []string{"claude", "node", "codex", "gemini", "grok", "opencode", "cursor-agent", "agy", "qwen", "copilot"}
}

// The most ancestors looked at for a caller of a keychain that is shut.
const daemonCallerAncestorDepthCount = 64

// Whether a session may open a keychain that is shut by asking (§5.9): one that a person's app or terminal holds, for
// whom ur unlock works. The run files, which name each harness exactly, are sealed under that keychain, so here the
// names and the marks of all that started the caller decide (toldProcessAncestors, agentAbove): a harness under another
// name whose programs carry no mark passes for the person's own program, as it does for ur unlock. A caller that can't
// be read may not.
func (self *Daemon) mayOpenKeychains(ctx context.Context, hello *DaemonHello) bool {
	if hello == nil || hello.Mode != DaemonModeControl || hello.Agent != "" || hello.PeerPid <= 0 {
		return false
	}
	processes := self.settings.Processes
	if processes == nil {
		processes = SystemProcessTable()
	}
	ancestors, err := toldProcessAncestors(ctx, processes, int(hello.PeerPid), daemonCallerAncestorDepthCount)
	if err != nil || agentAbove(ctx, ancestors) {
		return false
	}
	return !slices.ContainsFunc(ancestors, func(ancestor *ProcessInfo) bool {
		name := processBaseName(ancestor.Name)
		return slices.ContainsFunc(HarnessProgramNames(), func(harness string) bool {
			return name == harness || strings.HasPrefix(name, harness+"-")
		})
	})
}

// Whether the call's session may open a keychain that is shut (Daemon.mayOpenKeychains).
func (self *DaemonCall) MayOpenKeychain(ctx context.Context) bool {
	return self.daemon != nil && self.daemon.mayOpenKeychains(ctx, self.Hello)
}

// Whether pid has a harness process of a run among its ancestors, itself included, of this network or of another that the
// daemon hosts (record_run_beside.go). True too when its ancestry or the run files cannot be read, but for those of another
// network whose keychain does not open, which must not hold the person from every network that stands: there the names and
// the marks above the caller decide.
func (self *Sidecar) HarnessAncestor(ctx context.Context, pid int) bool {
	if under, err := self.readHarnessAncestor(ctx, pid); under || err != nil {
		return true
	}
	for _, other := range self.besideSidecars() {
		if other.harnessAncestorBeside(ctx, pid) {
			return true
		}
	}
	return false
}

// HarnessAncestor for a network beside the one a call names.
func (self *Sidecar) harnessAncestorBeside(ctx context.Context, pid int) bool {
	under, err := self.readHarnessAncestor(ctx, pid)
	if self.RunsUnreadable(err) {
		return agentAboveOn(ctx, self.settings.Ingest.processTable(), self.settings.Ingest, pid)
	}
	return under || err != nil
}

// Whether err, from this network's run files, says that they cannot be told either way: its keychain is locked, lost or
// does not open, or it has none yet, as one that was started over. A run file that does not open in an open keychain is
// none of these.
func (self *Sidecar) RunsUnreadable(err error) bool {
	return self.lostKeys(err) || errors.Is(err, ErrSidecarStoreLocked) ||
		errors.Is(err, ErrSidecarStoreFailed) && self.Status().State == SidecarStateLocked
}

// readHarnessAncestor for a caller with another way to tell.
func (self *Sidecar) HarnessAncestorKnown(ctx context.Context, pid int) (bool, error) {
	return self.readHarnessAncestor(ctx, pid)
}

// HarnessAncestor of this network's own runs, with why nobody can say: this network's keys are lost, say, and its runs
// with them. ErrSidecarStoreLocked while the keychain is locked and before enrollment, when the run files say nothing
// either way.
func (self *Sidecar) readHarnessAncestor(ctx context.Context, pid int) (bool, error) {
	runs, err := self.Runs()
	if err != nil {
		return false, err
	}
	return readHarnessAncestorOn(ctx, runs, self.settings.Ingest.processTable(), self.settings.Ingest, pid)
}

// Whether pid is under a harness of this network's own runs, except while its keys are lost and its runs with them: then
// pid is under one where a harness's own program stands above it or it has a harness's mark (agentAboveOn), and an
// ancestry that cannot be read counts as one. For what a person needs of the daemon's other networks meanwhile, and for the way back to the keys. A
// program that gives no mark is not known there, so it is a check against misuse, and a login's secret never asks it:
// there every caller is refused until the keys are back (owner decision 1102).
func (self *Sidecar) HarnessAncestorOrNamed(ctx context.Context, pid int) bool {
	under, err := self.readHarnessAncestor(ctx, pid)
	if !self.lostKeys(err) {
		return under || err != nil
	}
	return agentAboveOn(ctx, self.settings.Ingest.processTable(), self.settings.Ingest, pid)
}

// Whether readHarnessAncestor's err is of this network's lost keys: its runs were sealed with them. A network that was
// started over and has no new device yet has given its old keys up, and counts.
func (self *Sidecar) lostKeys(err error) bool {
	return errors.Is(err, ErrSidecarKeystoreLost) ||
		err != nil && !processUntold(err) && self.instance != nil && self.isStartingOver(self.knownNetworkId())
}

// Whether err says that the caller's process or those above it do not read, which no network's keys mend.
func processUntold(err error) bool {
	return errors.Is(err, ErrProcessUnknown) || errors.Is(err, ErrProcessAncestryUntold)
}

// readHarnessAncestor on a run store and a process table, true where nobody can say.
func harnessAncestorOn(ctx context.Context, runs *RunStore, table ProcessTable, ingest *SidecarIngestSettings, pid int) bool {
	under, err := readHarnessAncestorOn(ctx, runs, table, ingest, pid)
	return under || err != nil
}

// readHarnessAncestor on a run store and a process table.
func readHarnessAncestorOn(ctx context.Context, runs *RunStore, table ProcessTable, ingest *SidecarIngestSettings, pid int) (bool, error) {
	ancestors, err := toldProcessAncestors(ctx, table, pid, ingest.AncestorDepthCount)
	if err != nil {
		return false, err
	}
	files, err := runs.List(ctx)
	if err != nil {
		return false, err
	}
	for _, file := range files {
		process := ProcessIdentity{Pid: file.ProcessId, StartMillis: file.ProcessStartMillis}
		if process.Known() && slices.ContainsFunc(ancestors, func(ancestor *ProcessInfo) bool { return ancestor.Identity == process }) {
			return true, nil
		}
	}
	return agentAbove(ctx, ancestors), nil
}

// Whether a harness's program or mark is among ancestors, as toldProcessAncestors answers them (agent_mark.go).
func agentAbove(ctx context.Context, ancestors []*ProcessInfo) bool {
	for _, ancestor := range ancestors {
		if program := agentProgramOf(processBaseName(ancestor.Name)); ancestor.Mark != "" || program != "" {
			noteAgentSign(ctx, &agentSign{mark: ancestor.Mark, program: program})
			return true
		}
	}
	return false
}

// By what this process, pid with its environment, is an agent's, in words for a message, "" for a person's and where its
// ancestry does not read. For what a command does more carefully for an agent (harness_whole_numbers.go), never for what one
// may do: there a doubt counts as an agent.
func AgentSignOf(ctx context.Context, getenv func(name string) string, table ProcessTable, pid int) string {
	if mark := AgentMarkOf(getenv); mark != "" {
		return agentSignText(mark, "")
	}
	ancestors, err := toldProcessAncestors(ctx, table, pid, daemonCallerAncestorDepthCount)
	if err != nil {
		return ""
	}
	for _, ancestor := range ancestors {
		if text := agentSignText(ancestor.Mark, agentProgramOf(processBaseName(ancestor.Name))); text != "" {
			return text
		}
	}
	return ""
}

// Whether a harness's program or mark tells that pid is an agent's, where no run file can: also where its ancestry does
// not read.
func agentAboveOn(ctx context.Context, table ProcessTable, ingest *SidecarIngestSettings, pid int) bool {
	ancestors, err := toldProcessAncestors(ctx, table, pid, ingest.AncestorDepthCount)
	return err != nil || agentAbove(ctx, ancestors)
}

// Whether pid runs under a harness of any hosted network's runs, wherever the call acts. While no network is hosted no run
// file names a harness, and a harness's program or mark alone tells one. True where pid's ancestry does not read.
func (self *Daemon) HarnessAncestor(ctx context.Context, pid int) bool {
	networks := self.Sidecars()
	for _, network := range networks {
		if network.Sidecar.HarnessAncestor(ctx, pid) {
			return true
		}
	}
	if 0 < len(networks) {
		return false
	}
	ingest := DefaultSidecarSettings().Ingest
	if self.settings != nil && self.settings.Ingest != nil {
		ingest = self.settings.Ingest
	}
	return agentAboveOn(ctx, ingest.processTable(), ingest, pid)
}
