//go:build !js && !ios && !android && !sdk_mobile_bind

// §16.7's pid ancestry (plan-MCP-taint-new-session, I-9): a process is its pid and its start time, so a pid the
// system hands out again is another process, and a pid's ancestry is its own entry, then its parent's, and so on up
// to the system's first process. The run rules read it: an MCP session joins its harness process's runs, a new run
// inherits that process's taint while it lives, a control-mode caller's run is its harness ancestor's (MCP-M3-15),
// and a ur command an agent's shell runs taints that harness's runs (Sidecar.TaintAncestorRuns). Each system's table
// is its own file: /proc on Linux, kern.proc.pid on macOS, a Toolhelp snapshot on Windows; another system reads
// none, so every lookup there fails, and a session that cannot be placed stays unbound and so tainted.
//
// A parent that started after its child is no parent: the child's parent exited and the system reused its pid,
// which Windows never repairs, so the walk stops there rather than join an unrelated process. A pid the table cannot
// read ends the walk too. So an ancestry may be the first part of a longer one: a rule that must not take an agent for
// the person asks toldProcessAncestors, which says so. Names are base names, lowercase without .exe on Windows, read
// only by the shell rule; a start time is in Unix milliseconds, except on Linux, where it is milliseconds since boot,
// which tells processes apart as well. None of it leaves the device or reaches a log (I-13).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
)

var (
	// A pid that names no process the table can read.
	ErrProcessUnknown = errors.New("no such process")
	// A process whose ancestry does not read up to its top, so what started it cannot be told.
	ErrProcessAncestryUntold = errors.New("the programs that started the caller can't be read")
)

// The system's process table.
type systemProcessTable struct{}

// The system's process table. On a system with no reader every lookup fails.
func SystemProcessTable() ProcessTable {
	return systemProcessTable{}
}

// The processes an ancestry rule reads.
func (self *SidecarIngestSettings) processTable() ProcessTable {
	if self.Processes != nil {
		return self.Processes
	}
	return SystemProcessTable()
}

// The process of pid, from the system.
func (self systemProcessTable) Process(pid int) (*ProcessInfo, error) {
	if pid <= 0 {
		return nil, ErrProcessUnknown
	}
	return systemProcess(pid)
}

// pid's ancestry: its own entry first, then each parent's, at most depthCount entries. The walk ends at the
// system's first process (pid 0 or 1, never listed), at a parent the table cannot read, at a parent that started
// after its child, and at a pid seen already. pid itself must be readable, else ErrProcessUnknown.
func ProcessAncestors(table ProcessTable, pid int, depthCount int) ([]*ProcessInfo, error) {
	process, err := table.Process(pid)
	if err != nil {
		return nil, err
	}
	ancestors := []*ProcessInfo{process}
	seenPids := map[int]bool{process.Identity.Pid: true}
	for len(ancestors) < depthCount {
		child := ancestors[len(ancestors)-1]
		if child.ParentPid <= 1 || seenPids[child.ParentPid] {
			break
		}
		parent, err := table.Process(child.ParentPid)
		if err != nil {
			break
		}
		if child.Identity.StartMillis < parent.Identity.StartMillis {
			// the real parent exited and its pid went to a younger process
			break
		}
		seenPids[parent.Identity.Pid] = true
		ancestors = append(ancestors, parent)
	}
	return ancestors, nil
}

// How often toldProcessAncestors walks again after a parent that exited while it walked.
const processAncestorsTryCount = 4

// ProcessAncestors for a rule that holds an agent off, and after them, for each, the leaders of its process group and of
// its session with what started those. ErrProcessAncestryUntold in place of an ancestry that ended before its top, at
// depthCount entries, at a cycle or at a parent that stands and does not read. Else an agent that started enough
// programs in a row would be read as the person.
//
// The leaders are for a process whose starter exited, `(ur ... &)` in an agent's shell. The system gives such a process
// another parent, which the walk follows, and Windows leaves it the exited one's pid, where the walk ends; there a
// process of another account's reads as an exited one does. It keeps its group and its session, and what leads them
// counts as what started it. That a harness is in the same session is no sign: a person's terminal has both.
//
// What it cannot tell is such a process whose leaders are no part of the harness's either: they have ended, it has a
// session of its own, or Windows, which has neither. It looks like the person's own.
//
// ErrProcessUnknown where pid is the caller's of the call ctx carries and its process has ended, though another has the
// pid by now (daemon_peer.go).
func toldProcessAncestors(ctx context.Context, table ProcessTable, pid int, depthCount int) ([]*ProcessInfo, error) {
	ancestors, err := toldProcessStartersOn(table, pid, depthCount, processKeepsExitedParent)
	if err != nil {
		return nil, err
	}
	if !DaemonPeerStands(ctx, ancestors[0].Identity) {
		return nil, ErrProcessUnknown
	}
	return ancestors, nil
}

// toldProcessAncestorsOn, then each one's leaders and theirs, every process once and at most depthCount leaders.
func toldProcessStartersOn(table ProcessTable, pid int, depthCount int, keepsExitedParent bool) ([]*ProcessInfo, error) {
	for range processAncestorsTryCount {
		starters, err := toldProcessAncestorsOn(table, pid, depthCount, keepsExitedParent)
		if err != nil {
			return nil, err
		}
		whole, err := addProcessLeaders(table, starters, depthCount, keepsExitedParent)
		if err != nil {
			return nil, err
		}
		if whole != nil {
			return whole, nil
		}
	}
	return nil, ErrProcessAncestryUntold
}

// starters with the leaders of each one's group and session and what started those. Nil where one of them ended or
// moved to another group meanwhile, so that its leader's pid may have been handed on. A leader that has ended adds
// nothing.
func addProcessLeaders(table ProcessTable, starters []*ProcessInfo, depthCount int, keepsExitedParent bool) ([]*ProcessInfo, error) {
	listed := func(pid int) bool {
		return slices.ContainsFunc(starters, func(starter *ProcessInfo) bool { return starter.Identity.Pid == pid })
	}
	readPids := map[int]bool{}
	for i := 0; i < len(starters); i += 1 {
		member := starters[i]
		for _, leaderPid := range []int{member.GroupPid, member.SessionPid} {
			if leaderPid <= 1 || readPids[leaderPid] || listed(leaderPid) {
				continue
			}
			if depthCount <= len(readPids) {
				return nil, ErrProcessAncestryUntold
			}
			readPids[leaderPid] = true
			above, err := toldProcessAncestorsOn(table, leaderPid, depthCount, keepsExitedParent)
			if errors.Is(err, ErrProcessUnknown) {
				continue
			}
			if err != nil {
				return nil, err
			}
			again, err := table.Process(member.Identity.Pid)
			if err != nil || again.Identity != member.Identity || again.GroupPid != member.GroupPid || again.SessionPid != member.SessionPid {
				return nil, nil
			}
			for _, starter := range above {
				if !listed(starter.Identity.Pid) {
					starters = append(starters, starter)
				}
			}
		}
	}
	return starters, nil
}

// What toldProcessAncestors reads by the parents alone, on a system that leaves a process its exited parent's pid or one
// that does not.
func toldProcessAncestorsOn(table ProcessTable, pid int, depthCount int, keepsExitedParent bool) ([]*ProcessInfo, error) {
	for range processAncestorsTryCount {
		ancestors, err := ProcessAncestors(table, pid, depthCount)
		if err != nil {
			return nil, err
		}
		top := ancestors[len(ancestors)-1]
		if top.ParentPid <= 1 {
			return ancestors, nil
		}
		if depthCount <= len(ancestors) || slices.ContainsFunc(ancestors, func(ancestor *ProcessInfo) bool { return ancestor.Identity.Pid == top.ParentPid }) {
			return nil, ErrProcessAncestryUntold
		}
		if keepsExitedParent {
			return ancestors, nil
		}
		// a parent that exited meanwhile has left its child another one
		again, err := table.Process(top.Identity.Pid)
		if err == nil && again.Identity == top.Identity && again.ParentPid == top.ParentPid {
			return nil, ErrProcessAncestryUntold
		}
	}
	return nil, ErrProcessAncestryUntold
}

// A process name as the shell rule compares it: lowercase, without a trailing .exe.
func processBaseName(name string) string {
	return strings.TrimSuffix(strings.ToLower(name), ".exe")
}

// The first of ancestors past the first, a process's own entry, that is no shell by shellNames: the process a
// hook or an MCP relay runs under, which a harness may have started it through a shell for. Nil when none is.
func HarnessProcessOf(ancestors []*ProcessInfo, shellNames []string) *ProcessInfo {
	shells := map[string]bool{}
	for _, name := range shellNames {
		shells[processBaseName(name)] = true
	}
	for i := 1; i < len(ancestors); i += 1 {
		if !shells[processBaseName(ancestors[i].Name)] {
			return ancestors[i]
		}
	}
	return nil
}

// Linux's USER_HZ, a format value of /proc: starttime counts clock ticks since boot at 100 a second on every
// architecture Linux ships. /proc/stat's btime would make a start Unix time, but btime moves with the wall clock, and
// an identity must read the same each time, so a Linux start time is milliseconds since boot.
const procClockTicksPerSecond = 100

// One /proc/<pid>/stat line: "pid (comm) state ppid ...", where comm may hold spaces and parentheses, so the fields
// are counted from the last ')': pgrp is field 5, session 6, and starttime 22, the 20th after comm.
func parseProcStat(pid int, stat []byte) (*ProcessInfo, error) {
	nameStart := bytes.IndexByte(stat, '(')
	nameEnd := bytes.LastIndexByte(stat, ')')
	if nameStart < 0 || nameEnd < nameStart {
		return nil, ErrProcessUnknown
	}
	name := string(stat[nameStart+1 : nameEnd])
	fields := bytes.Fields(stat[nameEnd+1:])
	if len(fields) < 20 {
		return nil, ErrProcessUnknown
	}
	parentPid, err := strconv.Atoi(string(fields[1]))
	if err != nil {
		return nil, ErrProcessUnknown
	}
	startTicks, err := strconv.ParseInt(string(fields[19]), 10, 64)
	if err != nil || startTicks < 0 {
		return nil, ErrProcessUnknown
	}
	// a group or a session outside this process's pid namespace reads 0
	groupPid, groupErr := strconv.Atoi(string(fields[2]))
	sessionPid, sessionErr := strconv.Atoi(string(fields[3]))
	if groupErr != nil || sessionErr != nil {
		return nil, ErrProcessUnknown
	}
	return &ProcessInfo{
		Identity:   ProcessIdentity{Pid: pid, StartMillis: startTicks * 1000 / procClockTicksPerSecond},
		ParentPid:  parentPid,
		GroupPid:   groupPid,
		SessionPid: sessionPid,
		Name:       name,
	}, nil
}
