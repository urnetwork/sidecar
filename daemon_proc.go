//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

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
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

var (
	// A pid that names no process the table can read.
	ErrProcessUnknown = errors.New("no such process")
	// A process whose ancestry does not read up to its top, so what started it cannot be told.
	ErrProcessAncestryUntold = errors.New("the programs that started the caller can't be read")
	// The same of an agent's program that its harness no longer stands above (agentRunUntold).
	ErrProcessAgentUntold = fmt.Errorf("%w: an agent left it running", ErrProcessAncestryUntold)
)

// What a ProcessTable has beside that reads environments; a table without it answers no mark.
type processMarkTable interface {
	// The variable in pid's environment that marks an agent's program, empty for none; ErrProcessUnknown where the
	// environment cannot be read.
	Mark(pid int) (string, error)
}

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

// The mark in pid's environment, from the system. This process has none: a daemon that an agent's command started has
// dropped the agent's as it started (DropAgentMarks), and the system still shows what it was started with.
func (self systemProcessTable) Mark(pid int) (string, error) {
	switch {
	case pid <= 0:
		return "", ErrProcessUnknown
	case pid == os.Getpid():
		return "", nil
	}
	return systemProcessMark(pid)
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
// Where the leaders are no part of the harness's either, since they have ended or the process has a session of its own,
// the environment may still say that an agent started it: Mark, of the caller and of its two leaders, and of each node
// and ur above it, which is a harness's own program or what an agent started (agent_mark.go, agentProgramNamed). A
// caller whose environment cannot be read is ErrProcessAncestryUntold, except where the system hides those of programs
// that a person runs as well (processHidesEnvironment): there only one whose session's leader has ended, or on Windows,
// which has none, whose starter has. A leader whose environment cannot be read adds nothing: it may be root's, of a
// person who became this user with su, and on macOS every person's shell is one.
//
// What it cannot tell is a process without a mark whose leaders are gone. It looks like the person's own.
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
		if whole == nil {
			continue
		}
		if err := markProcesses(table, whole, processHidesEnvironment); err != nil {
			return nil, err
		}
		return whole, nil
	}
	return nil, ErrProcessAncestryUntold
}

// Sets the Mark of starters' first, the caller, of the leaders of its group and its session, and of the ones whose name
// alone doesn't say whether they are a harness; see toldProcessAncestors for a caller whose environment does not read. What was read of a pid that another process has by
// then is dropped, and a caller that ended so is ErrProcessUnknown.
func markProcesses(table ProcessTable, starters []*ProcessInfo, hidesEnvironment bool) error {
	marks, ok := table.(processMarkTable)
	if !ok {
		return nil
	}
	caller := starters[0]
	for i, starter := range starters {
		if pid := starter.Identity.Pid; i != 0 && pid != caller.GroupPid && pid != caller.SessionPid && !agentProgramAsMarked(processBaseName(starter.Name)) {
			continue
		}
		mark, markErr := marks.Mark(starter.Identity.Pid)
		again, err := table.Process(starter.Identity.Pid)
		stands := err == nil && again.Identity == starter.Identity
		switch {
		case i == 0 && !stands:
			return ErrProcessUnknown
		case i == 0 && markErr != nil:
			if !hidesEnvironment {
				return ErrProcessAncestryUntold
			}
			if parentPid := starter.ParentPid; 1 < parentPid && !slices.ContainsFunc(starters[1:], func(above *ProcessInfo) bool { return above.Identity.Pid == parentPid }) {
				return ErrProcessAncestryUntold
			}
			if _, err := table.Process(starter.SessionPid); 1 < starter.SessionPid && err != nil {
				return ErrProcessAncestryUntold
			}
		case stands && markErr == nil:
			starter.Mark = mark
		}
	}
	return nil
}

// ErrProcessAgentUntold where an agent started the caller of starters, as toldProcessAncestors answers them, and nothing
// among them says which: a mark, and no harness's program above the caller or leading it. Each rule asks it once it
// found no run there: the caller is an agent's, and the run to taint cannot be told. A harness whose program is there
// and that has no run is one ur's hooks do not reach, and every rule takes it as it does without marks.
func agentRunUntold(ctx context.Context, starters []*ProcessInfo) error {
	index := slices.IndexFunc(starters, func(starter *ProcessInfo) bool { return starter.Mark != "" })
	if index < 0 || slices.ContainsFunc(starters[1:], func(starter *ProcessInfo) bool {
		return agentProgramNamed(processBaseName(starter.Name), starter.Mark != "")
	}) {
		return nil
	}
	noteAgentSign(ctx, &agentSign{mark: starters[index].Mark})
	return ErrProcessAgentUntold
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

// The environment in a Windows environment block, UTF-16 in the machine's order, little-endian on every Windows ur runs
// on: the same entries in UTF-8, each ended by a NUL.
func utf16Environment(block []byte) []byte {
	environment := make([]byte, 0, len(block)/2*utf8.UTFMax)
	units := make([]uint16, 0, len(block)/2)
	for i := 0; i+1 < len(block); i += 2 {
		units = append(units, binary.LittleEndian.Uint16(block[i:]))
	}
	chars := utf16.Decode(units)
	defer clear(units)
	defer clear(chars)
	for _, char := range chars {
		environment = utf8.AppendRune(environment, char)
	}
	return environment
}

// The environment in what macOS's kern.procargs2 answers: the argument count, a 32-bit integer in the machine's order,
// little-endian on every Mac; the program's path, ended by NULs up to a word's end; that many arguments, each ended by a
// NUL; then the environment's entries. ErrProcessUnknown where it holds none: the system leaves out what it hides
// without an error, and a program that was started with none looks the same.
func procArgumentsEnvironment(arguments []byte) ([]byte, error) {
	if len(arguments) < 4 {
		return nil, ErrProcessUnknown
	}
	argumentCount := int(binary.LittleEndian.Uint32(arguments))
	_, rest, ok := bytes.Cut(arguments[4:], []byte{0})
	if !ok {
		return nil, ErrProcessUnknown
	}
	for rest = bytes.TrimLeft(rest, "\x00"); 0 < argumentCount; argumentCount -= 1 {
		if _, rest, ok = bytes.Cut(rest, []byte{0}); !ok {
			return nil, ErrProcessUnknown
		}
	}
	if len(bytes.Trim(rest, "\x00")) == 0 {
		return nil, ErrProcessUnknown
	}
	return rest, nil
}
