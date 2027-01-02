//go:build !js && !ios && !android && !sdk_mobile_bind

// §16.7's pid ancestry (daemon_proc.go): a walk up a process tree that stops at the first process, at a parent younger
// than its child, at a cycle and at its bound; the harness process past any shells; /proc's stat line; and, for real,
// this test's own ancestry and the peer pid a daemon reads of a dialer.

package sidecar

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"unicode/utf16"
)

// A process tree a test writes by hand.
type testProcessTable map[int]*ProcessInfo

func (self testProcessTable) Process(pid int) (*ProcessInfo, error) {
	process, ok := self[pid]
	if !ok {
		return nil, ErrProcessUnknown
	}
	copied := *process
	return &copied, nil
}

// Adds a process.
func (self testProcessTable) add(pid int, parentPid int, startMillis int64, name string) {
	self[pid] = &ProcessInfo{Identity: ProcessIdentity{Pid: pid, StartMillis: startMillis}, ParentPid: parentPid, Name: name}
}

// The pids of an ancestry.
func ancestorPids(ancestors []*ProcessInfo) []int {
	pids := []int{}
	for _, ancestor := range ancestors {
		pids = append(pids, ancestor.Identity.Pid)
	}
	return pids
}

func TestProcessAncestorsWalksToTheFirstProcess(t *testing.T) {
	table := testProcessTable{}
	table.add(1, 0, 1, "launchd")
	table.add(10, 1, 100, "zsh")
	table.add(20, 10, 200, "claude")
	table.add(30, 20, 300, "sh")
	table.add(40, 30, 400, "ur")
	ancestors, err := ProcessAncestors(table, 40, 64)
	if err != nil {
		t.Fatal(err)
	}
	if got := ancestorPids(ancestors); len(got) != 4 || got[0] != 40 || got[3] != 10 {
		t.Errorf("ancestry %v, want [40 30 20 10]", got)
	}
	if harness := HarnessProcessOf(ancestors, DefaultSidecarSettings().Ingest.ShellNames); harness == nil || harness.Identity.Pid != 20 {
		t.Errorf("the harness process is %v, want claude past the hook's shell", harness)
	}
	if _, err := ProcessAncestors(table, 99, 64); err == nil {
		t.Error("a pid with no process has an ancestry")
	}
}

// A parent younger than its child is a reused pid, and a walk stops before it; so does a cycle, and the bound.
func TestProcessAncestorsStopsAtAReusedParent(t *testing.T) {
	table := testProcessTable{}
	table.add(10, 1, 100, "zsh")
	// 20's parent exited, and its pid went to a process started after 20
	table.add(20, 30, 200, "claude")
	table.add(30, 10, 900, "unrelated")
	ancestors, err := ProcessAncestors(table, 20, 64)
	if err != nil || len(ancestors) != 1 {
		t.Errorf("ancestry %v through a reused parent: %v", ancestorPids(ancestors), err)
	}
	cycle := testProcessTable{}
	cycle.add(50, 60, 100, "a")
	cycle.add(60, 50, 100, "b")
	if ancestors, err := ProcessAncestors(cycle, 50, 64); err != nil || len(ancestors) != 2 {
		t.Errorf("a cycle's ancestry %v: %v", ancestorPids(ancestors), err)
	}
	if ancestors, _ := ProcessAncestors(table, 20, 1); len(ancestors) != 1 {
		t.Errorf("the bound let %d entries through", len(ancestors))
	}
}

// A process table whose reads a test sees, so that a tree can change while it is walked.
type testChangingProcessTable struct {
	testProcessTable
	read func(pid int)
}

func (self *testChangingProcessTable) Process(pid int) (*ProcessInfo, error) {
	process, err := self.testProcessTable.Process(pid)
	self.read(pid)
	return process, err
}

// The walk of a rule that holds an agent off answers the whole ancestry or that it cannot tell, never a part of one: at
// its bound, at a cycle and at a parent that stands and does not read. A parent that exits meanwhile is followed to the
// next, and Windows, which leaves the exited one's pid, ends there.
func TestToldProcessAncestorsNeverAnswersAPart(t *testing.T) {
	table := testProcessTable{}
	table.add(10, 1, 100, "claude")
	for pid := 11; pid <= 80; pid += 1 {
		table.add(pid, pid-1, int64(pid*10), "sh")
	}
	for _, keepsExitedParent := range []bool{false, true} {
		if ancestors, err := toldProcessAncestorsOn(table, 72, 64, keepsExitedParent); err != nil || len(ancestors) != 63 {
			t.Errorf("a tree within the bound: %d entries, %v", len(ancestors), err)
		}
		if ancestors, err := toldProcessAncestorsOn(table, 73, 64, keepsExitedParent); err != nil || len(ancestors) != 64 {
			t.Errorf("a tree as deep as the bound: %d entries, %v", len(ancestors), err)
		}
		if ancestors, err := toldProcessAncestorsOn(table, 74, 64, keepsExitedParent); !errors.Is(err, ErrProcessAncestryUntold) || ancestors != nil {
			t.Errorf("a tree past the bound: %d entries, %v", len(ancestors), err)
		}
		cycle := testProcessTable{}
		cycle.add(50, 60, 100, "a")
		cycle.add(60, 50, 100, "b")
		if _, err := toldProcessAncestorsOn(cycle, 50, 64, keepsExitedParent); !errors.Is(err, ErrProcessAncestryUntold) {
			t.Errorf("a cycle: %v", err)
		}
		if _, err := toldProcessAncestorsOn(table, 99, 64, keepsExitedParent); !errors.Is(err, ErrProcessUnknown) {
			t.Errorf("a pid with no process: %v", err)
		}
	}

	hidden := testProcessTable{}
	hidden.add(30, 20, 300, "ur")
	if _, err := toldProcessAncestorsOn(hidden, 30, 64, false); !errors.Is(err, ErrProcessAncestryUntold) {
		t.Errorf("a parent that does not read: %v", err)
	}
	if ancestors, err := toldProcessAncestorsOn(hidden, 30, 64, true); err != nil || len(ancestors) != 1 {
		t.Errorf("an exited parent's pid on Windows: %v, %v", ancestorPids(ancestors), err)
	}

	// 20 exits once 30 was read, and 30 goes to 10
	changing := &testChangingProcessTable{testProcessTable: testProcessTable{}}
	changing.add(10, 1, 100, "claude")
	changing.add(20, 10, 200, "sh")
	changing.add(30, 20, 300, "ur")
	changing.read = func(pid int) {
		if pid == 30 {
			delete(changing.testProcessTable, 20)
			changing.testProcessTable[30].ParentPid = 10
		}
	}
	if ancestors, err := toldProcessAncestorsOn(changing, 30, 64, false); err != nil || len(ancestors) != 2 || ancestors[1].Identity.Pid != 10 {
		t.Errorf("a parent that exited meanwhile: %v, %v", ancestorPids(ancestors), err)
	}
}

// A process that lost its starter is placed by its group's and its session's leader, and by what started those: an
// agent's shell that still runs, or a harness whose own group it is. A harness that only shares the session, as in a
// person's terminal, is not among them, and neither is what has a dead leader's pid by now.
func TestToldProcessStartersFollowsTheLeaders(t *testing.T) {
	add := func(table testProcessTable, pid int, parentPid int, groupPid int, sessionPid int, name string) {
		table.add(pid, parentPid, int64(pid*10), name)
		table[pid].GroupPid, table[pid].SessionPid = groupPid, sessionPid
	}
	table := testProcessTable{}
	// a person's terminal, with a harness in a group of its own
	add(table, 10, 1, 10, 10, "bash")
	add(table, 20, 10, 20, 10, "claude")
	// the harness's shell in a session of its own, and one in the harness's group
	add(table, 30, 20, 30, 30, "bash")
	add(table, 31, 20, 20, 10, "sh")
	starters := func(pid int) []int {
		t.Helper()
		found, err := toldProcessStartersOn(table, pid, 64, false)
		if err != nil {
			t.Fatalf("%d: %v", pid, err)
		}
		return ancestorPids(found)
	}
	for _, each := range []struct {
		name       string
		groupPid   int
		sessionPid int
		want       []int
	}{
		{name: "left by a shell that still runs", groupPid: 30, sessionPid: 30, want: []int{40, 30, 20, 10}},
		{name: "in a group of its own there", groupPid: 40, sessionPid: 30, want: []int{40, 30, 20, 10}},
		{name: "left by a shell in the harness's group", groupPid: 20, sessionPid: 10, want: []int{40, 20, 10}},
		{name: "a person's, left in the harness's terminal", groupPid: 40, sessionPid: 10, want: []int{40, 10}},
		{name: "of a session of its own", groupPid: 40, sessionPid: 40, want: []int{40}},
		{name: "whose leaders have ended", groupPid: 39, sessionPid: 38, want: []int{40}},
		{name: "outside this process's pids", groupPid: 0, sessionPid: 0, want: []int{40}},
	} {
		add(table, 40, 1, each.groupPid, each.sessionPid, "ur")
		if pids := starters(40); !slices.Equal(pids, each.want) {
			t.Errorf("a program %s: %v, not %v", each.name, pids, each.want)
		}
	}
	// what such a program started itself
	add(table, 40, 1, 30, 30, "sh")
	add(table, 41, 40, 41, 41, "ur")
	if pids := starters(41); !slices.Equal(pids, []int{41, 40, 30, 20, 10}) {
		t.Errorf("a program that a left one started: %v", pids)
	}

	// a leader whose ancestry does not read, and more leaders than the bound
	delete(table, 10)
	if _, err := toldProcessStartersOn(table, 40, 64, false); !errors.Is(err, ErrProcessAncestryUntold) {
		t.Errorf("a leader with a parent that does not read: %v", err)
	}
	many := testProcessTable{}
	add(many, 5, 1, 8, 4, "bash")
	add(many, 6, 5, 3, 4, "bash")
	add(many, 7, 6, 7, 2, "ur")
	if _, err := toldProcessStartersOn(many, 7, 3, false); !errors.Is(err, ErrProcessAncestryUntold) {
		t.Errorf("more leaders than the bound: %v", err)
	}

	// 40 goes to another group once its leader's pid was read, and 30 is another program's by then
	changing := &testChangingProcessTable{testProcessTable: testProcessTable{}}
	add(changing.testProcessTable, 30, 1, 30, 30, "other")
	add(changing.testProcessTable, 40, 1, 30, 40, "ur")
	changing.read = func(pid int) {
		if pid == 30 {
			changing.testProcessTable[40] = &ProcessInfo{Identity: ProcessIdentity{Pid: 40, StartMillis: 400}, ParentPid: 1, Name: "ur", GroupPid: 40, SessionPid: 40}
		}
	}
	if found, err := toldProcessStartersOn(changing, 40, 64, false); err != nil || !slices.Equal(ancestorPids(found), []int{40}) {
		t.Errorf("a group left meanwhile: %v, %v", ancestorPids(found), err)
	}
}

// A process tree with the marks a test gives: an empty one for an environment without, no entry for one that does not
// read.
type testMarkTable struct {
	testProcessTable
	marks map[int]string
}

func (self *testMarkTable) Mark(pid int) (string, error) {
	mark, ok := self.marks[pid]
	if !ok {
		return "", ErrProcessUnknown
	}
	return mark, nil
}

// An agent's program whose starter ended is the agent's by the mark in its environment, so every rule that would take
// it for the person's, or answer that there is no run to taint, answers that it can't tell and notes the mark. The mark
// says nothing where a run is found or the harness's program stands there, and no mark says nothing at all.
func TestAgentMarkWhereNoStarterIsLeft(t *testing.T) {
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	runId := NewId()
	if err := runs.Create(t.Context(), &RunFile{RunId: runId, Harness: "claude", ProcessId: 20, ProcessStartMillis: 200}); err != nil {
		t.Fatal(err)
	}
	ingest := DefaultSidecarSettings().Ingest
	const mark = "CLAUDE_CODE_CHILD_SESSION"
	table := &testMarkTable{testProcessTable: testProcessTable{}}
	table.add(10, 1, 100, "systemd")
	table.add(20, 10, 200, "claude")
	for _, each := range []struct {
		name string
		// 30 is what stands above the caller, 40, and leads its session
		aboveName   string
		aboveParent int
		marks       map[int]string
		// what is the person's alone is refused
		under bool
		// what had to taint a run is refused
		untold bool
	}{
		{name: "an agent's, left running", aboveName: "bash", aboveParent: 10, marks: map[int]string{30: mark, 40: mark}, under: true, untold: true},
		{name: "the same with an emptied environment in a marked shell", aboveName: "bash", aboveParent: 10, marks: map[int]string{30: mark, 40: ""}, under: true, untold: true},
		{name: "left by an agent's node", aboveName: "node", aboveParent: 10, marks: map[int]string{30: mark, 40: mark}, under: true, untold: true},
		{name: "the same under node 24", aboveName: "MainThread", aboveParent: 10, marks: map[int]string{30: mark, 40: mark}, under: true, untold: true},
		{name: "left by an agent's ur", aboveName: "ur", aboveParent: 10, marks: map[int]string{30: mark, 40: mark}, under: true, untold: true},
		{name: "a person's", aboveName: "bash", aboveParent: 10, marks: map[int]string{30: "", 40: ""}, under: false, untold: false},
		{name: "a person's, whose shell's environment does not read", aboveName: "bash", aboveParent: 10, marks: map[int]string{40: ""}, under: false, untold: false},
		{name: "under a harness ur has no hooks in", aboveName: "claude", aboveParent: 10, marks: map[int]string{30: "", 40: mark}, under: true, untold: false},
		{name: "the same in node", aboveName: "node", aboveParent: 10, marks: map[int]string{30: "", 40: mark}, under: true, untold: false},
		{name: "the same in node 24", aboveName: "MainThread", aboveParent: 10, marks: map[int]string{30: "", 40: mark}, under: true, untold: false},
		{name: "under a harness that an agent left running", aboveName: "claude", aboveParent: 10, marks: map[int]string{30: mark, 40: mark}, under: true, untold: false},
		{name: "of the run", aboveName: "bash", aboveParent: 20, marks: map[int]string{30: mark, 40: mark}, under: true, untold: false},
	} {
		table.add(30, each.aboveParent, 300, each.aboveName)
		table.add(40, 30, 400, "ur")
		table.testProcessTable[40].SessionPid = 30
		table.marks = each.marks
		ctx := withDaemonPeer(t.Context(), nil)
		if under := harnessAncestorOn(ctx, runs, table, ingest, 40); under != each.under {
			t.Errorf("a program %s: under a harness %t", each.name, under)
		}
		if sign := notedAgentSign(ctx); (sign != nil) != (each.under && each.aboveParent != 20) || sign != nil && sign.mark != mark {
			t.Errorf("a program %s: noted %+v", each.name, sign)
		}
		ctx = withDaemonPeer(t.Context(), nil)
		tainted := []Id{}
		err := ancestorRunsOn(ctx, runs, table, ingest, 40, func(id Id) error { tainted = append(tainted, id); return nil })
		if errors.Is(err, ErrProcessAgentUntold) != each.untold || !each.untold && err != nil || slices.Contains(tainted, runId) != (each.aboveParent == 20) {
			t.Errorf("a program %s: tainted %v, %v", each.name, tainted, err)
		}
		run, err := supportCallerRunOn(ctx, runs, table, ingest, 40)
		if errors.Is(err, ErrProcessAgentUntold) != each.untold || (run != nil) != (each.aboveParent == 20) {
			t.Errorf("a program %s: support's run %v, %v", each.name, run, err)
		}
		found, err := webSearchAncestorRunsOn(ctx, runs, table, ingest, 40)
		if errors.Is(err, ErrProcessAgentUntold) != each.untold || (len(found) == 1) != (each.aboveParent == 20) {
			t.Errorf("a program %s: the search's runs %v, %v", each.name, found, err)
		}
		if sign := notedAgentSign(ctx); (sign != nil) != each.untold {
			t.Errorf("a program %s: a read noted %+v", each.name, sign)
		}
	}
	// a node or a ur between the caller and what leads them leads nothing itself, and is the agent's by its own mark
	for _, name := range []string{"node", "MainThread", "ur"} {
		table.testProcessTable = testProcessTable{}
		table.add(10, 1, 100, "systemd")
		table.add(35, 10, 350, name)
		table.add(40, 35, 400, "ur")
		for _, pid := range []int{35, 40} {
			// the agent's shell led them and has ended
			table.testProcessTable[pid].GroupPid = 30
			table.testProcessTable[pid].SessionPid = 30
		}
		for _, each := range []struct {
			marks  map[int]string
			untold bool
		}{
			{marks: map[int]string{35: mark, 40: mark}, untold: true},
			{marks: map[int]string{35: mark, 40: ""}, untold: true},
			{marks: map[int]string{35: "", 40: mark}, untold: false},
			{marks: map[int]string{35: "", 40: ""}, untold: false},
		} {
			table.marks = each.marks
			if _, err := supportCallerRunOn(withDaemonPeer(t.Context(), nil), runs, table, ingest, 40); errors.Is(err, ErrProcessAgentUntold) != each.untold || !each.untold && err != nil {
				t.Errorf("under a %s with the marks %v: %v", name, each.marks, err)
			}
			if under := harnessAncestorOn(withDaemonPeer(t.Context(), nil), runs, table, ingest, 40); under != (each.marks[35] != "" || each.marks[40] != "") {
				t.Errorf("under a %s with the marks %v: under a harness %t", name, each.marks, under)
			}
		}
	}
	if !errors.Is(ErrProcessAgentUntold, ErrProcessAncestryUntold) {
		t.Error("the refusal is not one of an ancestry that does not read")
	}
}

// A shut keychain opens by asking for the person's program. It doesn't for one that an agent's command left running,
// whose shell has ended, nor where a harness leads the session, nor for one that can't be told.
func TestShutKeychainStaysShutForAnAgentsProgram(t *testing.T) {
	table := &testMarkTable{testProcessTable: testProcessTable{}}
	daemon := &Daemon{settings: &DaemonSettings{Processes: table}}
	hello := &DaemonHello{Mode: DaemonModeControl, PeerPid: 40}
	for _, each := range []struct {
		name       string
		leaderName string
		marks      map[int]string
		opens      bool
	}{
		{name: "a person's in a terminal", leaderName: "zsh", marks: map[int]string{30: "", 40: ""}, opens: true},
		{name: "an agent's, left running", leaderName: "", marks: map[int]string{40: "CLAUDE_CODE_CHILD_SESSION"}, opens: false},
		{name: "the same with an emptied environment in a marked shell", leaderName: "zsh", marks: map[int]string{30: agentMarkVariable, 40: ""}, opens: false},
		{name: "in a session that a harness leads", leaderName: "codex", marks: map[int]string{30: "", 40: ""}, opens: false},
		{name: "one that has ended", leaderName: "zsh", marks: nil, opens: false},
	} {
		table.testProcessTable = testProcessTable{}
		table.marks = each.marks
		if each.leaderName != "" {
			table.add(30, 1, 300, each.leaderName)
		}
		if each.marks != nil {
			table.add(40, 1, 400, "ur")
			table.testProcessTable[40].SessionPid = 30
		}
		if opens := daemon.mayOpenKeychains(withDaemonPeer(t.Context(), nil), hello); opens != each.opens {
			t.Errorf("%s: opens %t", each.name, opens)
		}
	}
}

// A caller whose own environment does not read cannot be told, but on a system that hides those of a person's programs
// too: there one whose session's leader has ended. One that ended, or whose pid went to another meanwhile, has ended.
func TestAgentMarkOfAnEnvironmentThatDoesNotRead(t *testing.T) {
	table := &testMarkTable{testProcessTable: testProcessTable{}, marks: map[int]string{30: agentMarkVariable}}
	table.add(30, 1, 300, "zsh")
	mark := func(sessionPid int, hides bool) error {
		table.add(40, 1, 400, "app")
		table.testProcessTable[40].SessionPid = sessionPid
		caller, err := table.Process(40)
		if err != nil {
			t.Fatal(err)
		}
		return markProcesses(table, []*ProcessInfo{caller}, hides)
	}
	for _, sessionPid := range []int{0, 1, 30, 40, 39} {
		if err := mark(sessionPid, false); !errors.Is(err, ErrProcessAncestryUntold) {
			t.Errorf("session %d, where an environment reads: %v", sessionPid, err)
		}
		if err := mark(sessionPid, true); errors.Is(err, ErrProcessAncestryUntold) != (sessionPid == 39) {
			t.Errorf("session %d, where a person's own is hidden: %v", sessionPid, err)
		}
	}
	// Windows leaves a process the pid of a starter that has ended, and gives it no session
	for _, starterEnded := range []bool{false, true} {
		table.add(40, 30, 400, "ur")
		caller, err := table.Process(40)
		if err != nil {
			t.Fatal(err)
		}
		starters := []*ProcessInfo{caller}
		if !starterEnded {
			starters = append(starters, &ProcessInfo{Identity: ProcessIdentity{Pid: 30, StartMillis: 300}, ParentPid: 1})
		}
		if err := markProcesses(table, starters, true); errors.Is(err, ErrProcessAncestryUntold) != starterEnded || !starterEnded && err != nil {
			t.Errorf("its starter ended %t, where a person's own is hidden: %v", starterEnded, err)
		}
	}
	gone := &ProcessInfo{Identity: ProcessIdentity{Pid: 40, StartMillis: 399}, ParentPid: 1}
	if err := markProcesses(table, []*ProcessInfo{gone}, false); !errors.Is(err, ErrProcessUnknown) {
		t.Errorf("a pid that went to another process: %v", err)
	}
	// what is above the caller and leads neither its group nor its session is not read, nor what is another process by now
	table.marks[40] = ""
	table.add(40, 1, 400, "app")
	for _, sessionPid := range []int{1, 30} {
		table.testProcessTable[40].SessionPid = sessionPid
		caller, _ := table.Process(40)
		above := &ProcessInfo{Identity: ProcessIdentity{Pid: 30, StartMillis: 300}, ParentPid: 1}
		if err := markProcesses(table, []*ProcessInfo{caller, above}, false); err != nil || (above.Mark != "") != (sessionPid == 30) {
			t.Errorf("session %d: the mark above is %q, %v", sessionPid, above.Mark, err)
		}
		above = &ProcessInfo{Identity: ProcessIdentity{Pid: 30, StartMillis: 299}, ParentPid: 1}
		if err := markProcesses(table, []*ProcessInfo{caller, above}, false); err != nil || above.Mark != "" {
			t.Errorf("session %d: a leader whose pid went to another process: %q, %v", sessionPid, above.Mark, err)
		}
	}
}

// A Windows environment block reads as the same entries in UTF-8. An odd last byte is no part of one.
func TestUtf16Environment(t *testing.T) {
	const entries = "NAME=J\u00f6rg \U0001f600\x00CLAUDE_CODE_CHILD_SESSION=1\x00=C:=C:\\work\x00\x00"
	block := []byte{}
	for _, unit := range utf16.Encode([]rune(entries)) {
		block = binary.LittleEndian.AppendUint16(block, unit)
	}
	if environment := utf16Environment(append(block, 'x')); string(environment) != entries || environmentMark(environment) != "CLAUDE_CODE_CHILD_SESSION" {
		t.Errorf("a block reads %q", environment)
	}
	if environment := utf16Environment(nil); len(environment) != 0 {
		t.Errorf("no block reads %q", environment)
	}
}

// What macOS's kern.procargs2 answers: the environment starts after as many arguments as it counts, empty ones among
// them, and one that was left out is no empty one.
func TestProcArgumentsEnvironment(t *testing.T) {
	arguments := func(count byte, rest string) []byte { return append([]byte{count, 0, 0, 0}, rest...) }
	for _, each := range []struct {
		name      string
		arguments []byte
		want      string
	}{
		{name: "a program with two arguments", arguments: arguments(2, "/usr/bin/ur\x00\x00\x00\x00\x00ur\x00UR_AGENT=1\x00HOME=/Users/synthetic\x00A=\x00"), want: "HOME=/Users/synthetic\x00A=\x00"},
		{name: "an empty argument", arguments: arguments(3, "/ur\x00ur\x00\x00--x\x00UR_AGENT=1\x00"), want: "UR_AGENT=1\x00"},
		{name: "no arguments", arguments: arguments(0, "/ur\x00A=1\x00"), want: "A=1\x00"},
	} {
		if environment, err := procArgumentsEnvironment(each.arguments); err != nil || string(environment) != each.want {
			t.Errorf("%s: %q, %v", each.name, environment, err)
		}
	}
	for name, left := range map[string][]byte{
		"nothing": nil, "no count": {1, 0}, "no path": arguments(1, ""), "a path without an end": arguments(1, "/ur"),
		"fewer arguments than counted": arguments(3, "/ur\x00ur\x00--x\x00"), "an environment left out": arguments(2, "/bin/zsh\x00\x00zsh\x00-l\x00"),
		"nothing but ends after the arguments": arguments(1, "/bin/zsh\x00zsh\x00\x00\x00\x00"),
	} {
		if environment, err := procArgumentsEnvironment(left); !errors.Is(err, ErrProcessUnknown) {
			t.Errorf("%s: %q, %v", name, environment, err)
		}
	}
}

// This process's own ancestry reads up to its top on every system with a table.
func TestToldProcessAncestorsOfThisProcess(t *testing.T) {
	if _, err := SystemProcessTable().Process(os.Getpid()); err != nil {
		t.Skipf("this system names no process: %v", err)
	}
	if ancestors, err := toldProcessAncestors(t.Context(), SystemProcessTable(), os.Getpid(), DefaultSidecarSettings().Ingest.AncestorDepthCount); err != nil {
		t.Errorf("this process's ancestry %v: %v", ancestorPids(ancestors), err)
	}
}

// Shells are stepped over by name, any case, .exe or not; a chain of only shells has no harness.
func TestHarnessProcessSkipsShells(t *testing.T) {
	table := testProcessTable{}
	table.add(10, 1, 100, "Cursor Helper")
	table.add(20, 10, 200, "PowerShell.exe")
	table.add(30, 20, 300, "bash")
	table.add(40, 30, 400, "ur")
	ancestors, _ := ProcessAncestors(table, 40, 64)
	if harness := HarnessProcessOf(ancestors, DefaultSidecarSettings().Ingest.ShellNames); harness == nil || harness.Identity.Pid != 10 {
		t.Errorf("the harness process is %v", harness)
	}
	shells := testProcessTable{}
	shells.add(30, 1, 300, "bash")
	shells.add(40, 30, 400, "ur")
	ancestors, _ = ProcessAncestors(shells, 40, 64)
	if harness := HarnessProcessOf(ancestors, DefaultSidecarSettings().Ingest.ShellNames); harness != nil {
		t.Errorf("a chain of shells has harness %v", harness)
	}
}

// /proc's stat line: a comm with spaces and parentheses is read from its last ')', and starttime's ticks become
// milliseconds since boot.
func TestParseProcStat(t *testing.T) {
	line := "4242 (node (claude) x) S 4100 4242 4099 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 11 0 123456 0 0\n"
	process, err := parseProcStat(4242, []byte(line))
	if err != nil {
		t.Fatal(err)
	}
	if process.Name != "node (claude) x" || process.ParentPid != 4100 || process.GroupPid != 4242 || process.SessionPid != 4099 ||
		process.Identity.StartMillis != 1234560 {
		t.Errorf("read %+v", process)
	}
	for _, bad := range []string{"", "4242 node S 1", "4242 (x) S", "4242 (x) S notapid 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0"} {
		if _, err := parseProcStat(4242, []byte(bad)); err == nil {
			t.Errorf("%q read", bad)
		}
	}
}

// This test's own ancestry, from the system: itself first, then its parent, each with a start time.
func TestSystemProcessAncestryOfThisProcess(t *testing.T) {
	ancestors, err := ProcessAncestors(SystemProcessTable(), os.Getpid(), 64)
	if err != nil {
		t.Fatalf("this process's ancestry: %s", err)
	}
	if ancestors[0].Identity.Pid != os.Getpid() || ancestors[0].Identity.StartMillis <= 0 {
		t.Errorf("first entry %+v", ancestors[0])
	}
	if 1 < os.Getppid() && (len(ancestors) < 2 || ancestors[1].Identity.Pid != os.Getppid()) {
		t.Errorf("ancestry %v, want the parent %d second", ancestorPids(ancestors), os.Getppid())
	}
	again, _ := SystemProcessTable().Process(os.Getpid())
	if again == nil || again.Identity != ancestors[0].Identity {
		t.Error("two readings of this process differ")
	}
}

// The daemon reads a session's peer pid from the system, never the hello: a dialer in this process is this process.
func TestDaemonPeerPidIsTheDialer(t *testing.T) {
	// a socket's name is short; Windows has no /tmp, and a pipe for the socket
	parent := "/tmp"
	if runtime.GOOS == "windows" {
		parent = ""
	}
	directory, err := os.MkdirTemp(parent, "ur-proc-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(directory)
	socketPath := filepath.Join(directory, "s")
	if runtime.GOOS == "windows" {
		if socketPath, err = DaemonSocketPath("test-" + NewId().String()[:8]); err != nil {
			t.Fatal(err)
		}
	}
	daemon, err := NewDaemon(context.Background(), &DaemonSettings{
		Instance:       "test",
		StateDirectory: directory,
		SocketPath:     socketPath,
		Local:          DefaultSidecarSettings().LocalSettings,
	})
	if err != nil {
		t.Fatal(err)
	}
	hellos := make(chan *DaemonHello, 1)
	daemon.RegisterMode(DaemonModeMcp, func(ctx context.Context, hello *DaemonHello, stream io.ReadWriter) error {
		hellos <- hello
		return nil
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		daemon.Run()
	}()
	defer func() {
		daemon.Close()
		<-done
	}()
	client, err := DialDaemon(context.Background(), socketPath, &DaemonHello{Mode: DaemonModeMcp, Pid: 12345})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	hello := <-hellos
	if hello.Pid != 12345 || hello.PeerPid != int64(os.Getpid()) {
		t.Errorf("the hello's pid %d, its peer pid %d, want %d", hello.Pid, hello.PeerPid, os.Getpid())
	}
}
