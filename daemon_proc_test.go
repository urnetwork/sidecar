//go:build !js && !ios && !android && !sdk_mobile_bind

// §16.7's pid ancestry (daemon_proc.go): a walk up a process tree that stops at the first process, at a parent younger
// than its child, at a cycle and at its bound; the harness process past any shells; /proc's stat line; and, for real,
// this test's own ancestry and the peer pid a daemon reads of a dialer.

package sidecar

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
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
		{"left by a shell that still runs", 30, 30, []int{40, 30, 20, 10}},
		{"in a group of its own there", 40, 30, []int{40, 30, 20, 10}},
		{"left by a shell in the harness's group", 20, 10, []int{40, 20, 10}},
		{"a person's, left in the harness's terminal", 40, 10, []int{40, 10}},
		{"of a session of its own", 40, 40, []int{40}},
		{"whose leaders have ended", 39, 38, []int{40}},
		{"outside this process's pids", 0, 0, []int{40}},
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
	directory, err := os.MkdirTemp("/tmp", "ur-proc-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(directory)
	socketPath := filepath.Join(directory, "s")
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
