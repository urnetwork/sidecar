//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"slices"
	"strconv"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A process table as libproc shows it to this user: each pid's socket fds and the handles behind them, its name, and
// whether it refuses this process; the lookups it answered, counted.
type testOwnerSource struct {
	processes map[int]testOwnerProcess
	lookups   int
}

type testOwnerProcess struct {
	name    string
	handles []uint64
	refused bool
}

func (self *testOwnerSource) pids() []int {
	pids := []int{}
	for pid := range self.processes {
		pids = append(pids, pid)
	}
	slices.Sort(pids)
	return pids
}

func (self *testOwnerSource) fds(pid int) []string {
	process, ok := self.processes[pid]
	if !ok || process.refused {
		return []string{}
	}
	fds := []string{}
	for fd := range process.handles {
		fds = append(fds, strconv.Itoa(fd))
	}
	return fds
}

func (self *testOwnerSource) identity(pid int, fd string) (uint64, bool) {
	self.lookups += 1
	number, err := strconv.Atoi(fd)
	process := self.processes[pid]
	if err != nil || len(process.handles) <= number {
		return 0, false
	}
	return process.handles[number], true
}

func (self *testOwnerSource) name(pid int) string {
	return self.processes[pid].name
}

// A TCP socket of the dump on port, its identity and uid.
func testOwnerSocket(port uint16, identity uint64, uid uint32) *ListenersSocket {
	return &ListenersSocket{Protocol: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, Port: port, Inode: identity, Uid: uid, UidKnown: true}
}

// Owner matching on a fake libproc table: a socket's handle found in the process its record names, looked in first,
// with no scan; another user's named without a lookup; one whose hinted process holds it no longer found by the scan
// in its real process; one in a process that refuses this one, after a whole pass, a system program's.
func TestListenersOwnersMatchOnAFakeLibprocTable(t *testing.T) {
	source := &testOwnerSource{processes: map[int]testOwnerProcess{
		400: {name: "postgres", handles: []uint64{0x5, 0x11}},
		401: {name: "node", handles: []uint64{0x12}},
		402: {name: "WindowServer", handles: []uint64{0x13}, refused: true},
		403: {name: "python3", handles: []uint64{0x6, 0x7, 0x8, 0x14}},
	}}
	scanner := newListenersOwnerScanner(source, 501, 4096)
	hinted := testOwnerSocket(5432, 0x11, 501)
	other := testOwnerSocket(3000, 0x15, 0)
	moved := testOwnerSocket(8000, 0x14, 501)
	refused := testOwnerSocket(7000, 0x13, 501)
	hints := map[uint64][]int32{0x11: {0, 400}, 0x14: {401}}

	scanner.owners([]*ListenersSocket{hinted}, hints)
	if hinted.Owner != ListenersOwnerProgram || hinted.Program != "postgres" || hinted.Pid != 400 || source.lookups != 2 {
		t.Errorf("hinted: %+v after %d lookups", *hinted, source.lookups)
	}
	scanner.owners([]*ListenersSocket{other, moved, refused}, hints)
	if other.Owner != ListenersOwnerOtherUser || other.Program != "" {
		t.Errorf("another user's: %+v", *other)
	}
	if moved.Program != "python3" || moved.Pid != 403 {
		t.Errorf("a hint that missed: %+v", *moved)
	}
	if refused.Owner != ListenersOwnerSystem {
		t.Errorf("in a process that refuses this one: %+v", *refused)
	}
}

// A source whose OS lists no process, and what its kernel says of one.
type testRefusingOwnerSource struct {
	*testOwnerSource
	own    int
	kernel map[int]string
	uid    uint32
	listed int
}

func (self *testRefusingOwnerSource) pids() []int {
	self.listed += 1
	return []int{}
}

func (self *testRefusingOwnerSource) self() int { return self.own }

func (self *testRefusingOwnerSource) kernelName(pid int, uid uint32) string {
	if uid != self.uid {
		return ""
	}
	return self.kernel[pid]
}

// An app in its sandbox: its own sockets are found as ever, another program is named where the socket's record says one
// process and the kernel still knows it as this user's, and nothing else is called a system program.
func TestListenersOwnersWhereTheProcessesAreNotListed(t *testing.T) {
	source := &testRefusingOwnerSource{
		testOwnerSource: &testOwnerSource{processes: map[int]testOwnerProcess{900: {name: "the app", handles: []uint64{0x1}}}},
		own:             900, kernel: map[int]string{400: "node", 401: "python3"}, uid: 501,
	}
	scanner := newListenersOwnerScanner(source, 501, 4096)
	own, one, two, gone, other := testOwnerSocket(8080, 0x1, 501), testOwnerSocket(3000, 0x2, 501), testOwnerSocket(3001, 0x3, 501), testOwnerSocket(3002, 0x4, 501), testOwnerSocket(80, 0x5, 0)
	// the app's own socket was used last by a helper of the system's
	hints := map[uint64][]int32{0x1: {77, 77}, 0x2: {400, 400}, 0x3: {400, 401}, 0x4: {402, 402}, 0x5: {1, 1}}
	for range 2 {
		scanner.owners([]*ListenersSocket{own, one, two, gone, other}, hints)
		if own.Owner != ListenersOwnerProgram || own.Pid != 900 || own.Program != "the app" {
			t.Fatalf("its own: %+v", *own)
		}
		if one.Owner != ListenersOwnerProgram || one.Pid != 400 || one.Program != "node" {
			t.Fatalf("one process: %+v", *one)
		}
		if two.Owner != ListenersOwnerUnknown || gone.Owner != ListenersOwnerUnknown || two.Program+gone.Program != "" {
			t.Fatalf("two processes, and one that ended: %+v, %+v", *two, *gone)
		}
		if other.Owner != ListenersOwnerOtherUser {
			t.Fatalf("another user's: %+v", *other)
		}
	}
	if source.listed != 1 {
		t.Fatalf("the list was asked for %d times", source.listed)
	}
}
