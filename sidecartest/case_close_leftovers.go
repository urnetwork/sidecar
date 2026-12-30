// What a case leaves in its process and on its disk (INTEGRATION.md 10.3's check 8): goroutines, child processes,
// listening and bound sockets, and files. What stood when the close was made is the process's own; anything newer must
// be gone once the case has closed. What a case holds elsewhere, a lease in a store or a machine at a provider, is read
// by a source of its own (Gone).

package sidecartest

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// A goroutine the process keeps for good, and why it is not the case's.
type CaseSharedGoroutine struct {
	// In the goroutine's stack: a function of the pool or loop that owns it.
	Frame string
	// What it waits in between two jobs, as the runtime names it: "chan receive", "select". One found elsewhere is
	// still at work for the case, so it counts as left. Empty takes any.
	Rest   string
	Reason string
}

func (self *CaseSharedGoroutine) owns(stack string) bool {
	if !strings.Contains(stack, self.Frame) {
		return false
	}
	if self.Rest == "" {
		return true
	}
	header, _, _ := strings.Cut(stack, "\n")
	_, state, _ := strings.Cut(header, "[")
	state, _, _ = strings.Cut(state, "]")
	// a goroutine that has waited for a minute says for how long after a comma
	state, _, _ = strings.Cut(state, ",")
	return state == self.Rest
}

type CaseLeftoversSettings struct {
	// The directories whose new files count: where the case puts its temporary files and its homes. Each is walked
	// whole, so name the case's own and never one other programs fill. None by default, which is a finding.
	RootDirectories []string
	// New entries under them that are not the case's, by their path under the root, each with why.
	SharedPathReasons map[string]string
	// The goroutines that outlive every case.
	SharedGoroutines []*CaseSharedGoroutine
	// Whether a new process of this user with no living parent counts: true where nothing else of the user runs, in a
	// test container. The case's own descendants always count.
	CountOrphans bool
	// The most of one kind a reading names.
	NameLimit int
}

func DefaultCaseLeftoversSettings() *CaseLeftoversSettings {
	return &CaseLeftoversSettings{
		SharedPathReasons: map[string]string{},
		SharedGoroutines: []*CaseSharedGoroutine{
			{Frame: "testing.(*T).Run", Reason: "the testing package's own"},
			{Frame: "os/signal.loop", Reason: "one a process, started by its first signal.Notify"},
			{Frame: "os/signal.signal_recv", Reason: "one a process, started by its first signal.Notify"},
		},
		NameLimit: 10,
	}
}

// One child of the test, or one of its descendants.
type caseProcess struct {
	pid       int
	parentPid int
	// it has ended and nobody waited for it
	zombie  bool
	command string
	// when it started, in the system's own count, or "" where the system's list does not say
	start string
}

// Whether self is before, which was there already: the same command, or the same process now that it has ended, which
// takes its command line from it.
func (self *caseProcess) was(before *caseProcess) bool {
	return before != nil && (before.command == self.command || self.zombie && self.start != "" && before.start == self.start)
}

// A socket of this process that takes connections or datagrams.
type caseSocket struct {
	network string
	address string
}

func (self caseSocket) String() string {
	return self.network + " " + self.address
}

// What stood when the case began, and what must be gone when it has closed. Safe for concurrent use.
type CaseLeftovers struct {
	log      *CaseLog
	settings *CaseLeftoversSettings

	startGoroutineStacks map[uint64]string
	startPidProcesses    map[int]*caseProcess
	startSocketCounts    map[caseSocket]int
	startPaths           map[string]bool
	startErr             error

	stateLock sync.Mutex
	goneReads map[string]func(ctx context.Context) ([]string, error)
}

func newCaseLeftovers(log *CaseLog, settings *CaseLeftoversSettings) *CaseLeftovers {
	self := &CaseLeftovers{
		log:                  log,
		settings:             settings,
		startGoroutineStacks: caseGoroutineStacks(),
		goneReads:            map[string]func(ctx context.Context) ([]string, error){},
	}
	self.startPidProcesses, self.startErr = caseProcesses()
	if self.startErr == nil {
		self.startSocketCounts, self.startErr = caseSockets()
	}
	if self.startErr == nil {
		self.startPaths, self.startErr = casePaths(settings.RootDirectories)
	}
	return self
}

// Reads what the case holds outside this process as what, once everything has closed: each name read is left. A lease
// in a store, a machine at a provider, a registration at a vendor.
func (self *CaseLeftovers) Gone(what string, read func(ctx context.Context) ([]string, error)) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.goneReads[what] = read
	}()
	self.log.Add("leftovers", "gone", what, nil)
}

func (self *CaseLeftovers) read(ctx context.Context) (*CaseReading, error) {
	if self.startErr != nil {
		return nil, fmt.Errorf("what stood at the start: %w", self.startErr)
	}
	// an idle connection of the process-wide transport is every package's, and it has no other owner to close it
	http.DefaultTransport.(*http.Transport).CloseIdleConnections()
	reading := NewCaseReading()
	reading.Looked("goroutines at the start", len(self.startGoroutineStacks))
	self.findGoroutines(reading)

	pidProcesses, err := caseProcesses()
	if err != nil {
		return reading, fmt.Errorf("the processes: %w", err)
	}
	reading.Looked("processes", len(pidProcesses))
	self.find(reading, "process", self.leftProcesses(pidProcesses, os.Getpid()))

	socketCounts, err := caseSockets()
	if err != nil {
		return reading, fmt.Errorf("the sockets: %w", err)
	}
	reading.Note("listeners at the start", fmt.Sprint(len(self.startSocketCounts)))
	sockets := []string{}
	for socket, count := range socketCounts {
		if self.startSocketCounts[socket] < count {
			sockets = append(sockets, socket.String())
		}
	}
	self.find(reading, "listener", sockets)

	paths, err := casePaths(self.settings.RootDirectories)
	if err != nil {
		return reading, fmt.Errorf("the files: %w", err)
	}
	reading.Looked("roots", len(self.settings.RootDirectories))
	self.findPaths(reading, paths)

	goneReads := func() map[string]func(ctx context.Context) ([]string, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return maps.Clone(self.goneReads)
	}()
	for _, what := range slices.Sorted(maps.Keys(goneReads)) {
		names, err := goneReads[what](ctx)
		if err != nil {
			reading.Findf("the case's %s did not read: %v", what, err)
			continue
		}
		reading.Note(what, fmt.Sprint(len(names)))
		self.find(reading, what, names)
	}
	return reading, nil
}

// One finding naming at most NameLimit of names.
func (self *CaseLeftovers) find(reading *CaseReading, what string, names []string) {
	if len(names) == 0 {
		return
	}
	slices.Sort(names)
	named := names[:min(len(names), self.settings.NameLimit)]
	reading.Findf("%d left, %s: %s", len(names), what, strings.Join(named, "; "))
}

func (self *CaseLeftovers) findGoroutines(reading *CaseReading) {
	left := []string{}
	shared := 0
	for id, stack := range caseGoroutineStacks() {
		if _, ok := self.startGoroutineStacks[id]; ok || id == caseGoroutineId() {
			continue
		}
		if slices.ContainsFunc(self.settings.SharedGoroutines, func(owner *CaseSharedGoroutine) bool { return owner.owns(stack) }) {
			shared += 1
			continue
		}
		left = append(left, stack)
	}
	reading.Note("the process's own goroutines started since", fmt.Sprint(shared))
	if len(left) == 0 {
		return
	}
	slices.Sort(left)
	named := left[:min(len(left), self.settings.NameLimit)]
	reading.Findf("%d left, goroutine:\n\n%s\n", len(left), strings.Join(named, "\n\n"))
}

// The new processes that are the case's: each descendant of testPid, and each orphan where those count.
func (self *CaseLeftovers) leftProcesses(pidProcesses map[int]*caseProcess, testPid int) []string {
	names := []string{}
	for pid, process := range pidProcesses {
		if pid == testPid || process.was(self.startPidProcesses[pid]) {
			continue
		}
		descends, orphan := false, false
		for at, steps := process, 0; at != nil && steps <= len(pidProcesses); at, steps = pidProcesses[at.parentPid], steps+1 {
			if at.parentPid == testPid {
				descends = true
				break
			}
			orphan = at.parentPid <= 1
		}
		if !descends && !(orphan && self.settings.CountOrphans) {
			continue
		}
		name := fmt.Sprintf("%d %s", pid, caseClip(process.command, 160))
		if process.zombie {
			name += " (ended, and nobody waited for it)"
		}
		names = append(names, name)
	}
	return names
}

// The new files, key files and certificates named as such; a directory left empty counts too.
func (self *CaseLeftovers) findPaths(reading *CaseReading, paths map[string]bool) {
	files, keys := []string{}, []string{}
	for path := range paths {
		if self.startPaths[path] || self.shared(path) {
			continue
		}
		if caseHoldsKey(path) {
			keys = append(keys, path)
		} else {
			files = append(files, path)
		}
	}
	self.find(reading, "key file or certificate", keys)
	self.find(reading, "file", files)
}

func (self *CaseLeftovers) shared(path string) bool {
	for _, root := range self.settings.RootDirectories {
		relative, err := filepath.Rel(root, path)
		if err != nil {
			continue
		}
		for shared := range self.settings.SharedPathReasons {
			if relative == shared || strings.HasPrefix(relative, shared+string(filepath.Separator)) {
				return true
			}
		}
	}
	return false
}

// Whether the file at path holds a key or a certificate, by its PEM armor or its name.
func caseHoldsKey(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".pem", ".key", ".crt", ".cer", ".p12":
		return true
	}
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	head := make([]byte, 4096)
	n, _ := file.Read(head)
	return bytes.Contains(head[:n], []byte("-----BEGIN ")) || bytes.Contains(head[:n], []byte("AGE-SECRET-KEY-"))
}

// Every entry under roots, by path. A root that does not exist holds nothing, and an entry that goes while it is read
// is gone.
func casePaths(roots []string) (map[string]bool, error) {
	paths := map[string]bool{}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) || (os.IsPermission(err) && path != root) {
					return nil
				}
				return err
			}
			if path != root {
				paths[path] = true
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return paths, nil
}

// runtime.Stack's first line for a goroutine.
var caseGoroutineHeader = regexp.MustCompile(`^goroutine (\d+) `)

func caseGoroutineIdOf(stack string) (uint64, bool) {
	match := caseGoroutineHeader.FindStringSubmatch(stack)
	if match == nil {
		return 0, false
	}
	id, err := strconv.ParseUint(match[1], 10, 64)
	return id, err == nil
}

// The calling goroutine's id.
func caseGoroutineId() uint64 {
	buffer := make([]byte, 128)
	id, _ := caseGoroutineIdOf(string(buffer[:runtime.Stack(buffer, false)]))
	return id
}

// The goroutines running now, each by its id, with its stack. The runtime reuses no id.
func caseGoroutineStacks() map[uint64]string {
	buffer := make([]byte, 1024*1024)
	for {
		n := runtime.Stack(buffer, true)
		if n < len(buffer) {
			buffer = buffer[:n]
			break
		}
		buffer = make([]byte, 2*len(buffer))
	}
	idStacks := map[uint64]string{}
	for _, stack := range strings.Split(string(buffer), "\n\n") {
		if id, ok := caseGoroutineIdOf(stack); ok {
			idStacks[id] = strings.TrimSpace(stack)
		}
	}
	return idStacks
}

// This process's sockets that listen or are bound for datagrams, by address, each counted.
func caseSockets() (map[caseSocket]int, error) {
	sockets, err := caseOpenSockets()
	if err != nil {
		return nil, err
	}
	socketCounts := map[caseSocket]int{}
	for _, socket := range sockets {
		socketCounts[socket] += 1
	}
	return socketCounts, nil
}

// caseProcesses from ps's or /proc's rows, by pid.
func caseProcessesByPid(processes []*caseProcess) map[int]*caseProcess {
	slices.SortFunc(processes, func(a *caseProcess, b *caseProcess) int { return cmp.Compare(a.pid, b.pid) })
	pidProcesses := map[int]*caseProcess{}
	for _, process := range processes {
		pidProcesses[process.pid] = process
	}
	return pidProcesses
}
