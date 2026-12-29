//go:build linux && (arm64 || amd64)

package computer

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Follows one program and everything it starts, on a thread of its own: the kernel gives a program's stops to the thread
// that follows it alone.
type supervisor struct {
	computer  *Computer
	process   *Process
	followers map[int]*follower
	// Threads that stopped before the call that made them was reported.
	early map[int]bool
}

// A thread the supervisor follows.
type follower struct {
	thread  int
	process int
	parent  int
	memory  *memory
	program *program
	// The call it is in, from its start to its end; nil between calls and in those the supervisor leaves alone.
	call *call
}

// What a process runs, shared by its threads.
type program struct {
	path string
	// Whose it is, and whether their sudo made it root's.
	account *account
	root    bool
}

// The uid it is told it has.
func (self *program) id() uint32 {
	if self.root {
		return 0
	}
	return self.account.id
}

// A piece of a program's memory lent for changed paths, one slot for each call in progress. Threads and a vfork's child
// share it, as they share the memory it is in.
type memory struct {
	address uint64
	used    map[int]bool
}

type call struct {
	// As the program made it.
	registers registers
	slot      int
	// Whether the call is the supervisor's own, for the memory above; the program's then starts again.
	lending bool
	// Changes what the kernel answered; nil where the answer stands.
	end func(result int64) int64
	// Set for a start of a program.
	exec *Exec
	root bool
}

func (self *Computer) supervise(process *Process, start *launch, started chan<- error) {
	// the thread ends with this function, and the kernel then kills whatever it still followed
	runtime.LockOSThread()
	// A program is the child of the thread that started it. One that started another for the test, such as a server that
	// goes on, would have the wait below wait for that one too, and take its end from the test: leave such a thread aside
	// until this program is done, so that the next is another.
	if err := unix.Waitid(unix.P_ALL, 0, nil, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT|unix.WALL|unix.WNOTHREAD, nil); err != unix.ECHILD {
		done := make(chan struct{})
		go func() {
			defer close(done)
			self.supervise(process, start, started)
		}()
		<-done
		runtime.UnlockOSThread()
		return
	}
	supervisor := &supervisor{computer: self, process: process, followers: map[int]*follower{}, early: map[int]bool{}}
	err := supervisor.start(start)
	started <- err
	if err != nil {
		close(process.exited)
		return
	}
	for {
		var status syscall.WaitStatus
		thread, err := syscall.Wait4(-1, &status, unix.WALL|unix.WNOTHREAD, nil)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			// nothing is left to follow
			return
		}
		supervisor.stopped(thread, status)
	}
}

func (self *supervisor) add(follower *follower) {
	self.followers[follower.thread] = follower
	self.identify(follower)
	self.hold(follower.process)
}

// Has Stop kill a process with the rest, and kills it at once where Stop has been.
func (self *supervisor) hold(pid int) {
	self.process.stateLock.Lock()
	defer self.process.stateLock.Unlock()
	self.process.pids[pid] = true
	if self.process.stopped {
		syscall.Kill(pid, syscall.SIGKILL)
	}
}

func (self *supervisor) release(pid int) {
	self.process.stateLock.Lock()
	defer self.process.stateLock.Unlock()
	delete(self.process.pids, pid)
}

// Records who a process runs as.
func (self *supervisor) identify(at *follower) {
	self.computer.stateLock.Lock()
	defer self.computer.stateLock.Unlock()
	self.computer.identities[at.process] = at.program.id()
}

// Takes one stop or end of a thread.
func (self *supervisor) stopped(thread int, status syscall.WaitStatus) {
	at := self.followers[thread]
	if status.Exited() || status.Signaled() {
		delete(self.early, thread)
		self.release(thread)
		if at == nil {
			return
		}
		self.leave(at)
		delete(self.followers, thread)
		if thread == self.process.pid {
			self.process.exit = status.ExitStatus()
			if status.Signaled() {
				self.process.exit = 128 + int(status.Signal())
			}
			close(self.process.exited)
		}
		return
	}
	event := int(status) >> 16
	signal := status.StopSignal()
	if at == nil {
		// a new thread before its maker's report, which never comes where the maker was killed first
		self.early[thread] = true
		self.hold(thread)
		return
	}
	switch {
	case event == unix.PTRACE_EVENT_SECCOMP:
		self.enter(at)
	case event == unix.PTRACE_EVENT_EXEC:
		self.became(at)
	case event == unix.PTRACE_EVENT_FORK || event == unix.PTRACE_EVENT_VFORK || event == unix.PTRACE_EVENT_CLONE:
		self.made(at)
	case event == unix.PTRACE_EVENT_STOP:
		if signal == syscall.SIGSTOP || signal == syscall.SIGTSTP || signal == syscall.SIGTTIN || signal == syscall.SIGTTOU {
			// the whole program is stopped until a SIGCONT
			self.resume(at, unix.PTRACE_LISTEN, 0)
			return
		}
		self.resume(at, unix.PTRACE_CONT, 0)
	case signal == syscall.SIGTRAP|0x80:
		self.exit(at)
	default:
		self.resume(at, unix.PTRACE_CONT, int(signal))
	}
}

func (self *supervisor) resume(at *follower, how int, signal int) {
	if _, _, errno := syscall.Syscall6(unix.SYS_PTRACE, uintptr(how), uintptr(at.thread), 0, uintptr(signal), 0, 0); errno != 0 && errno != syscall.ESRCH {
		self.computer.problem(fmt.Errorf("%w: %s went no further: %w", ErrUnfollowed, at.program.path, errno))
	}
}

// Takes a new thread or process its maker was stopped for.
func (self *supervisor) made(at *follower) {
	message := uint64(0)
	if _, _, errno := syscall.Syscall6(unix.SYS_PTRACE, unix.PTRACE_GETEVENTMSG, uintptr(at.thread), 0, uintptr(unsafe.Pointer(&message)), 0, 0); errno != 0 {
		self.resume(at, unix.PTRACE_CONT, 0)
		return
	}
	flags := uint64(0)
	if registers, err := self.registers(at); err == nil {
		flags = registers.argument(0)
		if fork, ok := oldForks[registers.number()]; ok {
			flags = fork
		}
		if registers.number() == unix.SYS_CLONE3 {
			data := [8]byte{}
			if self.read(at, registers.argument(0), data[:]) == nil {
				flags = binary.LittleEndian.Uint64(data[:])
			}
		}
	}
	child := &follower{thread: int(message), process: int(message), parent: at.process, memory: at.memory, program: at.program}
	if flags&unix.CLONE_THREAD != 0 {
		child.process = at.process
		child.parent = at.parent
	} else {
		copied := *at.program
		child.program = &copied
	}
	if flags&unix.CLONE_VM == 0 {
		// a copy of the memory, with nobody in a call but the maker, whose slot its copy does not need
		child.memory = &memory{address: at.memory.address}
	}
	if self.early[child.thread] && child.thread != child.process {
		// a thread's own id may be another program's later
		self.release(child.thread)
	}
	self.add(child)
	if self.early[child.thread] {
		delete(self.early, child.thread)
		self.resume(child, unix.PTRACE_CONT, 0)
	}
	self.resume(at, unix.PTRACE_CONT, 0)
}

// Takes a process that has become another program. Its other threads are gone, and whichever thread asked is now its
// first.
func (self *supervisor) became(at *follower) {
	former := uint64(at.thread)
	syscall.Syscall6(unix.SYS_PTRACE, unix.PTRACE_GETEVENTMSG, uintptr(at.thread), 0, uintptr(unsafe.Pointer(&former)), 0, 0)
	asked := self.followers[int(former)]
	if asked == nil {
		asked = at
	}
	call := asked.call
	self.leave(asked)
	delete(self.followers, int(former))
	next := &follower{thread: at.thread, process: at.process, parent: at.parent, memory: &memory{}, program: &program{account: asked.program.account, root: asked.program.root}}
	self.followers[at.thread] = next
	if call != nil && call.exec != nil {
		next.program.path = call.exec.Path
		next.program.root = call.root
		self.computer.stateLock.Lock()
		self.computer.execs = append(self.computer.execs, *call.exec)
		self.computer.stateLock.Unlock()
		self.identify(next)
	}
	if self.computer.clocked {
		if err := self.hideClock(next); err != nil && err != syscall.ESRCH {
			self.computer.problem(fmt.Errorf("%w: the clock of %s: %w", ErrUnfollowed, next.program.path, err))
		}
	}
	self.resume(next, unix.PTRACE_CONT, 0)
}

// Takes the kernel's own clock page away from a program, so that it asks for the time with a call.
func (self *supervisor) hideClock(at *follower) error {
	registers, err := self.registers(at)
	if err != nil {
		return err
	}
	// the stack holds the arguments' count and pointers, a zero, the environment's, a zero, and then pairs
	address := registers.stack() + 8
	word := [16]byte{}
	for zeros := 0; zeros < 2; address += 8 {
		if err := self.read(at, address, word[:8]); err != nil {
			return err
		}
		if binary.LittleEndian.Uint64(word[:8]) == 0 {
			zeros += 1
		}
	}
	for {
		if err := self.read(at, address, word[:]); err != nil {
			return err
		}
		switch binary.LittleEndian.Uint64(word[:8]) {
		case 0:
			return nil
		case clockPageEntry:
			binary.LittleEndian.PutUint64(word[:8], ignoredEntry)
			return self.write(at, address, word[:8])
		}
		address += 16
	}
}

// Gives back the slot of a call that is over.
func (self *supervisor) leave(at *follower) {
	if at.call != nil && 0 <= at.call.slot {
		delete(at.memory.used, at.call.slot)
	}
	at.call = nil
}

// The end of a call the supervisor changed.
func (self *supervisor) exit(at *follower) {
	call := at.call
	if call == nil {
		self.resume(at, unix.PTRACE_CONT, 0)
		return
	}
	registers, err := self.registers(at)
	if err != nil {
		return
	}
	result := registers.result()
	registers.restore(&call.registers)
	if call.lending {
		if result < 0 && -4096 < result {
			self.computer.problem(fmt.Errorf("%w: %s lent no memory: %w", ErrUnfollowed, at.program.path, syscall.Errno(-result)))
			syscall.Kill(at.process, syscall.SIGKILL)
		}
		at.memory.address = uint64(result)
		// the program's own call starts again
		registers.again(&call.registers)
	} else {
		if call.end != nil {
			result = call.end(result)
		}
		registers.setResult(result)
	}
	self.leave(at)
	self.setRegisters(at, registers)
	self.resume(at, unix.PTRACE_CONT, 0)
}

func (self *supervisor) registers(at *follower) (*registers, error) {
	held := &registers{}
	return held, syscall.PtraceGetRegs(at.thread, (*syscall.PtraceRegs)(held))
}

func (self *supervisor) setRegisters(at *follower, registers *registers) {
	syscall.PtraceSetRegs(at.thread, (*syscall.PtraceRegs)(registers))
}

func (self *supervisor) read(at *follower, address uint64, data []byte) error {
	local := []unix.Iovec{{Base: &data[0]}}
	local[0].SetLen(len(data))
	count, err := unix.ProcessVMReadv(at.thread, local, []unix.RemoteIovec{{Base: uintptr(address), Len: len(data)}}, 0)
	if err == nil && count != len(data) {
		err = syscall.EFAULT
	}
	return err
}

func (self *supervisor) write(at *follower, address uint64, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	local := []unix.Iovec{{Base: &data[0]}}
	local[0].SetLen(len(data))
	count, err := unix.ProcessVMWritev(at.thread, local, []unix.RemoteIovec{{Base: uintptr(address), Len: len(data)}}, 0)
	if err == nil && count != len(data) {
		err = syscall.EFAULT
	}
	return err
}

// Reads a string of the program's, up to the kernel's longest path or argument.
func (self *supervisor) text(at *follower, address uint64, limit int) (string, syscall.Errno) {
	if address == 0 {
		return "", syscall.EFAULT
	}
	text := []byte{}
	for len(text) < limit {
		// the next page may not be there
		piece := make([]byte, min(256, 4096-int(address%4096)))
		if err := self.read(at, address, piece); err != nil {
			return "", syscall.EFAULT
		}
		if end := bytes.IndexByte(piece, 0); 0 <= end {
			return string(append(text, piece[:end]...)), 0
		}
		text = append(text, piece...)
		address += uint64(len(piece))
	}
	return "", syscall.ENAMETOOLONG
}

// How many arguments a call takes at most.
const callArgumentCount = 6

// A call a program asked for, read in one form: an older table's calls in the -at form that does the same.
type asked struct {
	// As the program made it.
	registers registers
	number    uint64
	argument  [callArgumentCount]uint64
	// The program's own argument each of these is, so that what stands for it goes to the kernel in its place.
	places [callArgumentCount]int
}

// An old call as a newer one: the newer one's number, and its arguments, the rest zero.
type oldCall struct {
	number    uint64
	arguments []oldArgument
}

// An argument of the newer call: the old call's own at place, or value where it has none.
type oldArgument struct {
	place int
	value uint64
}

// The place of an argument the program's call does not have.
const noPlace = -1

// Reads a call its thread is stopped at.
func askedOf(registers *registers) *asked {
	read := &asked{registers: *registers, number: registers.number()}
	old := oldCalls[read.number]
	if old != nil {
		read.number = old.number
	}
	for i := range read.argument {
		argument := oldArgument{place: i}
		if old != nil {
			argument = oldArgument{place: noPlace}
			if i < len(old.arguments) {
				argument = old.arguments[i]
			}
		}
		read.places[i] = argument.place
		read.argument[i] = argument.value
		if argument.place != noPlace {
			read.argument[i] = registers.argument(argument.place)
		}
	}
	return read
}

// One call being changed: its registers as they will be, and what of the program's lent slot is written.
type change struct {
	at        *follower
	asked     *asked
	registers registers
	call      *call
	written   uint64
}

func (self *supervisor) change(at *follower, asked *asked) (*change, syscall.Errno) {
	if at.memory.used == nil {
		at.memory.used = map[int]bool{}
	}
	for slot := range self.computer.settings.SlotCount {
		if !at.memory.used[slot] {
			at.memory.used[slot] = true
			at.call = &call{registers: asked.registers, slot: slot}
			return &change{at: at, asked: asked, registers: asked.registers, call: at.call}, 0
		}
	}
	self.computer.problem(fmt.Errorf("%w: %s has %d threads in calls at once", ErrUnfollowed, at.program.path, self.computer.settings.SlotCount))
	return nil, syscall.EAGAIN
}

// Changes an argument of the call, of the form it was read in; one the program's own does not have needs no change.
func (self *change) set(i int, value uint64) {
	if place := self.asked.places[i]; place != noPlace {
		self.registers.setArgument(place, value)
	}
}

// Puts bytes in the call's slot and answers their address.
func (self *supervisor) put(change *change, data []byte) (uint64, syscall.Errno) {
	size := uint64(self.computer.settings.SlotByteCount)
	if size < change.written+uint64(len(data)) {
		self.computer.problem(fmt.Errorf("%w: a call of %s takes more than %d bytes", ErrUnfollowed, change.at.program.path, size))
		return 0, syscall.E2BIG
	}
	address := change.at.memory.address + uint64(change.call.slot)*size + change.written
	if err := self.write(change.at, address, data); err != nil {
		return 0, errnoOf(err)
	}
	// pointers are written too, at addresses of eight
	change.written += (uint64(len(data)) + 7) &^ 7
	return address, 0
}

// Lets a changed call go to the kernel, and stops at its end.
func (self *supervisor) forward(change *change) {
	self.setRegisters(change.at, &change.registers)
	self.resume(change.at, unix.PTRACE_SYSCALL, 0)
}

// Lets the call go as the program made it, and stops at its end where end is set.
func (self *supervisor) pass(at *follower, asked *asked, end func(result int64) int64) {
	if end == nil {
		self.leave(at)
		self.resume(at, unix.PTRACE_CONT, 0)
		return
	}
	at.call = &call{registers: asked.registers, slot: -1, end: end}
	self.resume(at, unix.PTRACE_SYSCALL, 0)
}

// Answers a call without the kernel.
func (self *supervisor) answer(at *follower, asked *asked, result int64) {
	self.leave(at)
	answered := asked.registers
	answered.setResult(result)
	self.setCall(at, &answered, -1)
	self.resume(at, unix.PTRACE_CONT, 0)
}

func (self *supervisor) refuse(at *follower, asked *asked, errno syscall.Errno) {
	self.answer(at, asked, -int64(errno))
}

// Has the program map the memory its changed paths go in, in place of the call it was about to make.
func (self *supervisor) lend(at *follower, asked *asked) {
	at.call = &call{registers: asked.registers, slot: -1, lending: true}
	mapping := asked.registers
	byteCount := uint64(self.computer.settings.SlotByteCount) * uint64(self.computer.settings.SlotCount)
	for i, value := range [callArgumentCount]uint64{0, byteCount, unix.PROT_READ | unix.PROT_WRITE, unix.MAP_PRIVATE | unix.MAP_ANONYMOUS | unix.MAP_NORESERVE, ^uint64(0), 0} {
		mapping.setArgument(i, value)
	}
	self.setCall(at, &mapping, unix.SYS_MMAP)
	self.resume(at, unix.PTRACE_SYSCALL, 0)
}

// The computer's path of a folder or file a program has open, or of its own folder.
func (self *supervisor) opened(at *follower, descriptor int32) (string, syscall.Errno) {
	link := fmt.Sprintf("/proc/%d/cwd", at.thread)
	if descriptor != unix.AT_FDCWD {
		link = fmt.Sprintf("/proc/%d/fd/%d", at.thread, descriptor)
	}
	host, err := os.Readlink(link)
	if err != nil {
		if descriptor != unix.AT_FDCWD && errnoOf(err) == syscall.ENOENT {
			return "", syscall.EBADF
		}
		return "", errnoOf(err)
	}
	return self.computer.view.guestOf(host), 0
}

// Finds the path a call names.
func (self *supervisor) locate(at *follower, descriptor uint64, address uint64, follow bool) (*place, syscall.Errno) {
	name, errno := self.text(at, address, 4096)
	if errno != 0 {
		return nil, errno
	}
	if name == "" {
		return nil, syscall.ENOENT
	}
	dir := "/"
	if !strings.HasPrefix(name, "/") {
		if dir, errno = self.opened(at, int32(descriptor)); errno != 0 {
			return nil, errno
		}
	}
	found, err := self.computer.view.resolve(dir, name, follow, &asker{process: at.process, thread: at.thread})
	if err != nil {
		return nil, errnoOf(err)
	}
	if !at.program.root && self.computer.view.closed(found, at.program.account) {
		return nil, syscall.EACCES
	}
	if strings.HasSuffix(name, "/") && found.info != nil && found.info.IsDir() {
		slashed := *found
		slashed.host += "/"
		found = &slashed
	}
	return found, 0
}

// Asks whether a program may change what is at a path, records that it asked, and claims the place for root's change.
// whole is set where the entry itself changes and not only its name. denied is the kernel's answer to a person.
func (self *supervisor) mayChange(at *follower, kind string, found *place, whole bool, denied syscall.Errno) syscall.Errno {
	if device(found.guest) {
		return 0
	}
	errno := syscall.Errno(self.computer.refused(found.guest))
	if errno == 0 && !at.program.root && !self.computer.view.personal(found.guest, at.program.account) {
		errno = denied
	}
	self.computer.stateLock.Lock()
	self.computer.writes = append(self.computer.writes, Write{Pid: at.process, Kind: kind, Path: found.guest, Person: at.program.account.name, Root: at.program.root, Refused: errno != 0})
	self.computer.stateLock.Unlock()
	if errno != 0 || !at.program.root {
		return errno
	}
	return self.claim(found, whole)
}

// Makes a place the computer's own, or only the folder it is in.
func (self *supervisor) claim(found *place, whole bool) syscall.Errno {
	if err := self.computer.view.own(found.guest, whole); err != nil {
		self.computer.problem(err)
		return errnoOf(err)
	}
	slash := strings.HasSuffix(found.host, "/")
	found.host = filepath.Join(self.computer.view.root, found.guest)
	if slash {
		found.host += "/"
	}
	found.lent = false
	return 0
}

// Gives a file's owner in the answer at an address.
func (self *supervisor) own(at *follower, address uint64, guest string) func(result int64) int64 {
	return func(result int64) int64 {
		if result == 0 {
			// every file is the test's on the machine
			owner := self.computer.view.owner(guest, at.program.account)
			ids := [8]byte{}
			binary.LittleEndian.PutUint32(ids[:4], owner)
			binary.LittleEndian.PutUint32(ids[4:], owner)
			self.write(at, address, ids[:])
		}
		return result
	}
}

const (
	// The kernel's names for an entry of a program's auxiliary vector: its clock page's address, and none.
	clockPageEntry = 33
	ignoredEntry   = 1
	// Where struct statx holds the owner.
	statxOwnerOffset = 20
	// Where an entry of getdents64's list holds its kind.
	entryKind = 18
)

// The calls that need no lent memory.
var unlent = []uint64{
	unix.SYS_GETCWD, unix.SYS_OPENAT2, unix.SYS_FSTAT, unix.SYS_GETDENTS64, unix.SYS_PRCTL, unix.SYS_IO_URING_SETUP, unix.SYS_FCHOWN, unix.SYS_READLINKAT,
	unix.SYS_GETUID, unix.SYS_GETEUID, unix.SYS_GETGID, unix.SYS_GETEGID, unix.SYS_GETRESUID, unix.SYS_GETRESGID, unix.SYS_GETGROUPS,
	unix.SYS_SETUID, unix.SYS_SETGID, unix.SYS_SETREUID, unix.SYS_SETREGID, unix.SYS_SETRESUID, unix.SYS_SETRESGID, unix.SYS_SETFSUID, unix.SYS_SETFSGID, unix.SYS_SETGROUPS,
	unix.SYS_CLOCK_GETTIME, unix.SYS_GETTIMEOFDAY, unix.SYS_CHROOT, unix.SYS_GETSOCKOPT,
}

// The length of a struct ucred: a process, a user and a group.
const peerCredentialByteCount = 12

// The start of a call the filter handed over.
func (self *supervisor) enter(at *follower) {
	registers, err := self.registers(at)
	if err != nil {
		return
	}
	asked := askedOf(registers)
	if self.oldClock(at, asked) {
		return
	}
	number, argument := asked.number, asked.argument
	if at.memory.address == 0 && !slices.Contains(unlent, number) {
		self.lend(at, asked)
		return
	}
	root := at.program.root
	switch number {
	case unix.SYS_GETUID, unix.SYS_GETEUID, unix.SYS_GETGID, unix.SYS_GETEGID, unix.SYS_GETGROUPS, unix.SYS_SETUID, unix.SYS_SETGID, unix.SYS_SETREUID, unix.SYS_SETREGID,
		unix.SYS_SETRESUID, unix.SYS_SETRESGID, unix.SYS_SETFSUID, unix.SYS_SETFSGID, unix.SYS_SETGROUPS:
		if root {
			self.answer(at, asked, 0)
			return
		}
		id := uint64(at.program.id())
		switch {
		case id == personId:
			self.pass(at, asked, nil)
		case number == unix.SYS_GETUID || number == unix.SYS_GETEUID || number == unix.SYS_GETGID || number == unix.SYS_GETEGID:
			self.answer(at, asked, int64(id))
		case number == unix.SYS_GETGROUPS || uint64(uint32(argument[0])) == id:
			self.answer(at, asked, 0)
		default:
			self.refuse(at, asked, syscall.EPERM)
		}
	case unix.SYS_GETRESUID, unix.SYS_GETRESGID:
		for _, address := range argument[:3] {
			self.write(at, address, binary.LittleEndian.AppendUint32(nil, at.program.id()))
		}
		self.answer(at, asked, 0)
	case unix.SYS_GETSOCKOPT:
		if argument[1] != unix.SOL_SOCKET || argument[2] != unix.SO_PEERCRED {
			self.pass(at, asked, nil)
			return
		}
		self.pass(at, asked, func(result int64) int64 {
			peer := make([]byte, peerCredentialByteCount)
			if result != 0 || self.read(at, argument[3], peer) != nil {
				return result
			}
			self.computer.stateLock.Lock()
			id, ok := self.computer.identities[int(binary.LittleEndian.Uint32(peer))]
			self.computer.stateLock.Unlock()
			if ok {
				self.write(at, argument[3]+4, binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(nil, id), id))
			}
			return result
		})
	case unix.SYS_PRCTL:
		// a program that hides its memory would hide it from the supervisor too
		if argument[0] == unix.PR_SET_DUMPABLE {
			self.answer(at, asked, 0)
			return
		}
		self.pass(at, asked, nil)
	case unix.SYS_OPENAT2, unix.SYS_IO_URING_SETUP:
		// every caller has a way without them
		self.refuse(at, asked, syscall.ENOSYS)
	case unix.SYS_CLOCK_GETTIME, unix.SYS_GETTIMEOFDAY:
		self.time(at, asked)
	case unix.SYS_GETCWD:
		folder, errno := self.opened(at, unix.AT_FDCWD)
		if errno == 0 && argument[1] < uint64(len(folder)+1) {
			errno = syscall.ERANGE
		}
		if errno == 0 && self.write(at, argument[0], append([]byte(folder), 0)) != nil {
			errno = syscall.EFAULT
		}
		if errno != 0 {
			self.refuse(at, asked, errno)
			return
		}
		self.answer(at, asked, int64(len(folder)+1))
	case unix.SYS_CHROOT:
		found, errno := self.locate(at, 0, argument[0], true)
		if errno == 0 && (!root || found.guest != "/") {
			errno = syscall.EPERM
		}
		self.refuse(at, asked, errno)
	case unix.SYS_FSTAT:
		guest, errno := self.opened(at, int32(argument[0]))
		if errno != 0 || !self.mine(guest) {
			self.pass(at, asked, nil)
			return
		}
		self.pass(at, asked, self.own(at, argument[1]+statOwnerOffset, guest))
	case unix.SYS_GETDENTS64:
		guest, errno := self.opened(at, int32(argument[0]))
		if errno != 0 || !self.mine(guest) || self.computer.view.owner(guest, at.program.account) != 0 {
			self.pass(at, asked, nil)
			return
		}
		self.pass(at, asked, func(result int64) int64 { return self.hideMarks(at, asked, result) })
	case unix.SYS_READLINKAT:
		self.readlink(at, asked)
	case unix.SYS_FCHOWN:
		if root {
			self.answer(at, asked, 0)
			return
		}
		self.pass(at, asked, nil)
	case unix.SYS_BIND, unix.SYS_CONNECT:
		self.socket(at, asked)
	case unix.SYS_EXECVE:
		self.exec(at, asked, unix.AT_FDCWD&0xffffffff, argument[0], argument[1], argument[2], 0)
	case unix.SYS_EXECVEAT:
		self.exec(at, asked, argument[0], argument[1], argument[2], argument[3], argument[4])
	default:
		self.path(at, asked)
	}
}

// Whether a path the kernel named is the computer's own file: guestOf leaves the machine's as they are.
func (self *supervisor) mine(guest string) bool {
	found, err := self.computer.view.resolve("/", guest, false, nil)
	return err == nil && !found.lent && found.info != nil && strings.HasPrefix(guest, "/")
}

// Interrupts every thread of the program and of all it started with SIGURG, which a program that does not catch it never
// notices, and Go's catches for itself.
func (self *Process) interrupt() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for pid := range self.pids {
		// one that has ended has none
		threads, _ := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
		for _, thread := range threads {
			if id, err := strconv.Atoi(thread.Name()); err == nil {
				unix.Tgkill(pid, id, unix.SIGURG)
			}
		}
	}
}

// Moves the clock a program read: the wall clock, or one that counts the time that passes.
func (self *supervisor) time(at *follower, asked *asked) {
	address := asked.argument[1]
	unit := int64(1)
	self.computer.stateLock.Lock()
	offset, elapsed := self.computer.offset, self.computer.elapsed
	self.computer.stateLock.Unlock()
	if asked.number == unix.SYS_GETTIMEOFDAY {
		address = asked.argument[0]
		unit = 1000
	} else {
		switch asked.argument[0] {
		case unix.CLOCK_REALTIME, unix.CLOCK_REALTIME_COARSE:
		case unix.CLOCK_MONOTONIC, unix.CLOCK_MONOTONIC_COARSE, unix.CLOCK_MONOTONIC_RAW, unix.CLOCK_BOOTTIME:
			offset = elapsed
		default:
			offset = 0
		}
	}
	if offset == 0 {
		self.pass(at, asked, nil)
		return
	}
	self.pass(at, asked, func(result int64) int64 {
		data := [16]byte{}
		if result != 0 || address == 0 || self.read(at, address, data[:]) != nil {
			return result
		}
		now := int64(binary.LittleEndian.Uint64(data[:8]))*1_000_000_000 + int64(binary.LittleEndian.Uint64(data[8:]))*unit + int64(offset)
		binary.LittleEndian.PutUint64(data[:8], uint64(now/1_000_000_000))
		binary.LittleEndian.PutUint64(data[8:], uint64(now%1_000_000_000/unit))
		self.write(at, address, data[:])
		return result
	})
}

// Hides which entries of a folder are links to the machine's: a program that needs an entry's kind asks for it.
func (self *supervisor) hideMarks(at *follower, asked *asked, result int64) int64 {
	if result <= 0 {
		return result
	}
	address := asked.argument[1]
	entries := make([]byte, result)
	if self.read(at, address, entries) != nil {
		return result
	}
	// an entry is its inode and offset, 8 bytes each, its length, 2, its kind, 1, and its name
	for start := 0; start+entryKind < len(entries); {
		length := int(binary.LittleEndian.Uint16(entries[start+16:]))
		if length == 0 {
			break
		}
		if kind := start + entryKindOffset(asked.registers.number(), length); kind < len(entries) && entries[kind] == unix.DT_LNK {
			entries[kind] = unix.DT_UNKNOWN
		}
		start += length
	}
	self.write(at, address, entries)
	return result
}

func (self *supervisor) readlink(at *follower, asked *asked) {
	argument := asked.argument
	if name, errno := self.text(at, argument[1], 4096); errno == 0 && name == "" {
		// the link a descriptor holds
		self.pass(at, asked, nil)
		return
	}
	found, errno := self.locate(at, argument[0], argument[1], false)
	if errno == 0 && found.info == nil {
		errno = syscall.ENOENT
	}
	if errno == 0 && found.info.Mode()&os.ModeSymlink == 0 {
		errno = syscall.EINVAL
	}
	if errno == 0 && int32(argument[3]) <= 0 {
		errno = syscall.EINVAL
	}
	if errno != 0 {
		self.refuse(at, asked, errno)
		return
	}
	target, _, err := self.computer.view.target(found, &asker{process: at.process, thread: at.thread})
	if err != nil {
		self.refuse(at, asked, errnoOf(err))
		return
	}
	target = target[:min(len(target), int(int32(argument[3])))]
	if self.write(at, argument[2], []byte(target)) != nil {
		self.refuse(at, asked, syscall.EFAULT)
		return
	}
	self.answer(at, asked, int64(len(target)))
}

// Gives a socket's name its place on the machine.
func (self *supervisor) socket(at *follower, asked *asked) {
	argument := asked.argument
	length := argument[2]
	if length <= 3 || 110 < length {
		self.pass(at, asked, nil)
		return
	}
	address := make([]byte, length)
	if self.read(at, argument[1], address) != nil || binary.LittleEndian.Uint16(address) != unix.AF_UNIX || address[2] == 0 {
		self.pass(at, asked, nil)
		return
	}
	name, _, _ := strings.Cut(string(address[2:]), "\x00")
	dir := "/"
	errno := syscall.Errno(0)
	if !strings.HasPrefix(name, "/") {
		dir, errno = self.opened(at, unix.AT_FDCWD)
	}
	var found *place
	if errno == 0 {
		var err error
		if found, err = self.computer.view.resolve(dir, name, true, &asker{process: at.process, thread: at.thread}); err != nil {
			errno = errnoOf(err)
		} else if !at.program.root && self.computer.view.closed(found, at.program.account) {
			errno = syscall.EACCES
		}
	}
	if errno == 0 && asked.number == unix.SYS_BIND {
		if found.info != nil {
			errno = syscall.EADDRINUSE
		} else {
			errno = self.mayChange(at, "bind", found, false, syscall.EACCES)
		}
	}
	host := ""
	if errno == 0 {
		var err error
		if host, err = self.computer.socketName(found.host); err != nil {
			errno = syscall.ENAMETOOLONG
		}
	}
	if errno != 0 {
		self.refuse(at, asked, errno)
		return
	}
	change, errno := self.change(at, asked)
	if errno == 0 {
		var name uint64
		name, errno = self.put(change, append(append([]byte{unix.AF_UNIX, 0}, host...), 0))
		change.set(1, name)
		change.set(2, uint64(2+len(host)+1))
	}
	if errno != 0 {
		self.refuse(at, asked, errno)
		return
	}
	self.forward(change)
}

// A name of a socket's file short enough for a socket's address: its own, or one through a link to its folder.
func (self *Computer) socketName(host string) (string, error) {
	const longest = 107
	if len(host) <= longest {
		return host, nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.sockets == "" {
		folder, err := os.MkdirTemp("/tmp", "computer-")
		if err != nil {
			return "", err
		}
		self.sockets = folder
	}
	folder := filepath.Dir(host)
	for number := 0; ; number += 1 {
		link := filepath.Join(self.sockets, fmt.Sprint(number))
		target, err := os.Readlink(link)
		if os.IsNotExist(err) {
			target = folder
			err = os.Symlink(folder, link)
		}
		if err != nil {
			return "", err
		}
		if target == folder {
			name := filepath.Join(link, filepath.Base(host))
			if longest < len(name) {
				return "", syscall.ENAMETOOLONG
			}
			return name, nil
		}
	}
}
