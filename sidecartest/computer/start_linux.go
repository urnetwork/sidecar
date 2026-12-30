//go:build linux && (arm64 || amd64)

package computer

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// A program starts as this test binary again under this name, which hands its system calls to the supervisor and then
// becomes the program: a filter can only be set from inside a process.
const starterName = "computer-starter"

func init() {
	if 3 < len(os.Args) && os.Args[0] == starterName {
		becomeProgram(os.Args[1] == "clock", os.Args[2], os.Args[3:])
	}
}

func supported() error {
	return nil
}

// Keeps room on the disk for the first byteCount bytes of a file and leaves the file empty. A signal, as Go's own
// scheduler sends them, can interrupt the call, which is then made again.
func reserve(file *os.File, byteCount int64) error {
	for {
		if err := syscall.Fallocate(int(file.Fd()), unix.FALLOC_FL_KEEP_SIZE, 0, byteCount); err != syscall.EINTR {
			return err
		}
	}
}

// The system calls the supervisor answers or changes. The rest go to the kernel untouched, at full speed.
var followed = []uint32{
	unix.SYS_SETXATTR, unix.SYS_LSETXATTR, unix.SYS_GETXATTR, unix.SYS_LGETXATTR, unix.SYS_LISTXATTR, unix.SYS_LLISTXATTR, unix.SYS_REMOVEXATTR, unix.SYS_LREMOVEXATTR,
	unix.SYS_GETCWD, unix.SYS_INOTIFY_ADD_WATCH, unix.SYS_MKNODAT, unix.SYS_MKDIRAT, unix.SYS_UNLINKAT, unix.SYS_SYMLINKAT, unix.SYS_LINKAT, unix.SYS_RENAMEAT, unix.SYS_RENAMEAT2,
	unix.SYS_STATFS, unix.SYS_TRUNCATE, unix.SYS_FACCESSAT, unix.SYS_FACCESSAT2, unix.SYS_CHDIR, unix.SYS_CHROOT, unix.SYS_FCHMODAT, unix.SYS_FCHMODAT2, unix.SYS_FCHOWNAT, unix.SYS_FCHOWN,
	unix.SYS_OPENAT, unix.SYS_OPENAT2, unix.SYS_READLINKAT, callFstatat, unix.SYS_FSTAT, unix.SYS_STATX, unix.SYS_UTIMENSAT, unix.SYS_GETDENTS64,
	unix.SYS_EXECVE, unix.SYS_EXECVEAT, unix.SYS_BIND, unix.SYS_CONNECT, unix.SYS_PRCTL, unix.SYS_IO_URING_SETUP,
	unix.SYS_GETUID, unix.SYS_GETEUID, unix.SYS_GETGID, unix.SYS_GETEGID, unix.SYS_GETRESUID, unix.SYS_GETRESGID, unix.SYS_GETGROUPS,
	unix.SYS_SETUID, unix.SYS_SETGID, unix.SYS_SETREUID, unix.SYS_SETREGID, unix.SYS_SETRESUID, unix.SYS_SETRESGID, unix.SYS_SETFSUID, unix.SYS_SETFSGID, unix.SYS_SETGROUPS, unix.SYS_GETSOCKOPT,
}

// Those that read a clock, followed where the computer's differ.
var followedClock = []uint32{unix.SYS_CLOCK_GETTIME, unix.SYS_GETTIMEOFDAY}

// The filter that hands a program's calls over: it ends a program at a call of another processor's table, and stops it at
// each of its own that the supervisor follows.
func filterOf(clock bool) []unix.SockFilter {
	calls := append([]uint32{}, followed...)
	for number := range oldCalls {
		calls = append(calls, uint32(number))
	}
	if clock {
		calls = append(append(calls, followedClock...), oldClocks...)
	}
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 4},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, K: filterArchitecture},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
	}
	filter = append(filter, filterOtherTable...)
	for i, call := range calls {
		filter = append(filter, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: uint8(len(calls) - i), K: call})
	}
	return append(filter, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW}, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_TRACE})
}

func becomeProgram(clock bool, program string, argv []string) {
	// package initialization runs on the process's first thread, which the supervisor follows
	runtime.LockOSThread()
	end := func(words string, err error) {
		fmt.Fprintf(os.Stderr, "computer: %s: %v\n", words, err)
		os.Exit(127)
	}
	ready := [1]byte{}
	if count, err := syscall.Read(3, ready[:]); err != nil || count != 1 {
		end("no supervisor follows", err)
	}
	syscall.Close(3)
	// a login's, whatever the test's own is
	syscall.Umask(0o022)
	filter := filterOf(clock)
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		end("no new privileges", err)
	}
	installed := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if _, _, errno := syscall.RawSyscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&installed))); errno != 0 {
		end("following system calls", errno)
	}
	end(program, syscall.Exec(program, argv, os.Environ()))
}

// Starts the starter, stopped at its door until the supervisor holds it.
func (self *supervisor) start(start *launch) error {
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	door, knock, err := os.Pipe()
	if err != nil {
		return err
	}
	defer door.Close()
	defer knock.Close()
	clock := "none"
	if self.computer.clocked {
		clock = "clock"
	}
	attributes := &syscall.ProcAttr{Dir: start.dir, Env: start.env, Sys: &syscall.SysProcAttr{Setsid: true, Setctty: start.terminal}}
	for _, file := range append(append([]*os.File{}, start.files...), door) {
		attributes.Files = append(attributes.Files, file.Fd())
	}
	pid, err := syscall.ForkExec(binary, append([]string{starterName, clock, start.program}, start.argv...), attributes)
	runtime.KeepAlive(start.files)
	if err != nil {
		return err
	}
	self.process.pid = pid
	options := unix.PTRACE_O_TRACESYSGOOD | unix.PTRACE_O_TRACECLONE | unix.PTRACE_O_TRACEFORK | unix.PTRACE_O_TRACEVFORK | unix.PTRACE_O_TRACEEXEC | unix.PTRACE_O_TRACESECCOMP | unix.PTRACE_O_EXITKILL
	if _, _, errno := syscall.Syscall6(unix.SYS_PTRACE, unix.PTRACE_SEIZE, uintptr(pid), 0, uintptr(options), 0, 0); errno != 0 {
		syscall.Kill(pid, syscall.SIGKILL)
		syscall.Wait4(pid, nil, 0, nil)
		return fmt.Errorf("%w: following a program: %w", ErrUnsupported, errno)
	}
	self.add(&follower{thread: pid, process: pid, parent: os.Getpid(), memory: &memory{}, program: &program{account: start.account}})
	_, err = knock.Write([]byte{1})
	return err
}
