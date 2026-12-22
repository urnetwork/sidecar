package computer

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Changes a call that names files: finds each path in the computer, asks whether the program may change what it names,
// and gives the kernel the machine's path.
func (self *supervisor) path(at *follower, registers *syscall.PtraceRegs) {
	argument := registers.Regs
	number := registers.Regs[8]
	flags := func(i int) int { return int(int32(argument[i])) }
	// the paths of the call, by the register each is in, and what the kernel gets
	paths := map[int]*place{}
	// registers of folder descriptors, which a whole path makes unneeded
	folders := []int{}
	set := map[int]uint64{}
	var end func(result int64) int64

	find := func(descriptor int, address int, follow bool) (*place, syscall.Errno) {
		folder := uint64(unix.AT_FDCWD & 0xffffffff)
		if 0 <= descriptor {
			folder = argument[descriptor]
			folders = append(folders, descriptor)
		}
		found, errno := self.locate(at, folder, argument[address], follow)
		if errno == 0 {
			paths[address] = found
		}
		return found, errno
	}
	// a path with something there
	present := func(descriptor int, address int, follow bool) (*place, syscall.Errno) {
		found, errno := find(descriptor, address, follow)
		if errno == 0 && found.info == nil {
			errno = syscall.ENOENT
		}
		return found, errno
	}
	// a path with nothing there yet
	absent := func(descriptor int, address int) (*place, syscall.Errno) {
		found, errno := find(descriptor, address, false)
		if errno == 0 && found.info != nil {
			errno = syscall.EEXIST
		}
		return found, errno
	}
	// a call on a descriptor alone, with an empty path or none
	bare := func(address int, flag int) bool {
		if argument[address] == 0 {
			return true
		}
		if flag&unix.AT_EMPTY_PATH == 0 {
			return false
		}
		name, errno := self.text(at, argument[address], 4096)
		return errno == 0 && name == ""
	}
	ownerOf := func(found *place, address uint64) {
		if !found.lent && !device(found.guest) {
			end = self.own(at, address, found.guest)
		}
	}

	var found *place
	errno := syscall.Errno(0)
	switch number {
	case unix.SYS_OPENAT:
		found, errno = self.open(at, find, flags(2))
	case unix.SYS_FSTATAT, unix.SYS_STATX:
		flag, buffer, offset := flags(3), argument[2], uint64(statOwnerOffset)
		if number == unix.SYS_STATX {
			flag, buffer, offset = flags(2), argument[4], statxOwnerOffset
		}
		if bare(1, flag) {
			if guest, errno := self.opened(at, int32(argument[0])); errno == 0 && self.mine(guest) {
				end = self.own(at, buffer+offset, guest)
			}
			self.pass(at, registers, end)
			return
		}
		if found, errno = present(0, 1, flag&unix.AT_SYMLINK_NOFOLLOW == 0); errno == 0 {
			ownerOf(found, buffer+offset)
		}
	case unix.SYS_FACCESSAT, unix.SYS_FACCESSAT2:
		flag := 0
		if number == unix.SYS_FACCESSAT2 {
			flag = flags(3)
		}
		if bare(1, flag) {
			self.pass(at, registers, nil)
			return
		}
		if found, errno = present(0, 1, flag&unix.AT_SYMLINK_NOFOLLOW == 0); errno == 0 && !device(found.guest) {
			mode := flags(2)
			if at.program.root {
				// root may do everything but run what nobody may
				if mode&unix.X_OK != 0 && !found.info.IsDir() && found.info.Mode()&0o111 == 0 {
					errno = syscall.EACCES
				}
				self.refuse(at, registers, errno)
				return
			}
			if mode&unix.W_OK != 0 && !self.computer.view.personal(found.guest, at.program.account) {
				errno = syscall.EACCES
			}
		}
	case unix.SYS_CHDIR, unix.SYS_STATFS, unix.SYS_GETXATTR, unix.SYS_LISTXATTR:
		found, errno = present(-1, 0, true)
	case unix.SYS_LGETXATTR, unix.SYS_LLISTXATTR:
		found, errno = present(-1, 0, false)
	case unix.SYS_INOTIFY_ADD_WATCH:
		found, errno = present(-1, 1, argument[2]&unix.IN_DONT_FOLLOW == 0)
	case unix.SYS_SETXATTR, unix.SYS_REMOVEXATTR, unix.SYS_LSETXATTR, unix.SYS_LREMOVEXATTR:
		if found, errno = present(-1, 0, number == unix.SYS_SETXATTR || number == unix.SYS_REMOVEXATTR); errno == 0 {
			errno = self.mayChange(at, "setxattr", found, true, syscall.EPERM)
		}
	case unix.SYS_TRUNCATE:
		if found, errno = present(-1, 0, true); errno == 0 {
			errno = self.mayChange(at, "truncate", found, true, syscall.EACCES)
		}
	case unix.SYS_MKDIRAT, unix.SYS_MKNODAT:
		kind := map[uint64]string{unix.SYS_MKDIRAT: "mkdir", unix.SYS_MKNODAT: "mknod"}[number]
		if found, errno = absent(0, 1); errno == 0 {
			errno = self.mayChange(at, kind, found, false, syscall.EACCES)
		}
	case unix.SYS_UNLINKAT:
		if found, errno = present(0, 1, false); errno == 0 {
			// a folder of the machine's is emptied entry by entry, as the computer's own
			errno = self.mayChange(at, "unlink", found, found.info.IsDir(), syscall.EACCES)
		}
	case unix.SYS_SYMLINKAT:
		if found, errno = absent(1, 2); errno == 0 {
			errno = self.mayChange(at, "symlink", found, false, syscall.EACCES)
		}
	case unix.SYS_LINKAT:
		var from *place
		if from, errno = present(0, 1, flags(4)&unix.AT_SYMLINK_FOLLOW != 0); errno == 0 {
			if found, errno = absent(2, 3); errno == 0 {
				errno = self.mayChange(at, "link", found, false, syscall.EACCES)
			}
			if errno == 0 && !at.program.root && !self.computer.view.personal(from.guest, at.program.account) && !device(from.guest) {
				errno = syscall.EPERM
			}
			if errno == 0 && at.program.root && !device(from.guest) {
				errno = self.claim(from, true)
			}
		}
	case unix.SYS_RENAMEAT, unix.SYS_RENAMEAT2:
		var from *place
		if from, errno = present(0, 1, false); errno == 0 {
			if found, errno = find(2, 3, false); errno == 0 {
				errno = self.mayChange(at, "rename", found, found.info != nil && found.info.IsDir(), syscall.EACCES)
			}
			if errno == 0 {
				errno = self.mayChange(at, "rename", from, true, syscall.EACCES)
			}
		}
	case unix.SYS_FCHMODAT, unix.SYS_FCHMODAT2:
		flag := 0
		if number == unix.SYS_FCHMODAT2 {
			flag = flags(3)
		}
		if bare(1, flag) {
			self.pass(at, registers, nil)
			return
		}
		if found, errno = present(0, 1, flag&unix.AT_SYMLINK_NOFOLLOW == 0); errno == 0 {
			errno = self.mayChange(at, "chmod", found, true, syscall.EPERM)
		}
	case unix.SYS_FCHOWNAT:
		if bare(1, flags(4)) {
			if at.program.root {
				self.answer(at, registers, 0)
				return
			}
			self.pass(at, registers, nil)
			return
		}
		if found, errno = present(0, 1, flags(4)&unix.AT_SYMLINK_NOFOLLOW == 0); errno == 0 {
			errno = self.mayChange(at, "chown", found, false, syscall.EPERM)
			if errno == 0 && at.program.root {
				// every file is the test's on the machine: an owner goes by its place (owner)
				self.answer(at, registers, 0)
				return
			}
		}
	case unix.SYS_UTIMENSAT:
		if bare(1, flags(3)) {
			self.pass(at, registers, nil)
			return
		}
		if found, errno = present(0, 1, flags(3)&unix.AT_SYMLINK_NOFOLLOW == 0); errno == 0 {
			errno = self.mayChange(at, "utimes", found, true, syscall.EPERM)
		}
	default:
		self.computer.problem(fmt.Errorf("%w: the call %d of %s", ErrUnfollowed, number, at.program.path))
		self.pass(at, registers, nil)
		return
	}
	if errno != 0 {
		self.refuse(at, registers, errno)
		return
	}
	change, errno := self.change(at, registers)
	if errno == 0 {
		change.call.end = end
		for i, found := range paths {
			if set[i], errno = self.put(change, append([]byte(found.host), 0)); errno != 0 {
				break
			}
		}
	}
	if errno != 0 {
		self.refuse(at, registers, errno)
		return
	}
	for i, value := range set {
		change.registers.Regs[i] = value
	}
	for _, i := range folders {
		change.registers.Regs[i] = unix.AT_FDCWD & 0xffffffff
	}
	self.forward(change)
}

func (self *supervisor) open(at *follower, find func(descriptor int, address int, follow bool) (*place, syscall.Errno), flag int) (*place, syscall.Errno) {
	creates := flag&unix.O_CREAT != 0
	only := creates && flag&unix.O_EXCL != 0
	found, errno := find(0, 1, flag&unix.O_NOFOLLOW == 0 && !only)
	if errno != 0 {
		return nil, errno
	}
	if found.info == nil && !creates {
		return nil, syscall.ENOENT
	}
	if found.info != nil && only {
		return nil, syscall.EEXIST
	}
	if flag&unix.O_PATH != 0 {
		return found, 0
	}
	if found.info != nil && !at.program.root && self.computer.view.secret(found, at.program.account) {
		return nil, syscall.EACCES
	}
	changes := flag&(unix.O_WRONLY|unix.O_RDWR|unix.O_TRUNC) != 0 || creates && found.info == nil
	if !changes || found.info != nil && found.info.IsDir() && flag&unix.O_TMPFILE != unix.O_TMPFILE {
		return found, 0
	}
	return found, self.mayChange(at, "open", found, true, syscall.EACCES)
}

// Starts a program: the machine's file of it, or for a script its interpreter with the script's own name in the
// computer; and as root where the computer's sudo asks for it.
func (self *supervisor) exec(at *follower, registers *syscall.PtraceRegs, descriptor uint64, name uint64, arguments uint64, environment uint64, flag uint64) {
	path, errno := self.text(at, name, 4096)
	if errno == 0 && path == "" && flag&unix.AT_EMPTY_PATH != 0 {
		path, errno = self.opened(at, int32(descriptor))
	}
	addresses, argv := []uint64(nil), []string(nil)
	if errno == 0 {
		addresses, argv, errno = self.strings(at, arguments)
	}
	if errno != 0 {
		self.refuse(at, registers, errno)
		return
	}
	root := at.program.root
	if path == asRootPath && at.program.path == sudoPath && 3 <= len(argv) {
		// the program, its name as it was typed, and its arguments
		path, argv, addresses, root = argv[1], argv[2:], addresses[2:], true
	}
	dir := "/"
	if !strings.HasPrefix(path, "/") {
		if dir, errno = self.opened(at, int32(descriptor)); errno != 0 {
			self.refuse(at, registers, errno)
			return
		}
	}
	// the arguments that are new, before those of the program's from skipped on
	first := []string{}
	skipped := 0
	program := ""
	host := ""
	for depth := 0; ; depth += 1 {
		found, err := self.computer.view.resolve(dir, path, true, &asker{process: at.process, thread: at.thread})
		switch {
		case err != nil:
			errno = errnoOf(err)
		case found.info == nil:
			errno = syscall.ENOENT
		case !found.info.Mode().IsRegular() && !strings.HasPrefix(found.guest, "/proc/") || found.info.Mode()&0o111 == 0:
			errno = syscall.EACCES
		case self.computer.settings.ScriptDepth < depth:
			errno = syscall.ELOOP
		}
		if errno != 0 {
			self.refuse(at, registers, errno)
			return
		}
		if program == "" {
			program = found.guest
		}
		host = found.host
		interpreter, option, err := scriptLine(host)
		if err != nil {
			self.refuse(at, registers, errnoOf(err))
			return
		}
		if interpreter == "" {
			break
		}
		// the interpreter opens the script by the name it is given
		if !strings.HasPrefix(path, "/") && descriptor != unix.AT_FDCWD&0xffffffff {
			path = found.guest
		}
		if depth == 0 {
			skipped = min(1, len(argv))
			first = []string{path}
		}
		if option != "" {
			first = append([]string{option}, first...)
		}
		first = append([]string{interpreter}, first...)
		path = interpreter
	}
	started := &Exec{Pid: at.process, Parent: at.parent, Path: program, Argv: argv, Person: at.program.account.name, Root: root}
	started.Dir, _ = self.opened(at, unix.AT_FDCWD)
	if self.computer.ask(started).Kill {
		self.computer.killAll()
		return
	}
	change, errno := self.change(at, registers)
	if errno != 0 {
		self.refuse(at, registers, errno)
		return
	}
	pointers := []byte{}
	for _, text := range first {
		address, putErrno := self.put(change, append([]byte(text), 0))
		if putErrno != 0 {
			errno = putErrno
			break
		}
		pointers = binary.LittleEndian.AppendUint64(pointers, address)
	}
	for _, address := range addresses[skipped:] {
		pointers = binary.LittleEndian.AppendUint64(pointers, address)
	}
	pointers = binary.LittleEndian.AppendUint64(pointers, 0)
	if errno == 0 {
		change.registers.Regs[0], errno = self.put(change, append([]byte(host), 0))
	}
	if errno == 0 {
		change.registers.Regs[1], errno = self.put(change, pointers)
	}
	if errno != 0 {
		self.refuse(at, registers, errno)
		return
	}
	change.registers.Regs[2] = environment
	change.call.exec = started
	change.call.root = root
	syscall.PtraceSetRegs(at.thread, &change.registers)
	self.setCall(at, unix.SYS_EXECVE)
	self.resume(at, unix.PTRACE_SYSCALL, 0)
}

// Reads a program's list of arguments, with where each is.
func (self *supervisor) strings(at *follower, address uint64) ([]uint64, []string, syscall.Errno) {
	addresses, texts := []uint64{}, []string{}
	if address == 0 {
		return addresses, texts, 0
	}
	for {
		word := [8]byte{}
		if self.read(at, address, word[:]) != nil {
			return nil, nil, syscall.EFAULT
		}
		pointer := binary.LittleEndian.Uint64(word[:])
		if pointer == 0 {
			return addresses, texts, 0
		}
		// the kernel's longest single argument
		text, errno := self.text(at, pointer, 128*1024)
		if errno != 0 {
			return nil, nil, errno
		}
		addresses = append(addresses, pointer)
		texts = append(texts, text)
		address += 8
	}
}

// A script's first line as the kernel reads it: its interpreter and one option, both empty for anything else.
func scriptLine(host string) (interpreter string, option string, err error) {
	file, err := os.Open(host)
	if err != nil {
		return "", "", err
	}
	defer file.Close()
	head := make([]byte, 256)
	count, err := io.ReadFull(file, head)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return "", "", err
	}
	line, ok := strings.CutPrefix(string(head[:count]), "#!")
	if !ok {
		return "", "", nil
	}
	line, _, _ = strings.Cut(line, "\n")
	interpreter, option, _ = strings.Cut(strings.Trim(line, " \t"), " ")
	if interpreter == "" {
		return "", "", syscall.ENOEXEC
	}
	return interpreter, strings.TrimSpace(option), nil
}
