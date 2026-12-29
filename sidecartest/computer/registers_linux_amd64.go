// Where amd64 keeps a program's system call: the number in rax, which the kernel puts aside as orig_rax for its answer,
// and the arguments in rdi, rsi, rdx, r10, r8 and r9. Its table is the oldest one still in use: beside each path's call in
// the -at form it has the form from before, which the C library, shells and package managers still make (oldCalls).

package computer

import (
	"encoding/binary"
	"syscall"

	"golang.org/x/sys/unix"
)

// A stopped thread's registers.
type registers syscall.PtraceRegs

const (
	callFstatat = unix.SYS_NEWFSTATAT
	// Where struct stat holds the owner.
	statOwnerOffset = 28
	// Whose table a call must come from: a program's int 0x80 is of the 32-bit one, whose numbers mean other calls.
	filterArchitecture = unix.AUDIT_ARCH_X86_64
	// Set in the numbers of a third table, x32's, which the kernel counts to the same architecture.
	x32Bit = 0x40000000
	// The page where programs from before the vdso read the clock.
	vsyscallPage = 0xffffffffff600000
)

// Answers x32's calls as a kernel without that table, and with them the numbers below zero, which are no call at all.
var filterOtherTable = []unix.SockFilter{
	{Code: unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, Jf: 1, K: x32Bit},
	{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)},
}

// The old calls that name files, each as its -at form reads. Of those the table has beside them, uselib has not been
// built in for years, and ustat and sysfs name no path.
var oldCalls = map[uint64]*oldCall{
	unix.SYS_OPEN:      {number: unix.SYS_OPENAT, arguments: []oldArgument{here(), from(0), from(1), from(2)}},
	unix.SYS_CREAT:     {number: unix.SYS_OPENAT, arguments: []oldArgument{here(), from(0), fixed(unix.O_CREAT | unix.O_WRONLY | unix.O_TRUNC), from(1)}},
	unix.SYS_STAT:      {number: unix.SYS_NEWFSTATAT, arguments: []oldArgument{here(), from(0), from(1), fixed(0)}},
	unix.SYS_LSTAT:     {number: unix.SYS_NEWFSTATAT, arguments: []oldArgument{here(), from(0), from(1), fixed(unix.AT_SYMLINK_NOFOLLOW)}},
	unix.SYS_ACCESS:    {number: unix.SYS_FACCESSAT, arguments: []oldArgument{here(), from(0), from(1)}},
	unix.SYS_READLINK:  {number: unix.SYS_READLINKAT, arguments: []oldArgument{here(), from(0), from(1), from(2)}},
	unix.SYS_GETDENTS:  {number: unix.SYS_GETDENTS64, arguments: []oldArgument{from(0), from(1), from(2)}},
	unix.SYS_MKDIR:     {number: unix.SYS_MKDIRAT, arguments: []oldArgument{here(), from(0), from(1)}},
	unix.SYS_MKNOD:     {number: unix.SYS_MKNODAT, arguments: []oldArgument{here(), from(0), from(1), from(2)}},
	unix.SYS_RMDIR:     {number: unix.SYS_UNLINKAT, arguments: []oldArgument{here(), from(0), fixed(unix.AT_REMOVEDIR)}},
	unix.SYS_UNLINK:    {number: unix.SYS_UNLINKAT, arguments: []oldArgument{here(), from(0), fixed(0)}},
	unix.SYS_RENAME:    {number: unix.SYS_RENAMEAT, arguments: []oldArgument{here(), from(0), here(), from(1)}},
	unix.SYS_LINK:      {number: unix.SYS_LINKAT, arguments: []oldArgument{here(), from(0), here(), from(1), fixed(0)}},
	unix.SYS_SYMLINK:   {number: unix.SYS_SYMLINKAT, arguments: []oldArgument{from(0), here(), from(1)}},
	unix.SYS_CHMOD:     {number: unix.SYS_FCHMODAT, arguments: []oldArgument{here(), from(0), from(1)}},
	unix.SYS_CHOWN:     {number: unix.SYS_FCHOWNAT, arguments: []oldArgument{here(), from(0), from(1), from(2), fixed(0)}},
	unix.SYS_LCHOWN:    {number: unix.SYS_FCHOWNAT, arguments: []oldArgument{here(), from(0), from(1), from(2), fixed(unix.AT_SYMLINK_NOFOLLOW)}},
	unix.SYS_UTIME:     {number: unix.SYS_UTIMENSAT, arguments: []oldArgument{here(), from(0), from(1), fixed(0)}},
	unix.SYS_UTIMES:    {number: unix.SYS_UTIMENSAT, arguments: []oldArgument{here(), from(0), from(1), fixed(0)}},
	unix.SYS_FUTIMESAT: {number: unix.SYS_UTIMENSAT, arguments: []oldArgument{from(0), from(1), from(2), fixed(0)}},
}

var oldClocks = []uint32{unix.SYS_TIME}

// The calls that make a process and take no flags, with the flags they stand for.
var oldForks = map[uint64]uint64{unix.SYS_FORK: 0, unix.SYS_VFORK: unix.CLONE_VFORK | unix.CLONE_VM}

// The program's folder, where the old form has no other to start from.
func here() oldArgument {
	return fixed(unix.AT_FDCWD & 0xffffffff)
}

func from(place int) oldArgument {
	return oldArgument{place: place}
}

func fixed(value uint64) oldArgument {
	return oldArgument{place: noPlace, value: value}
}

func (self *registers) number() uint64 {
	// the kernel reads no more of it
	return uint64(uint32(self.Orig_rax))
}

func (self *registers) argument(i int) uint64 {
	return *self.at(i)
}

func (self *registers) setArgument(i int, value uint64) {
	*self.at(i) = value
}

func (self *registers) at(i int) *uint64 {
	return [callArgumentCount]*uint64{&self.Rdi, &self.Rsi, &self.Rdx, &self.R10, &self.R8, &self.R9}[i]
}

func (self *registers) result() int64 {
	return int64(self.Rax)
}

func (self *registers) setResult(result int64) {
	self.Rax = uint64(result)
}

func (self *registers) stack() uint64 {
	return self.Rsp
}

// Gives back what the program had at the start of its call. The number is part of it: the kernel makes a call that a
// signal broke off again by it.
func (self *registers) restore(made *registers) {
	*self = *made
}

// Has the program make its call again, from what restore gave back.
func (self *registers) again(made *registers) {
	self.Rip = made.Rip - 2
	self.Rax = made.Orig_rax
}

// Sets the registers of a thread at the start of a call, with another call's number; -1 is none, and the thread goes on
// with what the registers hold as the answer.
func (self *supervisor) setCall(at *follower, registers *registers, number int32) {
	numbered := *registers
	numbered.Orig_rax = uint64(int64(number))
	self.setRegisters(at, &numbered)
}

// Answers a read of the clock that only an older table has, and says whether it was one: time, and gettimeofday from the
// vsyscall page, whose calls the kernel makes in the program's place and stops at no end of.
func (self *supervisor) oldClock(at *follower, asked *asked) bool {
	page := asked.registers.Rip&^0xfff == vsyscallPage
	number := asked.registers.number()
	if number != unix.SYS_TIME && !(page && number == unix.SYS_GETTIMEOFDAY) {
		return false
	}
	now := self.computer.Now()
	result := now.Unix()
	answers := [][]byte{binary.LittleEndian.AppendUint64(nil, uint64(now.Unix()))}
	if number == unix.SYS_GETTIMEOFDAY {
		result = 0
		// and the time zone, which no program sets
		answers = [][]byte{binary.LittleEndian.AppendUint64(answers[0], uint64(now.Nanosecond()/1000)), make([]byte, 8)}
	}
	for i, data := range answers {
		if address := asked.argument[i]; address != 0 && self.write(at, address, data) != nil {
			result = -int64(syscall.EFAULT)
		}
	}
	self.answer(at, asked, result)
	return true
}

// Where an entry of a folder's list, length bytes long, holds its kind: getdents' was added at the end.
func entryKindOffset(number uint64, length int) int {
	if number == unix.SYS_GETDENTS {
		return length - 1
	}
	return entryKind
}
