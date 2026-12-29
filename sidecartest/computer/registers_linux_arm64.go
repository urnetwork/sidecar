// Where arm64 keeps a program's system call: the number in x8, the arguments and the answer from x0 on. Its table has
// each path's call in the -at form alone.

package computer

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// A stopped thread's registers.
type registers syscall.PtraceRegs

const (
	callFstatat = unix.SYS_FSTATAT
	// Where struct stat holds the owner.
	statOwnerOffset = 24
	// Whose table a call must come from.
	filterArchitecture = unix.AUDIT_ARCH_AARCH64
)

// None: the table is one.
var filterOtherTable []unix.SockFilter

// None: arm64 came after the -at forms.
var (
	oldCalls  = map[uint64]*oldCall{}
	oldClocks []uint32
	oldForks  = map[uint64]uint64{}
)

func (self *registers) number() uint64 {
	return self.Regs[8]
}

func (self *registers) argument(i int) uint64 {
	return self.Regs[i]
}

func (self *registers) setArgument(i int, value uint64) {
	self.Regs[i] = value
}

func (self *registers) result() int64 {
	return int64(self.Regs[0])
}

func (self *registers) setResult(result int64) {
	self.Regs[0] = uint64(result)
}

func (self *registers) stack() uint64 {
	return self.Sp
}

// Gives back what the program had at the start of its call.
func (self *registers) restore(made *registers) {
	self.Regs = made.Regs
}

// Has the program make its call again, from what restore gave back.
func (self *registers) again(made *registers) {
	self.Pc = made.Pc - 4
}

// Sets the registers of a thread at the start of a call, with another call's number; -1 is none, and the thread goes on
// with what the registers hold as the answer.
func (self *supervisor) setCall(at *follower, registers *registers, number int32) {
	self.setRegisters(at, registers)
	piece := unix.Iovec{Base: (*byte)(unsafe.Pointer(&number))}
	piece.SetLen(4)
	syscall.Syscall6(unix.SYS_PTRACE, unix.PTRACE_SETREGSET, uintptr(at.thread), unix.NT_ARM_SYSTEM_CALL, uintptr(unsafe.Pointer(&piece)), 0, 0)
}

// Answers a read of the clock that only an older table has, and says whether it was one.
func (self *supervisor) oldClock(*follower, *asked) bool {
	return false
}

// Where an entry of a folder's list, length bytes long, holds its kind.
func entryKindOffset(uint64, int) int {
	return entryKind
}
