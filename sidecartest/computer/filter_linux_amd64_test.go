package computer

import (
	"encoding/binary"
	"testing"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// What the filter does with a call of each of amd64's three tables, whichever of them this machine's kernel was built with.
func TestFilterKnowsItsTableFromTheOthers(t *testing.T) {
	for _, clock := range []bool{false, true} {
		raw := []bpf.RawInstruction{}
		for _, instruction := range filterOf(clock) {
			raw = append(raw, bpf.RawInstruction{Op: instruction.Code, Jt: instruction.Jt, Jf: instruction.Jf, K: instruction.K})
		}
		program, ok := bpf.Disassemble(raw)
		if !ok {
			t.Fatal("the filter holds an instruction that is none")
		}
		machine, err := bpf.NewVM(program)
		if err != nil {
			t.Fatal(err)
		}
		answer := func(architecture uint32, number uint32) uint32 {
			// the kernel's struct seccomp_data, in the order of bytes this machine for filters reads
			data := make([]byte, 64)
			binary.BigEndian.PutUint32(data, number)
			binary.BigEndian.PutUint32(data[4:], architecture)
			result, err := machine.Run(data)
			if err != nil {
				t.Fatal(err)
			}
			return uint32(result)
		}
		calls := append([]uint32{}, followed...)
		for number := range oldCalls {
			calls = append(calls, uint32(number))
		}
		clocks := append(append([]uint32{}, followedClock...), oldClocks...)
		if clock {
			calls = append(calls, clocks...)
		} else {
			for _, number := range clocks {
				if got := answer(unix.AUDIT_ARCH_X86_64, number); got != unix.SECCOMP_RET_ALLOW {
					t.Errorf("the clock's call %d of a computer with no clock of its own: got %#x", number, got)
				}
			}
		}
		for _, number := range calls {
			if got := answer(unix.AUDIT_ARCH_X86_64, number); got != unix.SECCOMP_RET_TRACE {
				t.Errorf("the call %d: got %#x, want it followed", number, got)
			}
		}
		for _, number := range append(calls, unix.SYS_READ, unix.SYS_GETPID) {
			if got := answer(unix.AUDIT_ARCH_X86_64, x32Bit|number); got != unix.SECCOMP_RET_ERRNO|uint32(unix.ENOSYS) {
				t.Errorf("the call %d of x32: got %#x, want ENOSYS", number, got)
			}
			if got := answer(unix.AUDIT_ARCH_I386, number); got != unix.SECCOMP_RET_KILL_PROCESS {
				t.Errorf("the call %d of the 32-bit table: got %#x, want the program's end", number, got)
			}
		}
		if got := answer(unix.AUDIT_ARCH_X86_64, unix.SYS_READ); got != unix.SECCOMP_RET_ALLOW {
			t.Errorf("read: got %#x, want it left alone", got)
		}
	}
}
