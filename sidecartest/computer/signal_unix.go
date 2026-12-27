//go:build unix

package computer

import "syscall"

func sendSignal(pid int, signal syscall.Signal) error {
	return syscall.Kill(pid, signal)
}
