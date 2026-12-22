//go:build !unix

package computer

import "syscall"

// No program runs here (supported), so there is nothing to signal. The packages that make a computer still compile.
func sendSignal(int, syscall.Signal) error {
	return supported()
}
