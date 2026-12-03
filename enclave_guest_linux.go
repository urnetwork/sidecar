//go:build linux && ur_enclave

// What `ur enclave boot` does to its own process before it makes a key (enclave_guest.go), on the enclave's leg alone:
// no core dump and no ptrace by another user, so the incarnation's keys, which live in this process's memory, never
// reach a file or another process of the host's (PR_SET_DUMPABLE 0 and RLIMIT_CORE 0), and the image's own identity,
// read from what was measured with it: the payload root hash the kernel command line names (ENC-M14-16's image boots
// a verity root whose hash rides its measured command line).

package sidecar

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// The kernel's command line, as /proc gives it.
const enclaveGuestCmdlinePath = "/proc/cmdline"

// Takes this process out of core dumps and other users' ptrace; an error where the kernel refuses either, which ends
// the boot before any key exists.
func EnclaveGuestHarden() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("%w: PR_SET_DUMPABLE: %w", ErrEnclaveBootFailed, err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("%w: RLIMIT_CORE: %w", ErrEnclaveBootFailed, err)
	}
	return nil
}

// The image's identity: version, ur's own, and the payload root hash the kernel command line names, nil where it names
// none (a development image, or a room, whose B the device takes on its provider's terms).
func EnclaveGuestImageOf(version string) (*EnclaveGuestImage, error) {
	cmdline, err := os.ReadFile(enclaveGuestCmdlinePath)
	if err != nil {
		return nil, fmt.Errorf("%w: the kernel command line: %w", ErrEnclaveBootFailed, err)
	}
	return &EnclaveGuestImage{Version: version, PayloadRootSha256: ParseEnclaveGuestCmdlineRootHash(string(cmdline))}, nil
}
