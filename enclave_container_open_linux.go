//go:build linux && (ur_enclave || sidecar_testhooks)

// How the daemon opens a path beneath its container's root (enclave_container_linux.go's header), apart from the rest
// of the enclave's system, so a test of the enclave profile's file tools opens with it too.
package sidecar

import (
	"os"

	"golang.org/x/sys/unix"
)

// Opens name beneath root, a container's root (RootHandle), as openat2 with RESOLVE_IN_ROOT resolves it: an absolute
// link, a .. and a link to one all stay inside, and a /proc magic link is refused, so a link an agent planted
// resolves inside the container whatever it names. flags are open(2)'s; O_CLOEXEC is added.
func EnclaveContainerOpenInRoot(root *os.File, name string, flags int, mode uint32) (*os.File, error) {
	return enclaveContainerOpenAt(root, name, flags, mode, 0)
}

// File tools can additionally refuse mount boundaries and aliases while
// keeping the container's root and magic-link policy on every open.
func enclaveContainerOpenAt(root *os.File, name string, flags int, mode uint32, extra uint64) (*os.File, error) {
	raw, err := root.SyscallConn()
	if err != nil {
		return nil, err
	}
	fd := -1
	openErr := error(nil)
	if err := raw.Control(func(rootFd uintptr) {
		fd, openErr = unix.Openat2(int(rootFd), name, &unix.OpenHow{
			Flags:   uint64(flags) | unix.O_CLOEXEC,
			Mode:    uint64(mode),
			Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS | extra,
		})
	}); err != nil {
		return nil, err
	}
	if openErr != nil {
		return nil, &os.PathError{Op: "openat2", Path: name, Err: openErr}
	}
	return os.NewFile(uintptr(fd), name), nil
}
