//go:build linux && (ur_enclave || sidecar_testhooks)

// Making files as the root of a container's range (enclave_container_root_linux.go says why).

package sidecar

import (
	"errors"
	"fmt"
	"runtime"

	"golang.org/x/sys/unix"
)

// Keeps the thread's capabilities when its file-system user changes (SECBIT_NO_SETUID_FIXUP), which x/sys does not name.
const enclaveContainerKeepCapabilities = 1 << 2

// Runs does as the file-system user uid and group gid, the root of a container's range, on a thread of its own. does
// opens and makes its files itself: a goroutine that it starts runs as the daemon. The thread is never unlocked, so it
// ends with the goroutine and nothing else ever runs on it. It gets its own ids back before, since the program's first
// thread doesn't end but is parked for good.
func enclaveContainerAsRoot(uid uint32, gid uint32, does func() error) error {
	ends := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		ends <- func() error {
			ownUid, ownGid := enclaveContainerFileIds()
			if ownUid == uid && ownGid == gid {
				return does()
			}
			if err := unix.Prctl(unix.PR_SET_SECUREBITS, enclaveContainerKeepCapabilities, 0, 0, 0); err != nil {
				return fmt.Errorf("keep the capabilities: %w", err)
			}
			err := enclaveContainerSetFileIds(uid, gid)
			if err == nil {
				err = does()
			}
			return errors.Join(err, enclaveContainerSetFileIds(ownUid, ownGid), unix.Prctl(unix.PR_SET_SECUREBITS, 0, 0, 0, 0))
		}()
	}()
	return <-ends
}

// The calling thread's file-system ids: setting -1 changes nothing and answers what is set.
func enclaveContainerFileIds() (uid uint32, gid uint32) {
	currentUid, _ := unix.SetfsuidRetUid(-1)
	currentGid, _ := unix.SetfsgidRetGid(-1)
	return uint32(currentUid), uint32(currentGid)
}

// Neither call answers an error, so both are read back.
func enclaveContainerSetFileIds(uid uint32, gid uint32) error {
	unix.SetfsgidRetGid(int(gid))
	unix.SetfsuidRetUid(int(uid))
	if setUid, setGid := enclaveContainerFileIds(); setUid != uid || setGid != gid {
		return fmt.Errorf("the thread's files are %d:%d's and not %d:%d's", setUid, setGid, uid, gid)
	}
	return nil
}
