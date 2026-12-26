//go:build linux && ur_enclave

// The root of an enclave's container. Its owners on disk are 0 and up, the same for every container, and the container's
// processes run as the plan's range (UidBase, UidCount), so something between the two maps them. An overlay takes no
// ID-mapped mount: mount_setattr answers EINVAL on the enclave's 6.12, and nspawn's --private-users-ownership=map ends
// there. Its layers take one. So the image's root and the scratch volume's folder are each mapped to the range, the
// overlay is laid over the two, and nspawn finds a root that already has its owners.
//
// Whoever makes a file in a mapped mount has to have an id in its range, which the daemon's root has not: the kernel
// refuses the overlay's own work folder with EOVERFLOW and mounts it read-only, with one line in its log and no error.
// So the overlay is mounted, and every file of the daemon's in a container's root is made, as the range's root
// (enclaveContainerAsRoot).

package sidecar

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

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

// A user namespace with the plan's range, held by the file alone.
func enclaveContainerUserNamespace(plan *EnclaveContainerPlan) (*os.File, error) {
	// the child is traced from its exec on and never let go, so it runs nothing. Its tracer is this thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ids := []syscall.SysProcIDMap{{ContainerID: 0, HostID: int(plan.UidBase), Size: int(plan.UidCount)}}
	holder, err := os.StartProcess("/proc/self/exe", []string{"ur"}, &os.ProcAttr{Sys: &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER, UidMappings: ids, GidMappings: ids, Ptrace: true, Pdeathsig: syscall.SIGKILL,
	}})
	if err != nil {
		return nil, err
	}
	defer func() {
		holder.Kill()
		holder.Wait()
	}()
	return os.Open("/proc/" + strconv.Itoa(holder.Pid) + "/ns/user")
}

// Attaches source at target with its owners mapped to namespace's range. What is mounted beneath source is not taken.
func enclaveContainerMapMount(source string, target string, namespace *os.File, flags uint64) error {
	if err := os.MkdirAll(target, 0o700); err != nil {
		return err
	}
	tree, err := unix.OpenTree(unix.AT_FDCWD, source, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
	if err != nil {
		return &os.PathError{Op: "open_tree", Path: source, Err: err}
	}
	defer unix.Close(tree)
	// private, since what is unmounted beneath a shared copy goes from its source as well, the container's root with it
	if err := unix.MountSetattr(tree, "", unix.AT_EMPTY_PATH, &unix.MountAttr{
		Attr_set: unix.MOUNT_ATTR_IDMAP | flags, Propagation: unix.MS_PRIVATE, Userns_fd: uint64(namespace.Fd()),
	}); err != nil {
		return &os.PathError{Op: "map the owners of", Path: source, Err: err}
	}
	if err := unix.MoveMount(tree, "", unix.AT_FDCWD, target, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		return &os.PathError{Op: "move_mount", Path: target, Err: err}
	}
	return nil
}

// Mounts the overlay of the image's root, read-only, and the scratch volume's upper layer at the plan's root, each layer
// mapped to the plan's range. The layers' own mounts are gone when it returns: the overlay holds what it needs of them.
func enclaveContainerMountRoot(plan *EnclaveContainerPlan) (returnErr error) {
	namespace, err := enclaveContainerUserNamespace(plan)
	if err != nil {
		return fmt.Errorf("the range's user namespace: %w", err)
	}
	defer namespace.Close()
	lower, state := filepath.Join(plan.StatePath, "layers", "image"), filepath.Join(plan.StatePath, "layers", "scratch")
	detach := func() error {
		errs := []error{}
		for _, layer := range []string{lower, state} {
			if err := unix.Unmount(layer, unix.MNT_DETACH); err != nil && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOENT) {
				errs = append(errs, &os.PathError{Op: "unmount", Path: layer, Err: err})
			}
		}
		return errors.Join(errs...)
	}
	// what a daemon that ended in between left
	if err := detach(); err != nil {
		return err
	}
	defer func() {
		if returnErr = errors.Join(returnErr, detach()); returnErr != nil {
			unix.Unmount(plan.RootPath, unix.MNT_DETACH)
		}
	}()
	if err := enclaveContainerMapMount(plan.LowerPath, lower, namespace, unix.MOUNT_ATTR_RDONLY); err != nil {
		return err
	}
	// the upper layer and the work folder have to be in one mount
	if err := enclaveContainerMapMount(plan.StatePath, state, namespace, 0); err != nil {
		return err
	}
	upper, err := filepath.Rel(plan.StatePath, plan.UpperPath)
	if err != nil {
		return err
	}
	work, err := filepath.Rel(plan.StatePath, plan.WorkPath)
	if err != nil {
		return err
	}
	options := "lowerdir=" + lower + ",upperdir=" + filepath.Join(state, upper) + ",workdir=" + filepath.Join(state, work)
	return enclaveContainerAsRoot(plan.UidBase, plan.UidBase, func() error {
		return unix.Mount("overlay", plan.RootPath, "overlay", 0, options)
	})
}

// That the container's root is a mount and takes a file, which is removed again: an overlay that the kernel mounted
// read-only says so here, and nowhere else. Then makes what the plan's mounts go on, where the root has it not, since
// nspawn would make it as the daemon's root.
func enclaveContainerReadyRoot(plan *EnclaveContainerPlan) error {
	if mounted, err := enclaveContainerMounted(plan.RootPath); err != nil || !mounted {
		return errors.Join(fmt.Errorf("%w: its root isn't mounted", ErrEnclaveContainerKernel), err)
	}
	return enclaveContainerAsRoot(plan.UidBase, plan.UidBase, func() error {
		name := filepath.Join(plan.RootPath, ".ur-check-"+NewId().String())
		file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			_, err = file.Write([]byte{'1'})
			err = errors.Join(err, file.Close(), os.Remove(name))
		}
		if err != nil {
			return fmt.Errorf("%w: its root takes no file: %w", ErrEnclaveContainerKernel, err)
		}
		root, err := os.OpenFile(plan.RootPath, unix.O_PATH|unix.O_DIRECTORY, 0)
		if err != nil {
			return err
		}
		defer root.Close()
		for _, mount := range plan.Mounts {
			info, err := os.Stat(mount.Source)
			if err != nil {
				return err
			}
			if err := enclaveContainerMakeMountPoint(root, mount.Target, info.IsDir()); err != nil {
				return fmt.Errorf("a place for %s: %w", mount.Target, err)
			}
		}
		return nil
	})
}

// Makes target and the folders above it in root, where they are missing. The root holds what agents left in it, so every
// step resolves inside it, and a link of theirs that leads nowhere gives way.
func enclaveContainerMakeMountPoint(root *os.File, target string, directory bool) error {
	components := strings.Split(strings.Trim(target, "/"), "/")
	parentName := "."
	for i, component := range components {
		name := filepath.Join(components[:i+1]...)
		last := i == len(components)-1
		found, err := EnclaveContainerOpenInRoot(root, name, unix.O_PATH, 0)
		if err == nil {
			found.Close()
			parentName = name
			continue
		}
		if !errors.Is(err, unix.ENOENT) {
			return err
		}
		parent, err := EnclaveContainerOpenInRoot(root, parentName, unix.O_DIRECTORY|unix.O_RDONLY, 0)
		if err != nil {
			return err
		}
		fd := int(parent.Fd())
		if err = unix.Unlinkat(fd, component, 0); errors.Is(err, unix.ENOENT) {
			err = nil
		}
		if err == nil && (directory || !last) {
			err = unix.Mkdirat(fd, component, 0o755)
		} else if err == nil {
			err = unix.Mknodat(fd, component, unix.S_IFREG|0o644, 0)
		}
		parent.Close()
		if err != nil {
			return err
		}
		parentName = name
	}
	return nil
}
