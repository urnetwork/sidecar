//go:build linux && ur_enclave

// The enclave's isolation for one private command (enclave_container_private.go, DESIGN-COMPUTE §37.16):
//
//	files     the daemon clones the container's whole mount tree (open_tree), detached and private, so nothing mounted
//	          here reaches the agents and nothing they mount later reaches the command. The agents' root and the command
//	          then work on the same files
//	start     ur, the measured binary, runs under the private shim's name with new user, PID, mount, IPC and UTS
//	          namespaces, in the container's network namespace and a cgroup leaf of its own. Its user namespace maps the
//	          container's range and is a sibling of the container's, so the container's root holds no capability in it
//	shim      it mounts a /proc of its own PID namespace, moves the clone onto its root and drops the enclave's own tree,
//	          then takes no_new_privs, no core dump and the containers' filter, and starts the program as PrivateUid with
//	          CAP_DAC_OVERRIDE alone. The shim is the PID namespace's first process: its end is every process's
//	pipes     the outputs' and the values' pipes belong to PrivateUid, so /dev/fd/<n> opens for it
//
// Every step that fails ends the shim before the program starts. It needs open_tree, move_mount and fsopen (5.2) and
// mount_setattr (5.12), which cgroup.kill's kernel (5.14) has.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// argv[0] of the process that readies a private command's namespaces.
const enclavePrivateShimName = "ur-enclave-private"

// Takes the process over when it runs as the private command's shim, before anything else of ur runs.
func init() {
	if filepath.Base(os.Args[0]) == enclavePrivateShimName {
		os.Exit(enclavePrivateShimMain(os.Args[1:]))
	}
}

var _ EnclaveContainerPrivateSystem = (*enclaveContainerLinuxSystem)(nil)

// One started private command: its process and what the daemon copies for it.
type enclavePrivateProcess struct {
	*enclaveContainerLinuxProcess
	outputs sync.WaitGroup
	inputs  sync.WaitGroup
	writers []*os.File
	readers []*os.File
}

// Waits for the command, which ended everything it started, then for both outputs. A value it never read is dropped.
func (self *enclavePrivateProcess) Wait() (int, error) {
	code, err := self.enclaveContainerLinuxProcess.Wait()
	for _, writer := range self.writers {
		writer.Close()
	}
	self.inputs.Wait()
	self.outputs.Wait()
	for _, reader := range self.readers {
		reader.Close()
	}
	return code, err
}

// One pipe. The command's end belongs to uid outside, so the command can open it again by its descriptor's path, and
// blocks as programs expect. The daemon's end does not block a thread.
func enclavePrivatePipe(uid uint32, output bool) (theirs *os.File, ours *os.File, err error) {
	var ends [2]int
	if err := unix.Pipe2(ends[:], unix.O_CLOEXEC); err != nil {
		return nil, nil, err
	}
	theirEnd, ourEnd := ends[0], ends[1]
	if output {
		theirEnd, ourEnd = ends[1], ends[0]
	}
	err = errors.Join(unix.Fchown(theirEnd, int(uid), int(uid)), unix.SetNonblock(ourEnd, true))
	if err != nil {
		unix.Close(ends[0])
		unix.Close(ends[1])
		return nil, nil, err
	}
	return os.NewFile(uintptr(theirEnd), "private-command"), os.NewFile(uintptr(ourEnd), "private-daemon"), nil
}

// Runs work on a thread that joins nothing back: it may enter another mount namespace, and ends with its goroutine. No
// process of the daemon's was made on it (enclaveContainerStarter), so none ends with it.
func enclavePrivateThread(work func() error) error {
	done := make(chan error, 1)
	go func() {
		// never unlocked, so the thread ends here
		runtime.LockOSThread()
		done <- work()
	}()
	return <-done
}

// A detached copy of every mount of the container, as its first process sees them. Nothing propagates in or out.
func enclavePrivateTree(leaderPid int) (*os.File, error) {
	tree := -1
	err := enclavePrivateThread(func() error {
		target, err := unix.Open("/proc/"+strconv.Itoa(leaderPid)+"/ns/mnt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(target)
		if err := unix.Unshare(unix.CLONE_FS); err != nil {
			return err
		}
		if err := unix.Setns(target, unix.CLONE_NEWNS); err != nil {
			return err
		}
		tree, err = unix.OpenTree(unix.AT_FDCWD, "/", unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC|unix.AT_RECURSIVE)
		if err != nil {
			return err
		}
		return unix.MountSetattr(tree, "", unix.AT_EMPTY_PATH|unix.AT_RECURSIVE, &unix.MountAttr{Propagation: unix.MS_PRIVATE})
	})
	if err != nil {
		if 0 <= tree {
			unix.Close(tree)
		}
		return nil, fmt.Errorf("%w: the container's files for a private command: %w", ErrEnclaveContainerKernel, err)
	}
	return os.NewFile(uintptr(tree), "private-tree"), nil
}

// See EnclaveContainerPrivateSystem.
func (self *enclaveContainerLinuxSystem) RunPrivate(ctx context.Context, plan *EnclaveContainerPlan, command *EnclaveContainerPrivateCommand) (started EnclaveContainerProcess, err error) {
	if plan == nil || command == nil || command.LeaderPid <= 0 || command.Uid == 0 || plan.UidCount <= command.Uid || command.CgroupPath == "" {
		return nil, ErrEnclaveContainerRefused
	}
	uid := plan.UidBase + command.Uid
	theirs, process := []*os.File{}, &enclavePrivateProcess{}
	defer func() {
		for _, file := range theirs {
			file.Close()
		}
		if err != nil {
			for _, file := range append(process.writers, process.readers...) {
				file.Close()
			}
		}
	}()
	pipe := func(output bool) (*os.File, error) {
		theirEnd, ourEnd, err := enclavePrivatePipe(uid, output)
		if err != nil {
			return nil, err
		}
		theirs = append(theirs, theirEnd)
		if output {
			process.readers = append(process.readers, ourEnd)
		} else {
			process.writers = append(process.writers, ourEnd)
		}
		return theirEnd, nil
	}
	cmd := &exec.Cmd{Path: plan.UrPath, Env: command.Env, Dir: "/"}
	stdout, err := pipe(true)
	if err != nil {
		return nil, err
	}
	stderr, err := pipe(true)
	if err != nil {
		return nil, err
	}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	for range command.Values {
		value, err := pipe(false)
		if err != nil {
			return nil, err
		}
		cmd.ExtraFiles = append(cmd.ExtraFiles, value)
	}
	tree, err := enclavePrivateTree(command.LeaderPid)
	if err != nil {
		return nil, err
	}
	theirs = append(theirs, tree)
	cmd.ExtraFiles = append(cmd.ExtraFiles, tree)
	cmd.Args = append([]string{enclavePrivateShimName, strconv.Itoa(len(command.Values)), strconv.FormatUint(uint64(command.Uid), 10), plan.MachineName, "--"}, command.Argv...)
	ids := []syscall.SysProcIDMap{{ContainerID: 0, HostID: int(plan.UidBase), Size: int(plan.UidCount)}}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true, Pdeathsig: syscall.SIGKILL,
		Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWNS | unix.CLONE_NEWPID | unix.CLONE_NEWIPC | unix.CLONE_NEWUTS,
		UidMappings: ids, GidMappings: ids, GidMappingsEnableSetgroups: true,
		Credential: &syscall.Credential{},
	}
	process.enclaveContainerLinuxProcess = &enclaveContainerLinuxProcess{cmd: cmd}
	closeLeaf, err := self.execLeaf(command.CgroupPath, plan.ExecLimits, process.enclaveContainerLinuxProcess)
	if err != nil {
		return nil, err
	}
	defer closeLeaf()
	err = self.privateStarter.start(func() error {
		return enclaveContainerThreadInNetns(command.LeaderPid, func() error {
			// The tree and this namespace were both opened by the leader's pid. While it is still the container's first
			// process, neither can be another process's that took a freed pid.
			if leaderPid, err := self.Leader(plan); err != nil || leaderPid != command.LeaderPid {
				return errors.Join(ErrEnclaveContainerExited, err)
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			return cmd.Start()
		})
	})
	if err != nil {
		if cmd.Process != nil {
			process.Kill()
			process.enclaveContainerLinuxProcess.Wait()
		}
		os.Remove(process.cgroupPath)
		return nil, err
	}
	for i, output := range []io.Writer{command.Stdout, command.Stderr} {
		reader := process.readers[i]
		process.outputs.Add(1)
		go func() {
			defer process.outputs.Done()
			if _, err := io.Copy(output, reader); err != nil {
				// the caller takes no more, so nothing is left to run for
				process.Kill()
				io.Copy(io.Discard, reader)
			}
		}()
	}
	for i, value := range command.Values {
		writer, held := process.writers[i], append([]byte(nil), value...)
		process.inputs.Add(1)
		go func() {
			defer process.inputs.Done()
			defer clear(held)
			writer.Write(held)
			writer.Close()
		}()
	}
	return process, nil
}

// The shim's failure: a fixed step's name, never an argument.
func enclavePrivateShimFail(step string, err error) int {
	fmt.Fprintf(os.Stderr, "ur: the private command did not start: %s: %v\n", step, err)
	return enclaveSeccompShimFailed
}

// `<shim> <values> <uid> <hostname> -- /absolute/program [args...]`: readies the namespaces it was started in, then runs
// the program and exits with its code. The values' pipes are descriptors 3 on, the container's tree the one after them.
func enclavePrivateShimMain(args []string) int {
	if len(args) < 5 || args[3] != "--" || !filepath.IsAbs(args[4]) || os.Getpid() != 1 {
		return enclaveSeccompShimUsage
	}
	count, countErr := strconv.ParseUint(args[0], 10, 16)
	uid, uidErr := strconv.ParseUint(args[1], 10, 32)
	if countErr != nil || uidErr != nil || uid == 0 {
		return enclaveSeccompShimUsage
	}
	// no_new_privs and the program's start belong to one thread
	runtime.LockOSThread()
	tree := humanFirstDescriptor + int(count)
	unix.CloseOnExec(tree)
	for _, step := range []struct {
		name string
		do   func() error
	}{
		{name: "its files", do: func() error { return enclavePrivateRoot(tree) }},
		{name: "its host name", do: func() error { return unix.Sethostname([]byte(args[2])) }},
		// one byte: zero would still hand a core to a handler the kernel pipes it to, and one hands it to none
		{name: "its core limit", do: func() error { return unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 1, Max: 1}) }},
		{name: "its privileges", do: func() error { return unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) }},
		{name: "its filter", do: func() error { return enclaveSeccompInstall(EnclaveContainerSeccompProfile()) }},
	} {
		if err := step.do(); err != nil {
			return enclavePrivateShimFail(step.name, err)
		}
	}
	// The daemon's own empty input, since an agent may have put anything in place of the container's /dev/null
	cmd := &exec.Cmd{Path: args[4], Args: args[4:], Env: os.Environ(), Dir: "/", Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}
	for i := range int(count) {
		cmd.ExtraFiles = append(cmd.ExtraFiles, os.NewFile(uintptr(humanFirstDescriptor+i), "private-value"))
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(uid)}, AmbientCaps: []uintptr{unix.CAP_DAC_OVERRIDE}}
	if err := cmd.Start(); err != nil {
		return enclavePrivateShimFail("its program", err)
	}
	for _, file := range cmd.ExtraFiles {
		file.Close()
	}
	cmd.Wait()
	status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !ok {
		return enclaveSeccompShimFailed
	}
	if status.Signaled() {
		// a shell's code for a program a signal ended
		return 128 + int(status.Signal())
	}
	return status.ExitStatus()
}

// Makes the container's cloned tree this mount namespace's root, with a /proc of this PID namespace, and drops the tree
// the process started with. An agent's link in place of /proc is refused, not followed.
func enclavePrivateRoot(tree int) error {
	defer unix.Close(tree)
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return err
	}
	// before the first tree goes: the kernel gives a user namespace a new proc only while it sees a whole one
	fresh, err := unix.Fsopen("proc", unix.FSOPEN_CLOEXEC)
	if err != nil {
		return err
	}
	defer unix.Close(fresh)
	if err := unix.FsconfigCreate(fresh); err != nil {
		return err
	}
	proc, err := unix.Fsmount(fresh, unix.FSMOUNT_CLOEXEC, unix.MOUNT_ATTR_NOSUID|unix.MOUNT_ATTR_NODEV|unix.MOUNT_ATTR_NOEXEC)
	if err != nil {
		return err
	}
	defer unix.Close(proc)
	if err := unix.MoveMount(tree, "", unix.AT_FDCWD, "/", unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		return err
	}
	target, err := unix.Openat2(tree, "proc", &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return err
	}
	defer unix.Close(target)
	if err := unix.MoveMount(proc, "", target, "", unix.MOVE_MOUNT_F_EMPTY_PATH|unix.MOVE_MOUNT_T_EMPTY_PATH); err != nil {
		return err
	}
	if err := unix.Fchdir(tree); err != nil {
		return err
	}
	// the new root over the old one, which is then the mount at "." and goes whole
	if err := unix.PivotRoot(".", "."); err != nil {
		return err
	}
	if err := unix.Unmount(".", unix.MNT_DETACH); err != nil {
		return err
	}
	return unix.Chdir("/")
}
