//go:build linux && (ur_enclave || sidecar_testhooks) && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The guest daemon supplies this host only after the measured agents'
// container is running. There is no desktop or generic process adapter. A
// test build has it too, so a world's room takes a command as a release's does.
package sidecar

import (
	"context"
	"crypto/hpke"
	"errors"
	"io"
	"os"
	"syscall"

	"github.com/creack/pty"
)

// A fixed guest boot, approved container and liveness check.
type sshGuestCommands struct {
	binding   *EnclaveSshBinding
	container *EnclaveContainer
	leader    int
	mark      func()
}

// Connect command handling to the running guest. The resulting handler
// cannot be reattached to a replacement namespace, role or incarnation.
func (self *EnclaveSshBinding) installCommands(container *EnclaveContainer, mark func()) error {
	if self == nil || self.bridge == nil || !self.bridge.enclave || container == nil || container.plan == nil || container.plan.Role != EnclaveContainerRoleAgents ||
		container.plan.ExecCgroupPath == "" || mark == nil {
		return ErrSshCommandRefused
	}
	if _, ok := container.runtime.(*enclaveNspawnRuntime); !ok {
		return ErrSshCommandRefused
	}
	leader, err := container.runningLeader()
	if err != nil || leader <= 0 {
		return ErrSshCommandRefused
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.commands != nil || self.local == nil || !self.local.active() || self.guest == nil || self.host == nil || self.host.incarnation == 0 {
		return ErrSshCommandRefused
	}
	self.commands = &sshGuestCommands{binding: self, container: container, leader: leader, mark: mark}
	return nil
}

// A container restart and a change of identity both end the session.
func (self *sshGuestCommands) ready(user, operation string) bool {
	if self == nil || self.binding == nil || self.binding.local == nil || !self.binding.local.active() || self.container == nil ||
		user != "root" && user != "agent" || !sshEffectOperation(operation) || operation == "private" && (user != "agent" || !self.container.takesPrivate()) {
		return false
	}
	leader, err := self.container.runningLeader()
	return err == nil && leader == self.leader
}

// A root session belongs to the authenticated guest itself. It gets
// its own process group and cgroup, a fixed directory and a fresh
// environment. No agent call, management payload or forwarded stream
// can select this path. Agent commands must use the container shim.
func (self *sshGuestCommands) start(ctx context.Context, op *sshOperation, spec *EnclaveContainerExec) (EnclaveContainerProcess, error) {
	if !self.ready(op.user, op.operation) || ctx.Err() != nil {
		return nil, ErrSshCommandRefused
	}
	if op.user == "agent" {
		return self.container.Exec(ctx, spec)
	}
	if op.user != "root" || spec.Dir != "" || self.container.plan.ExecCgroupPath == "" {
		return nil, ErrSshCommandRefused
	}
	return self.container.system.Run(ctx, &EnclaveContainerCommand{
		Argv: spec.Argv, Env: spec.Env, Stdin: spec.Stdin, Stdout: spec.Stdout, Stderr: spec.Stderr,
		CgroupPath: self.container.plan.ExecCgroupPath, CgroupLeaf: true, terminal: spec.terminal,
	})
}

// The shell owns a fresh terminal. A command receives only the input
// authenticated with its purpose. Neither inherits the daemon’s files.
func (self *sshGuestCommands) run(ctx context.Context, op *sshOperation, streams *sshCommandStreams) (uint32, error) {
	if !self.ready(op.user, op.operation) || !streams.current() {
		return 0, ErrSshCommandRefused
	}
	if op.operation == "private" {
		return self.runPrivate(ctx, op, streams)
	}
	spec := &EnclaveContainerExec{User: "root", Env: []string{"PATH=" + self.container.plan.ExecSearchPath, "LANG=C.UTF-8", "TERM=xterm-256color"}, Dir: op.exec.Cwd, Stdin: streams.input, Stdout: streams.output, Stderr: streams.stderr}
	var master, slave *os.File
	switch op.operation {
	case "exec":
		spec.Argv = []string{"/bin/sh", "-c", op.exec.Command}
	case "shell":
		var err error
		master, slave, err = pty.Open()
		if err != nil {
			return 0, ErrSshCommandRefused
		}
		defer master.Close()
		defer slave.Close()
		if !sshGuestSize(master, op.shell) {
			return 0, ErrSshCommandRefused
		}
		spec.Argv = []string{"/bin/sh", "-i"}
		spec.terminal = true
		spec.Stdin, spec.Stdout, spec.Stderr = slave, slave, slave
	default:
		return 0, ErrSshCommandRefused
	}
	self.mark()
	if !streams.current() {
		return 0, ErrSshCommandRefused
	}
	process, err := self.start(ctx, op, spec)
	// again once it runs, which may be after the egress moved to none (EnclaveInputWatch)
	self.mark()
	if err != nil || process == nil {
		return 0, ErrSshCommandRefused
	}
	if op.egress != "" {
		return streams.wait(ctx, op, process)
	}
	finish, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { process.Kill() })
	defer stop()
	var sent chan error
	if master != nil {
		slave.Close()
		sent = make(chan error, 1)
		go func() {
			_, err := io.Copy(streams.output, master)
			if err != nil && !errors.Is(err, syscall.EIO) {
				process.Kill()
			}
			sent <- err
		}()
		go func() {
			_, err := io.Copy(master, streams.input)
			if err != nil && finish.Err() == nil {
				process.Kill()
			}
		}()
		go func() {
			for {
				select {
				case <-finish.Done():
					return
				case size := <-streams.sizes:
					if !streams.current() || !sshGuestSize(master, size) {
						process.Kill()
						return
					}
				}
			}
		}()
	}
	code, err := process.Wait()
	cancel()
	// The process’ cgroup may still contain a background child.
	process.Kill()
	if sent != nil {
		if outputErr := <-sent; outputErr != nil && !errors.Is(outputErr, syscall.EIO) {
			return 0, ErrSshCommandRefused
		}
	}
	if err != nil || code < 0 || code > 255 || ctx.Err() != nil || !streams.current() {
		return 0, ErrSshCommandRefused
	}
	return uint32(code), nil
}

// Only the enclave's own ReaderKey opens a value sealed to this machine.
// The daemon keeps its private half, outside the agents' container.
func (self *sshGuestCommands) privateKey(readerSha256 []byte) (hpke.PrivateKey, error) {
	owner := self.binding.bridge.owner
	if owner == nil || owner.settings == nil {
		return nil, ErrSshCommandRefused
	}
	return (&deviceSealSidecarHost{sidecar: owner, gkmSettings: owner.settings.Gkm}).ownPrivateKey(readerSha256)
}

// A command with a person's values runs beside the container and never in
// it (§37.16). Its limit, its loss and its end all end what it started.
func (self *sshGuestCommands) runPrivate(ctx context.Context, op *sshOperation, streams *sshCommandStreams) (uint32, error) {
	if len(op.values) != int(op.private.count) {
		return 0, ErrSshCommandRefused
	}
	self.mark()
	if !streams.current() {
		return 0, ErrSshCommandRefused
	}
	process, err := self.container.ExecPrivate(ctx, &EnclaveContainerPrivate{
		Argv:   []string{harnessBashShellPath, harnessBashShellFlag, op.exec.Command},
		Env:    []string{harnessBashHome, "PATH=" + self.container.plan.ExecSearchPath, "LANG=C.UTF-8", "TERM=dumb"},
		Values: op.values, Stdout: streams.output, Stderr: streams.stderr,
	})
	if err != nil || process == nil {
		return 0, ErrSshCommandRefused
	}
	return streams.wait(ctx, op, process)
}

// Set only sizes representable without wrapping the kernel fields.
func sshGuestSize(master *os.File, size sshShellSize) bool {
	return size.valid() && pty.Setsize(master, &pty.Winsize{Cols: uint16(size.Cols), Rows: uint16(size.Rows)}) == nil
}
