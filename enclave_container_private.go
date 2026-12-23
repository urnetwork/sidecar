//go:build !ios_extension && !sidecar_http

// One command that holds a person's private values, beside the agents' container (DESIGN-COMPUTE §37.16, D-HUMAN-3).
// It sees the container's files and its network, and nothing else of it is shared:
//
//	user        PrivateUid, a user of the container's own range that no service or agent there runs as. Its one
//	            capability lets it read and write the container's files as the agents' root does
//	namespaces  its own user, PID, mount, IPC and UTS namespaces, so no process of the agents' can trace it, or read its
//	            memory, environment or descriptors, even as root of the container's user namespace
//	values      each on its own pipe from descriptor 3, never in its argument list, its environment or a file
//	end         its first process's end, a kill or a passed limit ends everything it started
//
// Only a system that can hold all of it implements EnclaveContainerPrivateSystem. Every other one, and gVisor's runtime,
// refuses the command: it never runs in the container instead.
package sidecar

import (
	"context"
	"fmt"
	"io"
	"path"
)

// Whether uid is one of a container's own users, of which it has count, and not its root.
func enclavePrivateUidOk(uid uint32, count uint32) bool {
	return 0 < uid && uid < count
}

// One private command. It takes no terminal and no standard input.
type EnclaveContainerPrivate struct {
	// The program, an absolute path in the container, and its arguments. They hold descriptor paths and no value.
	Argv []string
	// Exactly the environment it gets, as EnclaveContainerExec's. No value is in it.
	Env []string
	// The values, in the order of their descriptors from 3. The caller keeps and clears them; the system keeps none
	// once the process has ended.
	Values [][]byte
	Stdout io.Writer
	Stderr io.Writer
}

// What the system runs: the command and where it is held.
type EnclaveContainerPrivateCommand struct {
	EnclaveContainerPrivate
	// The container's first process, whose files and network the command sees.
	LeaderPid int
	// The command's user and group in the container's own ids.
	Uid uint32
	// The cgroup beneath which the command gets a leaf of its own, under the container's limits.
	CgroupPath string
}

// A system that isolates a private command from the container's own processes. RunPrivate fails with nothing started
// wherever a part of that isolation is missing.
type EnclaveContainerPrivateSystem interface {
	RunPrivate(ctx context.Context, plan *EnclaveContainerPlan, command *EnclaveContainerPrivateCommand) (EnclaveContainerProcess, error)
}

// Whether this container can take a private command at all: the agents', under nspawn, on a system that isolates one,
// with the private commands' user among its own. One that has fewer users runs as before and refuses the command.
func (self *EnclaveContainer) takesPrivate() bool {
	if self == nil || self.plan == nil || self.plan.Role != EnclaveContainerRoleAgents || self.plan.ExecCgroupPath == "" {
		return false
	}
	_, nspawn := self.runtime.(*enclaveNspawnRuntime)
	_, isolates := self.system.(EnclaveContainerPrivateSystem)
	return nspawn && isolates && enclavePrivateUidOk(self.settings.PrivateUid, self.plan.UidCount)
}

// Starts a private command beside the running container. The caller waits for it, or kills it and waits.
func (self *EnclaveContainer) ExecPrivate(ctx context.Context, spec *EnclaveContainerPrivate) (EnclaveContainerProcess, error) {
	if spec == nil || len(spec.Argv) == 0 || !path.IsAbs(spec.Argv[0]) || spec.Stdout == nil || spec.Stderr == nil {
		return nil, fmt.Errorf("%w: a private command needs its program and both outputs", ErrEnclaveContainerRefused)
	}
	if !self.takesPrivate() {
		return nil, fmt.Errorf("%w: this container's system isolates no private command", ErrEnclaveContainerUnsupported)
	}
	leaderPid, err := self.runningLeader()
	if err != nil {
		return nil, err
	}
	env, err := (&EnclaveContainerExec{Env: spec.Env}).environment(self.plan.ExecSearchPath)
	if err != nil {
		return nil, err
	}
	command := &EnclaveContainerPrivateCommand{EnclaveContainerPrivate: *spec, LeaderPid: leaderPid, Uid: self.settings.PrivateUid, CgroupPath: self.plan.ExecCgroupPath}
	command.Env = env
	// as Exec marks its commands
	self.input.Mark()
	defer self.input.Mark()
	return self.system.(EnclaveContainerPrivateSystem).RunPrivate(ctx, self.plan, command)
}
