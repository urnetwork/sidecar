//go:build !ios_extension && !sidecar_http

package sidecar

// Which system runs a private command, and as which user (enclave_container_private.go).

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
)

// The noting system, with the isolation a private command needs. It runs nothing.
type enclaveContainerPrivateTestSystem struct {
	*enclaveContainerTestSystem
	private []*EnclaveContainerPrivateCommand
}

// Records the command and answers a process that never ends by itself.
func (self *enclaveContainerPrivateTestSystem) RunPrivate(ctx context.Context, plan *EnclaveContainerPlan, command *EnclaveContainerPrivateCommand) (EnclaveContainerProcess, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.private = append(self.private, command)
	return &enclaveContainerTestProcess{pid: 30, system: self.enclaveContainerTestSystem, done: make(chan struct{})}, nil
}

// A private command starts beside the running agents' container as a user of its own, and only on a system that
// isolates one: anywhere else it is refused and never becomes an ordinary command inside.
func TestEnclaveContainerExecPrivate(t *testing.T) {
	ctx := t.Context()
	container, plain, firewall := newEnclaveContainerTest(t, DefaultEnclaveContainerSettings().StartPollInterval)
	system := &enclaveContainerPrivateTestSystem{enclaveContainerTestSystem: plain}
	var stdout, stderr bytes.Buffer
	spec := func() *EnclaveContainerPrivate {
		return &EnclaveContainerPrivate{Argv: []string{"/bin/bash", "-c", "read < /dev/fd/3"}, Env: []string{"HOME=/root"}, Values: [][]byte{[]byte("synthetic plum")},
			Stdout: &stdout, Stderr: &stderr}
	}
	if err := container.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := container.ExecPrivate(ctx, spec()); !errors.Is(err, ErrEnclaveContainerUnsupported) || len(plain.runs) != 0 {
		t.Fatalf("a system that isolates nothing: %v, %d ordinary commands", err, len(plain.runs))
	}
	if err := container.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	container.system = system
	if _, err := container.ExecPrivate(ctx, spec()); !errors.Is(err, ErrEnclaveContainerState) {
		t.Fatalf("a stopped container: %v", err)
	}
	if err := container.Start(ctx); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*EnclaveContainerPrivate){
		"no program":        func(spec *EnclaveContainerPrivate) { spec.Argv = nil },
		"a relative one":    func(spec *EnclaveContainerPrivate) { spec.Argv[0] = "bash" },
		"no output":         func(spec *EnclaveContainerPrivate) { spec.Stdout = nil },
		"no error output":   func(spec *EnclaveContainerPrivate) { spec.Stderr = nil },
		"a bad environment": func(spec *EnclaveContainerPrivate) { spec.Env = []string{"HOME"} },
	} {
		changed := spec()
		change(changed)
		if _, err := container.ExecPrivate(ctx, changed); !errors.Is(err, ErrEnclaveContainerRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	process, err := container.ExecPrivate(ctx, spec())
	if err != nil || process.Pid() != 30 || len(system.private) != 1 || len(plain.runs) != 0 {
		t.Fatalf("the private command: %v, %d private and %d ordinary", err, len(system.private), len(plain.runs))
	}
	command := system.private[0]
	if command.LeaderPid != 100 || command.Uid != 60800 || command.CgroupPath != container.plan.ExecCgroupPath ||
		!slices.Equal(command.Env, []string{"HOME=/root", "PATH=" + container.plan.ExecSearchPath}) || !slices.Equal(command.Argv, spec().Argv) {
		t.Fatalf("what the system was asked: %+v", command)
	}
	for _, text := range append(slices.Clone(command.Argv), command.Env...) {
		if bytes.Contains([]byte(text), spec().Values[0]) {
			t.Fatal("a value reached the arguments or the environment")
		}
	}

	edit, err := NewEnclaveEditContainer(&EnclaveContainerArgs{System: system, Firewall: firewall, Clock: container.clock}, container)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := edit.ExecPrivate(ctx, spec()); !errors.Is(err, ErrEnclaveContainerUnsupported) {
		t.Errorf("the edit container took a private command: %v", err)
	}
	runsc := DefaultEnclaveContainerSettings()
	runsc.Runtime = EnclaveContainerRuntimeRunsc
	other, err := NewEnclaveContainer(&EnclaveContainerArgs{Settings: runsc, Role: EnclaveContainerRoleAgents, System: system, Firewall: firewall})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.ExecPrivate(ctx, spec()); !errors.Is(err, ErrEnclaveContainerUnsupported) {
		t.Errorf("gVisor's runtime took a private command: %v", err)
	}
}

// The private commands' user is one of the container's own and never its root. A container without that user starts and
// runs its agents' commands, and takes no private one.
func TestEnclaveContainerPrivateUser(t *testing.T) {
	ctx := t.Context()
	settings := DefaultEnclaveContainerSettings()
	settings.PrivateUid = 0
	if err := settings.check(); err == nil {
		t.Error("the settings let a private command run as the container's root")
	}
	for uid, allowed := range map[uint32]bool{1: true, 60800: true, 0xffff: true, 0x10000: false} {
		_, plain, firewall := newEnclaveContainerTest(t)
		system := &enclaveContainerPrivateTestSystem{enclaveContainerTestSystem: plain}
		settings := DefaultEnclaveContainerSettings()
		settings.PrivateUid = uid
		container, err := NewEnclaveContainer(&EnclaveContainerArgs{Settings: settings, Role: EnclaveContainerRoleAgents, System: system, Firewall: firewall})
		if err != nil {
			t.Fatalf("a container whose private user is %d: %v", uid, err)
		}
		if err := container.Start(ctx); err != nil {
			t.Fatalf("start the container whose private user is %d: %v", uid, err)
		}
		var output bytes.Buffer
		_, err = container.ExecPrivate(ctx, &EnclaveContainerPrivate{Argv: []string{"/bin/true"}, Stdout: &output, Stderr: &output})
		if allowed && (err != nil || len(system.private) != 1 || system.private[0].Uid != uid) {
			t.Errorf("the user %d: %v, ran %d", uid, err, len(system.private))
		}
		if !allowed && (!errors.Is(err, ErrEnclaveContainerUnsupported) || len(system.private) != 0) {
			t.Errorf("the user %d, which the container has not: %v, ran %d", uid, err, len(system.private))
		}
	}
}
