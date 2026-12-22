//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The agents' profile cannot route a command through the daemon, even
// before the container starts or while it shuts down.
package sidecar

import (
	"context"
	"testing"
)

// No live container, stale sponsor, concurrent start or stale stop
// can run or select a host command.
func TestHarnessEnclaveRoleLifetime(t *testing.T) {
	ctx := t.Context()
	role := &enclaveHarnessRole{}
	target := &Harness{container: role}
	if target.profile() != HarnessProfileEnclave {
		t.Fatal("an unstarted enclave selected local tools")
	}
	spec := &EnclaveContainerExec{Argv: []string{"fixture"}}
	if _, err := role.Exec(ctx, spec); err == nil {
		t.Fatal("ran before startup")
	}
	allowed, marked := false, false
	container := newTestHarnessBashContainer()
	container.onExec = func(*EnclaveContainerExec) error {
		if !allowed || !marked {
			t.Fatal("ran before checking authority and marking input")
		}
		return nil
	}
	service := &enclaveHarnessService{
		ctx: ctx, container: container, mark: func() { marked = true },
		check: func(context.Context) error {
			if !allowed {
				return ErrEnclaveSettingsUnavailable
			}
			return nil
		},
	}
	stop, err := role.start(service)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := role.start(service); err == nil {
		t.Fatal("second start")
	}
	if _, err := role.Exec(ctx, spec); err == nil || marked {
		t.Fatal("invalid sponsor reached a tool")
	}
	allowed = true
	process, err := role.Exec(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := process.Kill(); err != nil {
		t.Fatal(err)
	}
	process.Wait()
	stop()
	if _, err := role.Exec(ctx, spec); err == nil || len(container.execs) != 1 {
		t.Fatal("ran after shutdown")
	}
}

// A later incarnation and a replacement bootstrap must both disarm
// the old container before the next process starts.
func TestHarnessEnclaveRoleSettings(t *testing.T) {
	device, id := NewId(), NewId()
	host := &sshEnclaveInstance{id: id, device: device, incarnation: 2, bootstrap: []byte("provisioned")}
	last := &EnclaveProvisionState{Incarnation: host.incarnation, SidecarId: &device, Bootstrap: host.bootstrap}
	settings := &EnclaveDaemonSponsorSettings{
		Enclave: &EnclaveSettingsFile{Role: "agents", EnclaveId: id, Incarnations: []*EnclaveProvisionState{last}},
		Harness: &MemberHarnessConfigRead{Source: MemberHarnessConfigSourceMissing},
	}
	if err := host.checkSponsorSettings(settings); err != nil {
		t.Fatal(err)
	}
	last.Bootstrap = []byte("replacement")
	if err := host.checkSponsorSettings(settings); err == nil {
		t.Fatal("replacement bootstrap")
	}
	last.Bootstrap = host.bootstrap
	settings.Enclave.Incarnations = append(settings.Enclave.Incarnations, &EnclaveProvisionState{Incarnation: 3})
	if err := host.checkSponsorSettings(settings); err == nil {
		t.Fatal("superseded guest")
	}
}

// DUE-27. The daemon's role forwards commands to the container it serves, so a
// repository in that container is looked for as in any other. Asking the role
// itself left every enclave without its repository's tests, checks and later
// checkouts, since the role is no container.
func TestHarnessEnclaveRoleHoldsServedRepository(t *testing.T) {
	role := &enclaveHarnessRole{}
	if harnessHoldsRepository(role) {
		t.Fatal("an unstarted enclave holds a repository")
	}
	for _, item := range []struct {
		container HarnessContainer
		holds     bool
	}{
		{container: newTestHarnessBashContainer()},
		{container: &EnclaveContainer{}, holds: true},
	} {
		service := &enclaveHarnessService{ctx: t.Context(), container: item.container, mark: func() {}, check: func(context.Context) error { return nil }}
		stop, err := role.start(service)
		if err != nil {
			t.Fatal(err)
		}
		if held := harnessHoldsRepository(role); held != item.holds {
			t.Fatalf("a role over %T holds a repository: %t", item.container, held)
		}
		stop()
	}
	if harnessHoldsRepository(role) {
		t.Fatal("a stopped enclave holds a repository")
	}
}
