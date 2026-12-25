//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
)

// This device's log names a session that was not attached, and a link that may not be used, by id. An enclave's name is
// what its person calls it, which no log keeps (I-13).
func TestHarnessRemoteLogsIdsNotNames(t *testing.T) {
	const name = "enclave:garden studio"
	stateLock := sync.Mutex{}
	lines := []string{}
	log := &testToldLog{Logger: NewNoopLogger(), told: func(line string) {
		stateLock.Lock()
		defer stateLock.Unlock()
		lines = append(lines, line)
	}}
	one := func(what string, id Id) {
		t.Helper()
		stateLock.Lock()
		defer stateLock.Unlock()
		if len(lines) != 1 || !strings.Contains(lines[0], id.String()) || strings.Contains(lines[0], "garden") {
			t.Errorf("%s: the log says %q, want one line with %s and no name", what, lines, id)
		}
		lines = nil
	}

	unstarted := &Sidecar{settings: DefaultSidecarSettings(), log: log}
	control := unstarted.NewHarnessRemoteControl(t.Context())
	defer control.Close()
	session := Id{7}
	if _, err := control.open(t.Context(), &HarnessRemoteParams{Operation: "attach", Harness: name, Body: json.RawMessage(`{"session":"` + session.String() + `"}`)}); err == nil {
		t.Fatal("a session was attached on a sidecar that has not started")
	}
	one("a session that was not attached", session)

	world := newTestSshDevices(t)
	testHarnessManagementHost(t, world, false)
	host := &harnessManagementHost{name: name, core: &Sidecar{settings: &SidecarSettings{Ssh: world.local.settings}, log: log}, owners: map[*HarnessManagement]bool{}}
	var finished <-chan error
	host.open = func(ctx context.Context, target string) (*HarnessRemoteSession, error) {
		_, conn, done := world.connect(t)
		finished = done
		args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, Id{}, world.sign)
		if err != nil {
			return nil, err
		}
		args.targetName = target
		return newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	}
	management, err := host.acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	func() {
		host.lock.Lock()
		defer host.lock.Unlock()
		host.link.authorize = func(context.Context, HarnessAttachLink, Id) error { return ErrHarnessRpcRefused }
		if _, err := management.currentWithLock(t.Context()); !errors.Is(err, ErrHarnessRpcRefused) {
			t.Fatalf("a link that may not be used: %v", err)
		}
	}()
	one("a link that may not be used", world.desktop.sidecarId)
	management.Close()
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
}

// Where an enclave fails a proof, the person reads which one of theirs it is, and this device's log keeps the proof and no
// name: of a session that was not attached there, and of an agent that did not start there (I-13).
func TestHarnessRemoteLogsAnEnclavesRefusalWithoutItsName(t *testing.T) {
	const name = "enclave:garden studio"
	world := newTestRemoteChildParent(t)
	if err := world.client.WriteStatus(t.Context(), &AgentStatusWrite{Name: AgentName(world.parent.name), Status: &AgentStatus{
		State: AgentStateWorking, RunId: world.parent.run.Id(), Activity: "planning", Updated: world.cards.now(),
	}}); err != nil {
		t.Fatal(err)
	}
	world.reached = func() {}
	for cause, proof := range map[error]string{
		errSshEnclaveHostKey:       "its host key is not the one registered for it",
		ErrEnclaveEvidenceRefused:  "it gave no valid evidence for this session",
		ErrDeviceUnconsented:       ErrDeviceUnconsented.Error(),
		errAclEnclaveNoRule:        errAclEnclaveNoRule.Error(),
		errors.New("no way there"): "no way there",
	} {
		refused := sshEnclaveRefusal(name, cause)
		if named := strings.Contains(refused.Error(), "garden studio"); named != (refused != cause) {
			t.Errorf("the person reads %q", refused)
		}
		lines := []string{}
		log := &testToldLog{Logger: NewNoopLogger(), told: func(line string) { lines = append(lines, line) }}
		control := &HarnessRemoteControl{core: &Sidecar{log: log}}
		session := NewId()
		control.notAttached(session, "the host was not reached", refused)
		if len(lines) != 1 || !strings.Contains(lines[0], session.String()) || !strings.Contains(lines[0], proof) || strings.Contains(lines[0], "garden") {
			t.Errorf("%v: the log of an attach says %q", cause, lines)
		}
		world.refused = refused
		before := len(world.log.all())
		if child, err := world.harness.launchRemote(t.Context(), world.parent, world.target, &HarnessLaunchSpec{
			Name: "helper", Model: harnessTestModel, Instructions: "Summarize this task", Deadline: world.wrap,
		}); child != nil || err == nil {
			t.Fatalf("%v: a refused start gave a child, %v", cause, err)
		}
		if said := world.log.all()[before:]; !strings.Contains(said, "did not start") || !strings.Contains(said, proof) || strings.Contains(said, "garden") {
			t.Errorf("%v: the log of a start says %q", cause, said)
		}
	}
}
