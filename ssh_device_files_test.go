//go:build !ios_extension && !sidecar_http && !js

// End-to-end file editing on a real encrypted native session.

package sidecar

import (
	"context"
	"errors"
	"net"
	"testing"
)

// Keep the receiving editor's version map for the life of one authorized
// session. A fresh admission cannot write against a previous link's read.
func TestSshDeviceSessionEditsOnlyTheGrantedWorkspace(t *testing.T) {
	world := newTestSshDevices(t)
	host, workspace, agentId := testFileEditorHost(t)
	target, err := host.Harness()
	if err != nil {
		t.Fatal(err)
	}
	// The editor fixture owns the original device. Make the other
	// admitted device the caller for this exchange.
	world.server.local, world.local = world.local, world.server.local
	if host.Identity().SidecarId != world.server.local.device || host.Identity().NetworkId != world.server.local.network {
		t.Fatal("the workspace belongs to another enrollment")
	}
	caller, _, _ := newTestConnectionReplica(t, testConnectionStatusReplicaArgs{}, world.net.testConfigNet, world.net.member, world.desktop)
	world.server.flow = func(context.Context, net.Conn) (Id, AclSubject, error) {
		return world.local.network, AclSidecarSubject(world.local.device), nil
	}
	world.server.target, world.server.editor = target, host
	target.settings = DefaultHarnessSettings()
	target.clock = host.clock
	runId := NewId()
	target.agents[agentId].run = &HarnessRun{agentId: agentId, runId: runId}
	label := "device:" + world.server.local.device.String()
	const name = "notes.md"
	open := func() (fileOpenTarget, func()) {
		t.Helper()
		ctx, conn, done := world.connect(t)
		args, err := world.local.openSession(ctx, conn, world.server.local.device, runId, world.sign)
		if err != nil {
			t.Fatal(err)
		}
		args.OnOpen = func(session *HarnessRemoteSession) (func(), error) {
			return caller.AttachFileSession(label, session)
		}
		session, err := NewHarnessRemoteSession(ctx, args)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { session.Close() })
		file, err := caller.fileRouteTarget(fileSaveRoute{Host: label}, name, DefaultFileEditorSettings())
		if err != nil {
			t.Fatal(err)
		}
		return file, func() {
			session.Close()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
	}
	ctx := t.Context()
	first, closeFirst := open()
	before, err := first.read(ctx, name)
	if err != nil || string(before.data) != "before" {
		t.Fatalf("read = %+v, %v", before, err)
	}
	after, err := first.save(ctx, before, []byte("after"))
	if err != nil || after.token == before.token {
		t.Fatalf("save = %+v, %v", after, err)
	}
	closeFirst()
	if _, err := first.read(ctx, name); !errors.Is(err, ErrFileHostAway) {
		t.Fatalf("detached read = %v", err)
	}
	second, closeSecond := open()
	if _, err := second.save(ctx, after, []byte("blind")); !errors.Is(err, ErrFileVersionChanged) {
		t.Fatalf("save with a version from another grant = %v", err)
	}
	closeSecond()
	if data, _, err := workspace.ReadFile(name, 1024); err != nil || string(data) != "after" {
		t.Fatalf("workspace = %q, %v", data, err)
	}
}
