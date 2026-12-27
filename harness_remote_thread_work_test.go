//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// A thread's work crosses the person's own management link in parts (DESIGN-COMPUTE §36.13), and the enclave does
// nothing for a device that takes none of the person's approvals.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// The enclave's daemon behind a real link of the person's phone.
func testThreadEnclaveLink(t *testing.T, world *testThreadEnclave, partByteCount int) (*testSshDevices, func(ctx context.Context, request []byte, limit int64) ([]byte, error)) {
	t.Helper()
	devices := newTestSshDevices(t)
	target := devices.server.target
	target.container = world.container
	target.threads = world.daemon.threads
	target.threads.harness = target
	world.store.Settings().ContainerPartByteCount = partByteCount
	target.threads.store.(*testThreadEnclaveStore).asker = devices.net.sponsorDevice.sidecarId
	return devices, func(ctx context.Context, request []byte, limit int64) ([]byte, error) {
		linked, conn, done := devices.connect(t)
		args, err := devices.local.openSession(linked, conn, devices.desktop.sidecarId, Id{}, devices.sign)
		if err != nil {
			t.Fatal(err)
		}
		session, err := newHarnessRemoteEndpoint(linked, args, HarnessRpcCaller, HarnessRpcModeManage)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := session.threadWork(ctx, request, partByteCount, limit)
		session.Close()
		<-done
		return answer, err
	}
}

// A request and an answer larger than one part arrive whole and once.
func TestHarnessThreadWorkCrossesInParts(t *testing.T) {
	world := newTestThreadEnclave(t)
	threadTestWrite(t, world.work, "big.txt", string(bytes.Repeat([]byte("0123456789abcdef"), 1024)))
	threadTestGit(t, world.work, "checkout", "-q", "fix-cache")
	threadTestGit(t, world.work, "add", "big.txt")
	threadTestGit(t, world.work, "commit", "-q", "-m", "a larger file")
	threadTestGit(t, world.work, "checkout", "-q", "main")
	filed := world.file(t, "unmerged:fix-cache")
	_, ask := testThreadEnclaveLink(t, world, 1000)
	files := &threadContainerFiles{settings: world.store.Settings(), name: "build1", ask: ask}
	snapshot, err := files.inspect(t.Context(), filed.Thread)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Loss.Commits) != 2 || len(world.container.asked) != 2 {
		// the scan and the one read
		t.Fatalf("%d commits after %d workers", len(snapshot.Loss.Commits), len(world.container.asked))
	}
	if err := files.remove(t.Context(), filed.Thread, snapshot); err != nil || world.holds(t, filed) {
		t.Fatalf("remove: %v", err)
	}
	filed.Thread.State = ThreadStateDropped
	if err := files.restore(t.Context(), filed.Thread, snapshot); err != nil || !world.holds(t, filed) {
		t.Fatalf("restore: %v", err)
	}
}

// The link of a device that takes no approval, an answer past the caller's limit and a part of no request all end with
// nothing done.
func TestHarnessThreadWorkRefuses(t *testing.T) {
	world := newTestThreadEnclave(t)
	filed := world.file(t, "unmerged:fix-cache")
	devices, ask := testThreadEnclaveLink(t, world, 1000)
	request, err := json.Marshal(&threadContainerWork{Op: threadContainerInspect, Thread: threadContainerThreadOf(filed.Thread)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ask(t.Context(), request, 10); !errors.Is(err, ErrHarnessRpcMalformed) {
		t.Errorf("an answer past the limit: %v", err)
	}
	store := devices.server.target.threads.store.(*testThreadEnclaveStore)
	store.asker = Id{}
	workers := len(world.container.asked)
	if _, err := ask(t.Context(), request, 1024*1024); !errors.Is(err, ErrHarnessRpcRefused) || len(world.container.asked) != workers {
		t.Errorf("a device that takes no approval: %v after %d workers", err, len(world.container.asked)-workers)
	}
	store.asker = devices.net.sponsorDevice.sidecarId
	link := &sshDeviceLink{
		grant:  &sshDeviceGrant{source: AclSidecarSubject(devices.local.device), target: devices.server.local.device, local: devices.server.local},
		header: HarnessAttachHeader{SidecarId: devices.local.device, Mode: HarnessAttachModeCarried, Origin: HarnessPersonOrigin()},
	}
	server, err := NewHarnessRpcServer(devices.server.target, func(context.Context, HarnessAttachLink, Id, *Harness) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	works := &harnessThreadWorkReceiver{server: server, codec: &HarnessRpcCodec{link: link}, peer: devices.local.device}
	for name, variant := range map[string]struct {
		part   any
		origin *HarnessOrigin
	}{
		"no part":              {part: &harnessThreadWorkPart{}, origin: HarnessPersonOrigin()},
		"an answer never made": {part: &harnessThreadWorkPart{From: 1}, origin: HarnessPersonOrigin()},
		"an unknown field":     {part: map[string]any{"part": request, "path": "/"}, origin: HarnessPersonOrigin()},
		"no JSON":              {part: &harnessThreadWorkPart{Part: []byte("{")}, origin: HarnessPersonOrigin()},
		"no person":            {part: &harnessThreadWorkPart{Part: request}},
	} {
		command := NewHarnessRpcCommand("one", HarnessRpcThreadWork)
		command.Origin = variant.origin
		if err := command.SetField("params", variant.part); err != nil {
			t.Fatal(err)
		}
		if reply, err := works.take(t.Context(), command); err == nil {
			t.Errorf("%s: answered %+v", name, reply)
		}
	}
	if len(world.container.asked) != workers || !world.holds(t, filed) {
		t.Errorf("%d workers ran", len(world.container.asked)-workers)
	}
}
