//go:build !sidecar_http && !ios_extension && !js

package sidecar

// The second format's drops and gate on a bound evs client (evs_format_client.go).

import (
	"bytes"
	"errors"
	"net/http"
	"testing"
	"time"
)

// §11.7, D-CORE-19: a drop the bound client reads as executed reaches its own Sidecar, which takes the dropped
// segment out of the mirror. A client bound only by another device's Sidecar deletes nothing.
func TestBoundEvsClientAppliesItsExecutedDrops(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	running := newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(newTestSidecarPlatform()))
	awaitSidecarStatus(t, running, atStatus(SidecarStateOffline, 1))
	otherInstance, otherEnrollment := newTestEnrolledInstance(t)
	other := newTestRunningSidecar(t, otherInstance, &otherEnrollment.networkId, testSidecarSettings(newTestSidecarPlatform()))
	awaitSidecarStatus(t, other, atStatus(SidecarStateOffline, 1))
	args, err := running.EvsClientArgs(&evsTestGkm{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	args.Transport = &evsTestTransport{handler: http.NotFoundHandler()}
	client, err := NewEvsClient(args)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	repoId := evsTestId("drop repo")
	mirror := evsTestMirror(t, newEvsTestStore(t), repoId)
	body, id := testDropSegment("only listed")
	if err := mirror.Put(EvsMirrorSegmentKey(id), bytes.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	drop := &SidecarExecutedDrop{
		RepoId: repoId, RefId: evsTestId("drop ref"), DropId: evsTestId("drop"), NotBefore: running.clock.Now().Add(-time.Hour),
		Versions: []*SidecarDroppedVersion{{Path: "notes/a.md", Version: 1, SegmentIds: [][]byte{id}}},
		Mirror:   mirror,
		Live:     testDropLive(nil, nil, nil),
	}
	other.BindEvs(client)
	if err := client.ApplyExecutedDrop(t.Context(), drop); !errors.Is(err, ErrEvsDropApplierMissing) || !testDropHeld(t, mirror, EvsMirrorSegmentKey(id)) {
		t.Fatalf("another device's Sidecar took the client's drop: %v", err)
	}
	running.BindEvs(client)
	if err := client.ApplyExecutedDrop(t.Context(), drop); err != nil {
		t.Fatalf("apply the executed drop: %v", err)
	}
	if testDropHeld(t, mirror, EvsMirrorSegmentKey(id)) {
		t.Fatal("the dropped segment stays in this device's mirror")
	}
	// A second read of the same drop has nothing more to delete.
	if err := client.ApplyExecutedDrop(t.Context(), drop); err != nil {
		t.Fatalf("apply the executed drop again: %v", err)
	}
}
