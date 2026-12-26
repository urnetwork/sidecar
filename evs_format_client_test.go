//go:build !sidecar_http && !ios_extension && !js

package sidecar

// The second format's drops and gate on a bound evs client (evs_format_client.go).

import (
	"bytes"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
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
	other.BindEvsFormat2(client)
	if err := client.ApplyExecutedDrop(t.Context(), drop); !errors.Is(err, ErrEvsDropApplierMissing) || !testDropHeld(t, mirror, EvsMirrorSegmentKey(id)) {
		t.Fatalf("another device's Sidecar took the client's drop: %v", err)
	}
	running.BindEvsFormat2(client)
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

// §11.13.1: an island takes its own device's second format, and a NAS that of a device beside it, with no internet at
// all. The hosted store's gate is api's, which a device that is offline does not hold, and a device that is out of its
// network writes none anywhere.
func TestEvsFormat2GateOfAHeldStoreStandsOffline(t *testing.T) {
	core := newTestSessionMemberSearch(t).core
	storage := DefaultSidecarStorageSettings()
	storage.Format2 = true
	core.settings.Storage = storage
	transport := &evsTestTransport{handler: http.NotFoundHandler()}
	client, err := NewEvsClient(&EvsClientArgs{
		NetworkId: *core.networkId, EvsUrl: "https://evs.example", Transport: transport, ServiceToken: (&evsTestTokens{}).token,
		Sign: func(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
			return nil, errors.New("no signer in this test")
		},
		Identity: core.currentIdentity, Gkm: &evsTestGkm{}, Store: newEvsTestStore(t), FileStatement: (&evsTestPoster{}).file,
		Clock: newEvsTestClock(), Log: NewNoopLogger(), Settings: DefaultEvsSettings(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	number := core.generation.generation
	core.generation.core.requests = NewMonitorValue(sidecarCoreRequest{})
	tracker := core.storeTracker()
	gate := func(mode StorageMode, state SidecarState) (bool, bool) {
		t.Helper()
		if err := client.SetStoreEndpoint(StorageEndpoint{
			Url: "https://evs.example", Transport: transport, Token: (&evsTestTokens{}).token, PeerAuthenticated: mode != StorageModeHosted,
		}); err != nil {
			t.Fatal(err)
		}
		tracker.stateLock.Lock()
		tracker.initialized, tracker.inUse = true, StorageStoreRef{Mode: mode}
		tracker.stateLock.Unlock()
		core.stateLock.Lock()
		core.lifecycle = sidecarLifecycle{state: state, generation: number}
		core.stateLock.Unlock()
		return core.evsFormat2Gate(client)
	}
	for _, c := range []struct {
		mode  StorageMode
		state SidecarState
		want  bool
	}{
		{mode: StorageModeIsland, state: SidecarStateOnline, want: true},
		{mode: StorageModeIsland, state: SidecarStateOffline, want: true},
		{mode: StorageModeNetwork, state: SidecarStateOffline, want: true},
		{mode: StorageModeIsland, state: SidecarStateRevoked},
		{mode: StorageModeIsland, state: SidecarStateUnenrolled},
		{mode: StorageModeHosted, state: SidecarStateOffline},
	} {
		if admitted, known := gate(c.mode, c.state); admitted != c.want || known != c.want {
			t.Errorf("the %s store of a device that is %v: admitted %t, known %t, want %t", c.mode, c.state, admitted, known, c.want)
		}
	}

	// a page whose socket is refused is offline and reads api's gates by its requests; a native device's answer of
	// before its connection fell is none
	core.sidecarApi, core.clock = newTestSidecarApi(t, &scriptedApiTransport{}), newEvsTestClock()
	core.settings.ProtocolSettings = DefaultSidecarProtocolSettings()
	core.generation.sidecar = core
	// the answer is of the bearer api was asked with
	_, bearerEpoch := core.sidecarApi.currentBearer()
	core.generation.core.answer.Store(&sidecarCoreAnswer{
		fetched: core.clock.Now(), core: &SidecarSyncCore{Gates: []string{EvsFormat2GateName}, bearerEpoch: bearerEpoch},
	})
	for _, byRequests := range []bool{true, false} {
		core.generation.coreByRequests = byRequests
		if admitted, known := gate(StorageModeHosted, SidecarStateOffline); admitted != byRequests || known != byRequests {
			t.Errorf("offline, core by requests %t: admitted %t, known %t", byRequests, admitted, known)
		}
		if admitted, known := gate(StorageModeHosted, SidecarStateRevoked); admitted || known {
			t.Errorf("revoked, core by requests %t: admitted %t, known %t", byRequests, admitted, known)
		}
	}

	// that answer opens format 2 in api's own stores alone: one a device holds, whose holder has not turned it on, would
	// refuse the first small file
	core.generation.coreByRequests, storage.Format2 = true, false
	for _, mode := range []StorageMode{StorageModeIsland, StorageModeNetwork} {
		if admitted, _ := gate(mode, SidecarStateOffline); admitted {
			t.Errorf("api's gate opened format 2 on the %s store", mode)
		}
	}
	storage.Format2 = true

	// a page's token was refreshed: what api answered to the one before it says nothing until core is read again
	core.generation.coreByRequests = true
	core.sidecarApi.SetByJwt(testByJwt + "-refreshed")
	if admitted, known := gate(StorageModeHosted, SidecarStateOffline); admitted || known {
		t.Errorf("an answer to the token before this one: admitted %t, known %t", admitted, known)
	}
}
