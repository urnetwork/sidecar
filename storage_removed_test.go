//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// What a device that was removed from its network can still do with the storage it keeps (owner decision 1655): export it,
// bring that export back elsewhere, and sign out, so that it can come in again. Synthetic values only.

import (
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A disk that lists the one store on it, which nothing may remove.
type testListedStore struct {
	StorageFs
	t    *testing.T
	name func() string
}

func (self *testListedStore) StorageRoots() ([]string, error) {
	return []string{self.name()}, nil
}

func (self *testListedStore) RemoveStorageRoot(directory string) error {
	self.t.Errorf("%s was removed", directory)
	return nil
}

// A removed device signs the manifest of its export with its own key, and nothing else any more.
func TestARemovedDeviceSignsItsExportAlone(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	identity := world.sidecar.currentIdentity()
	world.installAuthority(t, testAdmissionRow(identity.SidecarId, 12))
	world.sidecar.enterRevoked(1, identity.SidecarId)
	awaitTestRunningGeneration(world.sidecar, 0)

	body, err := proto.Marshal(&protocol.EvsStoreManifest{Format: StorageExportManifestFormat, NetworkId: identity.NetworkId.Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := world.sidecar.Sign(StorageExportManifestPurpose, bridge.SignedType_SIGNED_EVS_STORE_MANIFEST, body, nil)
	if err != nil {
		t.Fatalf("the export of a removed device: %v", err)
	}
	if err := VerifyStorageExportManifest(signed, identity.IdentityPublicKey); err != nil || !slices.Equal(signed.GetSignerId(), identity.SidecarId.Bytes()) {
		t.Errorf("signed by %x: %v", signed.GetSignerId(), err)
	}
	if _, err := world.sidecar.Sign("directory", bridge.SignedType_SIGNED_DIRECTORY_CARD, body, nil); !errors.Is(err, ErrSidecarSignRefused) {
		t.Errorf("a removed device signed a card: %v", err)
	}
	if status := world.sidecar.Status(); status.State != SidecarStateRevoked {
		t.Errorf("the export left the device %s", status.State)
	}
}

// A removed device takes no sign-in in its network. The person's sign-out ends that, and it comes in again as a new one.
func TestARemovedDeviceComesInAgainOnceItIsSignedOut(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	identity := world.sidecar.currentIdentity()
	world.installAuthority(t, testAdmissionRow(identity.SidecarId, 12))
	world.sidecar.enterRevoked(1, identity.SidecarId)
	awaitTestRunningGeneration(world.sidecar, 0)
	if err := world.enroll(t.Context()); !errors.Is(err, ErrSidecarRevoked) {
		t.Fatalf("a removed device signed in: %v", err)
	}
	if after := world.sidecar.currentIdentity(); after == nil || after.SidecarId != identity.SidecarId {
		t.Fatalf("the refused sign-in left %+v", after)
	}
	if err := world.sidecar.Logout(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := world.enroll(t.Context()); err != nil {
		t.Fatalf("after its sign-out: %v", err)
	}
	// the run loop starts what the sign-in left
	awaitSidecarStatus(t, world.sidecar, func(status SidecarStatus) bool {
		return status.State == SidecarStateOffline && world.sidecar.currentIdentity() != nil
	})
	if after := world.sidecar.currentIdentity(); after == nil || after.SidecarId == identity.SidecarId {
		t.Fatalf("it came in as %+v", after)
	}
}

// Only our servers' answer to a sign-in that this device was revoked has the sign-out ask about its storage: no other
// refusal, no error and no answer that came too late, and only until a sign-in succeeds. Their word alone moves nothing: the
// device keeps its keys and signs its export.
func TestOnlyARevokedAnswerIsOurServersWordForTheSignOut(t *testing.T) {
	world := newTestAskAgainWorld(t)
	world.sidecar.settings.Bundle.AskTimeout = 30 * time.Millisecond
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.platform.connected.Set(true)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
	identity := world.sidecar.currentIdentity()
	world.sidecar.runningGeneration().tokenManager.Load().end(SidecarReasonRefused)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateUnenrolled, 1))
	if world.sidecar.refusedAsRevoked() {
		t.Fatal("a refused token is no word of a revocation")
	}
	answers := func(refusal *testApiRefusal) {
		world.api.stateLock.Lock()
		defer world.api.stateLock.Unlock()
		world.api.bindRefusal = refusal
	}
	for _, refusal := range []*testApiRefusal{
		{status: http.StatusInternalServerError, code: "unavailable"},
		{status: http.StatusGatewayTimeout, code: "timeout"},
		{status: http.StatusConflict, code: SidecarApiCodeGenerationConflict},
	} {
		answers(refusal)
		if err := world.enroll(t.Context()); err == nil || world.sidecar.refusedAsRevoked() {
			t.Errorf("%s: %v, and it counts as revoked: %t", refusal.code, err, world.sidecar.refusedAsRevoked())
		}
	}
	answers(&testApiRefusal{status: http.StatusForbidden, code: SidecarApiCodeSidecarRevoked})
	if err := world.enroll(t.Context()); err == nil || !world.sidecar.refusedAsRevoked() {
		t.Fatalf("a sign-in refused as revoked: %v", err)
	}
	if status := world.sidecar.Status(); status.State != SidecarStateUnenrolled || status.Reason != SidecarReasonRefused {
		t.Errorf("our servers' word made it %s %s", status.State, status.Reason)
	}
	if after := world.sidecar.currentIdentity(); after == nil || after.SidecarId != identity.SidecarId {
		t.Fatalf("their word took the identity: %+v", after)
	}
	body, err := proto.Marshal(&protocol.EvsStoreManifest{Format: StorageExportManifestFormat, NetworkId: identity.NetworkId.Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.sidecar.Sign(StorageExportManifestPurpose, bridge.SignedType_SIGNED_EVS_STORE_MANIFEST, body, nil); err != nil {
		t.Errorf("the export of a refused device: %v", err)
	}
	answers(nil)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, func(status SidecarStatus) bool { return status.State == SidecarStateOnline })
	if world.sidecar.refusedAsRevoked() {
		t.Error("a sign-in that succeeded left it revoked")
	}
}

// The log of the storage it held can name its removal: another device posted it there. Its export comes back all the same.
func TestAnExportOfARemovedDeviceComesBack(t *testing.T) {
	loss := newStorageRestoreTestLossWith(t, func(net *testConfigNet) {
		laptop := net.device("laptop", net.ownerMemberId)
		net.mustPost(laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.owner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	}, "laptop")
	phone := newStorageRestoreTestPhone(t, loss)
	if err := phone.importExport(t.Context(), loss.folder); err != nil {
		t.Fatal(err)
	}
	phone.expectRestored("after the import", StorageRestoredWords)
}

// Others that the storage's log names keep a device in its network, but not once it was removed: it serves nobody then. The
// person's yes is asked for as for a storage of its own.
func TestARemovedDevicesStorageHoldsItBackForNobody(t *testing.T) {
	loss := newStorageRestoreTestLoss(t, "laptop")
	sidecar := loss.lost.sidecar
	component := newTestStorageComponent(t, sidecar, false)
	component.fs = &testListedStore{StorageFs: loss.disk, t: t, name: func() string {
		return storePlaceName(loss.net.networkId, component.storePlaceId(loss.net.networkId))
	}}
	component.Opened(&SidecarStoreEnv{NetworkId: loss.net.networkId, Log: sidecar.log})
	if component.Service() == nil {
		t.Fatal("the island did not open")
	}
	held, err := component.logoutStorage(t.Context(), loss.net.networkId)
	if err != nil || held.State != SidecarLogoutStorageShared || len(held.Others) != 1 || held.Removed {
		t.Fatalf("while it is in the network: %+v, %v", held, err)
	}
	others := held.Others
	for _, away := range []sidecarLifecycle{
		{state: SidecarStateOffline, generation: 1},
		{state: SidecarStateUnenrolled, reason: SidecarReasonRefused, generation: 1},
		{state: SidecarStateUnenrolled, reason: SidecarReasonSessionEnded, generation: 1},
	} {
		sidecar.stateLock.Lock()
		sidecar.lifecycle = away
		sidecar.stateLock.Unlock()
		if held, err := component.logoutStorage(t.Context(), loss.net.networkId); err != nil || held.State != SidecarLogoutStorageShared || held.Removed {
			t.Errorf("%+v, which no signed removal says: %+v, %v", away, held, err)
		}
	}
	// our servers' word that it was revoked, for the sign-in it is refused in: the person is asked, and nothing goes without
	// their yes (owner decision 1683). testListedStore fails for a store that is removed
	sidecar.stateLock.Lock()
	sidecar.lifecycle = sidecarLifecycle{state: SidecarStateUnenrolled, reason: SidecarReasonRefused, generation: 1}
	identity := sidecar.identity
	sidecar.stateLock.Unlock()
	sidecar.noteRevokedAnswer(identity.SidecarId)
	held, err = component.logoutStorage(t.Context(), loss.net.networkId)
	if err != nil || held.State != SidecarLogoutStorageOwn || !held.Removed || !held.RemovedByServers {
		t.Fatalf("once our servers say that it was revoked: %+v, %v", held, err)
	}
	// they may be wrong, and the others may still have their files here alone: the person reads of them
	if !slices.Equal(held.Others, others) {
		t.Errorf("the others that the log names: %+v, not %+v", held.Others, others)
	}
	if err := held.refusal(&SidecarLogoutArgs{}); !errors.Is(err, ErrSidecarLogoutStorageOwn) || component.Service() == nil {
		t.Errorf("our servers' word stood for the person's yes: %v", err)
	}
	sidecar.stateLock.Lock()
	sidecar.lifecycle.generation = 2
	sidecar.stateLock.Unlock()
	if held, err := component.logoutStorage(t.Context(), loss.net.networkId); err != nil || held.State != SidecarLogoutStorageShared || held.Removed {
		t.Errorf("their word on an earlier sign-in: %+v, %v", held, err)
	}

	sidecar.stateLock.Lock()
	sidecar.lifecycle = sidecarLifecycle{state: SidecarStateRevoked, reason: SidecarReasonSigned, generation: 1}
	sidecar.stateLock.Unlock()
	held, err = component.logoutStorage(t.Context(), loss.net.networkId)
	if err != nil || held.State != SidecarLogoutStorageOwn || !held.Removed || held.RemovedByServers || !slices.Equal(held.Others, others) {
		t.Fatalf("once it is removed: %+v, %v", held, err)
	}
	if err := held.refusal(&SidecarLogoutArgs{}); !errors.Is(err, ErrSidecarLogoutStorageOwn) {
		t.Errorf("without the person's yes: %v", err)
	}
	if err := held.refusal(testLogoutDeletes); err != nil {
		t.Errorf("with it: %v", err)
	}
}
