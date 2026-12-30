//go:build !js && !sidecar_http && !sidecar_page && !ios_extension

// Who could still serve a network whose storage a person restores from an export (storage_recover_alone_holder.go): another
// device with the same log online, and the export's own devices until our servers signed them out. Synthetic values only.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// GET /sidecar/identity for the devices of gone, whose clients are none any more, and of standing. Another one is unknown.
func newTestAloneIdentities(t *testing.T, gone []Id, standing []Id) *SidecarApi {
	t.Helper()
	return newTestSidecarApi(t, newTestAloneIdentityServer(t, gone, standing))
}

// The name that each of them goes by.
const testAloneIdentityName = "studio"

func newTestAloneIdentityServer(t *testing.T, gone []Id, standing []Id) *scriptedApiTransport {
	key := testConfigDevice{key: testConfigDeviceKey("a device at our servers")}
	return &scriptedApiTransport{answer: func(request *http.Request, body []byte) (*http.Response, error) {
		id, err := ParseId(strings.TrimPrefix(request.URL.Path, "/sidecar/identity/"))
		if err != nil {
			t.Errorf("asked for %s", request.URL.Path)
			return nil, err
		}
		if !slices.Contains(gone, id) && !slices.Contains(standing, id) {
			return syntheticResponse(request, http.StatusNotFound, "", nil), nil
		}
		reply, err := json.Marshal(&sidecarIdentityReply{
			SidecarId: &id, IdentityPublicKey: key.publicKey(), IdentityAlg: configIdentityAlgDouble, Status: "active", ClientsGone: slices.Contains(gone, id), DeviceName: testAloneIdentityName,
		})
		if err != nil {
			return nil, err
		}
		return syntheticResponse(request, http.StatusOK, string(reply), nil), nil
	}}
}

// Our servers' removals and identities together.
type testAloneServers struct {
	removes    *removeTestApi
	identities http.RoundTripper
}

func (self *testAloneServers) RoundTrip(request *http.Request) (*http.Response, error) {
	if strings.HasPrefix(request.URL.Path, "/sidecar/identity/") {
		return self.identities.RoundTrip(request)
	}
	return self.removes.RoundTrip(request)
}

// The storage is elsewhere where a device that isn't signed out lists this network's own log, whether or not the export
// knows that device. One with another log, or with a store of its own, has none of it.
func TestAStorageThatIsOnlineIsNotRestored(t *testing.T) {
	net := newStorageJoinTestNet(t, "restored network", "the export's device")
	other := newStorageJoinTestNet(t, "restored network", "a device that began anew")
	later := net.device("a device that came later", net.ownerMemberId)
	own, others := storageJoinTestGenesis(net), storageJoinTestGenesis(other)
	for _, one := range []struct {
		name    string
		entries []*SocketListenerInfo
		listErr error
		gone    []Id
		want    error
		fails   bool
	}{
		{name: "nobody is online"},
		{name: "the export's device", entries: []*SocketListenerInfo{storageJoinTestEntry(net.owner, SocketStoreAppModeNetwork, own)}, want: ErrStorageRecoverElsewhere},
		{name: "one that came later", entries: []*SocketListenerInfo{storageJoinTestEntry(later, SocketStoreAppModeNetwork, own)}, want: ErrStorageRecoverElsewhere},
		{name: "one that is signed out", entries: []*SocketListenerInfo{storageJoinTestEntry(net.owner, SocketStoreAppModeNetwork, own)}, gone: []Id{net.owner.sidecarId}},
		{name: "one of two is signed out", entries: []*SocketListenerInfo{
			storageJoinTestEntry(net.owner, SocketStoreAppModeNetwork, own), storageJoinTestEntry(later, SocketStoreAppModeNetwork, own),
		}, gone: []Id{net.owner.sidecarId}, want: ErrStorageRecoverElsewhere},
		{name: "another log", entries: []*SocketListenerInfo{storageJoinTestEntry(other.owner, SocketStoreAppModeNetwork, others)}},
		{name: "a store of its own", entries: []*SocketListenerInfo{storageJoinTestEntry(later, SocketStoreAppModeIsland, own)}},
		{name: "a list that doesn't read", listErr: errors.New("synthetic"), fails: true},
	} {
		t.Log(one.name)
		func() {
			device := newStorageJoinTestDevice(t, net.networkId, net.device("the new device", net.ownerMemberId))
			device.listing.set(one.entries...)
			if one.listErr != nil {
				device.listing.fail(one.listErr)
			}
			device.sidecar.sidecarApi = newTestAloneIdentities(t, one.gone, []Id{net.owner.sidecarId, later.sidecarId, other.owner.sidecarId})
			err := device.sidecar.checkStorageAloneOnline(t.Context(), net.networkId, own)
			if one.fails && (err == nil || errors.Is(err, ErrStorageRecoverElsewhere)) || !one.fails && !errors.Is(err, one.want) || one.want == nil && !one.fails && err != nil {
				t.Fatalf("whether it is elsewhere: %v", err)
			}
		}()
	}
}

// Before anybody is removed from the restored log, our servers end the sign-in of each device that it still lets in, where it
// names a holder of the storage or named one that was removed since. That one's end comes first and says that the storage goes on
// here, so where another went on before, the person hears it, whether the export knows that device or not. While our servers
// haven't ended them, and don't say that the device is signed out, nothing goes on.
func TestARestoredStorageSignsTheExportsDevicesOut(t *testing.T) {
	newNet := func(t *testing.T) (net *testConfigNet, second testConfigDevice, removed testConfigDevice, restored testConfigDevice) {
		net = newStorageJoinTestNet(t, "restored network", "the export's device")
		second, removed = net.device("the export's second device", net.ownerMemberId), net.device("a device removed before", net.ownerMemberId)
		restored = net.device("the new device", net.ownerMemberId)
		for _, device := range []testConfigDevice{second, removed, restored} {
			net.admitDevice(net.owner, device, 0)
		}
		net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(removed, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
		return net, second, removed, restored
	}
	for _, one := range []struct {
		name string
		// the log names the export's second device as the holder, and removed it since
		isNamed, isRemoved bool
		// the second device has the storage online
		isOnline bool
		listErr  error
		endErr   error
		// what our servers say of the sign-ins afterwards
		isOwnerGone, isSecondGone bool
		want                      error
		asks                      bool
		// a device that the export doesn't know, which our servers have as the storage's, and whether its clients are gone
		laterId     Id
		isLaterGone bool
		// that one is the export's first device
		isLaterKnown bool
	}{
		{name: "a log that names nobody"},
		{name: "a log that names nobody, online", isOnline: true, want: ErrStorageRecoverElsewhere},
		{name: "signed out", isNamed: true, asks: true},
		{name: "online", isNamed: true, isOnline: true, want: ErrStorageRecoverElsewhere},
		{name: "the list doesn't read", isNamed: true, listErr: errors.New("synthetic"), want: ErrStorageRecoverSignedIn},
		{name: "refused", isNamed: true, asks: true, endErr: errEnclaveClientStands, want: ErrStorageRecoverSignedIn},
		{name: "refused, one is gone", isNamed: true, asks: true, endErr: errEnclaveClientStands, isOwnerGone: true, want: ErrStorageRecoverSignedIn},
		{name: "refused, both are gone", isNamed: true, asks: true, endErr: errEnclaveClientStands, isOwnerGone: true, isSecondGone: true},
		{name: "another device went on", isNamed: true, asks: true, laterId: NewId(), want: ErrStorageRecoverElsewhere},
		{name: "the person said no", isNamed: true, asks: true, endErr: ErrSidecarActRefused, isOwnerGone: true, isSecondGone: true, want: ErrSidecarActRefused},
		{name: "another device went on, and the person removed it at ur.io", isNamed: true, asks: true, laterId: NewId(), isLaterGone: true},
		{name: "another device went on, and stands", isNamed: true, asks: true, laterId: NewId(), want: ErrStorageRecoverOtherHolder},
		{name: "one that the export knows went on, and stands", isNamed: true, asks: true, isLaterKnown: true, want: ErrStorageRecoverOtherHolder},
		{name: "one that the export knows went on, and was removed", isNamed: true, asks: true, isLaterKnown: true, isLaterGone: true},
		{name: "removed, and nobody after it", isNamed: true, isRemoved: true, asks: true},
		{name: "removed, and online", isNamed: true, isRemoved: true, isOnline: true, want: ErrStorageRecoverElsewhere},
		{name: "removed, and our servers refuse", isNamed: true, isRemoved: true, asks: true, endErr: errEnclaveClientStands, want: ErrStorageRecoverSignedIn},
		{name: "removed, and another device went on", isNamed: true, isRemoved: true, asks: true, laterId: NewId(), want: ErrStorageRecoverOtherHolder},
		{name: "removed, and one that the export knows went on", isNamed: true, isRemoved: true, asks: true, isLaterKnown: true, want: ErrStorageRecoverOtherHolder},
	} {
		t.Log(one.name)
		func() {
			net, second, _, restored := newNet(t)
			if one.isNamed {
				net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(second))
			}
			if one.isRemoved {
				net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(second, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
				if _, stands := net.log.State().StoreIndexer(); stands {
					t.Fatal("the log still names a holder")
				}
			}
			if one.isLaterKnown {
				one.laterId = net.owner.sidecarId
			}
			joining := newStorageJoinTestDevice(t, net.networkId, restored)
			device := joining.sidecar
			if one.isOnline {
				joining.listing.set(storageJoinTestEntry(second, SocketStoreAppModeNetwork, storageJoinTestGenesis(net)))
			}
			if one.listErr != nil {
				joining.listing.fail(one.listErr)
			}
			gone, standing := []Id{}, []Id{}
			for id, isGone := range map[Id]bool{net.owner.sidecarId: one.isOwnerGone, second.sidecarId: one.isSecondGone, one.laterId: one.isLaterGone} {
				if isGone {
					gone = append(gone, id)
				} else {
					standing = append(standing, id)
				}
			}
			device.sidecarApi = newTestAloneIdentities(t, gone, standing)
			var asked, later []Id
			device.storageCopies().endSignIns = func(ctx context.Context, signInIds []Id, succession *storageSuccession) error {
				if one.laterId != (Id{}) {
					// our servers have the later one, until its removal was signed
					if succession == nil {
						later = append(later, signInIds...)
						return nil
					}
					if len(later) == 0 {
						asked = append(asked, signInIds...)
						return &storageSuccessorError{SuccessorId: one.laterId}
					}
					if !slices.Equal(signInIds, asked) {
						t.Errorf("asked again for %v, not %v", signInIds, asked)
					}
					return nil
				}
				if succession == nil || succession.HolderId != second.sidecarId || succession.SuccessorId != restored.sidecarId || signInIds[0] != second.sidecarId {
					t.Errorf("the storage goes on as %+v, after %v", succession, signInIds)
				}
				asked = append(asked, signInIds...)
				return one.endErr
			}
			err := device.endStorageAloneHolder(t.Context(), net.log.State(), device.currentIdentity(), nil)
			if !errors.Is(err, one.want) || one.want == nil && err != nil {
				t.Fatalf("the check: %v", err)
			}
			if one.laterId != (Id{}) {
				shown, reason := device.StorageStatus().OtherHolderId, StorageRestoreAloneReasonOf(err)
				if one.isLaterGone != slices.Equal(later, []Id{one.laterId}) || one.isLaterGone != (shown == Id{}) || one.isLaterGone != (reason == "") ||
					!one.isLaterGone && (shown != one.laterId || reason != StorageRestoreAloneReasonOtherHolder) {
					t.Fatalf("the later device: signed out %v, asked about %s for %q", later, shown, reason)
				}
			}
			want := []Id{}
			if one.asks {
				want = append(want, net.owner.sidecarId, second.sidecarId)
			}
			slices.SortFunc(asked, Id.Cmp)
			slices.SortFunc(want, Id.Cmp)
			if !slices.Equal(asked, want) {
				t.Fatalf("signed out: %v, not %v", asked, want)
			}
		}()
	}
}

// A computer that came by ur login can end nobody's sign-in, and our servers still tell it that another device has the storage by
// now: the person is asked, and nobody is signed out. A yes doesn't end that device either: it names the device and says where the
// person removes it. Once it is out, and the export's devices are, the restore goes on.
func TestARestoreByUrLoginAsksAboutTheLaterDevice(t *testing.T) {
	net := newStorageJoinTestNet(t, "restored network", "the export's device")
	holder, laterId := net.device("the lost holder", net.ownerMemberId), NewId()
	net.admitDevice(net.owner, holder, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(holder))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(holder, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))

	world, removes := newRemoveTestWorld(t, true)
	device := world.sidecar
	exported := []Id{net.owner.sidecarId, holder.sidecarId}
	servers := &testAloneServers{removes: removes, identities: newTestAloneIdentityServer(t, exported, []Id{laterId})}
	api, err := newSidecarApi(device.settings, servers, device.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt("a-synthetic-client-token-for-the-restore-tests")
	device.sidecarApi = api
	end := func() error {
		return device.endStorageAloneHolder(t.Context(), net.log.State(), device.currentIdentity(), nil)
	}

	removes.successorId, removes.answers = laterId, []string{"storage_taken"}
	if err := end(); !errors.Is(err, ErrStorageRecoverOtherHolder) || device.StorageStatus().OtherHolderId != laterId {
		t.Fatalf("while the later device stands: %v, asked about %s", err, device.StorageStatus().OtherHolderId)
	}
	sent := removes.removesSoFar()
	if len(sent) != 1 || Id(removeTestRevoke(t, sent[0]).GetSidecarId()) != holder.sidecarId || removes.storageTo[0] == nil || *removes.storageTo[0] != world.selfId {
		t.Fatalf("our servers were sent %d removals, the storage goes on at %v", len(sent), removes.storageTo)
	}

	removes.answers = []string{"auth_key"}
	err = device.endStorageOtherHolder(t.Context(), laterId, nil)
	if refusal := StorageActRefusal(err); !errors.Is(err, ErrStorageRecoverSignedIn) || refusal == nil || refusal.Code != StorageRefusalOtherHolderStands ||
		!strings.Contains(refusal.Message, testAloneIdentityName) || !strings.Contains(refusal.Message, "at ur.io") {
		t.Fatalf("a yes that our servers refuse: %v", err)
	}
	if device.StorageStatus().OtherHolderId != laterId || StorageRestoreAloneReasonOf(err) != StorageRestoreAloneReasonSignedIn {
		t.Fatalf("after it the page asks about %s, by %v", device.StorageStatus().OtherHolderId, err)
	}

	// removed at ur.io, that device is named no more
	for _, one := range []struct {
		gone, standing []Id
		want           error
	}{
		{gone: []Id{laterId, holder.sidecarId}, standing: []Id{net.owner.sidecarId}, want: ErrStorageRecoverSignedIn},
		{gone: []Id{laterId, holder.sidecarId, net.owner.sidecarId}},
	} {
		servers.identities = newTestAloneIdentityServer(t, one.gone, one.standing)
		removes.answers = []string{"auth_key"}
		if err := end(); !errors.Is(err, one.want) || one.want == nil && err != nil || device.StorageStatus().OtherHolderId != (Id{}) {
			t.Fatalf("with %d devices signed in: %v, asked about %s", len(one.standing), err, device.StorageStatus().OtherHolderId)
		}
	}
	if len(removes.removesSoFar()) != 4 {
		t.Fatalf("our servers were sent %d removals", len(removes.removesSoFar()))
	}
}

// Our servers' word that they know no such device is as good as its clients being gone, and no answer is no word.
func TestADeviceThatOurServersDontKnowIsSignedOut(t *testing.T) {
	goneId, standingId, unknownId := NewId(), NewId(), NewId()
	device := newTestSidecar(t)
	device.sidecarApi = nil
	if out, err := device.storageAloneSignedOut(t.Context(), goneId); out || err == nil {
		t.Fatalf("with nobody to ask: %t, %v", out, err)
	}
	device.sidecarApi = newTestAloneIdentities(t, []Id{goneId}, []Id{standingId})
	for id, want := range map[Id]bool{goneId: true, standingId: false, unknownId: true} {
		if out, err := device.storageAloneSignedOut(t.Context(), id); err != nil || out != want {
			t.Errorf("signed out: %t, not %t: %v", out, want, err)
		}
	}
}

// The storage of an enclave isn't restored onto a person's device: its disk may open again.
func TestAnEnclavesExportIsNotRestored(t *testing.T) {
	world := newTestReopenWorld(t)
	offer := &StorageImportOffer{Reader: &StorageExportReader{state: world.net.log.State()}}
	who := &StorageRecoverAlone{SidecarId: NewId(), MemberId: world.net.ownerMemberId, KeySha256: make([]byte, 32)}
	if err := offer.CheckAlone(who); !errors.Is(err, ErrStorageRecoverIndexer) || StorageRestoreAloneReasonOf(err) != StorageRestoreAloneReasonIndexer {
		t.Fatalf("an enclave's export: %v", err)
	}
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.net.revocation(world.holder, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	offer.Reader.state = world.net.log.State()
	if _, stands := offer.Reader.state.StoreIndexer(); stands {
		t.Fatal("the log still names a holder")
	}
	if err := offer.CheckAlone(who); !errors.Is(err, ErrStorageRecoverIndexer) {
		t.Fatalf("an enclave's export after its removal: %v", err)
	}
}

// The holder that a log named last is the one that serves, else the newest of those that it never retired, removed or not.
func TestTheLastHolderOfALogIsKnownAfterItsRemoval(t *testing.T) {
	net := newTestConfigNet(t)
	first, second := net.device("the first holder", net.ownerMemberId), net.device("the second holder", net.ownerMemberId)
	expect := func(when string, want Id, stands bool) {
		t.Helper()
		last, named := net.log.State().lastStoreIndexer()
		if _, serves := net.log.State().StoreIndexer(); serves != stands || named != (want != Id{}) || last.SidecarId != want {
			t.Fatalf("%s: %s, named %t, serves %t", when, last.SidecarId, named, serves)
		}
	}
	expect("nobody was named", Id{}, false)
	for _, device := range []testConfigDevice{first, second} {
		net.admitDevice(net.owner, device, 0)
		net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(device))
		expect("named", device.sidecarId, true)
		net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
		expect("removed", device.sidecarId, false)
	}
}

// Each of the two says what a person can do, and the daemon's answer carries both.
func TestTheReasonsOfAStorageThatMayStandElsewhere(t *testing.T) {
	for err, want := range map[error]string{
		ErrStorageRecoverElsewhere: StorageRestoreAloneReasonElsewhere, ErrStorageRecoverOtherHolder: StorageRestoreAloneReasonOtherHolder,
		ErrStorageRecoverSignedIn: StorageRestoreAloneReasonSignedIn,
	} {
		if got := StorageRestoreAloneReasonOf(errors.Join(errors.New("synthetic"), err)); got != want {
			t.Errorf("%v: %q, not %q", err, got, want)
		}
	}
}
