//go:build !sidecar_http && !ios_extension && !js

// A device whose credential api refuses before its follower read the entry that removes it (§5.6, §7.10): the two race,
// since the entry's effects end the client while the hint of it is still on its way. The refusal of the log's read
// carries that one signed entry, which the device verifies with the keys it holds.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A sidecar online at the tip of its network's log, with the network and what api answers its reads of the log.
type testRemovedDevice struct {
	net        *testConfigNet
	projection *testConfigProjection
	sidecar    *Sidecar
	client     *ConfigClient
	device     testConfigDevice
	refusals   *MonitorValue[int]
	// how often the log was asked for with the refused credential
	asked *MonitorValue[int]
	// the entry the refusal carries, nil, or a nil answer, for a refusal that says nothing more
	entry func() []byte
}

// A device admitted to the net, its log followed, whose credential api refuses from now on.
func newTestRemovedDevice(t *testing.T) *testRemovedDevice {
	t.Helper()
	registerTestConfigAclCompiler(t)
	sidecar, enrollment, refusals := newRevocationTestSidecar(t)
	net := newTestConfigNetOfId(t, enrollment.networkId, testConfigLogSettings(), testConfigStartMs)
	world := &testConfigClientWorld{
		t:          t,
		net:        net,
		projection: newTestConfigProjection(net),
		heads:      newTestConfigHeadReader(net),
		store:      newTestConfigClientStore(),
		clock:      newTestConfigClock(),
		gkm:        &testConfigGkm{},
	}
	device := net.device("removed phone", net.ownerMemberId)
	device.sidecarId = enrollment.sidecarId
	net.admitDevice(net.owner, device, 0)
	world.publish()
	self := &testRemovedDevice{net: net, projection: world.projection, sidecar: sidecar, device: device, refusals: refusals, asked: NewMonitorValue(0)}
	sidecar.sidecarApi.setTransport(&scriptedApiTransport{answer: func(request *http.Request, body []byte) (*http.Response, error) {
		if request.URL.Path != "/network/config/projection" || request.Header.Get("Authorization") == "" {
			return syntheticResponse(request, http.StatusServiceUnavailable, "", nil), nil
		}
		self.asked.Update(func(count int) int { return count + 1 })
		refusal := map[string]any{"error": "Not authorized."}
		if self.entry != nil {
			if entry := self.entry(); entry != nil {
				refusal["code"], refusal["revocation"] = "sidecar_revoked", entry
			}
		}
		answer, err := json.Marshal(refusal)
		if err != nil {
			return nil, err
		}
		return syntheticResponse(request, http.StatusUnauthorized, string(answer), nil), nil
	}})
	self.client = world.client(nil)
	world.caughtUp(self.client)
	t.Cleanup(sidecar.InstallAuthority(self.client.Authority()))
	return self
}

// Signs the device's removal, which its follower is never served.
func (self *testRemovedDevice) remove() uint64 {
	self.net.mustPost(self.net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		self.net.revocation(self.device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	return self.net.n
}

// Waits until api was asked for the log more than count times with the refused credential.
func (self *testRemovedDevice) awaitAsked(count int) {
	for {
		asked, changed := self.asked.Get()
		if count < asked {
			return
		}
		<-changed
	}
}

// api refuses the credential, as its confirmed 401 does.
func (self *testRemovedDevice) refuse(t *testing.T) {
	t.Helper()
	self.sidecar.runningGeneration().tokenManager.Load().end(SidecarReasonParentLost)
}

// The refusal stands before the entry was read: the device learns its signed removal from the refusal.
func TestARefusedDeviceLearnsItsSignedRemoval(t *testing.T) {
	removed := newTestRemovedDevice(t)
	revokedAt := removed.remove()
	removed.entry = func() []byte { return removed.net.entries[revokedAt-1] }
	removed.refuse(t)
	awaitSidecarStatus(t, removed.sidecar, func(status SidecarStatus) bool {
		return status.State == SidecarStateRevoked && status.Reason == SidecarReasonSigned
	})
	state := removed.client.State()
	if state.Pin().GetVersion() != revokedAt || state.SidecarRow(removed.device.sidecarId).GetRevokedAt() != revokedAt {
		t.Fatalf("the device's log stands at %d with its removal at %d, not at %d",
			state.Pin().GetVersion(), state.SidecarRow(removed.device.sidecarId).GetRevokedAt(), revokedAt)
	}
}

// A member's removal ends their clients at api before an admin's device signs it: the first refusal names no removal, and
// the device asks again until one does. It alarms of nothing on the way.
func TestARefusedDeviceLearnsARemovalSignedAfterIt(t *testing.T) {
	removed := newTestRemovedDevice(t)
	removed.sidecar.settings.TokenRefreshSettings.RemovalCheckRetryInterval = time.Millisecond
	var signed atomic.Pointer[[]byte]
	removed.entry = func() []byte {
		if entry := signed.Load(); entry != nil {
			return *entry
		}
		return nil
	}
	removed.refuse(t)
	// asked again, though nothing is signed yet
	removed.awaitAsked(1)
	awaitSidecarStatus(t, removed.sidecar, func(status SidecarStatus) bool {
		return status.State == SidecarStateUnenrolled && status.Reason == SidecarReasonParentLost
	})
	revokedAt := removed.remove()
	entry := removed.net.entries[revokedAt-1]
	signed.Store(&entry)
	awaitSidecarStatus(t, removed.sidecar, func(status SidecarStatus) bool {
		return status.State == SidecarStateRevoked && status.Reason == SidecarReasonSigned
	})
	if count, _ := removed.refusals.Get(); count != 0 {
		t.Errorf("a removal signed after the refusal raised %d alarms", count)
	}
}

// The device stands further behind than the entry before its removal: the entries between are not its to read any more,
// so its log stays where it was and the removal is verified by the keys and roles it holds.
func TestARefusedDeviceBehindItsRemovalLearnsIt(t *testing.T) {
	removed := newTestRemovedDevice(t)
	tip := removed.client.State().Pin().GetVersion()
	for _, label := range []string{"tablet", "watch"} {
		removed.net.admitDevice(removed.net.owner, removed.net.device(label, removed.net.ownerMemberId), 0)
	}
	revokedAt := removed.remove()
	if revokedAt != tip+3 {
		t.Fatalf("the removal stands at %d, not two entries past the held tip %d", revokedAt, tip)
	}
	removed.entry = func() []byte { return removed.net.entries[revokedAt-1] }
	removed.refuse(t)
	awaitSidecarStatus(t, removed.sidecar, func(status SidecarStatus) bool {
		return status.State == SidecarStateRevoked && status.Reason == SidecarReasonSigned
	})
	if pin := removed.client.State().Pin().GetVersion(); pin != tip {
		t.Errorf("the device's log moved from %d to %d over entries nobody served it", tip, pin)
	}
	if !removed.client.Removed(removed.device.sidecarId) || removed.client.Removed(removed.net.owner.sidecarId) {
		t.Error("the client does not hold exactly its own removal")
	}
}

// A refusal's claim is judged, never believed: another device's removal, a removal nobody with the right signed, one
// of another network and bytes that are no entry all leave the sidecar Unenrolled(refused) with the alarm, its log and
// identity as they were.
func TestARefusalsFalseRemovalIsRefusedAndAlarms(t *testing.T) {
	for _, forged := range []struct {
		name  string
		entry func(removed *testRemovedDevice) []byte
	}{
		{name: "another device's removal", entry: func(removed *testRemovedDevice) []byte {
			other := removed.net.device("tablet", removed.net.ownerMemberId)
			removed.net.admitDevice(removed.net.owner, other, 0)
			removed.projection.publish(removed.net)
			if err := removed.client.CatchUp(t.Context()); err != nil {
				t.Fatal(err)
			}
			removed.net.mustPost(removed.net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
				removed.net.revocation(other, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
			return removed.net.entries[removed.net.n-1]
		}},
		{name: "a stranger's signature", entry: func(removed *testRemovedDevice) []byte {
			stranger := removed.net.device("stranger", removed.net.ownerMemberId)
			return removed.net.makeEntry(bridge.AuthEntryKindStatement, removed.net.sign(stranger, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
				removed.net.revocation(removed.device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST)))
		}},
		{name: "another network's entry", entry: func(removed *testRemovedDevice) []byte {
			foreign := newTestConfigNetOf(t, "another network")
			device := removed.device
			device.memberId = foreign.ownerMemberId
			foreign.admitDevice(foreign.owner, device, 0)
			for foreign.n <= removed.net.n {
				foreign.admitDevice(foreign.owner, foreign.device(string(rune('a'+foreign.n)), foreign.ownerMemberId), 0)
			}
			foreign.mustPost(foreign.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
				foreign.revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
			return foreign.entries[foreign.n-1]
		}},
		{name: "no entry", entry: func(removed *testRemovedDevice) []byte { return []byte{0xff, 0xff, 0xff} }},
	} {
		removed := newTestRemovedDevice(t)
		entry := forged.entry(removed)
		removed.entry = func() []byte { return entry }
		tip := removed.client.State().Pin().GetVersion()
		removed.refuse(t)
		for {
			count, changed := removed.refusals.Get()
			if 0 < count {
				break
			}
			<-changed
		}
		if status := removed.sidecar.Status(); status.State != SidecarStateUnenrolled || status.Reason != SidecarReasonRefused {
			t.Errorf("%s: the sidecar is %s (%s)", forged.name, status.State, status.Reason)
		}
		if pin := removed.client.State().Pin().GetVersion(); pin != tip || removed.client.Removed(removed.device.sidecarId) || removed.client.Fork() != nil {
			t.Errorf("%s: the log moved from %d to %d", forged.name, tip, pin)
		}
		if identity := removed.sidecar.currentIdentity(); identity == nil || identity.SidecarId != removed.device.sidecarId {
			t.Errorf("%s: the refusal dropped the identity", forged.name)
		}
	}
}

// A refusal that names no removal says no more than that the client is gone, and raises no alarm.
func TestARefusalWithNoRemovalStaysARefusal(t *testing.T) {
	removed := newTestRemovedDevice(t)
	removed.refuse(t)
	removed.awaitAsked(0)
	awaitSidecarStatus(t, removed.sidecar, func(status SidecarStatus) bool {
		return status.State == SidecarStateUnenrolled && status.Reason == SidecarReasonParentLost
	})
	if count, _ := removed.refusals.Get(); count != 0 {
		t.Errorf("a refusal with no claim raised %d alarms", count)
	}
}

// A clock on which every wait is over at once. It keeps how long each was to be.
type testRemovalWaitClock struct {
	*identityTestClock
	waits chan time.Duration
}

// Keeps timeout, and ends the wait.
func (self *testRemovalWaitClock) After(timeout time.Duration) <-chan time.Time {
	over := make(chan time.Time, 1)
	self.waits <- timeout
	over <- self.Now()
	return over
}

// An authority that holds no removal and is given none.
type testNoRemovalAuthority struct {
	*testActAuthority
}

// None is signed.
func (self *testNoRemovalAuthority) Removed(sidecarId Id) bool { return false }

// Takes none: no entry comes with a refusal here.
func (self *testNoRemovalAuthority) TakeRemoval(ctx context.Context, sidecarId Id, entryBytes []byte) error {
	return ErrConfigRemovalNoState
}

// While api refuses the credential and names no removal, each wait before the next question is twice the one before: the
// questions reach as far as the check's time, and every device refused at once doesn't ask each second of it.
func TestARefusedDeviceWaitsLongerWhileNoRemovalIsNamed(t *testing.T) {
	sidecar, _, _ := newIdentityTestSidecar(t)
	sidecar.ctx = t.Context()
	clock := &testRemovalWaitClock{identityTestClock: newIdentityTestClock(), waits: make(chan time.Duration, 8)}
	sidecar.clock = clock
	asked := atomic.Int64{}
	api, err := newSidecarApi(sidecar.settings, &scriptedApiTransport{answer: func(request *http.Request, body []byte) (*http.Response, error) {
		if asked.Add(1) <= 4 {
			return syntheticResponse(request, http.StatusUnauthorized, `{"error":"Not authorized."}`, nil), nil
		}
		// nothing is left to ask
		return syntheticResponse(request, http.StatusNotFound, "", nil), nil
	}}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	sidecar.sidecarApi = api
	t.Cleanup(sidecar.InstallAuthority(&testNoRemovalAuthority{testActAuthority: newTestActAuthority()}))
	ended := sidecar.checkRemoval(sidecar.lifecycleGeneration(), testByJwt)
	if ended == nil {
		t.Fatal("api was not asked")
	}
	<-ended
	close(clock.waits)
	waits := []time.Duration{}
	for wait := range clock.waits {
		waits = append(waits, wait)
	}
	first := sidecar.settings.TokenRefreshSettings.RemovalCheckRetryInterval
	if want := []time.Duration{first, 2 * first, 4 * first, 8 * first}; !slices.Equal(waits, want) {
		t.Errorf("%d questions, with the waits %v between them, want %v", asked.Load(), waits, want)
	}
}

// A network whose log a device's own store holds: api has no entry of it, so a refused device asks it nothing, whether the
// store in use is known from this start or only from the record of the one before. It is gone like any refused device.
func TestARefusedDeviceAsksApiForNoLogOfALocalStore(t *testing.T) {
	for _, local := range []bool{false, true} {
		for _, tracked := range []bool{false, true} {
			removed := newTestRemovedDevice(t)
			if local {
				holderId := removed.net.owner.sidecarId
				if err := removed.sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
					record.LastMode, record.StoreInUse = string(StorageModeNetwork), &storageStateStoreRef{Mode: StorageModeNetwork, HolderId: &holderId}
				}); err != nil {
					t.Fatal(err)
				}
			}
			if tracked {
				removed.sidecar.RefreshCurrentStore()
			}
			ended := removed.sidecar.checkRemoval(removed.sidecar.lifecycleGeneration(), testByJwt)
			if local != (ended == nil) {
				t.Errorf("a local store %v, tracked %v: api asked %v", local, tracked, ended != nil)
			}
			if ended != nil {
				// one question is enough: a removal may be signed yet, so the check goes on
				removed.awaitAsked(0)
			}
			if count, _ := removed.asked.Get(); local && count != 0 {
				t.Errorf("a local store, tracked %v: api was asked for the log %d times", tracked, count)
			}
		}
	}
}

// The follower's own read meets the refusal first: the log takes the removal there, with no second question.
func TestAFollowersRefusedReadTakesTheRemoval(t *testing.T) {
	removed := newTestRemovedDevice(t)
	removed.client.args.sidecarId = removed.device.sidecarId
	revokedAt := removed.remove()
	removed.entry = func() []byte { return removed.net.entries[revokedAt-1] }
	removed.client.args.Projection = removed.sidecar.sidecarApi.withByJwt(testByJwt)
	var refusal *SidecarApiError
	if err := removed.client.CatchUp(t.Context()); !errors.As(err, &refusal) || refusal.Status != http.StatusUnauthorized {
		t.Fatalf("the read a removal is refused on stays a refusal: %v", err)
	}
	if at := removed.client.State().SidecarRow(removed.device.sidecarId).GetRevokedAt(); at != revokedAt {
		t.Fatalf("the follower holds its removal at %d, not %d", at, revokedAt)
	}
}
