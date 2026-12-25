//go:build !ios_extension && !sidecar_http

// When a device reads core again (sidecar_core_standing.go): as its log admits it and as its member becomes an Admin,
// whichever of the log and the admission it had first, and at no other entry. Synthetic values only.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What api answers a device it lists no other to, and an Admin's in a network whose devices all read address moves.
const (
	testCoreStandingUnlisted = `{"version":"8","gates":[],"min_secure_version":0,"revoked":false,"auth_features":["address_moves"]}`
	testCoreStandingListed   = `{"version":"8","gates":[],"min_secure_version":0,"revoked":false,"auth_features":["address_moves"],` +
		`"auth_features_lacking":{"sidecars":[],"more":false}}`
)

// A device whose running generation reads core over a scripted api.
type testCoreStandingDevice struct {
	running    *Sidecar
	generation *sidecarGeneration
	clock      *tokenTestClock
	answer     *MonitorValue[string]
	reads      atomic.Int32
}

// A device sidecarId of networkId that no log admits yet, online, its reader started here and ended with the test.
func newTestCoreStandingDevice(t *testing.T, networkId Id, sidecarId Id) *testCoreStandingDevice {
	t.Helper()
	self := &testCoreStandingDevice{running: newTestCleanupSidecar(t, networkId, sidecarId), clock: newTokenTestClock(), answer: NewMonitorValue(testCoreStandingUnlisted)}
	settings, identity := self.running.settings, self.running.currentIdentity()
	api, err := newSidecarApi(settings, &scriptedApiTransport{answer: func(request *http.Request, _ []byte) (*http.Response, error) {
		if request.URL.Path != "/sidecar/sync/core" {
			return syntheticResponse(request, http.StatusNotFound, `{}`, nil), nil
		}
		self.reads.Add(1)
		return syntheticResponse(request, http.StatusOK, self.answer.Value(), nil), nil
	}}, self.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt(testClientJwt(fmt.Sprintf(`{"network_id":%q,"client_id":%q,"exp":%d}`, identity.NetworkId, identity.ClientId,
		self.clock.Now().Add(3*settings.ProtocolSettings.SyncRefetchInterval).Unix())))
	ctx, cancel := context.WithCancel(context.Background())
	self.running.clock, self.running.sidecarApi = self.clock, api
	self.generation = &sidecarGeneration{
		sidecar: self.running, ctx: ctx, networkId: identity.NetworkId, identity: identity, generation: identity.Generation,
		core: sidecarCoreSync{requests: NewMonitorValue(sidecarCoreRequest{online: true})},
	}
	self.running.generation = self.generation
	self.generation.startCoreSyncWithLock()
	t.Cleanup(func() {
		cancel()
		<-self.generation.core.done
	})
	return self
}

// The device's admission, for a device of its member's to sign.
func (self *testCoreStandingDevice) admission(net *testConfigNet, device testConfigDevice) *protocol.SidecarAdmit {
	admit := net.admission(device, nil, false, 0, 0)
	admit.IdentityPublicKey = bytes.Clone(self.running.currentIdentity().IdentityPublicKey)
	return admit
}

// Waits until the device holds the answer of its newest read of core, the one numbered reads, and whether that lists the
// network's other devices to it.
func (self *testCoreStandingDevice) await(ctx context.Context, t *testing.T, step string, reads int32, listed bool) {
	t.Helper()
	for {
		// armed again once an answer is held, for the hourly read
		_, changed := self.clock.armed.Get()
		core := self.running.authFeatureCore()
		if core != nil && self.reads.Load() == reads && (core.AuthFeaturesLacking != nil) == listed {
			return
		}
		select {
		case <-changed:
		case <-ctx.Done():
			t.Fatalf("%s: %d reads of core, want %d, and the answer held is %+v", step, self.reads.Load(), reads, core)
		}
	}
}

// Cleo's two new computers come online before she lets them in, so core's first answer lists them nothing. Each asks
// again once she has, the one that already read the log at the entry and the other as it takes the log, and once more
// when Cleo is made an Admin: only then can a role she saves there turn address moves on. Another person's device joining
// has neither ask.
func TestCoreIsReadAgainAsTheDeviceStandsHigher(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	world := newTestConfigClientWorld(t)
	net := world.net
	cleo, first := net.consentedMember("cleo")
	laptop, desktop := net.device("cleo's laptop", cleo), net.device("cleo's desktop", cleo)
	reading, joining := newTestCoreStandingDevice(t, net.networkId, laptop.sidecarId), newTestCoreStandingDevice(t, net.networkId, desktop.sidecarId)
	devices := map[string]*testCoreStandingDevice{"the laptop": reading, "the desktop": joining}
	for name, device := range devices {
		device.await(ctx, t, name+" before its admission", 1, false)
	}

	client := world.client(nil)
	take := func() {
		t.Helper()
		world.publish()
		world.caughtUp(client)
	}
	take()
	t.Cleanup(reading.running.InstallAuthority(client.Authority()))
	if _, err := joining.running.TeamAddressMoves(); !errors.Is(err, ErrSidecarActNoAuthority) {
		t.Fatalf("the desktop reads a log it was not given: %v", err)
	}
	net.mustPost(first, bridge.SignedType_SIGNED_SIDECAR_ADMIT, reading.admission(net, laptop))
	net.mustPost(first, bridge.SignedType_SIGNED_SIDECAR_ADMIT, joining.admission(net, desktop))
	take()
	t.Cleanup(joining.running.InstallAuthority(client.Authority()))
	for name, device := range devices {
		device.await(ctx, t, name+" once Cleo let it in", 2, false)
	}

	// the entry's listeners have run by the time the client stands at it
	net.admitMemberDevice("dana")
	take()
	for name, device := range devices {
		if revision := device.generation.core.requests.Value().revision; revision != 1 {
			t.Errorf("%s asked for core at another's admission: revision %d", name, revision)
		}
		if moves, err := device.running.TeamAddressMoves(); err != nil || moves.Ready {
			t.Errorf("%s of a member may turn address moves on: %+v, %v", name, moves, err)
		}
		device.answer.Set(testCoreStandingListed)
	}

	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{cleo.Bytes()},
	})
	take()
	for name, device := range devices {
		device.await(ctx, t, name+" once Cleo is an Admin", 3, true)
		if moves, err := device.running.TeamAddressMoves(); err != nil || !moves.Ready {
			t.Errorf("%s of an Admin cannot turn address moves on with a role: %+v, %v", name, moves, err)
		}
	}
}
