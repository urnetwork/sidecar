//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// Core asked again as the log makes something else of this device (push_core_standing.go).

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A device that came online before anybody admitted it asks for core again once the log admits it, and once its member
// is an Admin, who then turns address moves on without the wait for the hourly read. The answer it holds stands
// meanwhile, through a read that fails too, and an entry that changes nothing of its own asks for nothing.
func TestCoreIsAskedAgainOnceTheLogAdmitsTheDevice(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	memberId, _ := net.consentedMember("cleo")
	device := net.device("cleo laptop", memberId)
	running := newTestCleanupSidecar(t, net.networkId, device.sidecarId)
	clock := newTokenTestClock()
	running.clock = clock
	identity := running.currentIdentity()
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	requests, replies := make(chan struct{}), make(chan string)
	api, err := newSidecarApi(running.settings, &scriptedApiTransport{answer: func(request *http.Request, _ []byte) (*http.Response, error) {
		if request.URL.Path != "/sidecar/sync/core" {
			return syntheticResponse(request, http.StatusNotFound, "", nil), nil
		}
		select {
		case requests <- struct{}{}:
		case <-request.Context().Done():
			return nil, request.Context().Err()
		}
		select {
		case body := <-replies:
			return syntheticResponse(request, http.StatusOK, body, nil), nil
		case <-request.Context().Done():
			return nil, request.Context().Err()
		}
	}}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	interval := running.settings.ProtocolSettings.SyncRefetchInterval
	api.SetByJwt(testClientJwt(fmt.Sprintf(`{"network_id":%q,"client_id":%q,"exp":%d}`, identity.NetworkId, identity.ClientId,
		clock.Now().Add(3*interval).Unix())))
	running.sidecarApi = api
	client := world.client(nil)
	world.publish()
	world.caughtUp(client)
	t.Cleanup(running.InstallAuthority(client.Authority()))
	generation := &sidecarGeneration{
		ctx: ctx, networkId: identity.NetworkId, identity: identity, generation: identity.Generation, sidecar: running,
		core: sidecarCoreSync{requests: NewMonitorValue(sidecarCoreRequest{online: true})},
	}
	func() {
		running.stateLock.Lock()
		defer running.stateLock.Unlock()
		running.generation = generation
		generation.startCoreSyncWithLock()
	}()
	defer func() {
		cancel()
		<-generation.core.done
	}()
	asked := func(why string) {
		t.Helper()
		select {
		case <-requests:
		case <-ctx.Done():
			t.Fatalf("core is not asked for %s", why)
		}
	}
	// the answer is read and the wait for the next read is armed, which it returns
	reply := func(body string) time.Duration {
		t.Helper()
		armed := clock.armed.Value()
		select {
		case replies <- body:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		return clock.awaitArmed(t, armed+1)
	}
	ready := func() bool {
		t.Helper()
		moves, err := running.TeamAddressMoves()
		if err != nil {
			t.Fatal(err)
		}
		return moves.Ready
	}
	const open = `{"version":"8","gates":["format2"],"min_secure_version":0,"revoked":false,"auth_features":["address_moves"]%s}`

	asked("as the device comes online")
	reply(fmt.Sprintf(open, ""))
	if !testCoreListsTheGate(generation.currentCore()) {
		t.Fatal("the first answer is not held")
	}

	admit := net.admission(device, nil, false, 0, 0)
	admit.IdentityPublicKey = bytes.Clone(identity.IdentityPublicKey)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
	world.publish()
	world.caughtUp(client)
	asked("once the log admits the device")
	if !testCoreListsTheGate(generation.currentCore()) {
		t.Error("the answer held is dropped while core is asked again")
	}
	backoff := reply(`{"version":"8"}`)
	if backoff != DefaultPushClientSettings().RetryMinInterval || !testCoreListsTheGate(generation.currentCore()) {
		t.Errorf("a read that failed is tried again after %s, and the answer held stands %t", backoff, generation.currentCore() != nil)
	}
	clock.Advance(backoff)
	asked("again after a read that failed")
	if wait := reply(fmt.Sprintf(open, "")); wait != interval || ready() {
		t.Fatalf("a Member's device waits %s for the next read, and may let addresses move %t", wait, ready())
	}

	plan, err := net.log.State().MemberRolePlan(net.owner.sidecarId, memberId, testRoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	mustLandTestMemberRole(t, net, plan, net.owner, testConfigDevice{})
	world.publish()
	world.caughtUp(client)
	asked("once the member is an Admin")
	if ready() {
		t.Error("addresses may move before api said which devices lack the feature")
	}
	reply(fmt.Sprintf(open, `,"auth_features_lacking":{"sidecars":[],"more":false}`))
	if !ready() {
		t.Error("an Admin's device may not let addresses move though api lists no device that lacks the feature")
	}

	// a listener added after the device's own hears of an entry after it
	applied := make(chan struct{}, 8)
	defer client.AddEntryCallback(func(*SidecarAuthorityEntry) { applied <- struct{}{} })()
	before := generation.core.requests.Value()
	net.admitDevice(net.owner, net.device("cleo tablet", memberId), 0)
	world.publish()
	world.caughtUp(client)
	select {
	case <-applied:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if after := generation.core.requests.Value(); after != before {
		t.Errorf("another device's admission asks for core: %+v, before %+v", after, before)
	}
}
