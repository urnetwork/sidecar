//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// On a network that keeps its own storage api can't see what the log says of a device, so the device asks for support's
// token by its own log: a member's device for every scope, a tagged one for its own items alone, and a read-only, a
// removed and an unadmitted one not at all. Where api holds the log, and before the device knows either, it asks for
// all of them and api decides.
func TestSupportTokenAsksByTheDevicesOwnLog(t *testing.T) {
	net := newTestEnclaveNet(t)
	readOnly := net.device("own log read only", net.member)
	net.admitDevice(net.owner, readOnly, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	removed := net.device("own log removed", net.member)
	net.admitDevice(net.sponsorDevice, removed, 0)
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(removed, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	tagId := testConfigId("tag own log")
	net.withTagOwner(tagId, net.member)
	tagged := net.device("own log tagged", Id{})
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(tagged, []Id{tagId}, false, net.timeMs+60*60*1000, 0))

	sidecar, authority, _, _ := newTestMemberRemoveSidecar(t, net.testConfigNet)
	sidecar.clock = &identityTestClock{current: time.UnixMilli(net.timeMs)}
	uninstall := sidecar.InstallAuthority(&testRepoAccessAuthority{testMemberRemoveAuthority: authority})
	exchange := newTestSupportExchange(testSupportGrantAll)
	policy := &testSupportSources{host: testSupportServiceHost, current: 2, acknowledged: 2}
	ask := func(sidecarId Id) ([]string, error) {
		t.Helper()
		sidecar.identity.SidecarId = sidecarId
		source := newSidecarSupportTokenSource(exchange, policy)
		source.permitted = sidecar.supportScopesOfOwnLog
		before := len(exchange.asked)
		if _, err := source.SupportToken(t.Context()); err != nil {
			if len(exchange.asked) != before {
				t.Error("a device that may not write to support asked for a token")
			}
			return nil, err
		}
		return exchange.asked[len(exchange.asked)-1], nil
	}
	hosted, own := true, false
	devices := []struct {
		name      string
		sidecarId Id
		scopes    []string
	}{
		{name: "a member's device", sidecarId: net.sponsorDevice.sidecarId, scopes: supportTokenScopes},
		{name: "a tagged device", sidecarId: tagged.sidecarId, scopes: []string{AclFeedbackScopeSend, AclFeedbackScopeReadOwn}},
		{name: "a read-only device", sidecarId: readOnly.sidecarId},
		{name: "a removed device", sidecarId: removed.sidecarId},
		{name: "a device not let in", sidecarId: testConfigId("own log unadmitted")},
	}
	for name, limits := range map[string]*QuotaLimits{
		"Community": {Tier: storageTierCommunity}, "Pro without a compute plan": {Tier: storageTierPro, StorageHosted: &own},
	} {
		sidecar.storage.limits.limits = limits
		for _, device := range devices {
			scopes, err := ask(device.sidecarId)
			if device.scopes == nil && !errors.Is(err, ErrAclFeedbackRefused) || device.scopes != nil && (err != nil || !slices.Equal(scopes, device.scopes)) {
				t.Errorf("%s, %s: asked %v, %v", name, device.name, scopes, err)
			}
		}
	}
	for name, limits := range map[string]*QuotaLimits{"a hosted log": {Tier: storageTierPro, StorageHosted: &hosted}, "no answer yet": nil} {
		sidecar.storage.limits.limits = limits
		if scopes, err := ask(readOnly.sidecarId); err != nil || !slices.Equal(scopes, supportTokenScopes) {
			t.Errorf("%s: asked %v, %v", name, scopes, err)
		}
	}
	// a device alone, which has no log yet
	uninstall()
	sidecar.storage.limits.limits = &QuotaLimits{Tier: storageTierCommunity}
	if scopes, err := ask(net.sponsorDevice.sidecarId); err != nil || !slices.Equal(scopes, supportTokenScopes) {
		t.Errorf("no log yet: asked %v, %v", scopes, err)
	}
}
