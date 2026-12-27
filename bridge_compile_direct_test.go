//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"crypto/sha256"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How many links of rules' entries and egress may go direct, and how many may not, to each target.
func testBridgeDirectLinks(rules *bridge.BridgeRules) (direct map[Id]bool) {
	direct = map[Id]bool{}
	take := func(links []*bridge.BridgeRuleLink) {
		for _, link := range links {
			direct[Id(link.GetTargetSidecarId())] = link.GetDirect()
		}
	}
	for _, entry := range rules.GetEntries() {
		take(entry.GetLinks())
	}
	take(rules.GetEgress().GetExits())
	return
}

// A link to a device of this network goes direct unless the network's direct_links is off; one to a paired device,
// another network's, and one to an exit of the compute block never does, whatever the setting says.
func TestCompiledLinksGoDirectWithinTheNetworkAlone(t *testing.T) {
	net := newTestBridgeComputeExitsNet(t)
	desktop := AclSelector{Kind: AclSelectorSidecar, Id: net.peer.sidecarId}
	for _, mode := range []protocol.DirectLinksMode{
		protocol.DirectLinksMode_DIRECT_LINKS_MODE_UNSPECIFIED,
		protocol.DirectLinksMode_DIRECT_LINKS_MODE_OFF,
		protocol.DirectLinksMode_DIRECT_LINKS_MODE_ON,
	} {
		version := net.log.State().Base().GetConfigVersion() + 1
		net.source.settings[[sha256.Size]byte(testConfigHeadSha256(version))] = &protocol.ServiceSettings{DirectLinks: mode}
		net.testConfigNet.fold(net.owner, net.n, version)
		on := mode != protocol.DirectLinksMode_DIRECT_LINKS_MODE_OFF
		if net.log.State().DirectLinksOn() != on || net.log.State().TeamSettings().DirectLinks != on {
			t.Errorf("%s: the state says otherwise", mode)
		}
		_, rules := testBridgeCompile(t, net.viewUnder(net.policy(&desktop, nil, nil, "")), net.computeLocal())
		direct := testBridgeDirectLinks(rules)
		if len(direct) == 0 {
			t.Fatal("the compile links nothing")
		}
		for target, goes := range direct {
			if goes != on {
				t.Errorf("%s: the link to %s goes direct: %t", mode, target, goes)
			}
		}
		exits := testBridgeComputeExitLinks(rules, desktop.String())
		if len(exits) != 1 || exits[0].GetDirect() {
			t.Errorf("%s: the compute exit's links %v", mode, exits)
		}
	}
}

func TestCompiledLinksToAPairedDeviceStayOnTheRelay(t *testing.T) {
	net := newTestBridgePairedNet(t)
	paired := net.paired("paired laptop")
	answer := testBridgePairedAnswer(t, net.networkId, paired.sidecarId, 0, "192.0.2.0/24")
	_, rules := testBridgeCompile(t, net.view(), net.pairedLocal(answer))
	direct := testBridgeDirectLinks(rules)
	if goes, linked := direct[paired.sidecarId]; !linked || goes {
		t.Errorf("the paired device's link: linked %t, direct %t", linked, goes)
	}
	if !direct[net.peer.sidecarId] {
		t.Error("the island's own device stays on the relay")
	}
}
