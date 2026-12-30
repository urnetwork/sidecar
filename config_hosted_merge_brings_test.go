//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A store that a device holds takes what the network's own devices kept: any member's, whoever let it in, while it stands. None
// comes from a device for a while, one that only reads, an unknown one or a removed one.
func TestWhoBringsAStoreOfItsOwn(t *testing.T) {
	net := newTestConfigNet(t)
	at := time.UnixMilli(net.timeMs)
	laptop := net.device("laptop", net.ownerMemberId)
	net.admitDevice(net.owner, laptop, 0)
	colleague := net.admitMemberDevice("colleague")
	kiosk := net.device("kiosk", net.ownerMemberId)
	net.admitDevice(net.owner, kiosk, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	agent := net.admitUncoveredAgent("agent", net.timeMs+testSocketKeyDayMs)
	for name, step := range map[string]struct {
		device testConfigDevice
		brings bool
	}{
		"an Owner's": {device: laptop, brings: true}, "a member's": {device: colleague, brings: true},
		"read only": {device: kiosk}, "for a while": {device: agent}, "unknown": {device: net.device("unknown", net.ownerMemberId)},
	} {
		if brings := net.log.State().BringsOwnStore(step.device.sidecarId, at); brings != step.brings {
			t.Errorf("%s: %t", name, brings)
		}
	}
	net.revokeLost(net.owner, laptop.sidecarId)
	if net.log.State().BringsOwnStore(laptop.sidecarId, at) {
		t.Error("a removed device brings its store")
	}
}
