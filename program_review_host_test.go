//go:build !sidecar_page && !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Exercise the app-only reader on the enrolled local host and an
// in-memory authority. Only the synthetic membership is supplied here.
package sidecar

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One app lifetime on the signed schedule fixture's actual writing device.
// A replacement generation must present the draft again, even on that device.
func ScheduleDisplayHostForTest(t *testing.T, sheet *ProgramSchedules, host *Sidecar, member Id) context.CancelFunc {
	t.Helper()
	identity := host.Identity()
	device := identity.SidecarId
	view := &ConfigState{
		networkId: identity.NetworkId,
		sidecars:  map[Id]*bridge.SidecarRow{device: {SidecarId: device.Bytes(), MemberId: member.Bytes()}},
		members:   map[Id]*bridge.MemberRow{member: {MemberId: member.Bytes()}},
	}
	auth := &storageJoinTestAuthority{testActAuthority: newTestActAuthority(), state: view}
	t.Cleanup(host.InstallAuthority(auth))
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	host.stateLock.Lock()
	// with what a started generation holds, since it hears of the authority installed next (push_core_standing.go)
	host.generation = &sidecarGeneration{
		sidecar: host, ctx: ctx, identity: identity, generation: identity.Generation,
		core: sidecarCoreSync{requests: NewMonitorValue(sidecarCoreRequest{})},
	}
	host.stateLock.Unlock()
	sheet.app = host
	return cancel
}
