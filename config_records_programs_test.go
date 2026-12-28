//go:build !ios_extension && !sidecar_http && !js

// Each program's Sidecar on a log whose first entries are deleted (DESIGN §7.9's retention row; owner decision 1174),
// from its enrollment on: the desktop apps and ur daemon, which keep the whole tail, and the phones and the page, which
// keep the newest bases'. Every one is the same follower on the same reader (config_records_readers_test.go), and the
// check itself is held on every build by config_records_replay_test.go, the page's too.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A new device that api gives a log from its newest base on: it takes the log's own base, whichever config writer's
// device signed it, and none that such a device or a removed one signed past the log. It holds no state of that base then, says whose it is, isn't
// admitted, and says the same after a restart.
func TestEachProgramHoldsTheFirstBaseItIsGivenToTheLog(t *testing.T) {
	for _, program := range []struct {
		name       string
		wholeTail  bool
		firstTrust bool
	}{
		{name: "ur daemon and the desktop apps", wholeTail: true, firstTrust: true},
		{name: "the phones and the page", firstTrust: true},
		{name: "a device that was given the genesis"},
	} {
		t.Log(program.name)
		{
			world := newConfigFollowWorld(t, 4, func() *sidecar.SidecarConfigFollowerSettings {
				settings := sidecar.DefaultSidecarConfigFollowerSettings()
				settings.TrustFirstUse = program.firstTrust
				settings.ConfigClient = sidecar.DefaultConfigClientSettings()
				settings.ConfigClient.RetainFullTail = program.wholeTail
				return settings
			})
			cluster, err := world.net.Host().Blobs.FirstCluster()
			if err != nil {
				t.Fatal(err)
			}
			api, err := world.net.Api()
			if err != nil {
				t.Fatal(err)
			}
			anchor := func(network *sidecartest.AdmissionNet) *sidecar.SidecarEnrollAnchor {
				if program.firstTrust {
					return nil
				}
				genesis := world.genesis(network)
				return &sidecar.SidecarEnrollAnchor{GenesisSha256: genesis[:]}
			}
			for i, c := range []struct {
				name string
				// who signs the base in the log's place where it is not the first device, and what they change in it
				byRemoved bool
				bySecond  bool
				edit      func(rows *bridge.ProjectionRows, removed sidecar.Id)
			}{
				{name: "the log's own"},
				{name: "the log's own, by another device of the Owner", bySecond: true},
				{name: "everybody an Owner", edit: func(rows *bridge.ProjectionRows, removed sidecar.Id) {
					for _, member := range rows.GetMembers() {
						member.Role = bridge.MemberRole_MEMBER_ROLE_OWNER
					}
				}},
				{name: "a removed device that stands", byRemoved: true, edit: func(rows *bridge.ProjectionRows, removed sidecar.Id) {
					for _, row := range rows.GetSidecars() {
						if bytes.Equal(row.GetSidecarId(), removed.Bytes()) {
							row.RevokedAt, row.RevokeReason = 0, 0
						}
					}
				}},
			} {
				network := world.networks[i]
				owner := network.Owner()
				network.AdmitMember(owner, "guest", bridge.MemberRole_MEMBER_ROLE_MEMBER)
				removed := network.Device("lost tablet", owner.MemberId)
				network.AdmitDevice(owner, removed, 0)
				second := network.Device("laptop", owner.MemberId)
				network.AdmitDevice(owner, second, 0)
				// the api that the device asks keeps the keys of the devices that were let in, as the one that took the log does
				for _, device := range []*sidecartest.AdmissionDevice{removed, second} {
					if err := api.KeepSigningKey(device.PublicKey()); err != nil {
						t.Fatal(err)
					}
				}
				network.MustLand(network.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
					network.Revocation(removed, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST, 0)))
				network.Fold(true)
				network.AdmitMember(owner, "second guest", bridge.MemberRole_MEMBER_ROLE_MEMBER)
				first := network.Fold(true).GetVersion()
				signer := owner
				switch {
				case c.byRemoved:
					signer = removed
				case c.bySecond:
					signer = second
				}
				if c.edit != nil || signer != owner {
					network.ReplaceStoredBase(cluster, first, signer, func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
						if c.edit != nil {
							c.edit(rows, removed.SidecarId)
						}
					})
				}
				network.DeleteStoredBefore(cluster, first)

				running, err := world.instance.AddSidecarIn(network.NetworkId(), anchor(network))
				if err != nil {
					t.Fatal(err)
				}
				if c.edit == nil {
					client := world.standing(running, network)
					if client.State() == nil || len(client.BaseDecided()) != 0 {
						t.Errorf("%s: at %v, decided %v", c.name, client.Pin(), client.BaseDecided())
					}
					continue
				}
				for _, start := range []string{"the first start", "the second start"} {
					if start == "the second start" {
						if err := world.instance.Restart(); err != nil {
							t.Fatal(err)
						}
						running = world.instance.Sidecar(network.NetworkId())
					}
					ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
					_, err := running.ConfigFollower().WaitStanding(ctx)
					cancel()
					fork := &sidecar.ConfigForkError{}
					if !errors.Is(err, sidecar.ErrSidecarConfigRefused) || !errors.As(err, &fork) || !fork.RefusedBase || fork.N != first {
						t.Fatalf("%s, %s: %v", c.name, start, err)
					}
					if fork.BaseSignerId == nil || *fork.BaseSignerId != signer.SidecarId {
						t.Errorf("%s, %s: signed by %v", c.name, start, fork.BaseSignerId)
					}
					if running.Admitted() || running.ConfigFollower().Client() != nil || running.ConfigFollower().VerifiedState() != nil {
						t.Errorf("%s, %s: the device believes what it refused", c.name, start)
					}
				}
			}
		}
	}
}
