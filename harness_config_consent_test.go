//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// DESIGN §8.5. A computer an Admin alone admitted in Dana's name says that it waits for her, from its verified log, and
// no longer once she confirms it on her phone. One with no verified log says nothing.
func TestADeviceSaysItAwaitsItsPersonsConsent(t *testing.T) {
	if (&Sidecar{}).DeviceUnconsented() {
		t.Fatal("a device with no verified log says it waits")
	}
	net := newTestConfigNet(t)
	dana, phone := net.consentedMember("dana")
	laptop := net.device("dana laptop", dana)
	net.admitDevice(net.owner, laptop, 0)
	core, _, _ := newTestConnectionReplica(t, testConnectionStatusReplicaArgs{running: true}, net, dana, laptop)
	if !core.Admitted() || !core.DeviceUnconsented() {
		t.Fatalf("after the Admin's admission: admitted %t, waiting %t", core.Admitted(), core.DeviceUnconsented())
	}
	net.mustPost(phone, bridge.SignedType_SIGNED_OWNER_CONFIRM, &protocol.OwnerConfirm{Header: net.header(), SidecarId: laptop.sidecarId.Bytes()})
	if !core.Admitted() || core.DeviceUnconsented() {
		t.Fatalf("after Dana's confirmation: admitted %t, waiting %t", core.Admitted(), core.DeviceUnconsented())
	}
}

// A device its person has yet to consent to asks the vault nothing and says at once what it waits for: each read, a
// run's kept one and a change alike, none of which waits for a config that moves on. The same store reads once they have.
func TestHarnessConfigSaysWhenTheDeviceAwaitsConsent(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	world.vault.put(world.laptop, []byte(`{"version":1,"models":{"tee_only":true}}`))
	world.authority.unconsented = map[Id]bool{world.phone: true}
	reads := world.vault.contentReads.Load()
	for name, call := range map[string]func(ctx context.Context) error{
		"a read":      func(ctx context.Context) error { _, err := world.store.Read(ctx); return err },
		"a kept read": func(ctx context.Context) error { _, err := world.store.ReadKept(ctx); return err },
		"a change": func(ctx context.Context) error {
			_, err := world.store.Update(ctx, testMemberConfigConfirmed, func(config *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
				return []*MemberHarnessConfigEdit{{Path: []string{"zz"}, Value: []byte("1")}}, nil
			})
			return err
		},
	} {
		err := call(t.Context())
		if !errors.Is(err, ErrDeviceUnconsented) || !errors.Is(err, ErrHarnessConfigUnavailable) {
			t.Fatalf("%s on a device that waits for consent: %v", name, err)
		}
		if (&Sidecar{}).harnessConfigMoved(func() error { return ErrHarnessConfigUnavailable }, err) {
			t.Fatalf("%s waits for a config that moves on", name)
		}
	}
	if world.vault.contentReads.Load() != reads || world.vault.writeCount != 0 {
		t.Fatalf("the vault was asked: %d reads, %d writes", world.vault.contentReads.Load()-reads, world.vault.writeCount)
	}
	delete(world.authority.unconsented, world.phone)
	if read, err := world.store.ReadKept(t.Context()); err != nil || read.Version == 0 {
		t.Fatalf("the device its person consented to reads %+v, %v", read, err)
	}
}

// The same at the network's own log, by which a device that waits for consent is not approval-capable either: a change
// there says what it waits for, not that the device may never make one, and one from an agent is refused as before.
func TestHarnessConfigChangeSaysWhatAnAdminsAdmissionWaitsFor(t *testing.T) {
	net := newTestConfigNet(t)
	tagId := testConfigId("ci tag")
	net.withTagOwner(tagId, net.ownerMemberId)
	agent := net.device("tagged agent", Id{})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(agent, []Id{tagId}, false, net.timeMs+24*60*60*1000, 0))
	dana, phone := net.consentedMember("dana")
	laptop := net.device("dana laptop", dana)
	net.admitDevice(net.owner, laptop, 0)
	change := func(device testConfigDevice) error {
		t.Helper()
		store, err := NewMemberHarnessConfig(&MemberHarnessConfigArgs{
			Self:      func() (Id, error) { return device.sidecarId, nil },
			Authority: func() (MemberHarnessConfigAuthority, error) { return NewMemberHarnessConfigAuthority(net.log.State()) },
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.Update(t.Context(), testMemberConfigConfirmed, func(*MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
			t.Error("a change was asked for with no vault to write")
			return nil, nil
		})
		return err
	}
	if err := change(laptop); !errors.Is(err, ErrDeviceUnconsented) || !errors.Is(err, ErrHarnessConfigUnavailable) || errors.Is(err, ErrHarnessConfigRefused) {
		t.Errorf("a change on a laptop the Admin alone admitted: %v", err)
	}
	if err := change(agent); !errors.Is(err, ErrHarnessConfigRefused) || errors.Is(err, ErrDeviceUnconsented) {
		t.Errorf("a change on an agent: %v", err)
	}
	net.mustPost(phone, bridge.SignedType_SIGNED_OWNER_CONFIRM, &protocol.OwnerConfirm{Header: net.header(), SidecarId: laptop.sidecarId.Bytes()})
	if err := change(laptop); err == nil || errors.Is(err, ErrDeviceUnconsented) || errors.Is(err, ErrHarnessConfigRefused) {
		t.Errorf("a change once Dana confirmed the laptop, with no vault yet: %v", err)
	}
}

// The store's judgment at a verified state: the laptop an Admin admitted waits for Dana, and her phone, the owner's own
// device and an agent wait for nobody. Her vault shared with the laptop itself opens to it before she confirms it.
func TestMemberHarnessConfigAuthorityNamesAnUnconsentedDevice(t *testing.T) {
	net := newTestConfigNet(t)
	tagId := testConfigId("ci tag")
	net.withTagOwner(tagId, net.ownerMemberId)
	agent := net.device("tagged agent", Id{})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(agent, []Id{tagId}, false, net.timeMs+24*60*60*1000, 0))
	dana, phone := net.consentedMember("dana")
	vaultId := testConfigId("dana vault")
	net.mustPost(phone, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT})
	laptop, tablet := net.device("dana laptop", dana), net.device("dana tablet", dana)
	net.admitDevice(net.owner, laptop, 0)
	net.admitDevice(net.owner, tablet, 0)
	waits := func(device testConfigDevice, memberId Id) bool {
		t.Helper()
		authority, err := NewMemberHarnessConfigAuthority(net.log.State())
		if err != nil {
			t.Fatal(err)
		}
		return authority.Unconsented(device.sidecarId, memberId)
	}
	if !waits(laptop, dana) || !waits(tablet, dana) {
		t.Fatalf("the Admin's admissions wait for Dana: laptop %t, tablet %t", waits(laptop, dana), waits(tablet, dana))
	}
	if waits(phone, dana) || waits(net.owner, net.ownerMemberId) || waits(agent, net.ownerMemberId) {
		t.Fatalf("waiting: phone %t, owner %t, agent %t", waits(phone, dana), waits(net.owner, net.ownerMemberId), waits(agent, net.ownerMemberId))
	}
	net.mustPost(phone, bridge.SignedType_SIGNED_OWNER_CONFIRM, &protocol.OwnerConfirm{Header: net.header(), SidecarId: laptop.sidecarId.Bytes()})
	net.mustPost(phone, bridge.SignedType_SIGNED_EVS_SHARE, &protocol.EvsShare{Header: net.header(), RepoId: vaultId.Bytes(), Subject: tablet.sidecarId.Bytes()})
	if waits(laptop, dana) || waits(tablet, dana) {
		t.Fatalf("her vault opens to both by now: laptop waits %t, tablet %t", waits(laptop, dana), waits(tablet, dana))
	}
}
