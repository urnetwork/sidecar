//go:build !sidecar_http && !js

// A new device together with an api that lets one config writer's device write what it likes into a base (DESIGN §7.9's
// check row; config_records_replay.go). On the real heads that device pushed, whose records are the network's log.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// An api that takes any base it is handed, and serves nothing before it: the retention point is that base.
type testColludingApi struct {
	*sidecartest.FakeApiConfigReader
	clock sidecar.Clock
	entry []byte
	rows  []byte
	pin   *bridge.AuthPin
}

func (self *testColludingApi) PublishConfigBase(ctx context.Context, base *sidecar.ConfigBasePublish) (*bridge.AuthPin, error) {
	tip := (*bridge.AuthPin)(nil)
	for after := uint64(0); ; {
		projection, err := self.FakeApiConfigReader.ReadConfigProjection(ctx, after)
		if err != nil {
			return nil, err
		}
		tip = projection.Tip
		if !projection.More {
			break
		}
		after += uint64(len(projection.Entries))
	}
	signed, header := &bridge.Signed{}, &bridge.ProjectionHeader{}
	if err := errors.Join(proto.Unmarshal(base.SignedHeader, signed), proto.Unmarshal(signed.GetBody(), header)); err != nil {
		return nil, err
	}
	entry := &bridge.AuthEntry{NetworkId: header.GetNetworkId(), N: tip.GetVersion() + 1, PrevChain: tip.GetChain(), Kind: bridge.AuthEntryKindBase,
		TimeMs: self.clock.Now().UnixMilli(), Body: base.SignedHeader}
	chain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
	if err != nil {
		return nil, err
	}
	entryBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(entry)
	if err != nil {
		return nil, err
	}
	self.entry, self.rows, self.pin = entryBytes, bytes.Clone(base.Rows), &bridge.AuthPin{Version: entry.GetN(), Chain: chain[:]}
	return proto.CloneOf(self.pin), nil
}

func (self *testColludingApi) ReadConfigProjection(ctx context.Context, after uint64) (*sidecar.ConfigProjection, error) {
	projection, err := self.FakeApiConfigReader.ReadConfigProjection(ctx, after)
	if err != nil || self.pin == nil {
		return projection, err
	}
	projection.Entries, projection.Rows, projection.More, projection.Tip = nil, nil, false, proto.CloneOf(self.pin)
	if after < self.pin.GetVersion() {
		projection.Entries, projection.Rows = [][]byte{bytes.Clone(self.entry)}, [][]byte{bytes.Clone(self.rows)}
	}
	return projection, nil
}

// The api that took a fold of device's which forge changed, with the head device pushed for it.
func (self *testForgedBaseWorld) colludes(device testWriterDevice, forge func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows)) *testColludingApi {
	self.t.Helper()
	api := &testColludingApi{FakeApiConfigReader: self.reader(), clock: self.clock}
	client := self.keeping(sidecartest.NewFakeStore().Root(), api)
	self.caughtUp(client)
	writer := self.writer(device, client, &testForgedBasePublisher{publisher: api, device: device, forge: forge}, 0, nil)
	// a device that follows the log refuses the forged base, the signer's own client too
	if _, err := writer.PublishBase(self.ctx, true); api.pin == nil {
		self.t.Fatalf("the device published no base: %v", err)
	}
	return api
}

func testRoleForged(memberId sidecar.Id, role bridge.MemberRole) func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
	return func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
		for _, member := range rows.GetMembers() {
			if bytes.Equal(member.GetMemberId(), memberId.Bytes()) {
				member.Role = role
			}
		}
	}
}

func testRepoForged(admin testWriterDevice) func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
	return func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
		aclRows := &protocol.AclRows{}
		if err := proto.Unmarshal(rows.GetAcl(), aclRows); err != nil {
			panic(err)
		}
		repoId := sidecar.Id{1}
		aclRows.Repos = append([]*protocol.AclRepo{{
			RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
			Admins: []*protocol.AclRepoAdminRow{{SidecarId: admin.sidecarId.Bytes(), Signer: admin.sidecarId.Bytes(), At: 1}},
		}}, aclRows.GetRepos()...)
		aclBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(aclRows)
		if err != nil {
			panic(err)
		}
		rows.Acl = aclBytes
	}
}

// An IT admin's device calls its person an Admin, or one signature enough, or makes up a repo, and api takes it. A new
// device refuses the base, says which device signed it, keeps no state of it, and refuses it after a restart too. The
// same device's honest base starts it.
func TestANewDeviceIsShownNoRolesByApiAndOneAdminsDevice(t *testing.T) {
	world := newTestForgedBaseWorld(t)
	for label, forge := range map[string]func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows){
		"another role":                 testRoleForged(world.it.memberId, bridge.MemberRole_MEMBER_ROLE_ADMIN),
		"another number of signatures": func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) { header.Threshold = 1 },
		"a repo nobody created":        testRepoForged(world.it),
	} {
		api := world.colludes(world.it, forge)
		store := sidecartest.NewFakeStore()
		for _, start := range []string{"the first start", "the second start"} {
			client := world.keeping(store.Root(), api)
			err := client.CatchUp(world.ctx)
			fork := client.Fork()
			if client.State() != nil || fork == nil || !fork.RefusedBase || fork.N != api.pin.GetVersion() {
				t.Fatalf("%s, %s: at %v, %v, %v", label, start, client.Pin(), fork, err)
			}
			if fork.BaseSignerId == nil || *fork.BaseSignerId != world.it.sidecarId {
				t.Errorf("%s, %s: signed by %v", label, start, fork.BaseSignerId)
			}
			client.Close()
		}
	}
	api := world.colludes(world.it, func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {})
	store := sidecartest.NewFakeStore()
	for _, start := range []string{"the first start", "the second start"} {
		client := world.keeping(store.Root(), api)
		if err := client.CatchUp(world.ctx); err != nil || client.State() == nil || client.Pin().GetVersion() != api.pin.GetVersion() || len(client.BaseDecided()) != 0 {
			t.Fatalf("the honest base, %s: %v, %v, %v", start, client.Pin(), err, client.BaseDecided())
		}
		if client.StartProgress() != nil {
			t.Errorf("%s still shows progress", start)
		}
		client.Close()
	}
}
