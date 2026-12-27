//go:build !sidecar_http && !js

// What no config writer's device can put into a base on its own word, which api, reading no config head, has to refuse
// (DESIGN §7.9's base row; config_base_log_part.go): another number of signatures, and other roles than the log's. On T2's
// fake api, whose verifier is api's rows-only ConfigLog, with readers that open and compile every real head.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A modified device's publisher: it changes the base its own honest writer made, and signs it again.
type testForgedBasePublisher struct {
	publisher sidecar.ConfigBasePublisher
	device    testWriterDevice
	forge     func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows)
}

func (self *testForgedBasePublisher) PublishConfigBase(ctx context.Context, base *sidecar.ConfigBasePublish) (*bridge.AuthPin, error) {
	marshal := proto.MarshalOptions{Deterministic: true}
	signed, header, rows := &bridge.Signed{}, &bridge.ProjectionHeader{}, &bridge.ProjectionRows{}
	for _, part := range []struct {
		encoded []byte
		message proto.Message
	}{{encoded: base.SignedHeader, message: signed}, {encoded: base.Rows, message: rows}} {
		if err := proto.Unmarshal(part.encoded, part.message); err != nil {
			return nil, err
		}
	}
	if err := proto.Unmarshal(signed.GetBody(), header); err != nil {
		return nil, err
	}
	self.forge(header, rows)
	rowsBytes, err := marshal.Marshal(rows)
	if err != nil {
		return nil, err
	}
	rowsSha256 := sha256.Sum256(rowsBytes)
	header.RowsSha256, header.RowsByteCount = rowsSha256[:], uint32(len(rowsBytes))
	body, err := marshal.Marshal(header)
	if err != nil {
		return nil, err
	}
	purpose, _ := sidecar.ConfigStatementPurpose(bridge.SignedType_SIGNED_PROJECTION_HEADER)
	forged, err := self.device.sign()(purpose, bridge.SignedType_SIGNED_PROJECTION_HEADER, body)
	if err != nil {
		return nil, err
	}
	forgedBytes, err := marshal.Marshal(forged)
	if err != nil {
		return nil, err
	}
	return self.publisher.PublishConfigBase(ctx, &sidecar.ConfigBasePublish{SignedHeader: forgedBytes, Rows: rowsBytes, ConfigPushes: base.ConfigPushes})
}

// A network of an Owner, two Admins and an IT admin, each with one device, on one folded base.
type testForgedBaseWorld struct {
	*testWriterWorld
	adminB, adminC, it testWriterDevice
}

func (self *testForgedBaseWorld) post(signer testWriterDevice, signedType bridge.SignedType, body proto.Message) error {
	_, err := self.api.AppendStatement(self.ctx, self.networkId, self.statement(signer, signedType, body))
	return err
}

func (self *testForgedBaseWorld) adminSet(admins ...testWriterDevice) *protocol.AdminSet {
	set := &protocol.AdminSet{Header: self.header(), Owners: [][]byte{self.owner.memberId.Bytes()}, ItAdmins: [][]byte{self.it.memberId.Bytes()}}
	for _, admin := range admins {
		set.Admins = append(set.Admins, admin.memberId.Bytes())
	}
	return set
}

func newTestForgedBaseWorld(t *testing.T) *testForgedBaseWorld {
	t.Helper()
	world := newTestWriterWorld(t)
	world.started()
	self := &testForgedBaseWorld{testWriterWorld: world}
	for label, device := range map[string]*testWriterDevice{"admin b": &self.adminB, "admin c": &self.adminC, "it admin": &self.it} {
		if _, err := world.admitMember(label); err != nil {
			t.Fatal(err)
		}
		*device = testWriterDeviceOf(label+" laptop", testWriterId(label))
		testRevokedSignerAdmit(world, world.owner, *device)
	}
	if err := self.post(self.owner, bridge.SignedType_SIGNED_ADMIN_SET, self.adminSet(self.adminB, self.adminC)); err != nil {
		t.Fatal(err)
	}
	client := world.client()
	world.caughtUp(client)
	if _, err := world.writer(self.owner, client, nil, 0, nil).PublishBase(world.ctx, true); err != nil {
		t.Fatal(err)
	}
	return self
}

// Publishes a fold of device's whose base forge changed. Answers its position, zero where api refused it.
func (self *testForgedBaseWorld) forges(device testWriterDevice, forge func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows)) uint64 {
	self.t.Helper()
	client := self.client()
	before := self.caughtUp(client).Base().GetVersion()
	writer := self.writer(device, client, &testForgedBasePublisher{publisher: self.publisher(), device: device, forge: forge}, 0, nil)
	pin, err := writer.PublishBase(self.ctx, true)
	gate := newTestRevokedSignerGate(self.testWriterWorld)
	base := gate.caughtUp().Base().GetVersion()
	self.t.Logf("the forged base answers %d, %v; api stands on the base at %d, the one before is at %d", pin.GetVersion(), err, base, before)
	if base == before {
		return 0
	}
	return base
}

// A client that keeps its log in store.
func (self *testForgedBaseWorld) keeping(store sidecar.SidecarStore, projection sidecar.ConfigProjectionReader) *sidecar.ConfigClient {
	self.t.Helper()
	settings := sidecar.DefaultConfigClientSettings()
	settings.Log = sidecar.NewNoopLogger()
	logSettings := sidecar.DefaultConfigLogSettings()
	logSettings.Log = sidecar.NewNoopLogger()
	settings.LogSettings = logSettings
	client, err := sidecar.NewConfigClient(self.ctx, &sidecar.ConfigClientArgs{NetworkId: self.networkId, GenesisChain: self.genesis.GenesisChain,
		Projection: projection, Heads: self.heads, Store: store, Clock: self.clock, Settings: settings})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(client.Close)
	return client
}

// One Admin's device names 1 as the number of signatures in a network that needs 2, and then acts alone.
func TestNoBaseLowersHowManyMustSign(t *testing.T) {
	world := newTestForgedBaseWorld(t)
	reader := newTestRevokedSignerReader(world.testWriterWorld, world.reader())
	if k, n := world.caughtUp(reader.client).Threshold(); k != 2 || n != 3 {
		t.Fatalf("%d of %d must sign", k, n)
	}
	if err := world.post(world.adminB, bridge.SignedType_SIGNED_ADMIN_SET, world.adminSet(world.adminB)); err == nil {
		t.Fatal("one Admin alone took another's role before the forged base")
	}
	base := world.forges(world.adminB, func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) { header.Threshold = 1 })
	if base != 0 {
		t.Error("api takes a base that names another number of signatures")
	}
	err := reader.client.CatchUp(world.ctx)
	k, n := reader.client.State().Threshold()
	t.Logf("a reader at %d: %v, %d of %d must sign", reader.client.Pin().GetVersion(), err, k, n)
	if k != 2 {
		t.Errorf("a reader now takes %d signature", k)
	}
	if err := world.post(world.adminB, bridge.SignedType_SIGNED_ADMIN_SET, world.adminSet(world.adminB)); err != nil {
		return
	}
	t.Error("api took one Admin's AdminSet alone")
	if reader.client.CatchUp(world.ctx); reader.client.State().Member(world.adminC.memberId).GetRole() != bridge.MemberRole_MEMBER_ROLE_ADMIN {
		t.Error("a reader took another Admin's role on one Admin's word")
	}
}

// An IT admin's device writes itself as the Owner into a base's rows. A device that follows entry by entry compiles the
// head itself; one that starts again behind the entries api still serves, and a new one, start at the base.
func TestNoReaderBelievesABasesRolesOnOneDevicesWord(t *testing.T) {
	world := newTestForgedBaseWorld(t)
	warm := newTestRevokedSignerReader(world.testWriterWorld, world.reader())
	world.caughtUp(warm.client)
	store := sidecartest.NewFakeStore()
	kept := world.keeping(store.Root(), world.reader())
	held := world.caughtUp(kept).Pin().GetVersion()
	kept.Close()
	if _, err := world.admitMember("a later member"); err != nil {
		t.Fatal(err)
	}
	if base := world.forges(world.it, func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
		for _, member := range rows.GetMembers() {
			switch {
			case bytes.Equal(member.GetMemberId(), world.owner.memberId.Bytes()):
				member.Role = bridge.MemberRole_MEMBER_ROLE_MEMBER
			case bytes.Equal(member.GetMemberId(), world.it.memberId.Bytes()):
				member.Role = bridge.MemberRole_MEMBER_ROLE_OWNER
			}
		}
	}); base != 0 {
		t.Error("api takes a base whose rows hold other roles than the log")
	}
	if err := warm.client.CatchUp(world.ctx); err != nil || warm.client.State().Member(world.owner.memberId).GetRole() != bridge.MemberRole_MEMBER_ROLE_OWNER {
		t.Errorf("a device that follows: %v", err)
	}
	// api then serves from the newest base alone, as it does 30 days after the one before
	base := world.caughtUp(warm.client).Base().GetVersion()
	retained := &testRevokedSignerRetained{reader: world.reader(), from: base}
	for label, client := range map[string]*sidecar.ConfigClient{
		"a device started again": world.keeping(store.Root(), retained),
		"a new device":           newTestRevokedSignerReader(world.testWriterWorld, retained).client,
	} {
		err := client.CatchUp(world.ctx)
		state := client.State()
		t.Logf("%s: at %d, the base at %d, the pin it held %d: %v", label, client.Pin().GetVersion(), base, held, err)
		if err != nil || state == nil {
			t.Errorf("%s does not start: %v", label, err)
		}
		if state != nil && state.Member(world.it.memberId).GetRole() == bridge.MemberRole_MEMBER_ROLE_OWNER {
			t.Errorf("%s holds the IT admin as the Owner", label)
		}
	}
}
