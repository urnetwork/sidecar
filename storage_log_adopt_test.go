//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestConfigAdoptCountsDistinctMembersWithStandingDevices(t *testing.T) {
	witnesses := newConfigAdoptWitnesses(t)
	projection := witnesses.projection
	upload := witnesses.full
	sameMember := []sidecar.ConfigAdoptUpload{
		{SidecarId: witnesses.world.OwnerSidecarId(), Upload: upload},
		{SidecarId: witnesses.ownerDeviceId, Upload: upload},
	}
	if _, err := sidecar.AdoptConfigUploads(projection.Tip, sameMember); !errors.Is(err, sidecar.ErrConfigAdoptNoRun) {
		t.Fatalf("two devices of one member satisfied the two-member rule: %v", err)
	}
	twoMembers := []sidecar.ConfigAdoptUpload{
		sameMember[0], {SidecarId: witnesses.phoneId, Upload: upload},
	}
	run, err := sidecar.AdoptConfigUploads(projection.Tip, twoMembers)
	if err != nil || !proto.Equal(run.Tip(), projection.Tip) {
		t.Fatalf("two standing members did not restore the witnessed tip: %v", err)
	}
}

type configAdoptWitnesses struct {
	world         *sidecartest.ConfigLogSuiteWorld
	projection    *sidecar.ConfigProjection
	full          *sidecar.ConfigReseedUpload
	pins          []*bridge.AuthPin
	ownerDeviceId sidecar.Id
	phoneId       sidecar.Id
	phoneKey      ed25519.PublicKey
}

func newConfigAdoptWitnesses(t *testing.T) configAdoptWitnesses {
	t.Helper()
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	cluster, err := sidecartest.NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	world := sidecartest.NewConfigLogSuiteWorld(ctx, cluster)
	id := world.NetworkId()
	core := sidecartest.NewConfigLogFixtureSequencer(world.Clock(), cluster, nil, nil)
	if err := world.Start(sidecartest.ConfigSequencerAdmission{Core: core}); err != nil {
		t.Fatal(err)
	}
	basePin, err := core.Tip(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	pins := []*bridge.AuthPin{basePin}
	post := func(typ bridge.SignedType, body proto.Message) {
		t.Helper()
		pin, err := core.AppendStatement(ctx, id, world.SignAsOwner(typ, body))
		if err != nil {
			t.Fatal(err)
		}
		world.SetTip(pin)
		pins = append(pins, pin)
	}
	memberId := sidecar.NewId()
	post(bridge.SignedType_SIGNED_MEMBER_ADMIT, &protocol.MemberAdmit{
		Header: world.Header(), MemberId: memberId.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER,
	})
	admit := func(memberId sidecar.Id) (sidecar.Id, ed25519.PublicKey) {
		t.Helper()
		key, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		deviceId := sidecar.NewId()
		post(bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
			Header: world.Header(), NetworkId: id.Bytes(), SidecarId: deviceId.Bytes(),
			IdentityPublicKey: key, IdentityAlg: "ed25519", MemberId: memberId.Bytes(),
		})
		return deviceId, key
	}
	ownerDeviceId, _ := admit(world.OwnerMemberId())
	phoneId, phoneKey := admit(memberId)
	projection, err := core.Read(ctx, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	state, err := core.State(ctx, id)
	if err != nil || sidecar.ConfigAdmissionCount(state, world.Clock().Now().UnixMilli()) != 3 {
		t.Fatalf("admission occupancy is not three: %v", err)
	}
	upload := &sidecar.ConfigReseedUpload{
		SignedGenesis: projection.SignedGenesis, Entries: projection.Entries, Rows: projection.Rows,
		ConfigPushes: world.ConfigPushes(0, 1),
	}
	return configAdoptWitnesses{
		world: world, projection: projection, full: upload, pins: pins,
		ownerDeviceId: ownerDeviceId, phoneId: phoneId, phoneKey: phoneKey,
	}
}

func TestConfigAdoptRunChecksBorrowedBytesBeforeWriting(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	cluster, err := sidecartest.NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := sidecartest.NewConfigLogAdoptFixture(ctx, cluster, sidecartest.NewConfigLogFixtureSequencer)
	if err != nil {
		t.Fatal(err)
	}
	run, err := fixture.Handoff()
	if err != nil {
		t.Fatal(err)
	}
	destination, err := sidecartest.NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	holder := sidecartest.NewConfigLogFixtureSequencer(fixture.World.Clock(), destination, &sidecartest.ConfigLogMemoryControl{}, nil)
	fixture.Projection.Entries[1][0] ^= 1
	if err := holder.WriteRun(ctx, fixture.World.NetworkId(), run); !errors.Is(err, sidecar.ErrConfigAdoptDisagrees) {
		t.Fatalf("changed bytes were accepted: %v", err)
	}
	objects, _, err := destination.List(ctx, sidecar.ConfigEntryKeyPrefix(fixture.World.NetworkId()), "", 32)
	if err != nil || len(objects) != 0 {
		t.Fatalf("refused adoption wrote %v: %v", objects, err)
	}
}
