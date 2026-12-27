//go:build !sidecar_http && !js

// The admission a network's first device's row names (QD-825): base 1's compile gives the Genesis's owner's row
// A_0 = SHA-256(Signed Genesis), where every other device's row names its SidecarAdmit's id. On config_writer_test.go's
// world: BootstrapNetwork on T2's fake api, read by a full reader that checks base 1's compile for real.

package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The owner's device admits device to its member with a SidecarAdmit; the statement's id.
func (self *testWriterWorld) admitDevice(device testWriterDevice) [sha256.Size]byte {
	self.t.Helper()
	signedBytes := self.statement(self.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
		Header:            self.header(),
		NetworkId:         self.networkId.Bytes(),
		SidecarId:         device.sidecarId.Bytes(),
		IdentityPublicKey: device.publicKey(),
		IdentityAlg:       "mldsa65-ed25519",
		MemberId:          device.memberId.Bytes(),
	})
	if _, err := self.api.AppendStatement(self.ctx, self.networkId, signedBytes); err != nil {
		self.t.Fatalf("the SidecarAdmit: %v", err)
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		self.t.Fatal(err)
	}
	purpose, _ := sidecar.ConfigStatementPurpose(bridge.SignedType_SIGNED_SIDECAR_ADMIT)
	return bridge.SignedBytesSha256(purpose, bridge.SignedType_SIGNED_SIDECAR_ADMIT, signed.GetBody())
}

// Base 1's compiled row of the Genesis's owner's device names SHA-256(Signed Genesis), the A_0 the bootstrap answers
// and an anchor records, and a full reader, which compiles base 1 itself, takes the base and holds the same row.
func TestBaseOnesOwnerRowNamesTheSignedGenesis(t *testing.T) {
	world := newTestWriterWorld(t)
	world.started()
	genesisSha256 := sha256.Sum256(world.genesis.SignedGenesis)
	if world.genesis.GenesisChain != genesisSha256 {
		t.Fatalf("the bootstrap's A_0 %x is not SHA-256(Signed Genesis) %x", world.genesis.GenesisChain, genesisSha256)
	}

	client := world.client()
	state := world.caughtUp(client)
	if state.Pin().GetVersion() != 1 {
		t.Fatalf("the reader stands at %d, not base 1", state.Pin().GetVersion())
	}
	row := state.SidecarRow(world.owner.sidecarId)
	if row == nil {
		t.Fatal("base 1 holds no row of the first device")
	}
	if !bytes.Equal(row.GetAdmissionSha256(), genesisSha256[:]) {
		t.Errorf("the first device's row names admission %x, want SHA-256(Signed Genesis) %x", row.GetAdmissionSha256(), genesisSha256)
	}
	if signers := row.GetAdmissionSigners(); len(signers) != 1 || !bytes.Equal(signers[0], world.owner.sidecarId.Bytes()) ||
		!bytes.Equal(row.GetIdentityKeySha256(), testRowKeyHash(world.owner.publicKey())) ||
		!bytes.Equal(row.GetMemberId(), world.owner.memberId.Bytes()) {
		t.Errorf("the first device's row: %v", row)
	}

	// the rows api holds for base 1 are the bytes that row is in
	base := state.Base()
	if base == nil {
		t.Fatal("the reader holds no base")
	}
	projection, err := world.reader().ReadConfigProjection(world.ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(projection.Rows) != 1 {
		t.Fatalf("api holds %d rows for base 1", len(projection.Rows))
	}
	if rowsSha256 := sha256.Sum256(projection.Rows[0]); !bytes.Equal(rowsSha256[:], base.GetRowsSha256()) {
		t.Fatalf("the rows hash to %x, base 1 names %x", rowsSha256, base.GetRowsSha256())
	}
	rows := &bridge.ProjectionRows{}
	if err := proto.Unmarshal(projection.Rows[0], rows); err != nil {
		t.Fatal(err)
	}
	if len(rows.GetSidecars()) != 1 || !bytes.Equal(rows.GetSidecars()[0].GetAdmissionSha256(), genesisSha256[:]) {
		t.Errorf("base 1's rows: sidecars %v", rows.GetSidecars())
	}
}

// A device a SidecarAdmit admits still names the statement's id, at the log's tail and in the rows a later base
// folds, where the first device's row keeps the Genesis's hash.
func TestADeviceASidecarAdmitAdmitsNamesTheStatementsId(t *testing.T) {
	world := newTestWriterWorld(t)
	world.started()
	member := testWriterDeviceOf("member device", world.owner.memberId)
	admitId := world.admitDevice(member)
	genesisSha256 := world.genesis.GenesisChain
	if admitId == genesisSha256 {
		t.Fatal("the SidecarAdmit's id is the Genesis's hash")
	}

	client := world.client()
	expect := func(label string, state *sidecar.ConfigState) {
		t.Helper()
		row := state.SidecarRow(member.sidecarId)
		if row == nil || !bytes.Equal(row.GetAdmissionSha256(), admitId[:]) {
			t.Errorf("%s: the admitted device's row names admission %x, want its SidecarAdmit's id %x", label, row.GetAdmissionSha256(), admitId)
		}
		if row := state.SidecarRow(world.owner.sidecarId); row == nil || !bytes.Equal(row.GetAdmissionSha256(), genesisSha256[:]) {
			t.Errorf("%s: the first device's row names admission %x, want A_0 %x", label, row.GetAdmissionSha256(), genesisSha256)
		}
	}
	expect("at the tail", world.caughtUp(client))

	// a second base folds the admission into its rows, compiled from base 1's
	writer := world.writer(world.owner, client, nil, 0, sidecartest.NewFakeClock(world.clock.Now()))
	pin, err := writer.PublishBase(world.ctx, true)
	if err != nil {
		t.Fatalf("the fold: %v", err)
	}
	folded := world.caughtUp(client)
	if folded.Pin().GetVersion() != pin.GetVersion() || folded.Base() == nil || folded.Base().GetVersion() != pin.GetVersion() {
		t.Fatalf("the reader stands at %d with base %v, not at the new base %d", folded.Pin().GetVersion(), folded.Base(), pin.GetVersion())
	}
	expect("after a fold", folded)
}
