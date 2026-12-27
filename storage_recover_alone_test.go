//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A store restored from an export by a person whose only device is gone (storage_recover.go), who has the export and
// the member's recovery code. Synthetic values only.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// How long the code's proposal stays open: a statement's longest life (§7.9).
const storageRecoverAloneTestLifetime = 7 * 24 * time.Hour

// The export of a network of one device, whose owner bound a recovery code, and that code's keys.
type storageRecoverAloneTest struct {
	store *storageExportTestStore
	offer *sidecar.StorageImportOffer
	// the folder the export lies in
	root string
	keys *sidecar.RecoveryKeys
	// the export's log, as the restored store reads it
	tip *bridge.AuthPin
	// the person's new device
	sidecarId   sidecar.Id
	identityKey ed25519.PrivateKey
}

// The export's log also holds the entries of before, which the owner's device landed.
func newStorageRecoverAloneTest(t *testing.T, before ...func(alone *storageRecoverAloneTest) []byte) *storageRecoverAloneTest {
	t.Helper()
	ctx := context.Background()
	store := newStorageExportTestStore(t)
	world := store.world
	world.SetTip(store.tip)
	entropy := sha256.Sum256([]byte("storage recovery of an only device"))
	code, err := sidecar.NewRecoveryCode(bytes.NewReader(entropy[:]))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := code.Keys()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Erase)
	cluster, err := store.backend.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256([]byte("storage recovery's new device"))
	alone := &storageRecoverAloneTest{
		store: store, keys: keys, sidecarId: sidecar.NewId(), identityKey: ed25519.NewKeyFromSeed(seed[:]),
	}
	sequencer := sidecar.NewConfigSequencer(cluster, &sidecar.ConfigSequencerSettings{Clock: world.Clock()}, nil)
	for _, statement := range append([]func(alone *storageRecoverAloneTest) []byte{(*storageRecoverAloneTest).bind}, before...) {
		store.tip, err = sequencer.AppendStatement(ctx, store.networkId, statement(alone))
		if err != nil {
			t.Fatal(err)
		}
		world.SetTip(store.tip)
		alone.tip = store.tip
	}
	// the world's clock gave the entries their times and moved on with each, and an export is made after the last of them
	if behind := world.Clock().Now().Sub(store.clock.Now()); 0 < behind {
		store.clock.Advance(behind)
	}
	root := t.TempDir()
	alone.root = root
	if _, err := store.export(t, root, 0); err != nil {
		t.Fatal(err)
	}
	alone.offer, err = storageImportTestCheck(t, root, &sidecar.StorageExportCheck{NetworkId: store.networkId})
	if err != nil {
		t.Fatal(err)
	}
	return alone
}

// The owner's binding of the code, at the tip the world last saw.
func (self *storageRecoverAloneTest) bind() []byte {
	world := self.store.world
	return world.SignAsOwner(bridge.SignedType_SIGNED_RECOVERY_BIND, &protocol.RecoveryBind{
		Header: world.Header(), MemberId: world.OwnerMemberId().Bytes(), SigningKeySha256: self.keys.KeySha256(),
		SealedBody: []byte("fixture recovery binding"),
	})
}

// The export restored into an empty store.
func (self *storageRecoverAloneTest) restore(t *testing.T) *storageRecoverTestHost {
	t.Helper()
	backend := newStorageExportTestBackend(t, self.store.clock, nil)
	if _, err := sidecar.RestoreStorageRecovery(context.Background(), &sidecar.StorageRecoverRestoreArgs{
		Backend: backend, Offer: self.offer, RecoveryId: sidecar.NewId(), Origin: sidecar.SidecarActConfirmed,
	}); err != nil {
		t.Fatal(err)
	}
	host, err := newStorageRecoverTestHost(&storageRecoverTestLoss{store: self.store}, backend)
	if err != nil {
		t.Fatal(err)
	}
	return host
}

// The log routes of a restored store, which the new device holds.
func (self *storageRecoverAloneTest) routes(host *storageRecoverTestHost) *sidecar.ConfigLogRoutes {
	return sidecar.NewConfigLogRoutes(host.sequencer, self.store.networkId, configLogTestHolder(self.sidecarId))
}

// The new device's client of a restored store's log.
func (self *storageRecoverAloneTest) client(host *storageRecoverTestHost) *sidecar.ConfigSequencerClient {
	return sidecar.NewConfigSequencerClient(self.routes(host), sidecar.ConfigLogCaller{
		SidecarId: self.sidecarId, IdentityPublicKey: sidecartest.IdentityPublicKeyOf(self.identityKey),
	})
}

// The code's proposal to admit the new device, open past its window, and its id.
func (self *storageRecoverAloneTest) proposal(t *testing.T) ([]byte, [sha256.Size]byte) {
	t.Helper()
	return self.proposalOf(t, self.sidecarId, self.identityKey)
}

// The code's proposal to admit any device.
func (self *storageRecoverAloneTest) proposalOf(t *testing.T, sidecarId sidecar.Id, identityKey ed25519.PrivateKey) ([]byte, [sha256.Size]byte) {
	t.Helper()
	world := self.store.world
	world.SetTip(self.tip)
	header := func() *bridge.StatementHeader {
		value := world.Header()
		value.NotAfterMs = world.Clock().Now().Add(storageRecoverAloneTestLifetime).UnixMilli()
		return value
	}
	marshal := func(message proto.Message) []byte {
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	body := marshal(&protocol.AuthorityProposal{
		Header: header(), StatementType: uint32(bridge.SignedType_SIGNED_SIDECAR_ADMIT),
		Statement: marshal(&protocol.SidecarAdmit{
			Header: header(), NetworkId: self.store.networkId.Bytes(), SidecarId: sidecarId.Bytes(),
			IdentityPublicKey: sidecartest.IdentityPublicKeyOf(identityKey), IdentityAlg: "mldsa65-ed25519",
			MemberId: world.OwnerMemberId().Bytes(),
		}),
	})
	purpose, kind := bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL
	signed, err := self.keys.Sign(world.OwnerMemberId(), purpose, kind, body)
	if err != nil {
		t.Fatal(err)
	}
	return marshal(signed), bridge.SignedBytesSha256(purpose, kind, body)
}

// Nobody is left to carry the log: the code's own statement waits like every other, the new device's upload of what the
// export holds is refused, since the log knows no such device, and so is that upload in the lost device's name.
func TestStorageRecoverOfAnOnlyDeviceCannotGoOn(t *testing.T) {
	ctx := context.Background()
	alone := newStorageRecoverAloneTest(t)
	networkId := alone.store.networkId
	host := alone.restore(t)
	recovery, err := sidecar.ResumeStorageRecovery(ctx, host, networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer recovery.Close()
	if tip, err := host.sequencer.Tip(ctx, networkId); err != nil || !proto.Equal(tip, alone.tip) {
		t.Fatalf("the restored log reads at %v: %v", tip, err)
	}
	statement, _ := alone.proposal(t)
	client := alone.client(host)
	if _, err := client.PostConfigDelta(ctx, statement); !errors.Is(err, sidecar.ErrConfigRestoreRequired) {
		t.Errorf("the code's statement: %v", err)
	}
	projection, err := client.ReadConfigProjection(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	upload := &sidecar.ConfigReseedUpload{
		SignedGenesis: projection.SignedGenesis, Entries: projection.Entries, Rows: projection.Rows,
		ConfigPushes: alone.store.world.ConfigPushes(0, 1),
	}
	if answer, err := client.PostConfigReseed(ctx, upload); err == nil {
		t.Errorf("a device the log does not know carried it: %+v", answer)
	}
	if err := recovery.Finish(ctx, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrStorageRecoveryLogPending) {
		t.Errorf("the finish: %v", err)
	}
	// from inside the holder's process, which shows no key, a name proves nothing
	lost := sidecar.NewConfigSequencerClient(alone.routes(host), sidecar.ConfigLogCaller{SidecarId: alone.store.world.OwnerSidecarId()})
	if answer, err := lost.PostConfigReseed(ctx, upload); err == nil {
		t.Errorf("the same upload in the lost device's name: %+v", answer)
	}
	if _, err := client.PostConfigDelta(ctx, statement); !errors.Is(err, sidecar.ErrConfigRestoreRequired) {
		t.Errorf("the code's statement after it: %v", err)
	}
}

// The floor is all that stands in the way: the same store opened without it takes the code's proposal, and once the
// window ran the new device is admitted and writes.
func TestStorageRecoverOfAnOnlyDeviceGoesOnWithoutTheFloor(t *testing.T) {
	ctx := context.Background()
	alone := newStorageRecoverAloneTest(t)
	networkId := alone.store.networkId
	host := alone.restore(t)
	statement, proposalId := alone.proposal(t)
	pin, err := alone.client(host).PostConfigDelta(ctx, statement)
	if err != nil || pin.GetVersion() != alone.tip.GetVersion()+1 {
		t.Fatalf("the code's statement: %v, %v", pin, err)
	}
	if admitted, err := host.sequencer.Admitted(ctx, networkId, alone.sidecarId); err != nil || admitted {
		t.Fatalf("the new device before the window ran: %t, %v", admitted, err)
	}
	tick := &bridge.ApiTick{ActivatedProposalIds: [][]byte{proposalId[:]}}
	if _, err := host.sequencer.AppendTick(ctx, networkId, tick); err == nil {
		t.Fatal("the proposal took effect before its window")
	}
	// the sequencer's clock is the world's
	alone.store.world.Clock().Advance(sidecar.DefaultConfigRecoverySettings().Window)
	if _, err := host.sequencer.AppendTick(ctx, networkId, tick); err != nil {
		t.Fatal(err)
	}
	if admitted, err := host.sequencer.Admitted(ctx, networkId, alone.sidecarId); err != nil || !admitted {
		t.Fatalf("the new device: %t, %v", admitted, err)
	}
}
