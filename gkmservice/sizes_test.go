package gkmservice

// §10.6's sizes under owner decision 821 against gkm's bounds: every bound gkm holds a signed object, or a body of
// them, to takes what sidecartest's groups harness measures with the identity key's double signature, the dark MLS
// code's credential carrying the whole key (QD-1733), and the most objects a route takes, each at its own bound, fit
// the body bound.

import (
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// TestGkmBoundsHoldSection106sObjects: a sealed GroupInfo at the most leaves whose epoch object carries it inline,
// every member's path filled, within EpochGroupInfoMaxByteCount; a ReaderKey within ReaderKeySignedMaxByteCount, which is
// the client's bound too; staged and late ReaderWraps and a RecoveryWrap within DeliveryMaxByteCount; a GenRotate,
// with a drop key too, within StatementMaxByteCount; a KeyPackage within ObjectMaxByteCount. Then the bodies: a wrap
// batch of WrapBatchMaxCount deliveries, a ladder of LadderMaxCount GenRotates and a KeyPackage upload of
// KeyPackageOneTimeMaxCount and a last-resort, each object at its bound, within RequestBodyMaxByteCount, and a
// reader-keys answer of the most ReaderKeys one request names, each at its bound, within the client's ReplyMaxByteCount.
func TestGkmBoundsHoldSection106sObjects(t *testing.T) {
	client := sidecar.DefaultGkmSettings()
	groups := sidecartest.ReducedGroupsBenchSettings()
	groups.LeafCounts = []int{client.GroupInfoInlineLeafCount}
	groups.RotationLeafCount = client.GroupInfoInlineLeafCount
	report, err := sidecartest.RunGroupsBench(groups)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("measured:\n%s", report.Table())
	settings := DefaultGkmServiceSettings()
	if err := settings.Validate(); err != nil {
		t.Fatal(err)
	}
	if settings.ReaderKeySignedMaxByteCount != int64(client.ReaderKeySignedMaxByteCount) {
		t.Errorf("gkm holds a ReaderKey to %d B and the client to %d", settings.ReaderKeySignedMaxByteCount, client.ReaderKeySignedMaxByteCount)
	}
	for _, bound := range []struct {
		name         string
		count        int
		maxByteCount int64
	}{
		{name: sidecartest.GroupsBenchSealedGroupInfo, count: client.GroupInfoInlineLeafCount, maxByteCount: settings.EpochGroupInfoMaxByteCount},
		{name: sidecartest.GroupsBenchReaderKey, maxByteCount: settings.ReaderKeySignedMaxByteCount},
		{name: sidecartest.GroupsBenchReaderWrap, maxByteCount: settings.DeliveryMaxByteCount},
		{name: sidecartest.GroupsBenchReaderWrapLate, maxByteCount: settings.DeliveryMaxByteCount},
		{name: sidecartest.GroupsBenchRecoveryWrap, maxByteCount: settings.DeliveryMaxByteCount},
		{name: sidecartest.GroupsBenchGenRotate, maxByteCount: settings.StatementMaxByteCount},
		{name: sidecartest.GroupsBenchGenRotateDropKey, maxByteCount: settings.StatementMaxByteCount},
		{name: sidecartest.GroupsBenchKeyPackage, maxByteCount: settings.ObjectMaxByteCount},
	} {
		row := report.Row(bound.name, bound.count)
		if row == nil || row.ByteCount <= 0 {
			t.Errorf("%s at %d: not measured", bound.name, bound.count)
			continue
		}
		if bound.maxByteCount < row.ByteCount {
			t.Errorf("%s at %d: %d B, past gkm's %d", bound.name, bound.count, row.ByteCount, bound.maxByteCount)
		}
	}
	// the identity key signs the per-object rows: each carries its 3,373-byte double signature
	for _, name := range []string{sidecartest.GroupsBenchReaderKey, sidecartest.GroupsBenchReaderWrap, sidecartest.GroupsBenchGenRotate} {
		if row := report.Row(name, 0); row != nil && row.ByteCount <= bridge.SigningSignatureSize {
			t.Errorf("%s of %d B holds no double signature", name, row.ByteCount)
		}
	}

	// a Signed of about byteCount bytes as a field of a body carries it: its body grown so the whole is at most that
	signedOf := func(byteCount int64) *bridge.Signed {
		return &bridge.Signed{Body: make([]byte, byteCount-8)}
	}
	keyPackage := report.Row(sidecartest.GroupsBenchKeyPackage, 0)
	if keyPackage == nil {
		t.Fatal("no KeyPackage measured")
	}
	batch := &protocol.GkmWrapBatch{}
	for range settings.WrapBatchMaxCount {
		batch.Deliveries = append(batch.Deliveries, make([]byte, settings.DeliveryMaxByteCount))
	}
	ladder := &protocol.GkmLadderRequest{}
	for range settings.LadderMaxCount {
		ladder.Generations = append(ladder.Generations, signedOf(settings.StatementMaxByteCount))
	}
	upload := &protocol.GkmKeyPackagesRequest{}
	for range settings.KeyPackageOneTimeMaxCount + 1 {
		upload.KeyPackages = append(upload.KeyPackages, make([]byte, keyPackage.ByteCount))
	}
	for name, body := range map[string]proto.Message{"a wrap batch": batch, "a ladder": ladder, "a KeyPackage upload": upload} {
		if size := int64(proto.Size(body)); settings.RequestBodyMaxByteCount < size {
			t.Errorf("%s of %d B, past gkm's %d", name, size, settings.RequestBodyMaxByteCount)
		}
	}
	readerKeys := &protocol.GkmReaderKeysReply{}
	for range max(client.ReaderKeysBatchCount, gkmReaderKeysMaxCount) {
		readerKeys.ReaderKeys = append(readerKeys.ReaderKeys, signedOf(settings.ReaderKeySignedMaxByteCount))
	}
	if size := int64(proto.Size(readerKeys)); client.ReplyMaxByteCount < size {
		t.Errorf("a reader-keys answer of %d B, past the client's %d", size, client.ReplyMaxByteCount)
	}
}

// Both a staged and a late DelegationWrap carry the full double signature and fit the delivery limit.
func TestGkmDelegationWrapFitsDeliveryBound(t *testing.T) {
	world := newGkmCommitWorld(t)
	recipient := newGkmTestForwardingKey(t, "delivery size")
	key, _ := world.nextGeneration(world.admin, world.key1, nil)
	maxByteCount := DefaultGkmServiceSettings().DeliveryMaxByteCount
	for _, kind := range []sidecar.GkmDeliveryKind{sidecar.GkmDeliveryStaged, sidecar.GkmDeliveryLate} {
		encoded := world.delegationWrap(world.admin, key, recipient.delegationId, recipient.publicKey,
			kind, fakeGkmPin(10), world.fixture.clock.Now())
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(encoded, signed); err != nil {
			t.Fatal(err)
		}
		t.Logf("DelegationWrap kind %d: %d bytes", kind, len(encoded))
		if len(signed.GetSignature()) != bridge.SigningSignatureSize || maxByteCount < int64(len(encoded)) {
			t.Errorf("DelegationWrap kind %d has a %d-byte signature and occupies %d bytes of %d",
				kind, len(signed.GetSignature()), len(encoded), maxByteCount)
		}
	}
}
