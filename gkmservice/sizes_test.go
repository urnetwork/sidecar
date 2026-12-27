package gkmservice

// §10.6's sizes under owner decision 821 against gkm's bounds: every bound gkm holds a signed object, or a body of
// them, to takes the object as a device makes it, with the identity key's double signature, and the most objects a
// route takes, each at its own bound, fit the body bound.

import (
	"crypto/sha256"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// TestGkmBoundsHoldSection106sObjects: a ReaderKey within ReaderKeySignedMaxByteCount, which is the client's bound too;
// staged and late ReaderWraps and a RecoveryWrap within DeliveryMaxByteCount; a GenRotate, with a drop key too, within
// StatementMaxByteCount. Then the bodies: a wrap batch of WrapBatchMaxCount deliveries and a ladder of LadderMaxCount
// GenRotates, each object at its bound, within RequestBodyMaxByteCount, and a reader-keys answer of the most ReaderKeys
// one request names, each at its bound, within the client's ReplyMaxByteCount.
func TestGkmBoundsHoldSection106sObjects(t *testing.T) {
	client := sidecar.DefaultGkmSettings()
	settings := DefaultGkmServiceSettings()
	if err := settings.Validate(); err != nil {
		t.Fatal(err)
	}
	if settings.ReaderKeySignedMaxByteCount != int64(client.ReaderKeySignedMaxByteCount) {
		t.Errorf("gkm holds a ReaderKey to %d B and the client to %d", settings.ReaderKeySignedMaxByteCount, client.ReaderKeySignedMaxByteCount)
	}
	world := newGkmActiveWorld(t)
	now := world.fixture.clock.Now()
	// a log position and a count as large as a team's come to
	pin := fakeGkmPin(1 << 20)
	reader := world.newReader("sc-reader")
	readerKey, _, err := sidecar.NewGkmReaderKey(reader.sidecarId, now, now.Add(client.ReaderKeyLifetime), reader.sign)
	if err != nil {
		t.Fatal(err)
	}
	rotation := func(dropNotAfter time.Time) (*sidecar.EvsRepoKey, []byte) {
		key, rotate := world.nextGeneration(world.admin, world.key1, func(args *sidecar.GkmGenerationArgs) {
			args.Auth, args.WrapCount, args.DropNotAfter = pin, 1<<20, dropNotAfter
		})
		return key, world.fixture.marshal(rotate)
	}
	key, rotate := rotation(time.Time{})
	_, rotateDropKey := rotation(now.Add(client.DropKeyLifetime))
	wrap := func(kind sidecar.GkmDeliveryKind) []byte {
		return world.readerWrap(world.admin, key, reader.sidecarId, reader.xwingPublicKey, kind, pin, now)
	}
	bindingKeySha256 := sha256.Sum256([]byte("a recovery binding"))
	recoveryWrap, err := sidecar.SealGkmRecoveryWrap(key, &sidecar.GkmRecoveryArgs{
		MemberId: world.memberId, GroupId: world.groupId, RecoveryPublicKey: reader.xwingPublicKey, BindingKeySha256: bindingKeySha256[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, object := range []struct {
		name         string
		encoded      []byte
		maxByteCount int64
		// carries the identity key's double signature
		signed bool
	}{
		{name: "a ReaderKey", encoded: world.fixture.marshal(readerKey), maxByteCount: settings.ReaderKeySignedMaxByteCount, signed: true},
		{name: "a staged ReaderWrap", encoded: wrap(sidecar.GkmDeliveryStaged), maxByteCount: settings.DeliveryMaxByteCount, signed: true},
		{name: "a late ReaderWrap", encoded: wrap(sidecar.GkmDeliveryLate), maxByteCount: settings.DeliveryMaxByteCount, signed: true},
		{name: "a RecoveryWrap", encoded: recoveryWrap, maxByteCount: settings.DeliveryMaxByteCount},
		{name: "a GenRotate", encoded: rotate, maxByteCount: settings.StatementMaxByteCount, signed: true},
		{name: "a GenRotate with a drop key", encoded: rotateDropKey, maxByteCount: settings.StatementMaxByteCount, signed: true},
	} {
		t.Logf("%s: %d B", object.name, len(object.encoded))
		if len(object.encoded) == 0 || object.maxByteCount < int64(len(object.encoded)) {
			t.Errorf("%s: %d B, past gkm's %d", object.name, len(object.encoded), object.maxByteCount)
		}
		if object.signed && len(object.encoded) <= bridge.SigningSignatureSize {
			t.Errorf("%s of %d B holds no double signature", object.name, len(object.encoded))
		}
	}

	// a Signed of about byteCount bytes as a field of a body carries it: its body grown so the whole is at most that
	signedOf := func(byteCount int64) *bridge.Signed {
		return &bridge.Signed{Body: make([]byte, byteCount-8)}
	}
	batch := &protocol.GkmWrapBatch{}
	for range settings.WrapBatchMaxCount {
		batch.Deliveries = append(batch.Deliveries, make([]byte, settings.DeliveryMaxByteCount))
	}
	ladder := &protocol.GkmLadderRequest{}
	for range settings.LadderMaxCount {
		ladder.Generations = append(ladder.Generations, signedOf(settings.StatementMaxByteCount))
	}
	for name, body := range map[string]proto.Message{"a wrap batch": batch, "a ladder": ladder} {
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
	world := newGkmActiveWorld(t)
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
