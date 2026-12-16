//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The prepared push the activation ref refuses, so nothing is committed.
var errTestImplicitTagActivationPrepared = errors.New("the activation's head was prepared")

// A config ref holding the preview world's head at the newest base's coordinates, which records each head prepared and
// refuses it: what the activation would push, and that it pushed nothing else.
type testImplicitTagActivationRef struct {
	ConfigHeadRef
	world    *testImplicitTagPreviewWorld
	prepared []*ConfigHead
}

func (self *testImplicitTagActivationRef) CurrentConfigHead(ctx context.Context) (*ConfigHead, uint64, [sha256.Size]byte, error) {
	version := self.world.net.log.State().Base().GetConfigVersion()
	return self.world.heads[version], version, [sha256.Size]byte(testConfigHeadSha256(version)), nil
}

func (self *testImplicitTagActivationRef) PrepareConfigHead(ctx context.Context, head *ConfigHead, version uint64) (*ConfigHeadPush, error) {
	self.prepared = append(self.prepared, head)
	return nil, errTestImplicitTagActivationPrepared
}

// device's signature, as its config writer signs.
func testImplicitTagActivationSign(device testConfigDevice) ConfigSignFunction {
	return func(purpose string, kind bridge.SignedType, body []byte) (*bridge.Signed, error) {
		signed := &bridge.Signed{
			Body: bytes.Clone(body), SignerId: device.sidecarId.Bytes(), Type: uint32(kind),
			Signature: device.signingKey().Sign(purpose, kind, body),
		}
		if SignedCarriesSignerKey(kind) {
			signed.PublicKey = bytes.Clone(testIdentityPublicKey(device.key))
		}
		return signed, nil
	}
}

// The world's client given device's confirmed writer over a recording ref.
func (self *testImplicitTagPreviewWorld) activationWriter(device testConfigDevice) *testImplicitTagActivationRef {
	self.t.Helper()
	ref := &testImplicitTagActivationRef{world: self}
	writer := newConfigWriter(self.t.Context(), &ConfigWriterArgs{
		Client: self.client, SidecarId: device.sidecarId, Heads: ref, Sign: testImplicitTagActivationSign(device),
	})
	self.t.Cleanup(writer.Close)
	self.client.confirmedAclWriter = writer
	return ref
}

// The inventory's commitment, derived from the raw tags file as the compile derives it.
func testImplicitTagActivationCommitment(t *testing.T, networkId Id, raw []byte) [sha256.Size]byte {
	t.Helper()
	inventory, err := aclReadImplicitTagInventory(networkId, true, raw, aclImplicitTagNamespaces{})
	if err != nil {
		t.Fatal(err)
	}
	return inventory.commitment
}

// The activation (QD-1754, QD-1801) asks a person's confirmation, then the review the person was shown, then the
// services' support, before it files anything; it then files, on the reviewed head alone, that head's ServiceSettings
// with implicit_tag_owners on and the reviewed inventory sealed, signed by this device, every other file kept, which
// the writer's own check takes. A head that moved since the review refuses it as stale, and a head already sealing the
// inventory files nothing.
func TestImplicitTagActivationSealsTheReviewedInventory(t *testing.T) {
	tags := testImplicitTagPreviewTags(t)
	world := newTestImplicitTagPreviewWorld(t, "implicit tag activation", tags)
	running := testImplicitTagPreviewSidecar(world, world.net.owner)
	ref := world.activationWriter(world.net.owner)
	networkId := world.client.NetworkId()
	ctx := t.Context()
	preview, err := running.PreviewImplicitTagInventory(ctx, networkId)
	if err != nil {
		t.Fatal(err)
	}
	confirmed := &ImplicitTagActivationArgs{NetworkId: networkId, ReviewSha256: preview.ReviewSha256, Confirmed: true}
	// a settings change never turns it on, confirmed or not
	if _, err := running.SaveServiceSettings(ctx, &ServiceSettingsChange{AuthFeatures: AuthFeatureImplicitTagOwners}, SidecarActConfirmed); !errors.Is(err, ErrImplicitTagActivationRequired) {
		t.Fatalf("a settings change turning implicit_tag_owners on: %v", err)
	}

	for _, args := range []*ImplicitTagActivationArgs{
		nil,
		{NetworkId: networkId, ReviewSha256: preview.ReviewSha256},
		{NetworkId: networkId, ReviewSha256: preview.ReviewSha256, Confirmed: true, HarnessAncestor: true},
	} {
		if _, err := running.ActivateImplicitTagOwners(ctx, args); !errors.Is(err, ErrImplicitTagActivationUnconfirmed) ||
			!errors.Is(err, ErrSidecarActMode) {
			t.Fatalf("an unconfirmed activation: %v", err)
		}
	}
	stale := &ImplicitTagActivationArgs{NetworkId: networkId, ReviewSha256: strings.Repeat("0", 64), Confirmed: true}
	if _, err := running.ActivateImplicitTagOwners(ctx, stale); !errors.Is(err, ErrImplicitTagReviewStale) ||
		!errors.Is(err, ErrConfigHeadMismatch) {
		t.Fatalf("an activation of another review: %v", err)
	}
	review, err := running.reviewImplicitTagInventory(ctx, networkId)
	if err != nil {
		t.Fatal(err)
	}
	implemented := AuthFeaturesImplemented()
	answer := func(features AuthFeature) func() *SidecarSyncCore {
		return func() *SidecarSyncCore { return &SidecarSyncCore{AuthFeatures: features} }
	}
	// no core answer is current on this device: the services' support is unknown
	if _, err := review.activate(ctx, preview.ReviewSha256, implemented, func() *SidecarSyncCore { return nil }); !errors.Is(err, ErrAuthFeatureServicesLack) {
		t.Fatalf("an activation with no core answer: %v", err)
	}
	if _, err := review.activate(ctx, preview.ReviewSha256, implemented, answer(implemented&^AuthFeatureImplicitTagOwners)); !errors.Is(err, ErrAuthFeatureServicesLack) {
		t.Fatalf("an activation the services do not support: %v", err)
	}
	if _, err := review.activate(ctx, preview.ReviewSha256, implemented&^AuthFeatureImplicitTagOwners, answer(implemented)); !errors.Is(err, ErrAuthFeatureUnsupported) {
		t.Fatalf("an activation this release does not implement: %v", err)
	}
	if len(ref.prepared) != 0 {
		t.Fatal("a refused activation prepared a head")
	}

	if _, err := review.activate(ctx, preview.ReviewSha256, implemented, answer(implemented)); !errors.Is(err, errTestImplicitTagActivationPrepared) {
		t.Fatalf("the activation did not prepare its head: %v", err)
	}
	if len(ref.prepared) != 1 {
		t.Fatalf("the activation prepared %d heads", len(ref.prepared))
	}
	prepared := ref.prepared[0]
	settings, signed, err := prepared.ServiceSettings()
	commitment := testImplicitTagActivationCommitment(t, networkId, tags)
	if err != nil || signed == nil || !bytes.Equal(signed.GetSignerId(), world.net.owner.sidecarId.Bytes()) ||
		settings.GetAuthFeatures()&uint32(AuthFeatureImplicitTagOwners) == 0 ||
		!bytes.Equal(settings.GetImplicitTagInventorySha256(), commitment[:]) {
		t.Fatalf("the prepared settings do not seal the reviewed inventory: %v", err)
	}
	if err := bridge.VerifySigned(signed, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_SERVICE_SETTINGS,
		bridge.SignedKeyAlgDouble, world.net.owner.publicKey()); err != nil {
		t.Fatalf("the prepared settings' signature: %v", err)
	}
	if !bytes.Equal(prepared.File(ConfigHeadTagsPath), tags) || configCheckImplicitTagSeal(prepared, settings) != nil {
		t.Fatal("the prepared head's tags file is not the sealed inventory")
	}
	for _, path := range world.head.Paths() {
		if path != ConfigHeadServiceSettingsPath && !bytes.Equal(prepared.File(path), world.head.File(path)) {
			t.Errorf("the activation changed %s", path)
		}
	}

	// the head sealing the inventory, as the activation's base lands it: nothing further is filed
	world.advanceHead(world.withFile(ConfigHeadServiceSettingsPath, world.net.sign(world.net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, &protocol.ServiceSettings{
		AuthFeatures: uint32(AuthFeatureImplicitTagOwners), ImplicitTagInventorySha256: commitment[:],
	})))
	if !world.client.State().AuthFeatureOn(AuthFeatureImplicitTagOwners) {
		t.Fatal("the sealed head did not turn the feature on")
	}
	sealed, err := running.PreviewImplicitTagInventory(ctx, networkId)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := running.ActivateImplicitTagOwners(ctx, &ImplicitTagActivationArgs{
		NetworkId: networkId, ReviewSha256: sealed.ReviewSha256, Confirmed: true,
	}); err != nil || len(ref.prepared) != 1 {
		t.Fatalf("activating a sealed inventory again filed: %v", err)
	}
	// the review named a head the network has moved past
	if _, err := running.ActivateImplicitTagOwners(ctx, confirmed); !errors.Is(err, ErrImplicitTagReviewStale) || len(ref.prepared) != 1 {
		t.Fatalf("an activation of a moved head's review: %v", err)
	}
}

// A device that is not an Owner's or Admin's cannot activate, even with the review it was shown.
func TestImplicitTagActivationRequiresAnOwnerOrAdmin(t *testing.T) {
	world := newTestImplicitTagPreviewWorld(t, "implicit tag activation signer", testImplicitTagPreviewTags(t))
	admin := world.admitAdmin()
	running := testImplicitTagPreviewSidecar(world, admin)
	ref := world.activationWriter(admin)
	networkId := world.client.NetworkId()
	review, err := running.reviewImplicitTagInventory(t.Context(), networkId)
	if err != nil {
		t.Fatal(err)
	}
	implemented := AuthFeaturesImplemented()
	core := func() *SidecarSyncCore { return &SidecarSyncCore{AuthFeatures: implemented} }
	if _, err := review.activate(t.Context(), review.preview.ReviewSha256, implemented, core); !errors.Is(err, errTestImplicitTagActivationPrepared) &&
		!errors.Is(err, ErrConfigWriterNotWriter) {
		t.Fatalf("an Admin's activation was refused before its writer: %v", err)
	}

	// demoted after the review: its standing is read with the review, at the same state
	world.setAdmin(admin.memberId, false)
	world.publish()
	prepared := len(ref.prepared)
	if _, err := running.reviewImplicitTagInventory(t.Context(), networkId); err == nil {
		t.Fatal("a demoted member's device reviewed the inventory")
	}
	if _, err := running.ActivateImplicitTagOwners(t.Context(), &ImplicitTagActivationArgs{
		NetworkId: networkId, ReviewSha256: review.preview.ReviewSha256, Confirmed: true,
	}); err == nil || len(ref.prepared) != prepared {
		t.Fatalf("a demoted member's device activated: %v", err)
	}
}
