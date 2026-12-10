//go:build !sidecar_http

package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"net/http"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestGkmMovedLadderRequiresDestinationOwnerAndExactSourceBytes(t *testing.T) {
	source := newGkmCommitWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(source.gen1.generation.Signed)
	if err != nil {
		t.Fatal(err)
	}
	fold := sidecar.NewGkmMovedLadderFold(source.repoId)
	if err := fold.Add(raw); err != nil {
		t.Fatal(err)
	}
	destination := newGkmWorld(t, protocol.RepoKind_REPO_KIND_VAULT)
	destination.repoId = source.repoId
	destination.repo.RepoId = source.repoId.Bytes()
	destination.repo.OwnerMemberId = destination.memberId.Bytes()
	owner, other := destination.admit("destination owner"), destination.admit("different member")
	otherMemberId := sidecar.NewId()
	destination.members = append(destination.members, &bridge.MemberRow{MemberId: otherMemberId.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_ADMIN})
	other.row.MemberId = otherMemberId.Bytes()
	destination.repo.ConsentedSidecarIds = [][]byte{owner.id.Bytes()}
	destination.repo.Admins = []*protocol.AclRepoAdminRow{{SidecarId: other.id.Bytes(), At: 1}}
	view := destination.state()
	move := &sidecar.GkmMovedLadder{
		MigrationId: sidecar.NewId(), SourceGenesis: sha256.Sum256([]byte("source log")),
		Digest: fold.Digest(), Cause: sidecar.GkmCauseRemove,
	}
	newGroup := sidecar.NewId()
	body, err := proto.Marshal(&protocol.GroupForm{
		RepoId: source.repoId.Bytes(), GroupId: newGroup.Bytes(), PreviousGroupId: source.groupId.Bytes(),
		Generation: 1, Auth: view.Pin(), Moved: move.Bytes(),
	})
	if err != nil {
		t.Fatal(err)
	}
	sign := func(device *gkmWorldDevice) []byte {
		t.Helper()
		witness, err := device.signer.Sign("group-form", bridge.SignedType_SIGNED_GROUP_FORM, body, nil)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := proto.Marshal(witness)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	if _, _, err := sidecar.GkmVerifyMovedGroupForm(view, source.repoId, sign(other)); !errors.Is(err, sidecar.ErrGkmNotWriter) {
		t.Fatalf("a moved vault form by another member's admin: %v", err)
	}
	form, carried, err := sidecar.GkmVerifyMovedGroupForm(view, source.repoId, sign(owner))
	if err != nil || carried.Digest != move.Digest || form.GetGeneration() != 1 {
		t.Fatalf("the destination owner's moved form: %v", err)
	}
	facts := &sidecar.GkmGroupFormFacts{GroupId: newGroup, PreviousGroupId: source.groupId, Generation: 1, Moved: carried}
	if _, err := sidecar.GkmVerifyMovedGeneration(source.repoId, facts, 1, func(uint64) ([]byte, error) { return raw, nil }); err != nil {
		t.Fatalf("the source-only signer's exact carried generation: %v", err)
	}
	tampered := proto.Clone(source.gen1.generation.Signed).(*bridge.Signed)
	tampered.Signature[0] ^= 1
	otherBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sidecar.GkmVerifyMovedGeneration(source.repoId, facts, 1, func(uint64) ([]byte, error) { return otherBytes, nil }); !errors.Is(err, sidecar.ErrGkmAuthentication) {
		t.Fatalf("a carried generation with different signed bytes: %v", err)
	}
}

// An independent destination writer takes its first carried key over an authenticated LATE delivery and
// rotates at the destination pin without a migration mark in its keychain.
func TestGkmMovedFirstWriterRotatesWithTheDriverOffline(t *testing.T) {
	destination := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	driver, writer := destination.flows[destination.a], destination.flows[destination.b]
	writer.mls = nil
	writer.restart()
	destView := destination.stateFor()
	repoId, groupId := destination.repoId, destination.groupId

	source := newGkmWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	source.repoId, source.repo.RepoId = repoId, repoId.Bytes()
	sourceWriter := source.admit("source-only writer")
	source.grant(true, sourceWriter)
	sourceView := source.state()
	for sourceView.Pin().GetVersion() <= destView.Pin().GetVersion() {
		sourceView = source.state()
	}
	if len(destView.IdentityKey(sourceWriter.id)) != 0 {
		t.Fatal("the carried generation's signer belongs to the destination")
	}
	carried := source.generation(sourceView, sourceWriter, nil, sidecar.GkmCauseRequest, nil)
	signedGeneration, err := proto.MarshalOptions{Deterministic: true}.Marshal(carried.signed)
	if err != nil {
		t.Fatal(err)
	}
	fold := sidecar.NewGkmMovedLadderFold(repoId)
	if err := fold.Add(signedGeneration); err != nil {
		t.Fatal(err)
	}
	move := &sidecar.GkmMovedLadder{
		MigrationId: sidecar.NewId(), SourceGenesis: sha256.Sum256([]byte("first writer's source Genesis")),
		Digest: fold.Digest(), Cause: sidecar.GkmCauseRemove,
	}
	body, err := proto.Marshal(&protocol.GroupForm{
		RepoId: repoId.Bytes(), GroupId: groupId.Bytes(), PreviousGroupId: source.groupId.Bytes(),
		Generation: 1, Auth: destView.Pin(), Moved: move.Bytes(),
	})
	if err != nil {
		t.Fatal(err)
	}
	form, err := driver.signer.Sign("group-form", bridge.SignedType_SIGNED_GROUP_FORM, body, nil)
	if err != nil {
		t.Fatal(err)
	}
	destination.store.groupOwnerRepoIds[groupId] = repoId
	destination.store.repoForms[repoId] = []*bridge.Signed{form}
	destination.store.groupGenerations[groupId] = []*bridge.Signed{carried.signed}

	recipientKey := writer.readerPrivateKeys[string(writer.readerKeySha256)].PublicKey()
	delivery, err := sidecar.SealGkmDelivery(carried.key, &sidecar.GkmDeliveryArgs{
		GroupId: groupId, Type: sidecar.GkmWrapTypeReader, Recipient: writer.id.Bytes(),
		RecipientPublicKey: recipientKey.Bytes(), Kind: sidecar.GkmDeliveryLate, Auth: destView.Pin(), Time: destination.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	wrap, err := sidecar.SignGkmDelivery(delivery, sidecar.GkmWrapTypeReader, driver.signer.Sign)
	if err != nil {
		t.Fatal(err)
	}
	signedWrap, err := proto.Marshal(wrap)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := driver.api.UploadWraps(destination.ctx, repoId, groupId, 1, carried.key.Commitment(),
		&protocol.GkmWrapBatch{Deliveries: [][]byte{signedWrap}})
	if err != nil || len(reply.GetResults()) != 1 || reply.GetResults()[0].GetStatus() != http.StatusCreated {
		t.Fatalf("stage the destination LATE delivery: %v %v", reply, err)
	}
	driver.stateless = true

	key, err := writer.client.EnsureWritable(destination.ctx, repoId)
	if err != nil || key == nil || key.Generation() != 2 || key.GroupId() != groupId {
		t.Fatalf("the destination writer's first key: %v %v", key, err)
	}
	rotation := destination.storedGeneration(destView, 2)
	if rotation.SignerId != writer.id || sidecar.GkmCause(rotation.Rotate.GetCause()) != sidecar.GkmCauseRemove ||
		!proto.Equal(rotation.Rotate.GetAuth(), destView.Pin()) ||
		!bytes.Equal(rotation.Rotate.GetParentCommitment(), carried.key.Commitment()) {
		t.Fatalf("the first destination rotation: %v", rotation.Rotate)
	}
	if len(writer.alarms) != 0 || destination.store.callCount("MovedLadderPage") != 1 {
		t.Fatalf("the independent writer did not verify the carried ladder: %v", writer.alarms)
	}
	key, err = writer.client.EnsureWritable(destination.ctx, repoId)
	if err != nil || key == nil || key.Generation() != 2 || destination.store.callCount("ClaimGeneration") != 1 {
		t.Fatalf("a second write changed the first rotation: %v %v", key, err)
	}
}
