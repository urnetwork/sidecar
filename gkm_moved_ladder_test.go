//go:build !sidecar_http

package sidecar_test

import (
	"crypto/sha256"
	"errors"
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
