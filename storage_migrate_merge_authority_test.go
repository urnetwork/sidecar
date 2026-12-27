//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

// What a merge files in its destination's log (storage_migrate_merge_authority.go; §7.9's merge row; §11.13.1's copy,
// keys and readmit rows): each moved repo's RepoCreate as the source's log has it, once; no repo of another member's,
// deleted or already another at the destination; and the source's grants for the subjects the destination admits, no
// other right crossing. Synthetic values only.

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Two logs of one network under Geneses of their own, with the same first device the owner of both.
func newTestStorageMergeNets(t *testing.T) (source *testConfigNet, destination *testConfigNet) {
	source = newTestConfigNetAt(t, "a merging network", testConfigLogSettings(), testConfigStartMs)
	destination = newTestConfigNetAt(t, "a merging network", testConfigLogSettings(), testConfigStartMs+1)
	if source.log.State().genesisChain == destination.log.State().genesisChain {
		t.Fatal("the two stores share a Genesis")
	}
	return source, destination
}

// The repo's creation crosses with its id, kind and inbox role; the destination's log takes it, and names it for the
// next run, which files nothing.
func TestStorageMergeFilesTheReposCreationOnce(t *testing.T) {
	source, destination := newTestStorageMergeNets(t)
	thisId := source.owner.sidecarId
	repoId := testConfigId("a moved inbox")
	source.mustPost(source.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: source.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Inbox: protocol.RepoInbox_REPO_INBOX_GROUP,
	})
	create, err := storageMergeRepoCreate(source.log.State(), destination.log.State(), thisId, repoId, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := (&protocol.RepoCreate{
		RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Inbox: protocol.RepoInbox_REPO_INBOX_GROUP,
	}); !proto.Equal(create, want) {
		t.Fatalf("the creation: %v, want %v", create, want)
	}
	create.Header = destination.header()
	destination.mustPost(destination.owner, bridge.SignedType_SIGNED_REPO_CREATE, create)
	if again, err := storageMergeRepoCreate(source.log.State(), destination.log.State(), thisId, repoId, nil); again != nil || err != nil {
		t.Fatalf("a second creation: %v, %v", again, err)
	}
	if _, err := storageMergeRepoCreate(source.log.State(), destination.log.State(), thisId, NewId(), nil); !errors.Is(err, errStorageMergeRepoDiffers) {
		t.Fatalf("a repo the source does not hold: %v", err)
	}
}

// Nothing is filed over what the destination names as something else, for a member this device is not, or from a
// deleted repo.
func TestStorageMergeRefusesARepoTheDestinationHoldsAsAnother(t *testing.T) {
	source, destination := newTestStorageMergeNets(t)
	thisId := source.owner.sidecarId
	kindDiffers, notAdmin, deleted := testConfigId("kind"), testConfigId("not its admin"), testConfigId("deleted")
	for _, repoId := range []Id{kindDiffers, notAdmin, deleted} {
		source.mustPost(source.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: source.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
		})
	}
	destination.mustPost(destination.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: destination.header(), RepoId: kindDiffers.Bytes(), Kind: protocol.RepoKind_REPO_KIND_RECORD,
	})
	stranger := destination.admitMemberDevice("another device")
	destination.mustPost(stranger, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: destination.header(), RepoId: notAdmin.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	source.mustPost(source.owner, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{Header: source.header(), RepoId: deleted.Bytes(), DeletionId: testConfigId("its deletion").Bytes()})
	memberId, memberDevice := source.consentedMember("another member")
	vaultId := testConfigId("another member's vault")
	source.mustPost(memberDevice, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: source.header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	})
	if row := source.log.State().Repo(vaultId); !bytes.Equal(row.GetOwnerMemberId(), memberId.Bytes()) {
		t.Fatalf("the vault's owner: %v", row)
	}
	for name, repoId := range map[string]Id{"another kind": kindDiffers, "another admin": notAdmin, "deleted": deleted, "another member's": vaultId} {
		if create, err := storageMergeRepoCreate(source.log.State(), destination.log.State(), thisId, repoId, nil); create != nil || !errors.Is(err, errStorageMergeRepoDiffers) {
			t.Errorf("%s: %v, %v", name, create, err)
		}
	}
}

// Grants for the subjects the destination admits cross with their role and end; a subject it does not admit, an ended
// grant, one it already holds and a repo admin stay behind.
func TestStorageMergeRefilesOnlyAdmittedGrants(t *testing.T) {
	source, destination := newTestStorageMergeNets(t)
	admitted, ended, held := source.admitMemberDevice("admitted"), source.admitMemberDevice("ended"), source.admitMemberDevice("held")
	behind := source.admitMemberDevice("behind")
	for _, label := range []string{"admitted", "ended", "held"} {
		destination.admitMemberDevice(label)
	}
	repoId := source.createRepo("shared")
	nowMs := source.timeMs + 60*1000
	grant := func(subject testConfigDevice, role protocol.RepoGrantRole, expires int64) *protocol.RepoGrant {
		return &protocol.RepoGrant{RepoId: repoId.Bytes(), Subject: subject.sidecarId.Bytes(), Role: role, Expires: expires}
	}
	for _, body := range []*protocol.RepoGrant{
		grant(admitted, protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER, nowMs+60*1000),
		grant(ended, protocol.RepoGrantRole_REPO_GRANT_ROLE_READER, nowMs-1),
		grant(held, protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER, 0),
		grant(behind, protocol.RepoGrantRole_REPO_GRANT_ROLE_READER, 0),
	} {
		body.Header = source.header()
		source.mustPost(source.owner, bridge.SignedType_SIGNED_REPO_GRANT, body)
	}
	source.mustPost(source.owner, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
		Header: source.header(), RepoId: repoId.Bytes(), SidecarId: held.sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
	})
	destination.createRepo("shared")
	standing := grant(held, protocol.RepoGrantRole_REPO_GRANT_ROLE_READER, 0)
	standing.Header = destination.header()
	destination.mustPost(destination.owner, bridge.SignedType_SIGNED_REPO_GRANT, standing)
	statements := storageMergeGrants(source.log.State(), destination.log.State(), repoId, nowMs)
	if len(statements) != 1 || !proto.Equal(statements[0], grant(admitted, protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER, nowMs+60*1000)) {
		t.Fatalf("the grants filed again: %v", statements)
	}
}

// A vault another of the member's devices made takes this one's admin row before a merge into it, once; a device that
// is no consented writer of it, another member's or a repo that is no vault, files none.
func TestStorageMergeAdministersTheVaultItMergesInto(t *testing.T) {
	_, destination := newTestStorageMergeNets(t)
	at := time.UnixMilli(destination.timeMs)
	memberId, first := destination.consentedMember("the person")
	second := destination.device("the person's second", memberId)
	destination.admitDevice(first, second, 0)
	vaultId := testConfigId("the person's vault")
	destination.mustPost(first, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: destination.header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	})
	notesId := destination.createRepo("notes")
	admins := func(sidecarId Id) bool {
		return newConfigRecordAuth(destination.log.State(), at).Admins(vaultId, sidecarId)
	}
	if !admins(first.sidecarId) || admins(second.sidecarId) {
		t.Fatal("the vault's maker alone administers it at first")
	}
	for name, ask := range map[string]struct{ repoId, sidecarId Id }{
		"its maker": {repoId: vaultId, sidecarId: first.sidecarId}, "another member's device": {repoId: vaultId, sidecarId: destination.owner.sidecarId}, "a repo of files": {repoId: notesId, sidecarId: second.sidecarId},
	} {
		if admin := storageMergeVaultAdmin(destination.log.State(), ask.repoId, ask.sidecarId, at); admin != nil {
			t.Errorf("%s files %v", name, admin)
		}
	}
	admin := storageMergeVaultAdmin(destination.log.State(), vaultId, second.sidecarId, at)
	want := &protocol.RepoAdmin{RepoId: vaultId.Bytes(), SidecarId: second.sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD}
	if !proto.Equal(admin, want) {
		t.Fatalf("the second device files %v", admin)
	}
	admin.Header = destination.header()
	destination.mustPost(second, bridge.SignedType_SIGNED_REPO_ADMIN, admin)
	if again := storageMergeVaultAdmin(destination.log.State(), vaultId, second.sidecarId, at); again != nil || !admins(second.sidecarId) {
		t.Fatalf("the second device, an admin %v, files %v again", admins(second.sidecarId), again)
	}
}
