//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A repo that both logs have once is brought together, any other keeps its id, and what the network's log has no place
// for stays on the device. A repo that the network deleted is named before anything is entered.
func TestStorageMergeRepoDeletedWithUsIsNamedBeforeTheEntry(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	own, hosted, laptop := world.home, world.hosted, world.laptop
	create := func(net *testConfigNet, signer testConfigDevice, label string, kind protocol.RepoKind) Id {
		t.Helper()
		repoId := testConfigId(label)
		net.mustPost(signer, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: kind})
		return repoId
	}
	const general, vault, mailbox = protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_MAILBOX
	notesId := create(own, own.owner, "the laptop's notes", general)
	ownVaultId := create(own, own.owner, "the laptop's vault", vault)
	ownMailboxId := create(own, own.owner, "the laptop's mailbox", mailbox)
	othersId := create(own, own.owner, "not this device's to move", general)
	deletedId := create(own, own.owner, "deleted by the network", general)
	create(hosted, hosted.owner, "the network's notes", general)
	hostedVaultId := create(hosted, hosted.owner, "the network's vault", vault)
	create(hosted, hosted.owner, "deleted by the network", general)
	hosted.mustPost(hosted.owner, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
		Header: hosted.header(), RepoId: deletedId.Bytes(), DeletionId: testConfigId("a deletion").Bytes(),
	})

	held := func() []*SidecarMigrationRepo {
		repos := []*SidecarMigrationRepo{}
		for _, repoId := range []Id{notesId, ownVaultId, ownMailboxId, othersId, deletedId} {
			repos = append(repos, &SidecarMigrationRepo{RepoId: repoId, ByteCount: 10, Admin: repoId != othersId})
		}
		return repos
	}
	split, err := splitStorageSecond(own.log.State(), hosted.log.State(), laptop.sidecarId, held())
	if err != nil {
		t.Fatal(err)
	}
	idsOf := func(repos []*SidecarMigrationRepo) []Id {
		repoIds := []Id{}
		for _, repo := range repos {
			repoIds = append(repoIds, repo.RepoId)
		}
		return repoIds
	}
	if got := idsOf(split.moving); !slices.Equal(got, []Id{notesId, ownMailboxId}) {
		t.Fatalf("%v keep their ids", got)
	}
	if len(split.pairs) != 1 || split.pairs[0].RepoId != ownVaultId || split.pairs[0].WithRepoId != hostedVaultId {
		t.Fatalf("the pairs are %+v", split.pairs)
	}
	if got := idsOf(split.stays); !slices.Equal(got, []Id{othersId}) {
		t.Fatalf("%v stay", got)
	}
	if err := storageSecondDeletedError(split.deletedThere); !errors.Is(err, ErrStorageMergeDeletedThere) || !slices.Equal(idsOf(split.deletedThere), []Id{deletedId}) {
		t.Fatalf("%v, %v were deleted", err, idsOf(split.deletedThere))
	}

	// what the record knows of a repo stays, and so does one that was entered and is gone here now
	goneId := testConfigId("gone here since")
	migration := &SidecarMigration{Second: &SidecarMigrationSecond{Pairs: []*SidecarMigrationPair{{RepoId: ownVaultId, WithRepoId: hostedVaultId, Compared: true}}},
		Repos: []*SidecarMigrationRepo{
			{RepoId: notesId, Step: SidecarMigrationStepCopied}, {RepoId: goneId, Step: SidecarMigrationStepPlaced}, {RepoId: testConfigId("never entered")},
		}}
	split.record(migration, 0)
	if got := idsOf(migration.Repos); !slices.Equal(got, []Id{notesId, ownMailboxId, goneId}) || migration.Repos[0].Step != SidecarMigrationStepCopied {
		t.Fatalf("the record names %v", got)
	}
	if migration.ByteCount != 20 || migration.KeptCount != 1 || migration.KeptByteCount != 10 || !migration.Second.Pairs[0].Compared {
		t.Fatalf("the record counts %+v, %+v", migration, migration.Second.Pairs[0])
	}
	copied := migration.clone()
	copied.Second.Pairs[0].Compared, copied.Second.StayIds[0] = false, goneId
	if !migration.Second.Pairs[0].Compared || migration.Second.StayIds[0] != othersId {
		t.Fatal("a copy of the record changed the record")
	}
}

// A device with more repos than the merge entry names is told so before anything is entered or copied, with the number and
// what to do about it. The store here stays in use.
func TestStorageMergeOfTooManyReposIsRefusedBeforeItStarts(t *testing.T) {
	repos := make([]*SidecarMigrationRepo, ConfigHostedMergeRepoMaxCount+3)
	if err := (&storageSecondSplit{moving: repos[:ConfigHostedMergeRepoMaxCount]}).check(); err != nil {
		t.Fatalf("as many as one move takes: %v", err)
	}
	err := (&storageSecondSplit{moving: repos}).check()
	if !errors.Is(err, ErrStorageMergeTooMany) {
		t.Fatalf("more than one move takes: %v", err)
	}
	for _, words := range []string{"it holds 2051", "takes 2048", "Nothing was moved", "Delete 3 that you don't need"} {
		if !strings.Contains(err.Error(), words) {
			t.Errorf("the refusal doesn't say %q: %v", words, err)
		}
	}
}

// A device that was removed here and stands in the network's log stops the move, until the person says that it stays. One
// that the network removed too, or that this store never removed, stops nothing.
func TestStorageMergeRemovedDeviceStaysRemoved(t *testing.T) {
	own, hosted := newTestConfigNetOf(t, "removed here"), newTestConfigNetOf(t, "removed there")
	for _, label := range []string{"standing", "removed in both", "removed here"} {
		own.admitMemberDevice(label)
		hosted.admitMemberDevice(label)
	}
	remove := func(net *testConfigNet, label string) Id {
		t.Helper()
		device := net.device(label+" device", testConfigId(label+" member"))
		net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
		return device.sidecarId
	}
	removedId := remove(own, "removed here")
	remove(own, "removed in both")
	remove(hosted, "removed in both")

	timeMs := max(own.timeMs, hosted.timeMs)
	if asked, found := storageSecondRemoved(own.log.State(), hosted.log.State(), nil, timeMs); !found || asked != removedId {
		t.Fatalf("asked about %s, %v", asked, found)
	}
	if asked, found := storageSecondRemoved(own.log.State(), hosted.log.State(), []Id{removedId}, timeMs); found {
		t.Fatalf("asked about %s after the person's answer", asked)
	}
	remove(hosted, "removed here")
	if asked, found := storageSecondRemoved(own.log.State(), hosted.log.State(), nil, timeMs); found {
		t.Fatalf("asked about %s, which the network removed too", asked)
	}
}

// Only a grant that counts here, for a client that the network admits, goes over, once. Whoever the network's own word
// lets read what they couldn't read here is named.
func TestStorageMergeGrantsLetNobodyIn(t *testing.T) {
	own, ci, _ := newTestConfigTagNet(t)
	hosted := newTestConfigNetOf(t, "grants go into")
	hosted.withTagOwner(ci, hosted.ownerMemberId)
	repoId := own.createRepo("moves")
	if hosted.createRepo("moves") != repoId {
		t.Fatal("two ids")
	}
	admit := func(net *testConfigNet, label string) Id {
		t.Helper()
		device := net.device(label, net.ownerMemberId)
		net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(device, []Id{ci}, false, net.timeMs+60*60*1000, 0))
		return device.sidecarId
	}
	grant := func(net *testConfigNet, subjectId Id, expires int64) {
		t.Helper()
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
			Header: net.header(), RepoId: repoId.Bytes(), Subject: subjectId.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER, Expires: expires,
		})
	}
	bothId, hereId, laterId, thereId := admit(own, "in both"), admit(own, "here alone"), admit(own, "expired by then"), admit(own, "reads there alone")
	for _, label := range []string{"in both", "expired by then", "reads there alone"} {
		admit(hosted, label)
	}
	grant(own, bothId, 0)
	grant(own, hereId, 0)
	grant(own, laterId, own.timeMs+2000)
	grant(hosted, thereId, 0)

	now := time.UnixMilli(max(own.timeMs, hosted.timeMs) + 2000)
	statements, err := storageSecondGrants(own.log.State(), hosted.log.State(), repoId, now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	if len(statements) != 1 || statements[0].signedType != bridge.SignedType_SIGNED_REPO_GRANT ||
		!bytes.Equal(statements[0].body.(*protocol.RepoGrant).GetSubject(), bothId.Bytes()) {
		t.Fatalf("%d grants go over: %+v", len(statements), statements)
	}
	readerIds, err := storageSecondReaders(own.log.State(), hosted.log.State(), own.owner.sidecarId, []Id{repoId}, now)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(readerIds, []Id{thereId}) {
		t.Fatalf("%v read there and not here", readerIds)
	}
	grant(hosted, bothId, 0)
	if statements, err = storageSecondGrants(own.log.State(), hosted.log.State(), repoId, now.UnixMilli()); err != nil || len(statements) != 0 {
		t.Fatalf("%d grants go over again, %v", len(statements), err)
	}
}

// Once the entry was sent nothing opens the store here again, whatever the record says.
func TestStorageMergeSentNeverReopensHome(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	home := world.atHome()
	run := &storageSecondRun{
		mover: &storageTeamMover{sidecar: home.sidecar}, component: home.component, service: home.service(),
		migration: &SidecarMigration{Second: &SidecarMigrationSecond{}, Repos: []*SidecarMigrationRepo{{RepoId: testConfigId("closed"), Step: SidecarMigrationStepVerified}}},
	}
	if run.sent() {
		t.Fatal("a store that was never given over counts as sent")
	}
	home.setMark(world.sent())
	if !run.sent() {
		t.Fatal("the mark says sent, and the run doesn't")
	}
	if err := run.reopenHome(t.Context()); !errors.Is(err, ErrStorageMigrationState) || run.migration.Repos[0].Step != SidecarMigrationStepVerified {
		t.Fatalf("home opened again: %v at step %q", err, run.migration.Repos[0].Step)
	}
}
