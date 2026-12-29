//go:build !sidecar_http && !ios_extension && !js

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Files the RepoAdmin of its member's vault as the vault's keeper does (recordVaultMember), on a client that is wired as
// a device's own is and whose poster is a daemon's.
func fileKeptVaultAdmin(sidecar *Sidecar, ctx context.Context, kind bridge.SignedType, body proto.Message) error {
	repoId, err := IdFromBytes(body.(*protocol.RepoAdmin).GetRepoId())
	if err != nil {
		return err
	}
	args := &EvsClientArgs{FileStatement: sidecar.StatementPoster(&StatementPosterArgs{
		Config:   sidecar.followedConfigClient,
		Origin:   DaemonStatementOrigin,
		Presence: func() SidecarPresenceCheck { return nil },
	})}
	sidecar.setMemberEvsHooks(args)
	keeper := &recordVaultMember{sidecarId: sidecar.currentIdentity().SidecarId, evs: &EvsClient{args: args}}
	return keeper.fileAdmin(withStatementUpkeep(ctx), repoId)
}

// A device files its own RepoAdmin of a repo once, of its member's mailbox (§15.7) and vault (§11.12) as of a repo it
// signs for again (§11.13.1): while the post of the first is not answered it signs no other and posts that one again itself, with nobody
// else to do so, as where the store's holder was away. One that landed is found on the log though the state read before
// lacks it, and one the log refused, or whose not_after passed, is followed by another.
func TestADevicesOwnRepoAdminIsFiledOnce(t *testing.T) {
	for _, test := range []struct {
		name     string
		repoKind protocol.RepoKind
		file     func(sidecar *Sidecar, ctx context.Context, kind bridge.SignedType, body proto.Message) error
	}{
		{name: "of its member's mailbox", repoKind: protocol.RepoKind_REPO_KIND_MAILBOX, file: (*Sidecar).fileMailboxAdmin},
		{name: "of its member's vault", repoKind: protocol.RepoKind_REPO_KIND_VAULT, file: fileKeptVaultAdmin},
		{name: "of a merged repo", repoKind: protocol.RepoKind_REPO_KIND_MAILBOX, file: (*Sidecar).fileMovedAdmin},
	} {
		landingId, refusedId, expiredId := NewId(), NewId(), NewId()
		world := newTestCleanupWorld(t, 100, func(world *testCleanupWorld) {
			for _, repoId := range []Id{landingId, refusedId, expiredId} {
				world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
					Header: world.net.header(), RepoId: repoId.Bytes(), Kind: test.repoKind,
				})
			}
		})
		running := world.sidecar
		running.configFollower.Store(&SidecarConfigFollower{
			sidecar: running, client: world.client, state: NewMonitorValue(SidecarConfigFollowerStanding),
		})
		file := func(repoId Id) error {
			return test.file(running, t.Context(), bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
				RepoId: repoId.Bytes(), SidecarId: world.device.sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
			})
		}
		requirePosts := func(step string, want int) {
			t.Helper()
			if count := world.api.postCount(); count != want {
				t.Fatalf("a RepoAdmin %s, %s: %d posts, want %d", test.name, step, count, want)
			}
		}

		// the first never reaches the log, as where the generation that posts it ends, and neither does it the next time
		world.api.answer("lost", "lost")
		for posts := 1; posts <= 2; posts += 1 {
			if err := file(landingId); !errors.Is(err, ErrSidecarActPending) {
				t.Fatalf("a RepoAdmin %s whose post %d is lost: %v", test.name, posts, err)
			}
			requirePosts("while one is pending", posts)
		}
		// asked for again, it lands, and nobody follows the log after it
		for range 2 {
			if err := file(landingId); err != nil {
				t.Fatalf("a RepoAdmin %s that landed: %v", test.name, err)
			}
			requirePosts("once it landed", 3)
		}
		posted := world.api.postedSigned(t)
		if !proto.Equal(posted[0], posted[1]) || !proto.Equal(posted[0], posted[2]) {
			t.Fatalf("a RepoAdmin %s went again as another statement", test.name)
		}
		if !evsRepoAdminRowStands(world.client.State().Repo(landingId), world.device.sidecarId) {
			t.Fatalf("the device's own RepoAdmin %s made it no admin", test.name)
		}

		// a pending one of another repo holds nothing up, and one the log refuses is over
		world.api.answer("lost", "refused")
		if err := file(refusedId); !errors.Is(err, ErrSidecarActPending) {
			t.Fatalf("another repo's RepoAdmin %s whose post is lost: %v", test.name, err)
		}
		if err := file(landingId); err != nil {
			t.Fatalf("a RepoAdmin %s beside another repo's: %v", test.name, err)
		}
		requirePosts("beside another repo's", 4)
		if err := file(refusedId); err != nil {
			t.Fatalf("a RepoAdmin %s after a refused one: %v", test.name, err)
		}
		requirePosts("after a refused one", 6)
		if !evsRepoAdminRowStands(world.catchUp().Repo(refusedId), world.device.sidecarId) {
			t.Fatalf("the RepoAdmin %s after a refused one made the device no admin", test.name)
		}

		// one whose not_after passed while it waited is not posted again, and holds the next up no longer
		world.api.answer("lost")
		if err := file(expiredId); !errors.Is(err, ErrSidecarActPending) {
			t.Fatalf("a third repo's RepoAdmin %s whose post is lost: %v", test.name, err)
		}
		late := running.settings.StatementTimeout + time.Hour
		running.clock.(*identityTestClock).advance(late)
		world.net.wait(late.Milliseconds())
		if err := file(expiredId); err != nil {
			t.Fatalf("a RepoAdmin %s after one whose not_after passed: %v", test.name, err)
		}
		requirePosts("after one whose not_after passed", 8)
		if !evsRepoAdminRowStands(world.catchUp().Repo(expiredId), world.device.sidecarId) {
			t.Fatalf("the RepoAdmin %s after one whose not_after passed made the device no admin", test.name)
		}
		world.net.everyReaderAgrees()
	}
}

// A member who takes this device's row in their mailbox or vault away is not overruled by a filing that nobody asked for,
// though the state its asker read holds no row yet: the first RepoAdmin landed and its answer was lost, and the removal
// came next (§15.7, §11.12). For a repo that lost its last admin, a device that signs for it again puts its own row back
// (§11.13.1).
func TestADevicesOwnAdminIsNotPutBackOnceTakenAway(t *testing.T) {
	mailboxId, vaultId, mergedId := NewId(), NewId(), NewId()
	world := newTestCleanupWorld(t, 100, func(world *testCleanupWorld) {
		for repoId, kind := range map[Id]protocol.RepoKind{
			mailboxId: protocol.RepoKind_REPO_KIND_MAILBOX, vaultId: protocol.RepoKind_REPO_KIND_VAULT, mergedId: protocol.RepoKind_REPO_KIND_MAILBOX,
		} {
			world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: world.net.header(), RepoId: repoId.Bytes(), Kind: kind})
		}
	})
	running := world.sidecar
	running.configFollower.Store(&SidecarConfigFollower{
		sidecar: running, client: world.client, state: NewMonitorValue(SidecarConfigFollowerStanding),
	})
	admin := func(repoId Id, change protocol.RepoAdminChange) *protocol.RepoAdmin {
		return &protocol.RepoAdmin{RepoId: repoId.Bytes(), SidecarId: world.device.sidecarId.Bytes(), Change: change}
	}
	for _, repoId := range []Id{mailboxId, vaultId, mergedId} {
		add := admin(repoId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
		if err := running.fileMailboxAdmin(t.Context(), bridge.SignedType_SIGNED_REPO_ADMIN, add); err != nil {
			t.Fatal(err)
		}
		remove := admin(repoId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_REMOVE)
		remove.Header = world.net.header()
		world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_REPO_ADMIN, remove)
	}
	world.world.publish()

	for range 2 {
		err := running.fileMailboxAdmin(t.Context(), bridge.SignedType_SIGNED_REPO_ADMIN, admin(mailboxId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD))
		if !errors.Is(err, ErrSidecarActMode) || world.api.postCount() != 3 {
			t.Fatalf("a row the member took away in their mailbox is filed again: %v, %d posts", err, world.api.postCount())
		}
		err = fileKeptVaultAdmin(running, t.Context(), bridge.SignedType_SIGNED_REPO_ADMIN, admin(vaultId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD))
		if !errors.Is(err, ErrSidecarActMode) || world.api.postCount() != 3 {
			t.Fatalf("a row the member took away in their vault is filed again: %v, %d posts", err, world.api.postCount())
		}
	}
	state := world.catchUp()
	if evsRepoAdminRowStands(state.Repo(mailboxId), world.device.sidecarId) || evsRepoAdminRowStands(state.Repo(vaultId), world.device.sidecarId) {
		t.Fatal("the device administers a mailbox or a vault its member took from it")
	}
	if err := running.fileMovedAdmin(t.Context(), bridge.SignedType_SIGNED_REPO_ADMIN, admin(mergedId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)); err != nil {
		t.Fatalf("a device that signs for a repo again: %v", err)
	}
	if !evsRepoAdminRowStands(world.catchUp().Repo(mergedId), world.device.sidecarId) {
		t.Fatal("the device that signs for a repo again administers nothing")
	}
}
