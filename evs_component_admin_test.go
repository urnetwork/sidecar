//go:build !sidecar_http && !ios_extension && !js

package sidecar

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A device files its own RepoAdmin of a repo once, of its member's mailbox (§15.7) as of a repo it signs for again
// (§11.13.1): while the post of the first is not answered it signs no other, one that landed is found on the log though
// the state read before lacks it, and one the log refused is followed by another.
func TestADevicesOwnRepoAdminIsFiledOnce(t *testing.T) {
	for _, test := range []struct {
		name string
		file func(sidecar *Sidecar, ctx context.Context, kind bridge.SignedType, body proto.Message) error
	}{
		{name: "of its member's mailbox", file: (*Sidecar).fileMailboxAdmin},
		{name: "of a merged repo", file: (*Sidecar).fileMovedAdmin},
	} {
		landingId, refusedId := NewId(), NewId()
		world := newTestCleanupWorld(t, 100, func(world *testCleanupWorld) {
			for _, repoId := range []Id{landingId, refusedId} {
				world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
					Header: world.net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_MAILBOX,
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

		// the first never reaches the log, as where the generation that posts it ends
		world.api.answer("lost")
		if err := file(landingId); !errors.Is(err, ErrSidecarActPending) {
			t.Fatalf("a RepoAdmin %s whose post is lost: %v", test.name, err)
		}
		if err := file(landingId); !errors.Is(err, ErrSidecarActPending) {
			t.Fatalf("a RepoAdmin %s beside a pending one: %v", test.name, err)
		}
		requirePosts("while one is pending", 1)
		// it goes again and lands, and nobody follows the log after it
		if err := running.PostPendingStatements(t.Context()); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := file(landingId); err != nil {
				t.Fatalf("a RepoAdmin %s that landed: %v", test.name, err)
			}
			requirePosts("once it landed", 2)
		}
		posted := world.api.postedSigned(t)
		if !proto.Equal(posted[0], posted[1]) {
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
		requirePosts("beside another repo's", 3)
		if err := running.PostPendingStatements(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := file(refusedId); err != nil {
			t.Fatalf("a RepoAdmin %s after a refused one: %v", test.name, err)
		}
		requirePosts("after a refused one", 5)
		if !evsRepoAdminRowStands(world.catchUp().Repo(refusedId), world.device.sidecarId) {
			t.Fatalf("the RepoAdmin %s after a refused one made the device no admin", test.name)
		}
		world.net.everyReaderAgrees()
	}
}
