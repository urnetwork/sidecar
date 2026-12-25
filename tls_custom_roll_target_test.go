//go:build !sidecar_http && !ios_extension

// 17.2.13's R2: a departed admin's account key goes to the secret repo of the admin who confirms the change, made when
// they have none, with a share for each subject that still reads the old repo and lacks one; and while that owner is a
// member, or this member is no admin, nothing is made and nothing filed.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network whose first admin holds a custom domain's account key in a secret repo shared with the second admin, who
// changes it, and with others.
type tlsCustomRollWorld struct {
	fixture *aclTestFixture
	leaver  Id
	// the member whose desktop changes the key, and that desktop
	heir        Id
	heirsLaptop Id
	oldRepo     *protocol.AclRepo
	oldId       Id
	// the heir's own secret repo, nil until there is one
	newRepo *protocol.AclRepo
	newId   Id
	// a member the old repo is shared with, their device, and another's device whose share ends
	third       Id
	thirdsPhone Id
	friend      Id
	expires     int64
	created     int
	filed       []*protocol.EvsShare
	shareErr    error
}

func newTlsCustomRollWorld(t *testing.T, heirRole bridge.MemberRole) *tlsCustomRollWorld {
	fixture := newAclTestFixture()
	world := &tlsCustomRollWorld{
		fixture: fixture,
		leaver:  fixture.member(bridge.MemberRole_MEMBER_ROLE_ADMIN),
		heir:    fixture.member(heirRole),
		third:   fixture.member(bridge.MemberRole_MEMBER_ROLE_ADMIN),
		expires: aclTestNow.Add(time.Hour).UnixMilli(),
	}
	leavers := fixture.invitedDevice(world.leaver)
	leaversOther := fixture.device(world.leaver, leavers.Bytes())
	world.heirsLaptop = fixture.invitedDevice(world.heir)
	world.thirdsPhone = fixture.invitedDevice(world.third)
	friendMember := fixture.member(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.friend = fixture.invitedDevice(friendMember)
	removed := fixture.device(friendMember, world.friend.Bytes())
	revoked := fixture.device(friendMember, world.friend.Bytes())
	expired := fixture.device(friendMember, world.friend.Bytes())
	world.oldId, world.oldRepo = fixture.repo(protocol.RepoKind_REPO_KIND_SECRET, world.leaver)
	share := func(subject Id, expires int64) {
		world.oldRepo.Shares = append(world.oldRepo.Shares, &protocol.AclRepoShareRow{
			Subject: subject.Bytes(), Signer: leavers.Bytes(), At: fixture.next(), Expires: expires,
		})
	}
	share(world.heir, 0)
	share(world.heirsLaptop, 0)
	share(world.third, 0)
	share(world.friend, world.expires)
	share(leaversOther, 0)
	share(removed, 0)
	share(revoked, 0)
	share(expired, aclTestNow.UnixMilli())
	fixture.admission(removed).Row.RevokedAt = fixture.next()
	world.oldRepo.Revokes = []*protocol.AclRepoRevokeRow{{Subject: revoked.Bytes(), Signer: world.thirdsPhone.Bytes(), At: fixture.next()}}
	return world
}

// The leaver's removal from the network.
func (self *tlsCustomRollWorld) leave() {
	delete(self.fixture.view.members, self.leaver)
}

// The heir's desktop's key repos, over parts that write the world's rows as the log's entries would.
func (self *tlsCustomRollWorld) repos(t *testing.T) *tlsCustomConfirmedRepos {
	return &tlsCustomConfirmedRepos{
		TlsCustomKeyRepos: &tlsCustomRollPassRepos{t: t, world: self},
		state:             func() *AclState { return self.fixture.state(t) },
		clock:             &aclShareReadClock{now: aclTestNow},
		secretRepo: func(ctx context.Context) (*TlsCustomSecretRepo, error) {
			return &TlsCustomSecretRepo{MemberId: self.heir, RepoId: self.newId}, nil
		},
		createRepo: func(ctx context.Context, memberId Id) (Id, error) {
			self.created += 1
			self.newId, self.newRepo = self.fixture.repo(protocol.RepoKind_REPO_KIND_SECRET, memberId)
			self.newRepo.HoldersShrunkAt = 7
			return self.newId, nil
		},
		share: func(ctx context.Context, share *protocol.EvsShare) error {
			if self.shareErr != nil {
				return self.shareErr
			}
			self.filed = append(self.filed, share)
			self.newRepo.Shares = append(self.newRepo.Shares, &protocol.AclRepoShareRow{
				Subject: share.GetSubject(), Signer: self.heirsLaptop.Bytes(), At: self.fixture.next(), Expires: share.GetExpires(),
			})
			return nil
		},
	}
}

// What the pass answers of the world, as sidecarTlsCustomDevices does.
type tlsCustomRollPassRepos struct {
	t     *testing.T
	world *tlsCustomRollWorld
}

func (self *tlsCustomRollPassRepos) RolloverDue(repoId Id, shrunkAt uint64) (bool, bool) {
	state := self.world.fixture.state(self.t)
	ownerMember := state.view.Member(self.world.leaver) != nil
	return !ownerMember, state.memberAdmin(self.world.heir) && !ownerMember
}

func (self *tlsCustomRollPassRepos) RollTarget(ctx context.Context, repoId Id) (Id, uint64, error) {
	if self.world.newId != (Id{}) && repoId == self.world.newId {
		return repoId, self.world.newRepo.GetHoldersShrunkAt(), nil
	}
	return Id{}, 0, ErrTlsCustomRollTarget
}

func TestTlsCustomConfirmedChangeTakesOverADepartedAdminsKey(t *testing.T) {
	world := newTlsCustomRollWorld(t, bridge.MemberRole_MEMBER_ROLE_ADMIN)
	world.leave()
	repos := world.repos(t)

	// a share the log refuses ends the change before the CA hears of it, and the next one goes on with the repo made
	world.shareErr = errors.New("synthetic: the log is away")
	if _, _, err := repos.RollTarget(t.Context(), world.oldId); !errors.Is(err, world.shareErr) || world.created != 1 {
		t.Fatalf("a share that failed: %v, %d repos made", err, world.created)
	}
	world.shareErr = nil
	targetRepoId, shrunkAt, err := repos.RollTarget(t.Context(), world.oldId)
	if err != nil || targetRepoId != world.newId || shrunkAt != 7 || world.created != 1 {
		t.Fatalf("%v, target %s at %d, %d repos made", err, targetRepoId, shrunkAt, world.created)
	}
	// the other admin and the friend's device, its end kept; not the heir, their device, a device of the member who
	// left, one removed, one revoked from the repo, or one whose share ended
	subjects := []Id{}
	for _, share := range world.filed {
		subject := Id(share.GetSubject())
		subjects = append(subjects, subject)
		want := int64(0)
		if subject == world.friend {
			want = world.expires
		}
		if Id(share.GetRepoId()) != world.newId || share.GetExpires() != want {
			t.Errorf("the share for %s: %v", subject, share)
		}
	}
	if !slices.Equal(subjects, []Id{world.third, world.friend}) {
		t.Errorf("shared with %v, want %v", subjects, []Id{world.third, world.friend})
	}
	// the readers of the old repo read the new one
	state := world.fixture.state(t)
	for _, sidecarId := range []Id{world.thirdsPhone, world.friend} {
		if !aclTestRights(state, sidecarId, world.newId, AclTokenAudienceEvs).Has(AclEvsRead) {
			t.Errorf("%s does not read the new repo", sidecarId)
		}
	}
	// a change that goes on files none again
	if _, _, err := repos.RollTarget(t.Context(), world.oldId); err != nil || len(world.filed) != 2 || world.created != 1 {
		t.Errorf("again: %v, %d shares, %d repos made", err, len(world.filed), world.created)
	}
	// its own repo's key changes in place
	if targetRepoId, _, err := repos.RollTarget(t.Context(), world.newId); err != nil || targetRepoId != world.newId || len(world.filed) != 2 {
		t.Errorf("its own repo: %v, target %s", err, targetRepoId)
	}
}

func TestTlsCustomConfirmedChangeLeavesAMembersKeyAlone(t *testing.T) {
	for _, c := range []struct {
		name string
		role bridge.MemberRole
		left bool
	}{
		{name: "the owner is a member", role: bridge.MemberRole_MEMBER_ROLE_ADMIN},
		{name: "this member is no admin", role: bridge.MemberRole_MEMBER_ROLE_MEMBER, left: true},
	} {
		world := newTlsCustomRollWorld(t, c.role)
		if c.left {
			world.leave()
		}
		if _, _, err := world.repos(t).RollTarget(t.Context(), world.oldId); !errors.Is(err, ErrTlsCustomRollTarget) || world.created != 0 || len(world.filed) != 0 {
			t.Errorf("%s: %v, %d repos made, %d shares", c.name, err, world.created, len(world.filed))
		}
	}
}
