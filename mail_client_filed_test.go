//go:build !sidecar_http && !js && !ios_extension

package sidecar

// The mail client's group writes, filed only by a confirmed act (mail_client_filed.go).

import (
	"context"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The parts of a daemon's mail client, whose evs client files no statement by itself.
type mailClientDaemonParts struct {
	*mailClientTestParts
}

// The world's repos, with nothing to file a statement by.
func (self *mailClientDaemonParts) repos(args *MailReposArgs) *MailRepos {
	repos := self.mailClientTestParts.repos(args)
	repos.fileStatement = nil
	return repos
}

// A daemon's mail client makes a group and changes its members only filed by a person's confirmed act: each write
// refuses without one, and with one the act's poster files the group's grant, a member's and the member's revocation.
func TestMailClientGroupWritesAreFiledByAConfirmedAct(t *testing.T) {
	ctx := t.Context()
	world := newMailClientTestWorld(t)
	other, _ := world.repos.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.repos.rebuild()
	daemon := world.newClient()
	daemon.partsOverride = &mailClientDaemonParts{mailClientTestParts: &mailClientTestParts{world: world}}
	filed := map[bridge.SignedType]int{}
	act := daemon.FiledBy(func(ctx context.Context, signedType bridge.SignedType, body proto.Message) error {
		filed[signedType] += 1
		return world.repos.file(world.device, signedType, body)
	})
	made := len(world.repos.creations)
	if _, err := daemon.EnableFiledBy(ctx, act.fileStatement); err != nil {
		t.Fatal(err)
	}
	if creations := world.repos.creations[made:]; len(creations) == 0 ||
		slices.ContainsFunc(creations, func(creation *EvsCreateRepoArgs) bool { return creation.FileStatement == nil }) {
		t.Fatalf("%d mail repos were made to turn mail on, not each filed by the act", len(creations))
	}

	args := &MailCreateGroupArgs{LocalPart: "team", Confirmed: true}
	if _, err := daemon.CreateGroup(ctx, args); !errors.Is(err, ErrMailReposInvalid) {
		t.Fatalf("a daemon made a group unasked: %v", err)
	}
	repo, err := act.CreateGroup(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	world.configAuthority.own(repo.RepoId(), world.device)
	if err := daemon.AddGroupMember(ctx, "team", other); !errors.Is(err, ErrMailReposNoState) {
		t.Fatalf("a daemon added a member unasked: %v", err)
	}
	before := filed[bridge.SignedType_SIGNED_REPO_GRANT]
	if err := act.AddGroupMemberForRepo(ctx, "team", repo.RepoId(), other); err != nil {
		t.Fatal(err)
	}
	if err := act.AddGroupMember(ctx, "team", other); err != nil {
		t.Fatalf("the same member again: %v", err)
	}
	if grants := filed[bridge.SignedType_SIGNED_REPO_GRANT] - before; grants != 1 {
		t.Errorf("the act filed %d grants for one member", grants)
	}
	if err := daemon.RemoveGroupMember(ctx, "team", other); !errors.Is(err, ErrMailReposNoState) {
		t.Fatalf("a daemon removed a member unasked: %v", err)
	}
	if err := act.RemoveGroupMemberForRepo(ctx, "team", repo.RepoId(), other); err != nil {
		t.Fatal(err)
	}
	if err := act.RemoveGroupMember(ctx, "team", other); err != nil {
		t.Fatalf("the same removal again: %v", err)
	}
	if revocations := filed[bridge.SignedType_SIGNED_REPO_REVOKE]; revocations != 1 {
		t.Errorf("the act filed %d revocations for one member", revocations)
	}
}
