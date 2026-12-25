//go:build !sidecar_http && !js && !ios_extension

package sidecar

// Group changes at a paired receiver that is a daemon.

import (
	"context"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A paired device's member add and removal on a receiver that is a daemon, whose evs client files nothing by itself:
// refused with no confirmed act to file by, and filed once each by the act the Sidecar brings. A client that files its
// own statements, an app's, keeps its own poster.
func TestMailRemoteGroupMemberActsAreFiledOnADaemonReceiver(t *testing.T) {
	ctx := t.Context()
	pair := newMailRemoteTestPair(t)
	receiver := pair.receiver
	other, _ := receiver.repos.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	receiver.repos.rebuild()
	filed := map[bridge.SignedType]int{}
	statements := func(ctx context.Context, signedType bridge.SignedType, body proto.Message) error {
		filed[signedType] += 1
		return receiver.repos.file(receiver.device, signedType, body)
	}
	repo, err := receiver.client.FiledBy(statements).CreateGroup(ctx, &MailCreateGroupArgs{LocalPart: "team", Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	receiver.configAuthority.own(repo.RepoId(), receiver.device)
	receiver.client.partsOverride = &mailClientDaemonParts{mailClientTestParts: &mailClientTestParts{world: receiver}}
	// the pair's own mail made these with a poster of their own
	receiver.client.repos = nil
	device := pair.paired.client
	binding, _, err := device.bound()
	if err != nil {
		t.Fatal(err)
	}
	caller := binding.Remote.(*mailRemoteTestBinding).caller

	if err := device.AddGroupMember(ctx, "team", other); err == nil {
		t.Fatal("a daemon receiver added a member with nothing to file its grant by")
	}
	caller.handler = receiver.client.remoteHandler(pair.judge, statements)
	before := filed[bridge.SignedType_SIGNED_REPO_GRANT]
	if err := device.AddGroupMemberForRepo(ctx, "team", repo.RepoId(), other); err != nil {
		t.Fatalf("the paired device's member add: %v", err)
	}
	if grants := filed[bridge.SignedType_SIGNED_REPO_GRANT] - before; grants != 1 {
		t.Errorf("the act filed %d grants for one member", grants)
	}
	if err := device.RemoveGroupMember(ctx, "team", other); err != nil {
		t.Fatalf("the paired device's member removal: %v", err)
	}
	if revocations := filed[bridge.SignedType_SIGNED_REPO_REVOKE]; revocations != 1 {
		t.Errorf("the act filed %d revocations for one member", revocations)
	}

	// a statement the policy covers has nobody here to answer its check, and the paired device hears a refusal
	caller.handler = receiver.client.remoteHandler(pair.judge, func(ctx context.Context, signedType bridge.SignedType, body proto.Message) error {
		return ErrSidecarActPresence
	})
	if err := device.AddGroupMember(ctx, "team", other); err == nil {
		t.Fatalf("a member add nobody could approve: %v", err)
	}
}
