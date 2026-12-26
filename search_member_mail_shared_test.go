//go:build !ios_extension

package sidecar

// The one shared mailbox a burner's search reads.

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A quick burner's search joins the one mailbox a share opens to it (DESIGN §18.8): its member's, while the share stands,
// and never another member's. A device that reads its own mail is given none here, nor is a burner no share names.
func TestSharedMailboxOfIsTheBurnersAlone(t *testing.T) {
	fixture := newAclTestFixture()
	owner, friend := fixture.member(bridge.MemberRole_MEMBER_ROLE_OWNER), fixture.member(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	laptop, friendLaptop := fixture.invitedDevice(owner), fixture.invitedDevice(friend)
	burner, waiting := fixture.device(owner, laptop.Bytes()), fixture.device(owner, laptop.Bytes())
	fixture.admission(burner).Ephemeral, fixture.admission(waiting).Ephemeral = true, true
	expires := aclTestNow.Add(time.Hour)
	mailbox := func(ownerId Id, device Id) Id {
		id, row := fixture.repo(protocol.RepoKind_REPO_KIND_MAILBOX, ownerId)
		row.ConsentedSidecarIds = [][]byte{device.Bytes()}
		row.Shares = []*protocol.AclRepoShareRow{{Subject: burner.Bytes(), Signer: device.Bytes(), At: fixture.next(), Expires: expires.UnixMilli()}}
		return id
	}
	mailbox(friend, friendLaptop)
	mine := mailbox(owner, laptop)
	state := fixture.state(t)
	if id, ok := sharedMailboxOf(state, burner, aclTestNow); !ok || id != mine {
		t.Errorf("the burner's shared mailbox is %s, %t; want %s", id, ok, mine)
	}
	for name, sidecarId := range map[string]Id{"a burner no share names": waiting, "the member's laptop": laptop, "an unknown device": NewId()} {
		if id, ok := sharedMailboxOf(state, sidecarId, aclTestNow); ok {
			t.Errorf("%s is given the mailbox %s", name, id)
		}
	}
	if _, ok := sharedMailboxOf(state, burner, expires); ok {
		t.Error("an expired share still gives the mailbox")
	}
}

// The burner's own search reads that mailbox: it has no mail client to ask, so its source joins the shared one itself,
// once, and none while no share names it.
func TestABurnersSearchJoinsTheMailboxSharedWithIt(t *testing.T) {
	net := newTestConfigNet(t)
	dana, laptop := net.consentedMember("dana")
	mailboxId, burner := testConfigId("dana mailbox"), net.device("dana burner", dana)
	net.mustPost(laptop, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: mailboxId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_MAILBOX})
	net.mustPost(laptop, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(burner, nil, true, net.timeMs+(24*time.Hour).Milliseconds(), 0))
	source, _ := newTestMemberReposOf(t, net, burner, testConfigId("directory repo"))
	source.host.running.clock = fixedClock{at: time.UnixMilli(net.timeMs)}
	if source.state() == nil {
		t.Fatal("the burner is not admitted")
	}
	if source.mailJoin() != nil {
		t.Fatal("a burner no share names reads mail")
	}
	net.mustPost(laptop, bridge.SignedType_SIGNED_EVS_SHARE, &protocol.EvsShare{Header: net.header(), RepoId: mailboxId.Bytes(), Subject: burner.sidecarId.Bytes()})
	join := source.mailJoin()
	if join == nil || join.source.MailboxId != mailboxId {
		t.Fatal("the burner's search has no table of the mailbox shared with it")
	}
	if source.mailJoin() != join {
		t.Fatal("each look at the shared mailbox begins its table anew")
	}
}
