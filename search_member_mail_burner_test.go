//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// How a burner's own search joins the one mailbox shared with it.

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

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
