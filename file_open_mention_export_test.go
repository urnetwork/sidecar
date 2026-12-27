//go:build !ios_extension && !sidecar_http && !js

// A device that taps a mention of a file in an evsgit world's repo (repo_index_test.go), which that package may not reach.

package sidecar

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network's owner on one device, whose policy stands and lets them read the network's one repo.
type FileMentionDeviceForTest struct {
	NetworkId Id
	MemberId  Id
	RepoId    Id
	SidecarId Id
	ClientId  Id
	// The device's identity key.
	PrivateKey ed25519.PrivateKey

	core    *Sidecar
	replica *MemberReplica
}

// The device, with no evs client yet.
func NewFileMentionDeviceForTest(t *testing.T) *FileMentionDeviceForTest {
	t.Helper()
	net := newTestConfigNet(t)
	repoId := testConfigId("mentioned repo")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	core, replica, _ := newTestConnectionReplica(t, testConnectionStatusReplicaArgs{}, net, net.ownerMemberId, net.owner)
	acl, err := net.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	engine := NewAclEngine(net.owner.sidecarId, nil, nil, nil)
	if err := engine.Install(acl, nil); err != nil {
		t.Fatal(err)
	}
	replica.follower.aclEngine = engine
	core.clock = &testConfigClock{now: time.UnixMilli(net.log.State().TimeMs())}
	unlockTestFileDevice(t, core)
	return &FileMentionDeviceForTest{
		NetworkId: net.networkId, MemberId: net.ownerMemberId, RepoId: repoId, SidecarId: net.owner.sidecarId,
		ClientId: core.Identity().ClientId, PrivateKey: net.owner.key, core: core, replica: replica,
	}
}

// Unlocks a fixture's enrollment, whose secrets a file's name is checked against before any use.
func unlockTestFileDevice(t *testing.T, core *Sidecar) {
	t.Helper()
	if !core.applyTransition(sidecarTransition{to: SidecarStateUnenrolled}) ||
		!core.applyTransition(sidecarTransition{to: SidecarStateOffline, generation: core.Identity().Generation}) {
		t.Fatal("the fixture's enrollment does not unlock")
	}
}

// Reads the repo through client from here on.
func (self *FileMentionDeviceForTest) Attach(client *EvsClient) {
	client.args.Identity = self.core.Identity
	self.replica.evs = client
}

// The card a tap on link's mention shows.
func (self *FileMentionDeviceForTest) Card(t *testing.T, link *protocol.FileLink) (*FileCard, error) {
	t.Helper()
	key, ok := fileLinkIdentity(link)
	if !ok {
		t.Fatalf("not a link to a file: %+v", link)
	}
	return self.core.fileRepoMention(t.Context(), key, link, DefaultFileEditorSettings())
}
