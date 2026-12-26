//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"bytes"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The K_sock file a head holds, which must parse.
func testSocketKeyFileOf(t *testing.T, head *sidecar.ConfigHead) *protocol.SocketKeyFile {
	t.Helper()
	file, err := sidecar.ParseSocketKeyFile(head.File(sidecar.ConfigHeadSocketKeyPath))
	if err != nil {
		t.Fatal(err)
	}
	return file
}

// The network's first head holds K_sock, drawn anew for each network, and one that the caller's files hold stands.
func TestBootstrapNetworkMakesTheSocketKey(t *testing.T) {
	first, second := newTestWriterWorld(t), newTestWriterWorld(t)
	first.started()
	second.started()
	file := testSocketKeyFileOf(t, first.genesis.Push.Head)
	if len(file.GetPreviousKey()) != 0 || file.GetRotatedAtMs() != 0 {
		t.Error("the first key came with a rotation")
	}
	if bytes.Equal(file.GetCurrentKey(), testSocketKeyFileOf(t, second.genesis.Push.Head).GetCurrentKey()) {
		t.Error("two networks share a key")
	}

	kept, err := sidecar.MarshalSocketKeyFile(sidecar.NewSocketKeyFile())
	if err != nil {
		t.Fatal(err)
	}
	world := newTestWriterWorld(t)
	result, err := sidecar.BootstrapNetwork(world.ctx, &sidecar.ConfigBootstrapArgs{
		NetworkId: world.networkId, OwnerMemberId: world.owner.memberId, SidecarId: world.owner.sidecarId,
		IdentityPublicKey: world.owner.publicKey(), Sign: world.owner.sign(), ConfigRepoId: world.repoId,
		Heads: world.heads.For(world.owner.sidecarId, world.owner.key), Publisher: world.publisher(), Projection: world.reader(),
		Files: map[string][]byte{sidecar.ConfigHeadSocketKeyPath: kept}, Clock: world.clock,
	})
	if err != nil || !bytes.Equal(result.Push.Head.File(sidecar.ConfigHeadSocketKeyPath), kept) {
		t.Fatalf("the caller's own file was not the first head's: %v", err)
	}
}

// On a network from before the first head held K_sock, saving a policy that names an application's socket brings the
// key with it, the one its preview compiled under, and the next save leaves it. On the code before, the save was
// refused, and nothing in the product made the key.
func TestAclSaveBringsAnOlderNetworkItsSocketKey(t *testing.T) {
	world := newTestAclSaveWorld(t)
	if _, err := world.ownerWriter.SaveHead(world.ctx, func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		return head.WithFile(sidecar.ConfigHeadSocketKeyPath, nil)
	}); err != nil {
		t.Fatal(err)
	}
	world.caughtUp(world.client)
	const policy = `{"grants": [{"src": ["autogroup:member"], "dst": ["sock:app/demo"], "allow": ["listen", "dial"]}]}`
	plan := world.plan(policy)
	if _, err := sidecar.AclSave(world.ctx, world.ownerWriter, plan); err != nil {
		t.Fatal(err)
	}
	world.caughtUp(world.client)
	head, _ := world.head()
	file := testSocketKeyFileOf(t, head)
	if !bytes.Equal(head.File(sidecar.ConfigHeadSocketKeyPath), plan.Head.File(sidecar.ConfigHeadSocketKeyPath)) {
		t.Error("the save brought another key than its preview compiled under")
	}
	if _, err := sidecar.AclSave(world.ctx, world.ownerWriter, world.plan(testAclSavePolicyB)); err != nil {
		t.Fatal(err)
	}
	world.caughtUp(world.client)
	head, _ = world.head()
	if !bytes.Equal(testSocketKeyFileOf(t, head).GetCurrentKey(), file.GetCurrentKey()) {
		t.Error("the next save changed the key")
	}
}
