//go:build !ios_extension && !sidecar_http && !js

// §8.8's and §9.4's first K_sock on T2's fake api: BootstrapNetwork draws a network's socket/key into its first head,
// as a config writer creates the file with the repo; a key the caller's files hold stands; of two first devices racing
// base 1, only the winner's key is ever in a head; and every reader of base 1 holds the same key.

package sidecar_test

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The socket/key head holds, checked.
func testSocketKeyFileOf(t *testing.T, head *sidecar.ConfigHead) *protocol.SocketKeyFile {
	t.Helper()
	keyFile, err := sidecar.ParseSocketKeyFile(head.File(sidecar.ConfigHeadSocketKeyPath))
	if err != nil {
		t.Fatalf("the head's socket/key: %v", err)
	}
	return keyFile
}

// A network's first head holds one fresh key and no rotation, which a reader of base 1 holds too, and which a writer's
// next head keeps; another network's is another.
func TestBootstrapNetworkDrawsItsFirstSocketKey(t *testing.T) {
	world := newTestWriterWorld(t)
	result, err := testBlockBootstrap(world, world.owner, testBlockRandom("owner"))
	if err != nil || !result.Won {
		t.Fatalf("bootstrap: %v", err)
	}
	world.genesis = result
	first := testSocketKeyFileOf(t, result.Push.Head)
	if len(first.GetPreviousKey()) != 0 || first.GetRotatedAtMs() != 0 {
		t.Fatal("the first socket key says it was rotated")
	}
	client := world.client()
	if held := testSocketKeyFileOf(t, testBlockHead(t, world, world.caughtUp(client))); !proto.Equal(held, first) {
		t.Fatal("a reader of base 1 holds another socket key than the bootstrap drew")
	}
	writer := testBlockWriter(world, world.owner, client, nil, testBlockNoDraw())
	if _, err := writer.SaveHead(world.ctx, testBlockPolicy("{}")); err != nil {
		t.Fatalf("a head over the first: %v", err)
	}
	if held := testSocketKeyFileOf(t, testBlockHead(t, world, world.caughtUp(client))); !proto.Equal(held, first) {
		t.Fatal("the next head changed the socket key")
	}

	other := newTestWriterWorld(t)
	result, err = testBlockBootstrap(other, other.owner, testBlockRandom("owner"))
	if err != nil || !result.Won {
		t.Fatalf("another network's bootstrap: %v", err)
	}
	if bytes.Equal(testSocketKeyFileOf(t, result.Push.Head).GetCurrentKey(), first.GetCurrentKey()) {
		t.Fatal("two networks drew one socket key")
	}
}

// A key the caller's files hold is the first head's.
func TestBootstrapNetworkKeepsTheSocketKeyItsFilesHold(t *testing.T) {
	world := newTestWriterWorld(t)
	chosen, err := sidecar.MarshalSocketKeyFile(&protocol.SocketKeyFile{CurrentKey: bytes.Repeat([]byte{0x5a}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	result, err := sidecar.BootstrapNetwork(world.ctx, &sidecar.ConfigBootstrapArgs{
		NetworkId:         world.networkId,
		OwnerMemberId:     world.owner.memberId,
		SidecarId:         world.owner.sidecarId,
		IdentityPublicKey: sidecartest.SigningKeyOf(world.owner.key).PublicKey(),
		Sign:              world.owner.sign(),
		ConfigRepoId:      world.repoId,
		Heads:             world.heads.For(world.owner.sidecarId, world.owner.key),
		Publisher:         world.publisher(),
		Projection:        world.reader(),
		Files:             map[string][]byte{sidecar.ConfigHeadSocketKeyPath: chosen},
		BridgeBlockRandom: testBlockRandom("owner"),
		Clock:             world.clock,
	})
	if err != nil || !result.Won {
		t.Fatalf("bootstrap: %v", err)
	}
	if !bytes.Equal(result.Push.Head.File(sidecar.ConfigHeadSocketKeyPath), chosen) {
		t.Fatal("the first head holds another socket key than the caller's")
	}
}
