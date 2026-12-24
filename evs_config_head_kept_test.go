//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A device keeps the config heads its bases name over a restart (evs_config_head_kept.go), so its network's policy is
// known while the store's holder is away.

package sidecar

import (
	"errors"
	"testing"
)

// A device that starts again with its store away reads the head its log stands on as it verified it before, credit for
// anonymous_eu included, and no other: not a tip nothing named, not another chain value, and nothing for a reader that
// keeps no heads. The store back, it reads on.
func TestEvsConfigHeadIsKeptOverARestartWhileTheStoreIsAway(t *testing.T) {
	ctx := t.Context()
	world := newEvsTestWorld(t)
	files := map[string][]byte{
		ConfigHeadPolicyPath: evsConfigHeadTestContent(t, ConfigHeadPolicyPath, 4096),
		ConfigHeadTagsPath:   evsConfigHeadTestContent(t, ConfigHeadTagsPath, 300000),
	}
	version, chain := evsConfigHeadTestPush(t, world, newTestConfigNet(t).signedGenesis, files)
	store := newEvsTestStore(t)
	// the device started again: a client and a reader that hold nothing in memory, over the store on its disk
	start := func(keep bool) (*EvsConfigHeadReader, *evsQueueTestHolder) {
		t.Helper()
		test := newEvsTestClient(t, world, store)
		test.client.args.Gkm = world.gkm
		test.client.args.Config = func() GkmAuthView { return world.config }
		identity := &SidecarIdentity{NetworkId: testNetworkId, SidecarId: evsTestId("reader"), ClientId: evsTestId("reader client")}
		test.client.args.Identity = func() *SidecarIdentity { return identity }
		holder := &evsQueueTestHolder{next: &evsTestTransport{handler: world}, holderId: evsTestId("holder")}
		if err := test.client.SetStoreEndpoint(StorageEndpoint{Url: "https://evs.example", Transport: holder, PeerAuthenticated: true}); err != nil {
			t.Fatal(err)
		}
		reader, err := NewEvsConfigHeadReader(&EvsConfigHeadReaderArgs{Repo: test.client.Repo(world.repoId), KeepHeads: keep})
		if err != nil {
			t.Fatal(err)
		}
		return reader, holder
	}
	refused := func(what string, reader *EvsConfigHeadReader, version uint64, chain [32]byte) {
		t.Helper()
		if head, err := reader.ReadConfigHead(ctx, version, chain[:]); head != nil || !errors.Is(err, ErrConfigHeadUnavailable) || !errors.Is(err, ErrEvsHolderOffline) {
			t.Errorf("%s with the store away: %v, %v", what, head, err)
		}
	}

	reader, _ := start(true)
	head, err := reader.ReadConfigHead(ctx, version, chain[:])
	if err != nil {
		t.Fatal(err)
	}
	// what a push that turned anonymous_eu on leaves on the head, kept again by the copy
	signerId := evsTestId("the block's signer")
	credited, err := newConfigHead(head.files, nil)
	if err != nil {
		t.Fatal(err)
	}
	credited.anonymousEuSignerId = signerId
	keptStore, err := reader.keptHeadStore()
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.writeKeptHeadFile(keptStore, evsConfigKeptHeadName(version, chain), version, chain, credited); err != nil {
		t.Fatal(err)
	}
	world.push(&evsTestChange{path: ConfigHeadPolicyPath, content: []byte("a tip no base names yet"), segment: true})
	tipVersion, tipChain := world.head()
	if tip, err := reader.read(ctx, tipVersion, tipChain[:], nil); err != nil || string(tip.File(ConfigHeadPolicyPath)) != "a tip no base names yet" {
		t.Fatalf("the tip: %v", err)
	}

	reader, holder := start(true)
	holder.goAway()
	kept, err := reader.ReadConfigHead(ctx, version, chain[:])
	if err != nil {
		t.Fatalf("the head read before the restart, with the store away: %v", err)
	}
	for path, content := range files {
		if string(kept.File(path)) != string(content) {
			t.Errorf("%s is not as it was read before the restart", path)
		}
	}
	if len(kept.Paths()) != len(head.Paths()) || kept.anonymousEuSignerId != signerId {
		t.Errorf("the kept head has %d paths and credits %s", len(kept.Paths()), kept.anonymousEuSignerId)
	}
	refused("a tip no base named", reader, tipVersion, tipChain)
	refused("another chain value at the version", reader, version, tipChain)
	without, holder := start(false)
	holder.goAway()
	refused("a reader that keeps no heads", without, version, chain)

	reader, _ = start(true)
	if next, err := reader.ReadConfigHead(ctx, tipVersion, tipChain[:]); err != nil || string(next.File(ConfigHeadPolicyPath)) != "a tip no base names yet" {
		t.Errorf("the next head with the store back: %v", err)
	}
	// each new base's head goes in and the oldest goes out
	for _, text := range []string{"a third head", "a fourth head"} {
		world.push(&evsTestChange{path: ConfigHeadPolicyPath, content: []byte(text), segment: true})
		at, value := world.head()
		if _, err := reader.ReadConfigHead(ctx, at, value[:]); err != nil {
			t.Fatal(err)
		}
	}
	if entries, err := keptStore.List(""); err != nil || len(entries) != DefaultEvsConfigHeadSettings().KeptHeadCount {
		t.Errorf("%d heads are kept, %v", len(entries), err)
	}
	reader, _ = start(true)
	if _, err := reader.ReadConfigHead(ctx, version, chain[:]); err != nil {
		t.Fatal(err)
	}
	reader, holder = start(true)
	holder.goAway()
	refused("a head two bases passed, looked back at since", reader, version, chain)
}
