//go:build !sidecar_http

// What counts as a whole read of a repo's generations (gkm_generation_read.go), on the engine's flows over the fake gkm:
// the listing read to its end; one that grew while it was read, a re-formed group this device has not followed, a gkm
// that does not answer and a fork at the pin, none of which counts; and the bridge ledger's G from each.

package sidecar_test

import (
	"bytes"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// G as a device's fold takes it from a read, every generation device's keychain holds readable.
func testGenerationReadG(world *gkmFlowWorld, device *gkmFlowDevice, read *sidecar.BridgeGenerationRead) uint64 {
	return sidecar.BridgeFormedThrough(read, func(generation uint64) *sidecar.EvsRepoKey {
		key, err := device.client.RepoKey(world.ctx, world.repoId, generation)
		if err != nil {
			return nil
		}
		return key
	})
}

// A device reads the listing to its end and answers the newest generation gkm names, one another device rotated to since
// this device's last sync included.
func TestAGenerationReadFollowsTheListingToItsEnd(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	b := world.flows[world.b]
	read := b.client.ReadGenerations(world.ctx, world.repoId)
	if read.Err != nil || !read.Whole || read.Forked || read.Newest != 1 || testGenerationReadG(world, b, read) != 1 {
		t.Fatalf("the read at generation 1: %+v", read)
	}
	if _, err := world.flows[world.a].client.RotateRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	read = b.client.ReadGenerations(world.ctx, world.repoId)
	if read.Err != nil || !read.Whole || read.Newest != 2 || testGenerationReadG(world, b, read) != 2 {
		t.Fatalf("the read after another device's rotation: %+v", read)
	}
}

// A generation that lands between a read's sync and its look at the listing's end leaves the read short: it names the
// generation before, which a fold may not conclude anything from. The next read holds the new one.
func TestAGenerationThatLandsDuringAReadLeavesItShort(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	b := world.flows[world.b]
	// the read's own calls of the listing, its last one the look at the end: counted on a first read, which changes nothing
	count := func() int { return len(testRoutesOf(world.store.callsOf("b"), "Generations")) }
	before := count()
	if read := b.client.ReadGenerations(world.ctx, world.repoId); read.Err != nil || !read.Whole {
		t.Fatalf("the read before: %+v", read)
	}
	calls := count() - before
	if calls < 2 {
		t.Fatalf("a read looked at the listing %d times, want its sync and its look at the end", calls)
	}
	rotated := false
	var arm func(left int)
	arm = func(left int) {
		world.store.plantHook("b", "Generations", func() {
			if 1 < left {
				arm(left - 1)
				return
			}
			if _, err := world.flows[world.a].client.RotateRepo(world.ctx, world.repoId); err != nil {
				t.Errorf("the rotation during the read: %v", err)
			}
			rotated = true
		})
	}
	arm(calls)
	read := b.client.ReadGenerations(world.ctx, world.repoId)
	if !rotated {
		t.Fatal("no rotation ran during the read")
	}
	if read.Err != nil || read.Whole || read.Newest != 1 || testGenerationReadG(world, b, read) != 0 {
		t.Fatalf("the read a rotation landed during: %+v", read)
	}
	if read = b.client.ReadGenerations(world.ctx, world.repoId); read.Err != nil || !read.Whole || read.Newest != 2 {
		t.Fatalf("the next read: %+v", read)
	}
}

// The calls of route among a device's.
func testRoutesOf(calls []string, route string) []string {
	of := []string{}
	for _, call := range calls {
		if call == route {
			of = append(of, call)
		}
	}
	return of
}

// A gkm that does not answer gives a failed read, and a fork at this device's generation pin a forked one: neither gives
// a G.
func TestAFailedOrForkedGenerationReadGivesNoG(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	b := world.flows[world.b]
	world.store.setDown(true)
	if read := b.client.ReadGenerations(world.ctx, world.repoId); read.Err == nil || testGenerationReadG(world, b, read) != 0 {
		t.Fatalf("the read of a gkm that is down: %+v", read)
	}
	world.store.setDown(false)
	forked := &protocol.GenHead{GroupId: world.groupId.Bytes(), Generation: 1, Commitment: bytes.Repeat([]byte{9}, 32)}
	if standing, err := b.client.ObserveGenHead(world.repoId, forked, &world.c.id); err != nil || standing != sidecar.GkmPinForked {
		t.Fatalf("the fork: %d %v", standing, err)
	}
	if read := b.client.ReadGenerations(world.ctx, world.repoId); !read.Forked || testGenerationReadG(world, b, read) != 0 {
		t.Fatalf("the read on a forked pin: %+v", read)
	}
}

// While a re-formed group's ladder is still going up, a device's sync goes on in the group it holds, whose listing ends
// at a generation the new group may be past: its read is short, and whole again once it follows the new group.
func TestAGenerationReadOfAReplacedGroupIsShort(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.members[0].Role = bridge.MemberRole_MEMBER_ROLE_MEMBER
	world.repo.Admins = []*protocol.AclRepoAdminRow{{SidecarId: world.a.id.Bytes(), Signer: world.a.id.Bytes(), At: 1}}
	world.stateFor()
	for _, device := range []*gkmWorldDevice{world.b, world.c, world.p, world.x} {
		world.store.publishKeyPackages(device, 1, false)
	}
	b := world.flows[world.b]
	newGroupId, err := world.flows[world.a].client.ReformGroup(world.ctx, &sidecar.GkmReformArgs{RepoId: world.repoId})
	if err != nil {
		t.Fatal(err)
	}
	ladder := func(swap []*bridge.Signed) []*bridge.Signed {
		world.store.stateLock.Lock()
		defer world.store.stateLock.Unlock()
		held := world.store.groupGenerations[newGroupId]
		world.store.groupGenerations[newGroupId] = swap
		return held
	}
	held := ladder(nil)
	read := b.client.ReadGenerations(world.ctx, world.repoId)
	if read.Whole || testGenerationReadG(world, b, read) != 0 {
		t.Fatalf("the read while the new group's ladder goes up: %+v", read)
	}
	ladder(held)
	if joined, err := b.client.JoinWelcomes(world.ctx); err != nil || len(joined) != 1 {
		t.Fatalf("the join of the new group: %v %v", joined, err)
	}
	if read = b.client.ReadGenerations(world.ctx, world.repoId); read.Err != nil || !read.Whole || read.Newest != 2 {
		t.Fatalf("the read in the new group: %+v", read)
	}
}
