//go:build !ios_extension

// The filer on Community (bridge_address_policy.go; §17.4's Community addresses and tiers row; D-BRIDGE-29,
// D-BRIDGE-30 as QD-1681 adopted it), each beside its Pro twin.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"math/rand/v2"
	"net/netip"
	"testing"
	"testing/iotest"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Puts the world's device on Community: its tier is free and no store indexer is listed, so it holds an island, whose
// log the world's net stands in for, reached as the island's own service is, in process.
func (self *testBridgeFileWorld) community() {
	previous := storageIslandStoreHandle
	storageIslandStoreHandle = func(sidecar *Sidecar, ref StorageStoreRef) *StorageStoreHandle {
		if sidecar != self.sidecar {
			if previous == nil {
				return unreachableStoreHandle(ref, nil)
			}
			return previous(sidecar, ref)
		}
		return &StorageStoreHandle{ref: ref.clone(), log: StorageEndpoint{PeerAuthenticated: true}, logClient: sidecar.sidecarApi}
	}
	self.t.Cleanup(func() { storageIslandStoreHandle = previous })
	self.sidecar.storage.stateLock.Lock()
	self.sidecar.storage.limits.limits = &QuotaLimits{Tier: storageTierCommunity}
	self.sidecar.storage.stateLock.Unlock()
	if self.sidecar.StorageMode() != StorageModeIsland {
		self.t.Fatalf("the world's mode: %s", self.sidecar.StorageMode())
	}
}

// The world host's i-th derivation in the world's block.
func (self *testBridgeFileWorld) derived(sidecarId Id, i int) netip.Addr {
	self.t.Helper()
	hostBits, err := CommunityBridgeAddress(self.net.networkId, sidecarId, i)
	if err != nil {
		self.t.Fatal(err)
	}
	block, _ := bridgeIpv4Of(testBridgeFileBlock.Addr())
	return bridgeAddressOf(block | hostBits)
}

// The tier picks the policy: hosted on Pro, Community's on free, narrowed as D-BRIDGE-30's answer has it.
func TestBridgeCommunityPolicyFollowsTheTier(t *testing.T) {
	world := newTestBridgeFileWorld(t, true)
	if world.sidecar.bridgeAddressPolicy(world.net.networkId).community() {
		t.Fatal("a Pro device took the community policy")
	}
	world.community()
	policy := world.sidecar.bridgeAddressPolicy(world.net.networkId)
	if !policy.community() || !errors.Is(policy.mayChooseBlock(), ErrBridgeBlockCommunity) {
		t.Fatal("a Community device's policy is not the narrowed community one")
	}
	block, err := policy.firstBlock(nil)
	if err != nil || block.GetAddress() != CommunityBridgeBlock(world.net.networkId).GetAddress() {
		t.Errorf("the first block on Community: %v %v", block, err)
	}
	// the switch: with the narrowing off, a block may be chosen on Community
	if newCommunityBridgeAddressPolicy(world.net.networkId, false).mayChooseBlock() != nil {
		t.Error("the unnarrowed community policy refused a chosen block")
	}
}

// `ur bridge block` on Community is refused, nothing saved, cycle or a chosen /16 alike; its Pro twin saves a head.
func TestBridgeCommunityRefusesAChosenBlock(t *testing.T) {
	ctx := context.Background()
	pro := newTestBridgeFileWorld(t, true)
	if _, err := pro.filer.SetBlock(ctx, pro.confirmed(), &BridgeBlockRequest{Prefix: netip.MustParsePrefix("10.20.0.0/16")}); err != nil {
		t.Fatalf("a Pro admin's block: %v", err)
	}
	world := newTestBridgeFileWorld(t, true)
	world.community()
	for _, request := range []*BridgeBlockRequest{{Prefix: netip.MustParsePrefix("10.20.0.0/16")}, {Cycle: true}} {
		if _, err := world.filer.SetBlock(ctx, world.confirmed(), request); !errors.Is(err, ErrBridgeBlockCommunity) || !errors.Is(err, ErrBridgeFileRefused) {
			t.Errorf("a block on Community: %v", err)
		}
	}
	if _, count := world.heads.savedHead(); count != 0 {
		t.Errorf("%d heads saved on Community", count)
	}
}

// device's identity key as a config writer signs a head's record with it.
func testBridgeCommunitySign(device testConfigDevice) ConfigSignFunction {
	return func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
		return &bridge.Signed{
			Body:      body,
			SignerId:  device.sidecarId.Bytes(),
			Signature: bridgeTestSeamKeyOf(device.key).Sign(purpose, signedType, body),
			Type:      uint32(signedType),
		}, nil
	}
}

// A writer's next head over one that holds no block (Sidecar.withBridgeBlock, the follower's ConfigWriterArgs.BridgeBlock):
// on Community the network's derived block, with nothing before it, signed by the writer and drawing nothing; its Pro
// twin draws the block from the writer's random, as before.
func TestBridgeCommunityWritersNextHeadTakesTheDerivedBlock(t *testing.T) {
	world := newTestBridgeFileWorld(t, true)
	state := world.net.log.State()
	blank := testConfigHead(t, world.net)
	sign := testBridgeCommunitySign(world.net.owner)
	blockOf := func(head *ConfigHead) *bridge.BridgeBlock {
		t.Helper()
		block, err := ReadBridgeBlock(head, state, nil)
		if err != nil || block == nil {
			t.Fatalf("the head's block: %v, %v", block, err)
		}
		return block
	}

	seed := sha256.Sum256([]byte("bridge community writer's draw"))
	drawn, err := ChooseBridgeBlock(rand.NewChaCha8(seed))
	if err != nil {
		t.Fatal(err)
	}
	pro, err := world.sidecar.withBridgeBlock(state, blank, sign, rand.NewChaCha8(seed))
	if err != nil {
		t.Fatal(err)
	}
	if block := blockOf(pro); !proto.Equal(block.GetIpv4Prefix(), drawn) {
		t.Errorf("a Pro writer's first block %v, want the draw %v", block.GetIpv4Prefix(), drawn)
	}

	world.community()
	head, err := world.sidecar.withBridgeBlock(state, blank, sign, iotest.ErrReader(errors.New("no block is drawn on Community")))
	if err != nil {
		t.Fatal(err)
	}
	want := CommunityBridgeBlock(world.net.networkId)
	if block := blockOf(head); !proto.Equal(block.GetIpv4Prefix(), want) || block.GetPreviousPrefix() != nil || block.GetDrainUntil() != 0 {
		t.Errorf("a Community writer's first block %v, want the derived %v with nothing before it", block, want)
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(head.File(ConfigHeadBridgeBlockPath), signed); err != nil || !bytes.Equal(signed.GetSignerId(), world.net.owner.sidecarId.Bytes()) {
		t.Errorf("the derived block's signer %x: %v", signed.GetSignerId(), err)
	}
}

// On Community a claim files the host's first derivation, and `ur tun ip <ip>` takes that address alone; on Pro the
// chosen address stands.
func TestBridgeCommunityClaimsTheDerivedAddress(t *testing.T) {
	ctx := context.Background()
	pro := newTestBridgeFileWorld(t, false)
	if filing, err := pro.filer.ClaimAddress(ctx, pro.confirmed(), netip.MustParseAddr("100.80.3.7")); err != nil || filing.Address != netip.MustParseAddr("100.80.3.7") {
		t.Fatalf("a Pro host's chosen address: %v %v", filing, err)
	}

	world := newTestBridgeFileWorld(t, false)
	world.community()
	if _, err := world.filer.ClaimAddress(ctx, world.confirmed(), netip.MustParseAddr("100.80.3.7")); !errors.Is(err, ErrBridgeAddressNotDerived) {
		t.Errorf("a chosen address on Community: %v", err)
	}
	filing, err := world.filer.ClaimAddress(ctx, world.confirmed(), netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	if want := world.derived(world.hostId, 0); filing.Address != want || !filing.AddressFiled {
		t.Errorf("the claimed address %s, want the first derivation %s", filing.Address, want)
	}

	chosen := newTestBridgeFileWorld(t, false)
	chosen.community()
	want := chosen.derived(chosen.hostId, 0)
	if filing, err := chosen.filer.ClaimAddress(ctx, chosen.confirmed(), want); err != nil || filing.Address != want {
		t.Errorf("`ur tun ip` with the derived address: %v %v", filing, err)
	}
}

// A taken derivation moves to the next i: with the host's first two derivations held by other sidecars, it claims its
// third; with all eight taken it has none.
func TestBridgeCommunityTakenDerivationMovesOn(t *testing.T) {
	world := newTestBridgeFileWorld(t, false)
	world.community()
	policy := world.sidecar.bridgeAddressPolicy(world.net.networkId)
	ledger := (*BridgeLog)(nil).Open(nil)
	block, _ := bridgePrefixWire(testBridgeFileBlock)
	hold := func(i int) {
		hostBits, _ := CommunityBridgeAddress(world.net.networkId, world.hostId, i)
		ledger.holdAddress(&BridgeLedgerAddress{SidecarId: Id{0xee, byte(i)}, HostBits: hostBits})
	}
	hold(0)
	hold(1)
	plan, err := NewBridgeAddressPlan(&bridge.BridgeBlock{Ipv4Prefix: block}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	address, err := policy.claim(plan, world.hostId, nil)
	if err != nil || bridgeAddressOf(address) != world.derived(world.hostId, 2) {
		t.Fatalf("the claim past two taken derivations: %s %v", bridgeAddressOf(address), err)
	}
	if err := policy.check(plan, world.hostId, address); err != nil {
		t.Errorf("the check of a derivation: %v", err)
	}
	for i := 2; i < CommunityBridgeDerivationCount; i += 1 {
		hold(i)
	}
	if _, err := policy.claim(plan, world.hostId, nil); !errors.Is(err, ErrBridgeAddressesExhausted) {
		t.Errorf("with every derivation taken: %v", err)
	}
	if err := (hostedBridgeAddressPolicy{}).check(plan, world.hostId, testBridgeIpv4(100, 80, 3, 7)); err != nil {
		t.Errorf("the hosted check: %v", err)
	}
}
