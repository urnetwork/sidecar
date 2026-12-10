// FS-148's derived addresses (storage-bridge-derive, STORAGE-814.md's T17; §17.4's Community addresses; D-BRIDGE-29;
// D-BRIDGE-30 as the owner adopted it, QD-1681), a clause of FS-148's case on T2: the row's address clause, "each
// device's overlay address is 17.4's derivation from its id within the network's block, alike on every island, so no
// two islands' devices collide", on a Community network with no store indexer whose desktops D and E each hold an
// island:
//
//   - each device's first use bootstraps its own island (BootstrapNetwork with Community, as Sidecar's
//     firstOwnerGenesis does for an island) on a log of its own, an api of the tier's over a cluster no other island
//     reads, and a config ref of its own: each island's first head holds the network's derived block
//     (CommunityBridgeBlock), with nothing before it, signed by that island's own device and drawn from nothing, so the
//     two islands hold one /16 under two Geneses;
//   - each device's address is its first derivation in that block (CommunityBridgeAddress), D's and E's apart;
//   - as the other device's reach answer states it, each island takes that address only as a derivation of its
//     claimant's verified sidecar_id in the derived block (CheckCommunityBridgeClaim), naming its i, and refuses it
//     claimed by its own device or in another /16.
//
// Each island's cluster takes the Net's faults, so the row's unknown rule loses each island write's response in turn,
// and a first use whose base 1 answer was lost still finds its own Genesis won and its block derived. The ids are
// fixed by label, so every run, a replay's or a lost write's rerun, derives the same addresses. The invariant checks
// after every step that every island bootstrapped so far holds the derived block, signed by its own device (I-4: on
// Community a statement is checked against its own store's config).
//
// Not here: the meeting rule, the greater sidecar_id moving to its next derivation, and the routes to a paired device
// are storage-bridge-paired's (T51); a claim filed through an island's filer, a taken derivation moving to the next i,
// `ur tun ip <ip>` taking the derived address alone and `ur bridge block`'s refusal are the root's tests
// (TestBridgeCommunity*); a downgrade's destination re-deriving the block and every address (17.4's tiers row) is the
// migration's downgrade, which no track of the plan builds yet; within a store the first claim wins until readers carry
// a signed Community marker (question storage-bridge-derive-community-marker); and the exhaustive schedules are the
// review phase's.

package fault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

var Fs148DerivedAddressesClause = RegisterClause("FS-148", "", "derived addresses", Fs148DerivedAddresses)

// One desktop's island: its device, and the log and config ref its first use bootstraps.
type fs148Island struct {
	name         string
	sidecarId    sidecar.Id
	key          ed25519.PrivateKey
	configRepoId sidecar.Id
	api          sidecartest.AdmissionApi
	heads        *sidecartest.FakeConfigHeads
	// its first use's outcome, once that ran
	result *sidecar.ConfigBootstrapResult
}

type fs148World struct {
	networkId sidecar.Id
	memberId  sidecar.Id
	islands   []*fs148Island
}

// An id fixed by label.
func fs148Id(label string) sidecar.Id {
	digest := sha256.Sum256([]byte("FS-148 derived addresses " + label))
	return sidecar.Id(digest[:len(sidecar.Id{})])
}

func newFs148World() *fs148World {
	return &fs148World{networkId: fs148Id("network"), memberId: fs148Id("member")}
}

// The device name's island, the person's: its key and ids fixed by name, a log of its own on the tier's api over a
// cluster of its own on the Net's faults, and a config ref of its own.
func (self *fs148World) island(name string) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		tier, err := net.AdmissionTier()
		if err != nil {
			return err
		}
		cluster, err := sidecartest.NewFakeBlobs(net.Clock(), net.Faults(), net.Barriers(), nil).FirstCluster()
		if err != nil {
			return err
		}
		seed := sha256.Sum256([]byte("FS-148 derived addresses key " + name))
		configRepoId := fs148Id("config repo " + name)
		self.islands = append(self.islands, &fs148Island{
			name:         name,
			sidecarId:    fs148Id("device " + name),
			key:          ed25519.NewKeyFromSeed(seed[:]),
			configRepoId: configRepoId,
			api:          tier.NewApi(net.Clock(), cluster),
			heads:        sidecartest.NewFakeConfigHeads(configRepoId),
		})
		return nil
	}
}

// The island's log as BootstrapNetwork posts base 1 to it and reads whose Genesis won.
type fs148IslandLog struct {
	api       sidecartest.AdmissionApi
	networkId sidecar.Id
}

func (self fs148IslandLog) PublishConfigBase(ctx context.Context, base *sidecar.ConfigBasePublish) (*bridge.AuthPin, error) {
	return self.api.AppendBase(ctx, self.networkId, base.SignedHeader, base.Rows, base.Genesis, base.ConfigPushes)
}

func (self fs148IslandLog) ReadConfigProjection(ctx context.Context, after uint64) (*sidecar.ConfigProjection, error) {
	return self.api.ReadConfigProjection(ctx, self.networkId, after)
}

// The island's device signs as a config writer does, by its identity key.
func (self *fs148Island) sign() sidecar.ConfigSignFunction {
	return func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
		return &bridge.Signed{
			Body:      body,
			SignerId:  self.sidecarId.Bytes(),
			Signature: sidecartest.SigningKeyOf(self.key).Sign(purpose, signedType, body),
			Type:      uint32(signedType),
		}, nil
	}
}

// The device's first use of its island: its own Genesis and base 1 on its own log, the first head taking the network's
// derived block and drawing nothing.
func (self *fs148World) firstUse(index int) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		island := self.islands[index]
		islandLog := fs148IslandLog{api: island.api, networkId: self.networkId}
		result, err := sidecar.BootstrapNetwork(ctx, &sidecar.ConfigBootstrapArgs{
			NetworkId:         self.networkId,
			OwnerMemberId:     self.memberId,
			SidecarId:         island.sidecarId,
			IdentityPublicKey: sidecartest.SigningKeyOf(island.key).PublicKey(),
			Sign:              island.sign(),
			ConfigRepoId:      island.configRepoId,
			Heads:             island.heads.For(island.sidecarId, island.key),
			Publisher:         islandLog,
			Projection:        islandLog,
			BridgeBlockRandom: fs148NoDraw{},
			Community:         true,
			Clock:             net.Clock(),
		})
		if err != nil {
			return fmt.Errorf("%s's first use: %w", island.name, err)
		}
		if !result.Won {
			return fmt.Errorf("%s's own Genesis lost on its own island", island.name)
		}
		island.result = result
		return nil
	}
}

// A random source a Community first head must never read: its block is derived.
type fs148NoDraw struct{}

func (fs148NoDraw) Read(data []byte) (int, error) {
	return 0, errors.New("a Community island's first block is drawn")
}

// The block island's first head holds, as its own device's S(1) reads it.
func (self *fs148Island) block() (*bridge.BridgeBlock, error) {
	head := self.result.Push.Head
	block, err := sidecar.ReadBridgeBlock(head, self.result.State, nil)
	if err != nil {
		return nil, fmt.Errorf("%s's first block: %w", self.name, err)
	}
	if block == nil {
		return nil, fmt.Errorf("%s's first head holds no block", self.name)
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(head.File(sidecar.ConfigHeadBridgeBlockPath), signed); err != nil {
		return nil, err
	}
	if !bytes.Equal(signed.GetSignerId(), self.sidecarId.Bytes()) {
		return nil, fmt.Errorf("%s's first block is signed by %x, not its own device", self.name, signed.GetSignerId())
	}
	return block, nil
}

// Every island bootstrapped so far holds the network's derived block, with nothing before it, signed by its own device.
func (self *fs148World) derivedBlocks() error {
	want := sidecar.CommunityBridgeBlock(self.networkId)
	for _, island := range self.islands {
		if island.result == nil {
			continue
		}
		block, err := island.block()
		if err != nil {
			return err
		}
		if !proto.Equal(block.GetIpv4Prefix(), want) || block.GetPreviousPrefix() != nil || block.GetDrainUntil() != 0 {
			return fmt.Errorf("%s's first block is %v, not the network's derived %v alone", island.name, block, want)
		}
	}
	return nil
}

// Two islands, two Geneses, one block.
func (self *fs148World) expectOneBlockTwoGeneses(ctx context.Context, net *Net) error {
	d, e := self.islands[0], self.islands[1]
	if bytes.Equal(d.result.SignedGenesis, e.result.SignedGenesis) {
		return errors.New("two islands share one Genesis")
	}
	blockD, err := d.block()
	if err != nil {
		return err
	}
	blockE, err := e.block()
	if err != nil {
		return err
	}
	if !proto.Equal(blockD.GetIpv4Prefix(), blockE.GetIpv4Prefix()) {
		return fmt.Errorf("the islands hold %v and %v", blockD.GetIpv4Prefix(), blockE.GetIpv4Prefix())
	}
	return nil
}

// island's address: its first derivation in the network's derived block.
func (self *fs148World) address(island *fs148Island) (uint32, error) {
	hostBits, err := sidecar.CommunityBridgeAddress(self.networkId, island.sidecarId, 0)
	if err != nil {
		return 0, err
	}
	return sidecar.CommunityBridgeBlock(self.networkId).GetAddress() | hostBits, nil
}

// No two islands' devices collide, and each island takes the other's address, as that device's reach answer states
// it, only as a derivation of that device's own id in the derived block: claimed by its own device, or moved to
// another /16, it is refused.
func (self *fs148World) expectAddressesChecked(ctx context.Context, net *Net) error {
	d, e := self.islands[0], self.islands[1]
	addressD, err := self.address(d)
	if err != nil {
		return err
	}
	addressE, err := self.address(e)
	if err != nil {
		return err
	}
	if addressD == addressE {
		return fmt.Errorf("D and E derive one address, %#x", addressD)
	}
	for _, c := range []struct {
		from, to *fs148Island
		address  uint32
	}{
		{from: d, to: e, address: addressD},
		{from: e, to: d, address: addressE},
	} {
		i, err := sidecar.CheckCommunityBridgeClaim(self.networkId, c.from.sidecarId, c.address)
		if err != nil || i != 0 {
			return fmt.Errorf("%s refused %s's derived address %#x: %d, %v", c.to.name, c.from.name, c.address, i, err)
		}
		if _, err := sidecar.CheckCommunityBridgeClaim(self.networkId, c.to.sidecarId, c.address); !errors.Is(err, sidecar.ErrBridgeAddressNotDerived) {
			return fmt.Errorf("%s took %s's address as its own device's: %v", c.to.name, c.from.name, err)
		}
		if _, err := sidecar.CheckCommunityBridgeClaim(self.networkId, c.from.sidecarId, c.address+1<<16); !errors.Is(err, sidecar.ErrBridgeAddressNotDerived) {
			return fmt.Errorf("%s took %s's derivation in another /16: %v", c.to.name, c.from.name, err)
		}
	}
	return nil
}

// FS-148's derived addresses: D's and E's islands, each bootstrapped by its own device, then the addresses checked.
func Fs148DerivedAddresses(net *Net) *Schedule {
	world := newFs148World()
	return &Schedule{
		Id: "FS-148 derived addresses",
		Steps: []*Step{
			{Actor: "d", Action: world.island("d")},
			{Actor: "e", Action: world.island("e")},
			{Actor: "d", Action: world.firstUse(0)},
			{Actor: "e", Action: world.firstUse(1)},
			{Actor: "d", Action: world.expectOneBlockTwoGeneses},
			{Actor: "e", Action: world.expectAddressesChecked},
		},
		Check: []Invariant{NewInvariant("I-4/derived block", func(ctx context.Context, oracle *Oracle) error {
			return world.derivedBlocks()
		})},
	}
}
