//go:build !ios_extension

// bridgeAddressPolicy: how a network's block and its hosts' addresses are taken, one interface for block, claim, check,
// may-choose-address and may-choose-block (STORAGE-814 T17; §17.4's Community addresses and tiers row; D-BRIDGE-29,
// D-BRIDGE-30):
//
//	hosted     Pro and Team, unchanged: a block drawn at random, cycled or chosen by an admin (D-BRIDGE-16); a host's
//	           address drawn at random or chosen by `ur tun ip <ip>`; the ledger's first claim in log order wins
//	team       hosted in a Team with roles of its own (team_roles.go; owner decisions 909, 911): a device's address drawn
//	           at random in its first role's range and refused while that is full, one with no role past every role's;
//	           a chosen one held to the same; an address held already moves with its device's first role where the
//	           network turned moves on (bridge_address_move.go), and stays elsewhere
//	community  Community, island or network store: the block derived from the network's id (CommunityBridgeBlock), the
//	           first head at an island's Genesis taking it and a writer's next head taking it where a head holds none;
//	           a host's address its first derivation that no other sidecar holds, a taken one moving to the next i;
//	           `ur tun ip <ip>` takes the derived address, any other refused; a check refusing an address that is no
//	           derivation of the claimant's id
//
// D-BRIDGE-30's narrowing, "no block chosen on Community", is the one constructor switch (newCommunityBridgeAddressPolicy's
// narrowed): the owner adopted it on 2026-12-02 (QD-1681), so the policy the filer takes refuses `ur bridge block` on
// Community and derives the block always; with it off the community policy would derive the block only where the store
// records none and take a chosen one, the reading before the answer.
//
// The tier is the device's storage mode (Sidecar.StorageMode): hosted on Pro and Team whatever else holds, so every
// Community rule here is conditioned on the tier.

package sidecar

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// A block chosen or cycled on Community, whose block is the derived one (D-BRIDGE-30).
	ErrBridgeBlockCommunity = errors.New("no block is chosen on Community: its block is derived from the network's id")
)

// D-BRIDGE-30 as the owner adopted it (QD-1681): the narrowing is on.
const bridgeCommunityBlockNarrowed = true

// The policy (the file's comment).
type bridgeAddressPolicy interface {
	// Whether the policy is Community's.
	community() bool
	// The block a head that records none takes: drawn with random on hosted, derived on Community.
	firstBlock(random io.Reader) (*bridge.BridgeIpv4Prefix, error)
	// The address to propose for sidecarId, holding none, over plan.
	claim(plan *BridgeAddressPlan, sidecarId Id, random io.Reader) (uint32, error)
	// Whether a claim of ipv4 by sidecarId may stand: on Community a derivation of its id, nil on hosted.
	check(plan *BridgeAddressPlan, sidecarId Id, ipv4 uint32) error
	// Whether a person may choose ipv4 for sidecarId (`ur tun ip <ip>`, an admin's assignment).
	mayChooseAddress(plan *BridgeAddressPlan, sidecarId Id, ipv4 uint32) error
	// Whether an admin may choose or cycle the block (`ur bridge block`).
	mayChooseBlock() error
}

// Pro's and Team's: today's random, chosen and cycled.
type hostedBridgeAddressPolicy struct{}

// See bridgeAddressPolicy: Pro's and Team's.
func (hostedBridgeAddressPolicy) community() bool { return false }

// See bridgeAddressPolicy: a /16 drawn with random (ChooseBridgeBlock).
func (hostedBridgeAddressPolicy) firstBlock(random io.Reader) (*bridge.BridgeIpv4Prefix, error) {
	return ChooseBridgeBlock(random)
}

// See bridgeAddressPolicy: a free host of the lower /17 drawn with random (AllocateBridgeAddress).
func (hostedBridgeAddressPolicy) claim(plan *BridgeAddressPlan, sidecarId Id, random io.Reader) (uint32, error) {
	return AllocateBridgeAddress(plan, random)
}

// See bridgeAddressPolicy: any address stands, the ledger's first claim in log order winning.
func (hostedBridgeAddressPolicy) check(plan *BridgeAddressPlan, sidecarId Id, ipv4 uint32) error {
	return nil
}

// See bridgeAddressPolicy: a free /32 of the lower /17 outside <block>.0.0/24 (ValidateBridgeAddress).
func (hostedBridgeAddressPolicy) mayChooseAddress(plan *BridgeAddressPlan, sidecarId Id, ipv4 uint32) error {
	return ValidateBridgeAddress(plan, ipv4)
}

// See bridgeAddressPolicy: an admin cycles or chooses the block (D-BRIDGE-16).
func (hostedBridgeAddressPolicy) mayChooseBlock() error {
	return nil
}

// A Team's with roles of its own: hosted's, but for where in the lower /17 a device's address lies.
type teamBridgeAddressPolicy struct {
	hostedBridgeAddressPolicy
	roles []*TeamRole
	// The device's first role, nil for one with none.
	firstRole func(sidecarId Id) *TeamRole
}

// Whether a device whose first role is role may stand at host bits: in its role's range, or past every role's.
func (self *teamBridgeAddressPolicy) holds(role *TeamRole, hostBits uint32) bool {
	if role != nil {
		return role.Range.Contains(hostBits)
	}
	return !slices.ContainsFunc(self.roles, func(other *TeamRole) bool { return other.Range.Contains(hostBits) })
}

// See bridgeAddressPolicy: a free host of the first role's range drawn with random, ErrTeamRoleRangeFull where it has
// none, so the device stays unaddressed until an admin grows it (§17.4). A device with no role draws past every role's
// range, and as a hosted one does once that is full.
func (self *teamBridgeAddressPolicy) claim(plan *BridgeAddressPlan, sidecarId Id, random io.Reader) (uint32, error) {
	role := self.firstRole(sidecarId)
	ipv4, free, err := allocateBridgeAddressWhere(plan, random, func(hostBits uint32) bool { return self.holds(role, hostBits) })
	switch {
	case err != nil:
		return 0, err
	case free:
		return ipv4, nil
	case role != nil:
		return 0, fmt.Errorf("%w: every address of %s, the role %s's, is taken; an admin of the team grows it", ErrTeamRoleRangeFull,
			role.Range.Prefix(plan.block.wire()), role.Name)
	}
	return AllocateBridgeAddress(plan, random)
}

// See bridgeAddressPolicy: hosted's rule, and where a claim would draw.
func (self *teamBridgeAddressPolicy) mayChooseAddress(plan *BridgeAddressPlan, sidecarId Id, ipv4 uint32) error {
	if err := ValidateBridgeAddress(plan, ipv4); err != nil {
		return err
	}
	role := self.firstRole(sidecarId)
	if self.holds(role, ipv4&0xffff) {
		return nil
	}
	if role != nil {
		return fmt.Errorf("%w: a device of the role %s stands in %s", ErrBridgeAddressInvalid, role.Name, role.Range.Prefix(plan.block.wire()))
	}
	return fmt.Errorf("%w: it lies in the range of a role the device does not have", ErrBridgeAddressInvalid)
}

// The hosted policy over a head and the state it is in force at: a Team's own roles' where head holds any, whose device
// facts acl answers at now, and hosted's as it was otherwise.
func hostedBridgeAddressPolicyFor(head *ConfigHead, state *ConfigState, now time.Time) (bridgeAddressPolicy, error) {
	atoms, err := teamRoleAtomsOf(head)
	if err != nil || len(atoms) == 0 {
		return hostedBridgeAddressPolicy{}, err
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	policy := &teamBridgeAddressPolicy{firstRole: func(sidecarId Id) *TeamRole { return teamFirstRole(atoms, acl, sidecarId, now) }}
	for _, atom := range atoms {
		policy.roles = append(policy.roles, atom.role)
	}
	return policy, nil
}

// Community's: derived.
type communityBridgeAddressPolicy struct {
	networkId Id
	// D-BRIDGE-30's narrowing: no block chosen on Community
	narrowed bool
}

// The community policy for networkId; narrowed is D-BRIDGE-30's switch (the file's comment).
func newCommunityBridgeAddressPolicy(networkId Id, narrowed bool) *communityBridgeAddressPolicy {
	return &communityBridgeAddressPolicy{networkId: networkId, narrowed: narrowed}
}

// See bridgeAddressPolicy: Community's.
func (self *communityBridgeAddressPolicy) community() bool { return true }

// See bridgeAddressPolicy: the network's derived block, read from no random (CommunityBridgeBlock).
func (self *communityBridgeAddressPolicy) firstBlock(random io.Reader) (*bridge.BridgeIpv4Prefix, error) {
	return CommunityBridgeBlock(self.networkId), nil
}

// The first derivation, i from 0, whose /32 plan leaves free: a taken one, held or a tombstone, moves to the next i.
// ErrBridgeAddressesExhausted where all eight are taken.
func (self *communityBridgeAddressPolicy) claim(plan *BridgeAddressPlan, sidecarId Id, random io.Reader) (uint32, error) {
	for i := range CommunityBridgeDerivationCount {
		hostBits, err := CommunityBridgeAddress(self.networkId, sidecarId, i)
		if err != nil {
			return 0, err
		}
		if plan.lowerHostFree(hostBits) {
			return plan.block.address | hostBits, nil
		}
	}
	return 0, fmt.Errorf("%w: every derivation of the sidecar is taken", ErrBridgeAddressesExhausted)
}

// See bridgeAddressPolicy: an address in the plan's block that is a derivation of sidecarId's id
// (CommunityBridgeDerivationOf).
func (self *communityBridgeAddressPolicy) check(plan *BridgeAddressPlan, sidecarId Id, ipv4 uint32) error {
	if !plan.block.containsAddress(ipv4) {
		return fmt.Errorf("%w: outside the block %s", ErrBridgeAddressInvalid, plan.block)
	}
	_, err := CommunityBridgeDerivationOf(self.networkId, sidecarId, ipv4)
	return err
}

// On Community `ur tun ip <ip>` takes the derived address: ipv4 must be the derivation a claim would file now.
func (self *communityBridgeAddressPolicy) mayChooseAddress(plan *BridgeAddressPlan, sidecarId Id, ipv4 uint32) error {
	derived, err := self.claim(plan, sidecarId, nil)
	if err != nil {
		return err
	}
	if derived != ipv4 {
		return fmt.Errorf("%w: on Community a host takes its derived address, %s", ErrBridgeAddressNotDerived, bridgeAddressOf(derived))
	}
	return nil
}

// See bridgeAddressPolicy: refused while D-BRIDGE-30's narrowing is on, as QD-1681 has it (ErrBridgeBlockCommunity).
func (self *communityBridgeAddressPolicy) mayChooseBlock() error {
	if self.narrowed {
		return ErrBridgeBlockCommunity
	}
	return nil
}

// The policy for networkId on this device's tier: hosted on Pro and Team, Community's otherwise, narrowed as
// D-BRIDGE-30's answer has it.
func (self *Sidecar) bridgeAddressPolicy(networkId Id) bridgeAddressPolicy {
	if self == nil || self.StorageMode() == StorageModeHosted {
		return hostedBridgeAddressPolicy{}
	}
	return newCommunityBridgeAddressPolicy(networkId, bridgeCommunityBlockNarrowed)
}

// ConfigWriterArgs.BridgeBlock on this device's tier: WithBridgeBlock, whose first block for a head holding none is
// the policy's, so a Community writer's next head takes the derived block.
func (self *Sidecar) withBridgeBlock(state *ConfigState, head *ConfigHead, sign ConfigSignFunction, random io.Reader) (*ConfigHead, error) {
	if state == nil {
		return WithBridgeBlock(state, head, sign, random)
	}
	return withPolicyBridgeBlock(self.bridgeAddressPolicy(state.NetworkId()), state, head, sign, random)
}
