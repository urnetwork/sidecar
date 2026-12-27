//go:build !ios_extension

// bridgeAddressPolicy: how a network's block and its hosts' addresses are taken, one interface for block, claim, check,
// may-choose-address and may-choose-block (STORAGE-814 T17; §17.4's Community addresses and tiers row; D-BRIDGE-29,
// D-BRIDGE-30):
//
//	hosted     a compute plan's network and a Team, unchanged: a block drawn at random, cycled or chosen by an admin
//	           (D-BRIDGE-16); a host's address drawn at random or chosen by `ur tun ip <ip>`; the ledger's first claim in
//	           log order wins
//	team       hosted in a Team whose access policy gives roles ranges (acl_policy_roles.go; owner decisions 909, 911,
//	           1286): the policy in force alone says which roles there are, in which order, who holds each and where its
//	           addresses lie. A device's address is drawn at random in the range of its first role that has one
//	           (aclRoleOfDevice) and refused while that is full, one of no such role past every range; a chosen one is
//	           held to the same; an address held already moves with its device's role where the network turned moves on
//	           (bridge_address_move.go), and stays elsewhere
//	community  a network that keeps its own storage, Community's and Pro's without a compute plan (§11.13.1), island or
//	           network store: the block derived from the network's id (CommunityBridgeBlock), the first head at an
//	           island's Genesis taking it and a writer's next head taking it where a head holds none; a host's address
//	           its first derivation that no other sidecar holds, a taken one moving to the next i;
//	           `ur tun ip <ip>` takes the derived address, any other refused; a check refusing an address that is no
//	           derivation of the claimant's id
//
// D-BRIDGE-30's narrowing, "no block chosen on Community", is the one constructor switch (newCommunityBridgeAddressPolicy's
// narrowed): the owner adopted it on 2026-12-02 (QD-1681), so the policy the filer takes refuses `ur bridge block` on
// such a network and derives the block always; with it off the community policy would derive the block only where the
// store records none and take a chosen one, the reading before the answer.
//
// The storage mode decides (Sidecar.StorageMode), never the plan's name: no server draws or keeps the addresses of a
// network that keeps its own storage, whatever it pays.

package sidecar

import (
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"slices"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// A block chosen or cycled for a network that keeps its own storage, whose block is the derived one (D-BRIDGE-30).
	ErrBridgeBlockCommunity = errors.New("no block is chosen for a network that keeps its own storage: its block is derived from the network's id")
	// Every address of the role's range is held, or a tombstone of one released within 30 days.
	ErrTeamRoleRangeFull = errors.New("the role's range is full")
)

// D-BRIDGE-30 as the owner adopted it (QD-1681): the narrowing is on.
const bridgeCommunityBlockNarrowed = true

// The policy (the file's comment).
type bridgeAddressPolicy interface {
	// Whether the policy is the one of a network that keeps its own storage.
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

// A hosted network's: today's random, chosen and cycled.
type hostedBridgeAddressPolicy struct{}

// See bridgeAddressPolicy: not Community's.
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

// A Team's whose roles have ranges: hosted's, but for where in the lower /17 a device's address lies.
type teamBridgeAddressPolicy struct {
	hostedBridgeAddressPolicy
	// Every role's range, the built-in ones' too.
	ranges []aclRoleRange
	// The role whose range the device's address lies in, nil for a device of no role that has one.
	roleOf func(sidecarId Id) *AclLocalRole
}

// Whether a device whose role is role may stand at host bits: in its role's range, or past every role's.
func (self *teamBridgeAddressPolicy) holds(role *AclLocalRole, hostBits uint32) bool {
	if role != nil {
		return role.hosts.has(hostBits)
	}
	return !slices.ContainsFunc(self.ranges, func(hosts aclRoleRange) bool { return hosts.has(hostBits) })
}

// See bridgeAddressPolicy: a free host of the role's range drawn with random, ErrTeamRoleRangeFull where it has none, so
// the device stays unaddressed until an admin grows it (§17.4). A device of no role with a range draws past every range,
// and as a hosted one does once that is full.
func (self *teamBridgeAddressPolicy) claim(plan *BridgeAddressPlan, sidecarId Id, random io.Reader) (uint32, error) {
	role := self.roleOf(sidecarId)
	ipv4, free, err := allocateBridgeAddressWhere(plan, random, func(hostBits uint32) bool { return self.holds(role, hostBits) })
	switch {
	case err != nil:
		return 0, err
	case free:
		return ipv4, nil
	case role != nil:
		return 0, fmt.Errorf("%w: every address of %s, the role %s's, is taken; an admin of the team grows it", ErrTeamRoleRangeFull,
			role.hosts.prefix(plan.block.wire()), role.shown())
	}
	return AllocateBridgeAddress(plan, random)
}

// See bridgeAddressPolicy: hosted's rule, and where a claim would draw.
func (self *teamBridgeAddressPolicy) mayChooseAddress(plan *BridgeAddressPlan, sidecarId Id, ipv4 uint32) error {
	if err := ValidateBridgeAddress(plan, ipv4); err != nil {
		return err
	}
	role := self.roleOf(sidecarId)
	if self.holds(role, ipv4&0xffff) {
		return nil
	}
	if role != nil {
		return fmt.Errorf("%w: a device of the role %s stands in %s", ErrBridgeAddressInvalid, role.shown(), role.hosts.prefix(plan.block.wire()))
	}
	return fmt.Errorf("%w: it lies in the range of a role the device does not have", ErrBridgeAddressInvalid)
}

// The range in a network's block, for a person to read.
func (self aclRoleRange) prefix(block *bridge.BridgeIpv4Prefix) netip.Prefix {
	return netip.PrefixFrom(bridgeAddressOf(block.GetAddress()&0xffff0000|self.first), 32-bits.Len32(self.last-self.first))
}

// The roles that head's access policy holds, as a compile at state gives them (aclCompiler.compileRoles); none for a head
// with no policy, or one that names no role.
func aclRolesOfHead(head *ConfigHead, state *ConfigState) ([]AclLocalRole, error) {
	if head == nil || !head.HasFile(ConfigHeadPolicyPath) {
		return nil, nil
	}
	input, err := NewAclCompileInput(head, ConfigCompileRowsOf(state))
	if err != nil {
		return nil, err
	}
	compiler, err := newAclCompilerTables(input)
	if err != nil {
		return nil, err
	}
	if err := compiler.compileRoles(); err != nil {
		return nil, err
	}
	return compiler.local.Roles, nil
}

// The ranges that roles have.
func aclRoleRangesOf(roles []AclLocalRole) []aclRoleRange {
	ranges := []aclRoleRange{}
	for i := range roles {
		if hosts := roles[i].hosts; hosts != nil {
			ranges = append(ranges, *hosts)
		}
	}
	return ranges
}

// The hosted policy over roles at state: hosted's as it was where none of them has a range.
func hostedBridgeAddressPolicyOf(roles []AclLocalRole, state *ConfigState) bridgeAddressPolicy {
	ranges := aclRoleRangesOf(roles)
	if len(ranges) == 0 {
		return hostedBridgeAddressPolicy{}
	}
	return &teamBridgeAddressPolicy{ranges: ranges, roleOf: func(sidecarId Id) *AclLocalRole { return aclRoleOfDevice(state, roles, sidecarId) }}
}

// The hosted policy over a head and the state it is in force at, by the roles of the head's access policy. A policy that
// does not read is an error, so no address is given past it.
func hostedBridgeAddressPolicyFor(head *ConfigHead, state *ConfigState) (bridgeAddressPolicy, error) {
	roles, err := aclRolesOfHead(head, state)
	if err != nil {
		return nil, err
	}
	return hostedBridgeAddressPolicyOf(roles, state), nil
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
		return fmt.Errorf("%w: where the network keeps its own storage a host takes its derived address, %s", ErrBridgeAddressNotDerived, bridgeAddressOf(derived))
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

// The policy for networkId by this device's storage mode: hosted for a compute plan and Team, Community's otherwise,
// narrowed as D-BRIDGE-30's answer has it.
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
