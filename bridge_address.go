//go:build !ios_extension

// X18, §17.4's address plan, as pure functions over a network's block and the ledger a reader opens from its BridgeLog
// (bridge_statement_rules.go):
//
//	block    one IPv4 /16 per network, at random from 100.64.0.0/10 except 100.64.0.0/16, the likeliest in use, and
//	         100.100.0.0/16, which holds another overlay's 100.100.100.100 (ChooseBridgeBlock; owner decision 28). An
//	         admin's own choice is a /16 in 100.64.0.0/10 or RFC 1918 and nothing else (CheckBridgeBlock;
//	         D-BRIDGE-16)
//	host     a random free /32 of the lower /17 outside <block>.0.0/24, which holds services; once that is full, the
//	         highest free /32 of the upper /17; never x.y.z.0 or x.y.z.255 (AllocateBridgeAddress). An address a
//	         person chooses lies in the lower /17 (ValidateBridgeAddress). The block holds 64,770
//	upper    aliases and exposed prefixes fill the upper /17 first-fit from its bottom, aligned, while spilled hosts
//	         take its top, and the two never overlap (AllocateBridgeUpperBlock; D-BRIDGE-20)
//	renumber a host keeps its host bits across a block change while the old block drains (RenumberBridgeAddress)
//	first    a network's first block, drawn at its bootstrap into its first config head, and for a head that holds
//	         none, an older network's or one bootstrapped before the bridge shipped, by any config writer's next head
//	         (WithBridgeBlock; §17.4's first block row, plan-BRIDGE-small-readings #13)
//	carry    a block every reader took whose signer no longer stands, a revoked device's, signed again by a config
//	         writer's next head, unchanged, so a reader holding none takes it again (WithBridgeBlock; QD-1205)
//
// A client proposes and the log decides: the first claim in log order wins, so an address this allocates is a proposal
// until its BridgeAddress takes effect and the ledger shows it. An address is bound to its sidecar_id, which survives
// re-enrollment and the reaper; it is released on revocation or removal and is then a tombstone for 30 days by the
// log's time, never a local clock, which the ledger holds and an allocation skips (I-14). Nothing here files a
// statement, and nothing claims an address at an app's setup: assignment stays on demand (Q-BRIDGE-8).
//
// A block in 10.0.0.0/8 can collide with connect's tun ranges, 10.a.b.0/24, which the sdk's avoid list handles
// (BRIDGE-M4-21); 169.254.0.0/16 is outside every block a network may hold.
//
// Pure but for the random source a caller passes, and the identity key's signature a written block carries. Every leg
// but the ios_extension legs', which write no config head, with no connect import. Nothing here creates, derives or
// unwraps a key, so nothing calls testHookSecret.

package sidecar

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The address is not one a host may hold or choose: outside the block or its lower /17, in the block's services,
	// or ending in 0 or 255.
	ErrBridgeAddressInvalid = errors.New("bridge address invalid")
	// The address is held, or a tombstone of one released within 30 days.
	ErrBridgeAddressTaken = errors.New("bridge address taken")
	// Every host address of the block is held or a tombstone.
	ErrBridgeAddressesExhausted = errors.New("bridge addresses exhausted")
	// The upper /17 has no aligned room for a block of the length asked (§17.9's space row).
	ErrBridgeUpperBlockNoSpace = errors.New("bridge upper /17 has no room")
)

// The /16s ChooseBridgeBlock never draws.
var bridgeBlockExclusions = []uint32{100<<24 | 64<<16, 100<<24 | 100<<16}

// A draw from random below limit, uniform: rejection over 32 bits, so no value is favored.
func bridgeRandomBelow(random io.Reader, limit uint32) (uint32, error) {
	if limit == 0 {
		return 0, errors.New("no value to draw")
	}
	// the largest multiple of limit that fits, below which a draw maps evenly
	bound := (uint64(1) << 32) / uint64(limit) * uint64(limit)
	var draw [4]byte
	for {
		if _, err := io.ReadFull(random, draw[:]); err != nil {
			return 0, fmt.Errorf("bridge address: random: %w", err)
		}
		if value := uint64(binary.BigEndian.Uint32(draw[:])); value < bound {
			return uint32(value % uint64(limit)), nil
		}
	}
}

// A network's block: a /16 drawn evenly from the 62 of 100.64.0.0/10 that are neither 100.64.0.0/16 nor
// 100.100.0.0/16, with random, or crypto/rand's reader when nil. BootstrapNetwork writes it into the first head, and
// any config writer into its next head where a network holds none (plan-BRIDGE-small-readings #13).
func ChooseBridgeBlock(random io.Reader) (*bridge.BridgeIpv4Prefix, error) {
	if random == nil {
		random = rand.Reader
	}
	candidates := []uint32{}
	for secondOctet := uint32(64); secondOctet < 128; secondOctet += 1 {
		address := 100<<24 | secondOctet<<16
		excluded := false
		for _, exclusion := range bridgeBlockExclusions {
			excluded = excluded || exclusion == address
		}
		if !excluded {
			candidates = append(candidates, address)
		}
	}
	index, err := bridgeRandomBelow(random, uint32(len(candidates)))
	if err != nil {
		return nil, err
	}
	return &bridge.BridgeIpv4Prefix{Address: candidates[index], Length: bridgeBlockPrefixLength}, nil
}

// A network's first block as a config head's bridge/block holds it: a /16 ChooseBridgeBlock draws with random, in a
// BridgeBlock with no block before it, signed by sign as an admin's device signs a head's record (§17.8's BridgeBlock
// row). BootstrapNetwork writes it into the first head, and WithBridgeBlock into a writer's next head.
func bridgeFirstBlockRecord(sign ConfigSignFunction, random io.Reader) ([]byte, error) {
	return bridgePolicyFirstBlockRecord(hostedBridgeAddressPolicy{}, sign, random)
}

// bridgeFirstBlockRecord under policy: on Community the derived block (§17.4's Community addresses; an island's
// Genesis takes it in its first head).
func bridgePolicyFirstBlockRecord(policy bridgeAddressPolicy, sign ConfigSignFunction, random io.Reader) ([]byte, error) {
	prefix, err := policy.firstBlock(random)
	if err != nil {
		return nil, err
	}
	return configSignRecord(sign, bridge.SignedType_SIGNED_BRIDGE_BLOCK, &bridge.BridgeBlock{Ipv4Prefix: prefix})
}

// ConfigWriterArgs.BridgeBlock, which the follower's config writers take, on the head a writer's plan is about to save:
//
//	first    where head holds no bridge/block, an older network's or one bootstrapped before the bridge shipped, the
//	         network's first block, drawn with random (crypto/rand's reader when nil) (§17.4's first block row)
//	re-sign  where head carries the record every reader of state's newest base holds (ConfigState's bridge block
//	         record), taken where a head first held it under a signer standing there and carried byte for byte since,
//	         and that signer no longer stands at state, the same block signed again, its prefix, previous_prefix and
//	         drain_until kept, so a reader with no previous block, a new device's, holds it again from this head on
//	         (QD-1205); whichever head the plan stands on, a pending one's included, and whoever's bases carried the
//	         record since, so a Network or IT admin's base in between, which cannot re-sign it, strands nothing
//
// each signed by sign, and only where readers at state take sign's block, an Owner's or Admin's device's
// (configHeadRecordSignedByAdmin), so a Network or IT admin's writer leaves it to one. head itself otherwise: a record
// that stands, and any record readers do not hold, one the head being saved replaces, one a head first holds that no
// base has judged, one readers refused, since re-signing those could put in force a block no admin chose, and only an
// admin's `ur bridge block` replaces a block. A rows-only state holds no record, and re-signs none.
//
// Two writers drawing at once leave one block: a head is saved over the version it was read at, If-Match, so of two
// heads drawn from one blockless head one lands and the other's save conflicts, and its retry reads the first one's
// block and draws none. Two re-signing at once leave one record alike.
func WithBridgeBlock(state *ConfigState, head *ConfigHead, sign ConfigSignFunction, random io.Reader) (*ConfigHead, error) {
	return withPolicyBridgeBlock(hostedBridgeAddressPolicy{}, state, head, sign, random)
}

// WithBridgeBlock under policy, whose firstBlock a head holding none takes: on Community the derived block
// (Sidecar.withBridgeBlock).
func withPolicyBridgeBlock(policy bridgeAddressPolicy, state *ConfigState, head *ConfigHead, sign ConfigSignFunction, random io.Reader) (*ConfigHead, error) {
	if head == nil {
		return head, nil
	}
	if state == nil || sign == nil {
		return nil, errors.New("bridge block: no state or signer")
	}
	var block *bridge.BridgeBlock
	if !head.HasFile(ConfigHeadBridgeBlockPath) {
		prefix, err := policy.firstBlock(random)
		if err != nil {
			return nil, fmt.Errorf("first bridge block: %w", err)
		}
		block = &bridge.BridgeBlock{Ipv4Prefix: prefix}
	} else {
		if !configHeadRecordCarried(state.bridgeBlockRecordSha256, head.recordSha256(ConfigHeadBridgeBlockPath)) {
			return head, nil
		}
		signed, message, err := head.signedRecord(ConfigHeadBridgeBlockPath, bridge.SignedType_SIGNED_BRIDGE_BLOCK)
		if err != nil || configHeadRecordSignedByAdmin(state, signed, bridge.SignedType_SIGNED_BRIDGE_BLOCK) == nil {
			return head, nil
		}
		block = message.(*bridge.BridgeBlock)
		if CheckBridgeBlock(block) != nil {
			return head, nil
		}
	}
	signedBytes, err := configSignRecord(sign, bridge.SignedType_SIGNED_BRIDGE_BLOCK, block)
	if err != nil {
		return nil, fmt.Errorf("bridge block: %w", err)
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		return nil, err
	}
	if configHeadRecordSignedByAdmin(state, signed, bridge.SignedType_SIGNED_BRIDGE_BLOCK) != nil {
		return head, nil
	}
	return head.WithFile(ConfigHeadBridgeBlockPath, signedBytes)
}

// One network's addresses as a reader sees them at the log's time its ledger was read at: the block its verified head
// carries, and the ledger's live addresses, tombstones, aliases and exposed prefixes.
type BridgeAddressPlan struct {
	block    bridgePrefix
	previous *bridgePrefix
	ledger   *BridgeLedger
	// The ranges of the network's roles (acl_policy_roles.go), and the one the next draw is for, nil for a device of no
	// role with one.
	roleRanges []aclRoleRange
	roleRange  *aclRoleRange
}

// The plan with its draws for sidecarId at state, by the roles block that local compiled; nil has none.
func (self *BridgeAddressPlan) drawFor(state *ConfigState, local *AclLocalPolicy, sidecarId Id) *BridgeAddressPlan {
	if local == nil {
		return self
	}
	for i := range local.Roles {
		if hosts := local.Roles[i].hosts; hosts != nil {
			self.roleRanges = append(self.roleRanges, *hosts)
		}
	}
	if role := aclRoleOfDevice(state, local.Roles, sidecarId); role != nil {
		self.roleRange = role.hosts
	}
	return self
}

// The plan of a block over a ledger. block is the one a reader holds from ReadBridgeBlock, so it has passed
// CheckBridgeBlock; one that does not is refused here too. A nil ledger holds no address.
func NewBridgeAddressPlan(block *bridge.BridgeBlock, ledger *BridgeLedger) (*BridgeAddressPlan, error) {
	if err := CheckBridgeBlock(block); err != nil {
		return nil, err
	}
	if ledger == nil {
		ledger = (*BridgeLog)(nil).Open(nil)
	}
	prefix, _ := bridgePrefixOf(block.GetIpv4Prefix())
	plan := &BridgeAddressPlan{block: prefix, ledger: ledger}
	if block.GetPreviousPrefix() != nil {
		previous, _ := bridgePrefixOf(block.GetPreviousPrefix())
		plan.previous = &previous
	}
	return plan, nil
}

// The block.
func (self *BridgeAddressPlan) Block() *bridge.BridgeIpv4Prefix {
	return self.block.wire()
}

// The block this one replaced, nil for none or once a head no longer names it: hosts are still reached there, at their
// host bits, until its drain ends.
func (self *BridgeAddressPlan) PreviousBlock() *bridge.BridgeIpv4Prefix {
	if self.previous == nil {
		return nil
	}
	return self.previous.wire()
}

// A sidecar's address in the block, false when it holds none. While a replaced block drains it is also reached at
// RenumberBridgeAddress of this into the previous block.
func (self *BridgeAddressPlan) Address(sidecarId Id) (uint32, bool) {
	address := self.ledger.Address(sidecarId)
	if address == nil {
		return 0, false
	}
	return self.block.address | address.HostBits, true
}

// How many host addresses the block has left: of its 64,770, those neither held nor tombstones, nor inside an alias or
// an exposed prefix.
func (self *BridgeAddressPlan) FreeCount() int {
	free := bridgeLowerHostCount - self.ledger.LowerTakenCount()
	for hostBits := bridgeUpperHostBits; hostBits <= 0xffff; hostBits += 1 {
		if self.upperHostFree(hostBits) {
			free += 1
		}
	}
	return free
}

// Whether an upper /17 host address is free for a spilled host.
func (self *BridgeAddressPlan) upperHostFree(hostBits uint32) bool {
	return bridgeHostBitsValid(hostBits) && !self.ledger.HostBitsTaken(hostBits) && self.ledger.upperRangeHolding(hostBits, hostBits) == nil
}

// Whether a lower /17 host address is free.
func (self *BridgeAddressPlan) lowerHostFree(hostBits uint32) bool {
	return bridgeHostBitsValid(hostBits) && hostBits < bridgeUpperHostBits && !self.ledger.HostBitsTaken(hostBits)
}

// An address to propose for a host that holds none: a free /32 of its role's range, else of the lower /17 outside every
// role's range, else of the whole lower /17, drawn evenly with random (crypto/rand's reader when nil); once the lower /17 is full, the highest free /32 of the upper /17 that no alias or
// exposed prefix holds. ErrBridgeAddressesExhausted when the block has none. The log decides: the caller files it
// and reads the ledger again.
func AllocateBridgeAddress(plan *BridgeAddressPlan, random io.Reader) (uint32, error) {
	if random == nil {
		random = rand.Reader
	}
	places := []func(hostBits uint32) bool{}
	if plan.roleRange != nil {
		places = append(places, plan.roleRange.has)
	}
	if len(plan.roleRanges) != 0 {
		places = append(places, func(hostBits uint32) bool {
			return !slices.ContainsFunc(plan.roleRanges, func(hosts aclRoleRange) bool { return hosts.has(hostBits) })
		})
	}
	places = append(places, func(hostBits uint32) bool { return true })
	for _, place := range places {
		free := []uint32{}
		for hostBits := uint32(0x100); hostBits < bridgeUpperHostBits; hostBits += 1 {
			if place(hostBits) && plan.lowerHostFree(hostBits) {
				free = append(free, hostBits)
			}
		}
		if len(free) == 0 {
			continue
		}
		// an even draw over the free hosts
		index, err := bridgeRandomBelow(random, uint32(len(free)))
		if err != nil {
			return 0, err
		}
		return plan.block.address | free[index], nil
	}
	for hostBits := uint32(0xffff); bridgeUpperHostBits <= hostBits; hostBits -= 1 {
		if plan.upperHostFree(hostBits) {
			return plan.block.address | hostBits, nil
		}
	}
	return 0, ErrBridgeAddressesExhausted
}

// Whether a person may choose address for a host (`ur tun ip <ip>`): in the block, in its lower /17, outside its
// services, not ending in 0 or 255 (ErrBridgeAddressInvalid), and neither held nor a tombstone at the ledger's time
// (ErrBridgeAddressTaken).
func ValidateBridgeAddress(plan *BridgeAddressPlan, address uint32) error {
	if !plan.block.containsAddress(address) {
		return fmt.Errorf("%w: outside the block %s", ErrBridgeAddressInvalid, plan.block)
	}
	hostBits := address & 0xffff
	switch {
	case bridgeUpperHostBits <= hostBits:
		return fmt.Errorf("%w: a chosen address lies in the lower /17", ErrBridgeAddressInvalid)
	case !bridgeHostBitsValid(hostBits):
		return fmt.Errorf("%w: in the block's services, or ending in 0 or 255", ErrBridgeAddressInvalid)
	case plan.ledger.HostBitsTaken(hostBits):
		return ErrBridgeAddressTaken
	}
	return nil
}

// address moved into block, keeping its host bits: where a host sits after a block change, and, with the previous
// block, where it is still reached while that block drains. ErrBridgeBlockRefused for a block no network may hold.
func RenumberBridgeAddress(address uint32, block *bridge.BridgeIpv4Prefix) (uint32, error) {
	prefix, err := bridgeCheckBlockPrefix(block)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrBridgeBlockRefused, err)
	}
	return prefix.address | address&0xffff, nil
}

// A prefix of the block's upper /17 for an alias (BRIDGE-M6-03) or an exposed_prefix (plan-BRIDGE-small-readings #14),
// of the length asked, /17 to /32: first aligned fit from the upper /17's bottom. A /32 must be a usable host
// address. Skip any candidate that overlaps an alias, an exposed prefix, a live host or a host's tombstone.
// ErrBridgeUpperBlockNoSpace when none fits, and ErrBridgeAddressInvalid for a length the upper /17 cannot hold.
func AllocateBridgeUpperBlock(plan *BridgeAddressPlan, length uint32) (*bridge.BridgeIpv4Prefix, error) {
	if length < 17 || 32 < length {
		return nil, fmt.Errorf("%w: a /%d does not fit the upper /17", ErrBridgeAddressInvalid, length)
	}
	size := uint32(1) << (32 - length)
	for first := bridgeUpperHostBits; first <= 0xffff; first += size {
		if length == 32 && !bridgeHostBitsValid(first) {
			continue
		}
		last := first + size - 1
		if plan.ledger.upperRangeHolding(first, last) == nil && !plan.ledger.hostIn(first, last) {
			return &bridge.BridgeIpv4Prefix{Address: plan.block.address | first, Length: length}, nil
		}
	}
	return nil, ErrBridgeUpperBlockNoSpace
}
