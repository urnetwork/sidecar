//go:build !sidecar_http && !ios_extension

// Who calls a held store (§11.13.1's caller row, D-EVS-74; §6.4's local stores rule, D-PROTO-25): the peer the stream
// server put in a request's context, and the store's word on it. A device reaches a holder's service over its
// `evs/store` socket, whose Hello binds the peer's identity key (§6.4), or in process when it is the holder itself;
// either way the stream server, or the holder's own Sidecar, hands the service a StoragePeer through WithStoragePeer,
// and the service, its authenticator (storage_auth.go) and its routes read it back through StoragePeerOf. No bearer
// token crosses: a client JWT shown to a peer would be one it could replay at api (D-PROTO-25), so the store judges
// the binding alone, pinned to the peer's SidecarAdmit in the store's newest state.
//
// StoragePeerClassifier sorts a peer at the store's tip, the newest verified state its gate holds, into one class:
//
//	admitted      a sidecar the store admits that is standing: not revoked nor its member gone, not parked, not
//	              suspended, its not_after unpassed, as §7.8's exchange judges a sidecar (§8.6's hard denies), the
//	              binding's key the admission's; the store's evs, gkm and log routes by its scopes (storage_auth.go)
//	agents_vault  an agents' incarnation holding its sponsor's vault, on scoped evs and gkm routes alone (QD-1987)
//	paired        such a sidecar whose admission carries SIDECAR_CAPABILITY_PAIRED (bit 5): an island's admission of a
//	              device it is paired with, for reach alone, which reaches the pairing route's unpair and reach forms
//	              and, on the mail receiver's island, §15.4's remote mail, never an evs, gkm or log route (the pair row)
//	joining       a paired device at the network store, its projection and own full admission alone (QD-2028)
//	member device a client the store does not admit, on an island, that api does not list as tagged or ephemeral: another
//	              island's device, which an island's holder refuses all but the pairing route while its person has
//	              pairing open (§7.9's island and pair rows; D-ACL-27, D-ACL-28)
//	unadmitted    any other client of the network the store does not admit: on an island an agent or a tagged server
//	              filing its own admission, on the network store a device joining or recovering (§7.9's routes, discover
//	              and join rows); the log's routes, its reads with the Genesis and the filing of its own admission or
//	              recovery statement, and its own member's recovery wraps, what api gives an unadmitted client
//
// The classifier refuses a peer every route, with ErrStoragePeerRefused, when it names another network or no client,
// when the store admits its sidecar under another identity key, and when that admission no longer stands: a revoked,
// parked, suspended or expired sidecar loses even the pre-admission routes (§6.4's local stores rule).
// Only a same-key, explicitly unpaired island device may start a fresh pairing. After designation the network
// store may instead take a standing bit-5 peer to its join check alone (QD-2028). A state the gate has not loaded is no answer: ErrStoragePeerUnknown, which the stream server answers
// unavailable.
//
// Which classes reach which routes is the service's route table (StorageRouteAccess); this file only sorts. Nothing
// here creates, derives or unwraps a key. Safe for concurrent use; no method does I/O.

package sidecar

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What the store makes of a peer. The zero value is no class, which no route takes.
type StoragePeerClass int

const (
	// A sidecar the store admits, standing: evs, gkm and the log by its scopes.
	StoragePeerAdmitted StoragePeerClass = iota + 1
	// A client of the network the store does not admit: the pre-admission routes alone.
	StoragePeerUnadmitted
	// On an island, another member device: the pairing route alone, while pairing is open.
	StoragePeerMemberDevice
	// A device an island admits by pairing (bit 5): the pairing route's unpair and reach, and remote mail on the
	// receiver's island.
	StoragePeerPaired
	// A live agents' incarnation with the sponsor's verified vault rights.
	StoragePeerAgentsVault
	// A retired island pairing at the designated network store, pending its full admission.
	StoragePeerJoining
	// At the island the network's store became, a device it left on an island of its own (storage_migrate_keep.go): the
	// pairing route, and the log to the entry that left it, which may be the first it hears of it.
	StoragePeerLeft
)

// The class's name in a trace.
func (self StoragePeerClass) String() string {
	switch self {
	case StoragePeerAdmitted:
		return "admitted"
	case StoragePeerUnadmitted:
		return "unadmitted"
	case StoragePeerMemberDevice:
		return "member_device"
	case StoragePeerPaired:
		return "paired"
	case StoragePeerAgentsVault:
		return "agents_vault"
	case StoragePeerJoining:
		return "joining"
	case StoragePeerLeft:
		return "left"
	}
	return fmt.Sprintf("StoragePeerClass(%d)", int(self))
}

// One caller of a held store: its stream's binding, api's word on its client, and once classified, the store's word.
// A value: the context holds its own copy.
type StoragePeer struct {
	// The network the peer's Hello binding verified on a Network contract of (§6.4), which must be the store's.
	NetworkId Id
	// The peer's client, as its binding names it. Required.
	ClientId Id
	// The sidecar its binding names, zero for a client bound to none.
	SidecarId Id
	// The identity key its Hello proved, which an admission in the store must name. Empty only for the holder's own
	// sidecar calling in process, which no Hello binds.
	IdentityPublicKey []byte
	// What the classifier made of it, zero until classified.
	Class StoragePeerClass
	// The store's log position n its class was judged at.
	Position uint64
	// The exact chain position checked again on the log route for a joining peer.
	joinAt *bridge.AuthPin
	// The holder's own sidecar, calling its service in process (§11.13.1's socket row): no stream, no Hello.
	InProcess bool
	// The merge of this device's own store into the hosted store, in process, which writes here while nobody else may
	// (storage_merge_gate.go).
	mover bool
	// api's word on the peer's client, which the stream server asks before the store judges it (GET
	// /sidecar/identity?client_id=, storage-community-api): the member it belongs to, zero for none or not asked, and
	// whether api lists it tagged or ephemeral, no member's device. Only an unadmitted peer's class and its own
	// member's recovery read use them: a client api says nothing of reads as a member device on an island, which
	// reaches the least.
	MemberId Id
	Tagged   bool
	// The peer came under the mark moved, where the driver's route alone answers it (storage_follow.go).
	moved bool
}

// A copy whose slices are its own.
func (self *StoragePeer) clone() *StoragePeer {
	copied := *self
	copied.IdentityPublicKey = slices.Clone(self.IdentityPublicKey)
	return &copied
}

// The context key the stream server puts a peer under.
type storagePeerContextKey struct{}

// ctx carrying a copy of peer, which the store's service and authenticator read back with StoragePeerOf.
func WithStoragePeer(ctx context.Context, peer *StoragePeer) context.Context {
	if peer == nil {
		return ctx
	}
	return context.WithValue(ctx, storagePeerContextKey{}, peer.clone())
}

// The peer ctx carries, false for a request that came through no stream server: which the store refuses.
func StoragePeerOf(ctx context.Context) (*StoragePeer, bool) {
	peer, ok := ctx.Value(storagePeerContextKey{}).(*StoragePeer)
	if !ok || peer == nil {
		return nil, false
	}
	return peer.clone(), true
}

// What a classifier reads beyond the store's state.
type StoragePeerClassifierDeps struct {
	// Whether the state makes this store its network's network store, which an IndexerSet with store designates
	// (§7.9): its unadmitted member devices join it. nil reads every store as an island, as every store is at M2,
	// IndexerSet.store being honored from M5 (storage-auth-reserve's ConfigState.StoreIndexer is its reader).
	NetworkStore func(state *ConfigState) bool
}

// Sorts a held store's peers at its tip. See the file header.
type StoragePeerClassifier struct {
	networkId Id
	states    AclContractStateSource
	clock     Clock
	deps      *StoragePeerClassifierDeps
}

// A classifier for the store of networkId, reading its newest verified state from states (the store's gate cache),
// and judging time bounds on clock, nil being real time. deps may be nil.
func NewStoragePeerClassifier(networkId Id, states AclContractStateSource, clock Clock, deps *StoragePeerClassifierDeps) *StoragePeerClassifier {
	if deps == nil {
		deps = &StoragePeerClassifierDeps{}
	}
	return &StoragePeerClassifier{
		networkId: networkId,
		states:    states,
		clock:     clockOrReal(clock),
		deps:      deps,
	}
}

// The store's newest verified state, asking the gate to load it when it holds none.
func (self *StoragePeerClassifier) snapshot() (*AclGateSnapshot, error) {
	snapshot := RequestAclGateSnapshot(self.states, self.networkId)
	if snapshot == nil || snapshot.Config == nil || snapshot.Acl == nil || snapshot.Pin == nil {
		return nil, ErrStoragePeerUnknown
	}
	return snapshot, nil
}

// peer, copied, with its class and the position it was judged at, at the store's tip. ErrStoragePeerRefused for a
// peer the store refuses every route, ErrStoragePeerUnknown while the store's state is not loaded.
func (self *StoragePeerClassifier) Classify(peer *StoragePeer) (*StoragePeer, error) {
	snapshot, err := self.snapshot()
	if err != nil {
		return nil, err
	}
	class, err := self.classifyAt(snapshot, peer, self.clock.Now())
	if err != nil {
		return nil, err
	}
	classified := peer.clone()
	classified.Class = class
	classified.Position = snapshot.Pin.GetVersion()
	classified.joinAt = nil
	if class == StoragePeerJoining {
		classified.joinAt = snapshot.Config.Pin()
	}
	return classified, nil
}

// The class of peer in snapshot at now, or why the store refuses it.
func (self *StoragePeerClassifier) classifyAt(snapshot *AclGateSnapshot, peer *StoragePeer, now time.Time) (StoragePeerClass, error) {
	if peer == nil || peer.ClientId == (Id{}) {
		return 0, fmt.Errorf("%w: no client", ErrStoragePeerRefused)
	}
	if peer.NetworkId != self.networkId {
		return 0, fmt.Errorf("%w: another network's client", ErrStoragePeerRefused)
	}
	state := snapshot.Config
	if peer.SidecarId != (Id{}) && state.SidecarRow(peer.SidecarId) != nil {
		row := state.SidecarRow(peer.SidecarId)
		// A remote peer's Hello supplies the key to match against the projected hash. The holder's in-process
		// caller may omit the key.
		if !(peer.InProcess && len(peer.IdentityPublicKey) == 0) && !state.IdentityKeyMatches(peer.SidecarId, peer.IdentityPublicKey) {
			return 0, fmt.Errorf("%w: a binding whose key is not the admission's", ErrStoragePeerRefused)
		}
		if snapshot.Acl.HoldsSponsorVault(peer.SidecarId, now) {
			// A pairing and an agents' vault admission can never name the same peer.
			if configRowPaired(row) {
				return 0, ErrStoragePeerRefused
			}
			return StoragePeerAgentsVault, nil
		}
		if configRowPaired(row) {
			id := peer.SidecarId
			member, ok := configRowMember(row)
			if peer.Tagged || !configPairedAdmissionRow(row, id) || row.GetLiveSince() > state.n ||
				!ok || state.members[member] == nil || snapshot.Acl.Suspended(member) || snapshot.Acl.Suspended(id) ||
				state.n != snapshot.Pin.GetVersion() || !state.OnChain(snapshot.Pin) {
				return 0, ErrStoragePeerRefused
			}
			network := self.deps.NetworkStore != nil && self.deps.NetworkStore(state)
			if network || row.GetRevokedAt() != 0 {
				if peer.InProcess || !configIdentityKeyValid(peer.IdentityPublicKey) {
					return 0, ErrStoragePeerRefused
				}
				if network && storagePairedJoinStands(state, id, peer.IdentityPublicKey, now) {
					return StoragePeerJoining, nil
				}
				if _, designated := state.StoreIndexer(); !network && !designated && configUnpairedAdmission(row, id) && row.GetRevokedAt() <= state.n {
					return StoragePeerMemberDevice, nil
				}
				return 0, ErrStoragePeerRefused
			}
			if _, designated := state.StoreIndexer(); designated {
				return 0, ErrStoragePeerRefused
			}
		}
		if configLeftMemberDevice(row) && configUnpairedAdmission(row, peer.SidecarId) && row.GetRevokedAt() <= state.n {
			if peer.InProcess || peer.Tagged || !configIdentityKeyValid(peer.IdentityPublicKey) ||
				state.n != snapshot.Pin.GetVersion() || !state.OnChain(snapshot.Pin) {
				return 0, ErrStoragePeerRefused
			}
			_, designated := state.StoreIndexer()
			switch network := self.deps.NetworkStore != nil && self.deps.NetworkStore(state); {
			case network:
				// it may join the network's store again, as any device of the network may
				return StoragePeerUnadmitted, nil
			case !designated:
				return StoragePeerLeft, nil
			}
			return 0, ErrStoragePeerRefused
		}
		if !storageSidecarStanding(state, snapshot.Acl, peer.SidecarId, now) {
			return 0, fmt.Errorf("%w: an admission that no longer stands", ErrStoragePeerRefused)
		}
		if row.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED) != 0 {
			return StoragePeerPaired, nil
		}
		return StoragePeerAdmitted, nil
	}
	// no admission in this store
	if self.deps.NetworkStore != nil && self.deps.NetworkStore(state) {
		return StoragePeerUnadmitted, nil
	}
	if peer.Tagged {
		return StoragePeerUnadmitted, nil
	}
	return StoragePeerMemberDevice, nil
}

// The route independently checks the serving holder's verified designation and api's client
// binding against this same tip.
func storagePairedJoinStands(state *ConfigState, id Id, key []byte, now time.Time) bool {
	if state == nil || state.base == nil || !configIdentityKeyValid(key) || !state.IdentityKeyMatches(id, key) {
		return false
	}
	row, standing := state.standingSidecar(id, now.UnixMilli())
	if !standing || !configPairedAdmissionRow(row, id) || row.GetRevokeReason() != 0 || row.GetLiveSince() > state.n {
		return false
	}
	memberId, _ := configRowMember(row)
	acl, err := state.Acl()
	if err != nil || acl.Suspended(id) || acl.Suspended(memberId) {
		return false
	}
	indexer, designated := state.communityStoreIndexerAt(now.UnixMilli())
	return designated && indexer.At <= state.n && len(indexer.Nonce) == configNonceByteCount
}

// Whether the state lets an admitted sidecar act at now, as §7.8's exchange judges it (server's
// exchangeSidecarStanding, enginenet's standing): the state holds its row, the admission stands (not revoked, its
// member not gone), it is neither parked nor suspended, and its not_after has not passed (§8.6's hard denies).
func storageSidecarStanding(state *ConfigState, acl *AclState, sidecarId Id, now time.Time) bool {
	row := state.SidecarRow(sidecarId)
	if row == nil || !acl.Admitted(sidecarId) || state.Parked(sidecarId) || state.Suspended(sidecarId) {
		return false
	}
	return row.GetNotAfter() == 0 || now.UnixMilli() < row.GetNotAfter()
}

// The member an admitted sidecar's row names, nil for a tagged sidecar, as §7.8's exchange names a token's member.
func storageSidecarMember(state *ConfigState, sidecarId Id) *Id {
	admitted := state.Sidecar(sidecarId)
	if admitted == nil || admitted.MemberId == (Id{}) || 0 < len(admitted.TagIds) {
		return nil
	}
	memberId := admitted.MemberId
	return &memberId
}
