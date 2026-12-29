//go:build !ios_extension

// §17.9's filings on a sidecar role (BRIDGE-M4-19; R-BRIDGE-6, R-BRIDGE-7, R-BRIDGE-12, D-BRIDGE-6, D-BRIDGE-13,
// D-BRIDGE-16, I-4, I-8, I-9): one path that MCP's bridge tools (MCP-M4-01) and `ur bridge` (BRIDGE-M4-20) both take,
// so a filing is built, approved, signed and recorded alike whoever asks.
//
//	Expose        a BridgeRoute of this host's subnets or its exit, an outward act under §5.4's gate (kind expose)
//	ExposeMap     a BridgeMap of a port of this host's overlay address, under the gate; its effect files the host's
//	              own BridgeAddress first where the ledger holds none for it (§17.4), then the map
//	Forward       a requested dial grant to a target's port, its GrantActivate through ACL-M4-02's grant component,
//	              the requests rule's lifetime unless asked otherwise, 1 h by default (owner decision 74), as a lifetime
//	              or as an end; the action its request was filed with is presented again to the same forward asked
//	              again, keyed by the end as asked, so a tool's end named again spends the decision
//	              (forwardApprovalAction)
//	Close         bridge_close: a GrantRevoke of a dial or route grant whose subject this sidecar is, or a
//	              BridgeWithdraw of a rule the ledger holds as its own; it narrows reach, so it takes no approval
//	ClaimAddress  this host's BridgeAddress at an address a person chose (ur tun ip <ip>) or the allocator's, for a
//	              person's command alone: with no document a hosted address opens the device's loopback (rule 3), so
//	              an agent gets one only with an approved map
//	AssignAddress another admitted sidecar's BridgeAddress, an admin's assignment (§17.4), for a person's confirmed
//	              command on an admin's device alone
//	MoveAddress   this host's own BridgeAddress in its first role's range, in place of the one it holds outside it, with
//	              nobody asked, since an admin signed the role; FollowAddress keeps to it (bridge_address_move.go)
//	SetEgress     a subject's BridgeEgress, an outward act (§17.9) for a person's confirmation alone, under §5.4's gate
//	              as kind egress_change, its subject, mode and exits (QD-799); once per effect key, by a marker that
//	              keeps the statement's bytes, which the component's LookupEgress reads
//	SetBlock      the network's BridgeBlock in a config head, an admin's, for a person's confirmation alone, through
//	              this device's config writer, or where none runs the one its host keeps for confirmed saves, ur
//	              daemon's (ConfirmedHeadWriter): a /16 CheckBridgeBlock takes, or ChooseBridgeBlock's for cycle, the
//	              block it replaces draining (D-BRIDGE-16)
//	FindRule      a rule id as the authorization log holds it for this host, read through the ledger: what the
//	              bridge component's Lookup answers by (§16.6's step 5)
//
// On Community (bridge_address_policy.go; §17.4's Community addresses, D-BRIDGE-29, D-BRIDGE-30) a host's address, a
// map's first or ClaimAddress's or AssignAddress's, is its first free derivation, `ur tun ip <ip>` taking that one
// alone, and SetBlock refuses: the block is the network's derived one. Pro and Team are unchanged.
//
// On Community too, the devices this island is paired with (bridge_community_paired.go):
//
//	PairedRoutes          what the compile routes of the paired devices' reach answers at the newest verified state:
//	                      each one's checked address, the routes it gives, and what is dropped or met, for ur bridge's
//	                      listing; a read, none on Pro and Team
//	SettleAddressMeeting  §17.4's meet row: where a paired device's derived address meets a sidecar of this island
//	                      whose sidecar_id is the greater of the two, that sidecar's next free derivation as this
//	                      island's admin assignment, the old address draining as a cycled block's does; a person's
//	                      confirmed command on the island's Owner's device alone. Held: the ledger voids a second
//	                      BridgeAddress for an addressed host and no statement drains one address, so it files nothing
//	                      and answers the move it would file with ErrBridgeAddressMoveHeld, the meeting staying
//	                      reported and the island's own sidecar keeping the address
//
// AppendOwedRoutes appends the route entries a kill left owed, for filings that have since landed (below).
//
// An exposure's rule id is §17.8's: under a decision SHA-256("urnetwork-sidecar-v1/bridge-rule" || effect_key) of the
// use the gate reserved, its body carrying that spend's BridgeApproval, so a retry or a restart files one id, and a
// call after the rule's withdrawal asks anew (bridgeRuleEffect.Ended); under a
// standing grant 32 random bytes and no approval. The gate takes the standing path where the rule the effect names
// (bridgeRuleEffect.StandingRule) stands under a standing grant of the policy in force, as every reader then holds it
// (record_gate_standing.go), and otherwise asks a person. The effect is idempotent per key: it files nothing when the
// ledger holds its rule id, and a re-signed retry of a filing whose answer was lost files the same id, which every
// reader holds once (a filing of a held id activates nothing).
//
// Under a standing grant the key is empty, so the effect is idempotent per effect instead: a second rule of the same
// effect would stand beside the first, a map always and a route as an HA replica or a remap (D-BRIDGE-8), and
// withdrawing one id would leave the other serving. It files nothing where the view holds a standing rule of this
// host's with the effect (bridgeStandingEffectKey: a route's body and route rules, a remap's exposed prefix read only
// as present since each draw takes the first free one; a map's body and expiry, its match prefix this host's address by
// host bits, as the compile reads it into the block in force). Before it draws an id it reads the effect's marker,
// standing/<effect key> in the filer's store, written under standingLock before the act: the id drawn, and the Signed
// bytes of the newest statement filed under it. While the view holds no rule under that id the filing is pending,
// posted and not yet followed, or never filed, so the effect posts those bytes again, which api answers with the entry
// that holds them (§7.9's retry identity), and where none are kept or they never land it files again under the same id.
// With no marker it takes the id of a statement of the effect still in the sidecar's pending records, where a kill or
// an earlier build left no marker. A marker is spent once the view holds its rule withdrawn or void, or Close withdraws
// its rule, and dropped StandingMarkerKeepTimeout after its newest filing, past which nothing filed under it can land.
//
// A route names the §8 route rules of the head that hold it for this advertiser (AclLocalPolicy's own predicate,
// StandingCovers), which QD-764's rows carry at id level: a rule whose prefixes hold the route, and for a subnet route
// a rule that names no ip: destination and no autogroup:internet whose via and subject destinations both name this
// advertiser, as Team's grant 1 names a member's own device (owner decision 575).
//
// Every statement goes through sidecarAct (C-02), which signs only §5.8's own-resource filings for MCP, a hook or an
// unconfirmed call. The filer refuses before that what is not this sidecar's own, as every verifier does after (§7.9,
// §8.8, §17.8): a BridgeAddress for another sidecar_id, but an admin's on a person's confirmed command, or a second one
// for an addressed host, and a GrantRevoke or BridgeWithdraw of another's grant or rule. A tainted run's binding reaches
// the gate unchanged, which takes only I-9's evidence for it (owner decision 142).
//
// Once a rule or a grant lands, or is withdrawn or revoked, the filer appends RECORD.md's route entry (RouteBody) through
// the sidecar's RecordWriter, opened or closed, written by the sidecar that files it. The entry is owed first: kept in
// the filer's store before the filing's act and dropped once appended, or once the filing proves nothing filed, so a
// kill between a filing landing and its entry leaves it, and AppendOwedRoutes, which a host runs at start and each
// filing runs first, appends it once the filing shows in the log; one whose filing has not landed after
// RouteOwedKeepTimeout never will, and is dropped. Errors and logs name opaque ids alone, never a prefix, an address or
// a port (I-13).
//
// Safe for concurrent use: a filer keeps its owed entries, egress markers and standing markers in its store, one lock
// across paying an owed entry and one across taking a standing filing's id.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The filer refuses before any act: not this sidecar's own resource, a filing its origin may not ask for, or one
	// that would change nothing.
	ErrBridgeFileRefused = errors.New("bridge filing refused")
	// No verified config state, no block, no config key, or a head the ledger's rows need that this device cannot
	// read: nothing can be judged, so nothing is filed.
	ErrBridgeFileNoState = errors.New("bridge filing has no verified state to file against")
	// Beside ErrBridgeFileRefused, why a close found nothing to close: the rule is withdrawn already, or another
	// sidecar's, so there is nothing of this host's left to do; or neither a rule of this host's nor a grant of its own is
	// under the id in this host's view, where one filed a moment ago may still arrive.
	errBridgeFileWithdrawn = errors.New("the rule is withdrawn already")
	errBridgeFileNotOwn    = errors.New("a BridgeWithdraw of another sidecar's rule")
	errBridgeFileNotHeld   = errors.New("no rule of this host's and no forward's grant of its own under the id")
	// The filing may have landed: a post's answer was lost, so a retry or a restart finds it by its id.
	ErrBridgeFileUncertain = errors.New("bridge filing uncertain")
	// A meeting's move is not filed (SettleAddressMeeting): the ledger voids a second BridgeAddress for an addressed
	// host, and no statement drains one address, so nothing moves and the island's own sidecar keeps the address.
	ErrBridgeAddressMoveHeld = errors.New("an address meeting's move is not filed: the ledger takes no second address for an addressed host")
)

// RouteBody's kinds (RECORD.md's route row).
const (
	bridgeRouteRecordForward uint32 = 1
	bridgeRouteRecordRoute   uint32 = 3
	bridgeRouteRecordMap     uint32 = 4
)

// RouteBody's events and closing reasons.
const (
	bridgeRouteRecordOpened    uint32 = 1
	bridgeRouteRecordClosed    uint32 = 2
	bridgeRouteRecordRevoked   uint32 = 2
	bridgeRouteRecordWithdrawn uint32 = 3
)

// The IP protocol numbers a map or a forward names.
const (
	bridgeProtocolIcmp uint32 = 1
	bridgeProtocolTcp  uint32 = 6
	bridgeProtocolUdp  uint32 = 17
)

// Tunables of a filer.
type BridgeFilerSettings struct {
	// How long to wait for a filed address, forward grant or withdrawal to reach the verified log.
	// Non-positive waits not at all, so a claim answers uncertain unless its entry applied.
	AddressLandTimeout time.Duration
	// How long after a move this host's address may move again on its own, by the log's time: 10 min, so a role an
	// identity provider gives and takes back in turns leaves the log at most six statements an hour of a device.
	// Non-positive waits not at all. An admin's move waits for nothing.
	AddressMoveInterval time.Duration
	// How long after a move that failed, by a closed keychain or an api out of reach, this host tries again: 1 min.
	// Non-positive waits for the log's next entry. After a move that was filed and did not take, as where another claim
	// came first, no other is filed sooner, whatever the log does, since that filing moved the log itself.
	AddressMoveRetryInterval time.Duration
	// How many addresses a first map proposes, drawing again after a claim another won in log order: 3, since two
	// hosts racing for one free address of thousands is rare. Non-positive proposes one.
	AddressClaimAttemptCount int
	// How long the block SetBlock replaces drains, its drain_until from now: 600 s, §17.8's shortest drain of an old
	// address. Non-positive is refused by CheckBridgeBlock, which takes no previous block without a drain.
	BlockDrainTimeout time.Duration
	// How many blocks cycle draws before it gives up finding one other than the block in force: 16, where one draw in
	// 62 repeats it. Non-positive draws once.
	BlockDrawAttemptCount int
	// How long a route entry the filer owes waits for its filing to land before it is dropped: 8 days, past the 7 days
	// a statement may wait to land (§7.9's not_after), so one dropped can no longer land. Non-positive drops an owed
	// entry at the first pass that finds its filing not landed.
	RouteOwedKeepTimeout time.Duration
	// How long an egress change's marker is kept, by which a retry of its use finds the statement it signed and the
	// component's Lookup answers: 32 days, past an approval's ledger file, kept 30 days past a not_after at most a day
	// from its filing, so no use is reconciled past it. Non-positive keeps a marker only until the next egress change.
	EgressMarkerKeepTimeout time.Duration
	// How long a standing filing's marker is kept after its newest filing, by which an exposure asked again before the
	// view shows its rule takes the same id: 8 days, past the 7 days a statement may wait to land (§7.9's not_after),
	// so nothing filed under a marker's id can land once it is dropped. Non-positive keeps a marker until the view
	// holds its rule withdrawn or void.
	StandingMarkerKeepTimeout time.Duration
	// The shortest prefix a subnet route of this host's may have: 8, the widest private range. A wider one takes in
	// public addresses by the million, so it is an exit in parts, which only 0.0.0.0/0 asks for by its name. Refused
	// before anybody is asked; a reader holds no route to it. Non-positive takes any.
	SubnetPrefixMinLength int
	// The TCP port of this host's address that its daemon answers itself, device attach's (QD-2018): the bridge gives it
	// to no map, so one over it is refused by its name instead of filed to answer nobody. 0 for a host without one, the
	// default; ur's daemon sets it.
	DeviceSshPort uint32
	// The ledger the filer opens, nil its defaults.
	Ledger *BridgeLedgerSettings
	// The compile's settings PairedRoutes reads paired devices' answers by, as the bridge component's compile does;
	// nil its defaults.
	Compile *BridgeCompileSettings
}

// The values above.
func DefaultBridgeFilerSettings() *BridgeFilerSettings {
	return &BridgeFilerSettings{
		AddressLandTimeout:        30 * time.Second,
		AddressMoveInterval:       10 * time.Minute,
		AddressMoveRetryInterval:  time.Minute,
		AddressClaimAttemptCount:  3,
		BlockDrainTimeout:         600 * time.Second,
		BlockDrawAttemptCount:     16,
		RouteOwedKeepTimeout:      8 * 24 * time.Hour,
		EgressMarkerKeepTimeout:   32 * 24 * time.Hour,
		StandingMarkerKeepTimeout: 8 * 24 * time.Hour,
		SubnetPrefixMinLength:     8,
	}
}

// The filer's own store: its directory and class, the names in it, and their records' version. Format values.
const (
	bridgeFileDirectory      = "bridge"
	bridgeFileClass          = "bridge"
	bridgeFileEgressPrefix   = "egress/"
	bridgeFileForwardPrefix  = "forward/"
	bridgeFileRoutePrefix    = "route/"
	bridgeFileStandingPrefix = "standing/"
	bridgeFileRecordVersion  = 1
	// the domain of a standing filing's effect key, which names its marker in this store alone
	bridgeStandingEffectDomain = "urnetwork-sidecar-v1/bridge-standing-effect"
)

// What a filer reads of the network's config: TEAM-M2-10's ConfigClient is one.
type BridgeFilerConfig interface {
	// The newest verified state, nil before one.
	State() *ConfigState
	// The state at or past n, once the follow reaches it.
	WaitFor(ctx context.Context, n uint64) (*ConfigState, error)
}

// This device's config writer as SetBlock saves through it: ConfigWriter is one.
type BridgeHeadWriter interface {
	SaveHead(ctx context.Context, edit func(head *ConfigHead) (*ConfigHead, error)) (*bridge.AuthPin, error)
}

var (
	_ BridgeFilerConfig = (*ConfigClient)(nil)
	_ BridgeHeadWriter  = (*ConfigWriter)(nil)
)

// What a filer is built over.
type BridgeFilerArgs struct {
	// The sidecar that files: its identity, its acts, its gate, its config keys and its record.
	Sidecar *Sidecar
	// The network's verified config.
	Config BridgeFilerConfig
	// Reads the head a base names: the block, and the ledger's folded rows. Nil reads none, so a state whose base folded
	// any entry refuses, and no block is known.
	Heads ConfigHeadReader
	// ACL-M4-02's grant filer over this sidecar's engine: Forward's grant and Close's GrantRevoke. Nil refuses both.
	Grants *AclGrantFiler
	// The head's compiled policy, whose route rules a route names (AclFollower's); nil, or a nil answer, names none.
	AclLocal func() *AclLocalPolicy
	// This device's config writer, nil, or a nil answer, where none runs: SetBlock and a share's acts take
	// ConfirmedHeadWriter.
	HeadWriter func() BridgeHeadWriter
	// The writer a person's confirmed command saves a head through where no general one runs, a host's for confirmed
	// saves alone, ur daemon's (ConfigClient.ConfirmedWriter), which SetBlock and a share's accept, activation and end,
	// each a person's confirmed command alone, take after HeadWriter: nil, or a nil answer, and with no HeadWriter
	// either, those refuse.
	ConfirmedHeadWriter func() BridgeHeadWriter
	// Where route entries go; nil is the sidecar's record.
	Records func() (RecordWriter, error)
	// Where the filer keeps the route entries it owes and its egress changes' markers; nil is this sidecar's network
	// store's bridge/ directory.
	Store SidecarStore
	// The share acts' parts (bridge_share_invite.go); nil reaches the share routes through the sidecar's api and
	// refuses an accept, which needs a keyring.
	Share *BridgeShareFilerArgs
	// crypto/rand's reader when nil: a standing rule's id, an address's or a block's draw, a seal's nonce.
	Random   io.Reader
	Clock    Clock
	Log      Logger
	Settings *BridgeFilerSettings
}

// Who asks for a filing and under what: what its act signs as and what §5.4's gate binds (§5.8, I-8, I-9).
type BridgeFileOrigin struct {
	// A person's confirmation, MCP, a hook, or an unconfirmed control call.
	Act SidecarActOrigin
	// The run binding a decision binds, passed to the gate unchanged; nil for none.
	RunId   *Id
	AgentId *Id
	// A decision the caller holds, which the gate takes first; nil for none.
	Decision *bridge.Signed
	// The agent's own words about the action, which an approver sees as untrusted text; empty for none.
	Summary string
	// The risk the agent asked, which can only raise the policy's.
	AgentRisk SidecarRisk
	// The presence check an act runs where the log covers a statement; nil for none.
	Check SidecarPresenceCheck
	// Whether the filing waits for a person's decision even where the network's standing rules would let it pass, as an
	// enclave's root route asks (DESIGN-COMPUTE §26.4).
	AsksPerson bool
}

// What a filing filed, or found filed.
type BridgeFiling struct {
	// A forward's grant_id; nil for any other filing, and under a standing grant, which files none.
	GrantId []byte
	// An exposure's or a closed rule's id.
	RuleId []byte
	// The decision the filing spent under: zero under a standing grant, for a filing that takes none, and on a retry the
	// gate answered from its record without running the effect.
	ApprovalId Id
	// This host's overlay address a map answers on or a claim filed; invalid for none.
	Address netip.Addr
	// Whether this call filed the address: a host's first map, or a claim.
	AddressFiled bool
	// A remapped route's exposed prefix in the block in force, by which senders reach its subnet; invalid for none, and
	// for a route filed before that this device's view does not show yet.
	Exposed netip.Prefix
}

// The filer (the file's comment).
type BridgeFiler struct {
	args     *BridgeFilerArgs
	settings *BridgeFilerSettings
	clock    Clock
	log      Logger
	random   io.Reader

	// the shares ListShares opened (bridge_share_list.go), and what was last said of each side (bridge_share_statement.go)
	shareLock    sync.Mutex
	openedShares map[Id]*bridgeOpenedShare
	// the hashes of a taken share's target and alias tables
	takenShares map[Id][2][]byte
	// each share's side as the last pass left it at api
	statedShares map[Id]string

	// held across appending an owed route entry and dropping it, so two passes append it once
	owedLock    sync.Mutex
	forwardLock sync.Mutex
	// held across reading a standing filing's marker and writing it, so two filings of one effect take one id
	standingLock sync.Mutex

	moveLock sync.Mutex
	// when this host last filed a move that did not take it where its role has it, zero for never (keepAddress)
	moveMissedAt time.Time
}

// A filer over args, whose Sidecar and Config are required.
func NewBridgeFiler(args *BridgeFilerArgs) (*BridgeFiler, error) {
	if args == nil || args.Sidecar == nil || args.Config == nil {
		return nil, fmt.Errorf("%w: a filer needs its sidecar and its config", errInvalidSettings)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultBridgeFilerSettings()
	}
	clock := args.Clock
	if clock == nil {
		clock = args.Sidecar.clock
	}
	if clock == nil {
		clock = RealClock{}
	}
	random := args.Random
	if random == nil {
		random = rand.Reader
	}
	return &BridgeFiler{args: args, settings: settings, clock: clock, log: loggerOrDefault(args.Log), random: random}, nil
}

// What one filing reads of the network at the newest verified state: the state, the head its base names, the ledger
// over both, and the block in force.
type bridgeFileView struct {
	state  *ConfigState
	head   *ConfigHead
	ledger *BridgeLedger
	// the block readers hold from the head (readBridgeBlockInForce): nil before a head carries one, or while the head's
	// is refused
	block *bridge.BridgeBlock
	self  Id
	// how this device's tier takes the block and addresses: hosted, or Community's derived (bridge_address_policy.go)
	policy bridgeAddressPolicy
}

// The view at the newest verified state. ErrBridgeFileNoState before a state, for another network's, or for a base that
// folded entries whose head this filer cannot read.
func (self *BridgeFiler) view(ctx context.Context) (*bridgeFileView, error) {
	identity := self.args.Sidecar.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	state := self.args.Config.State()
	if state == nil {
		return nil, fmt.Errorf("%w: no state", ErrBridgeFileNoState)
	}
	if state.NetworkId() != identity.NetworkId {
		return nil, fmt.Errorf("%w: the config is another network's", ErrBridgeFileNoState)
	}
	view := &bridgeFileView{state: state, self: identity.SidecarId, policy: self.args.Sidecar.bridgeAddressPolicy(identity.NetworkId)}
	if base := state.Base(); base != nil {
		if self.args.Heads != nil {
			head, err := self.args.Heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
			if err != nil {
				return nil, fmt.Errorf("%w: the head: %w", ErrBridgeFileNoState, err)
			}
			view.head = head
		}
		if view.head == nil && 0 < base.GetFoldedThrough() {
			return nil, fmt.Errorf("%w: the base folded entries whose rows this device reads no head for", ErrBridgeFileNoState)
		}
	}
	rows, err := NewBridgeLedgerHeadRows(view.head, self.settings.Ledger)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileNoState, err)
	}
	ledger, err := OpenBridgeLedger(rows, &BridgeLedgerReader{State: state, RepoKeyAt: self.repoKeyAt(), Settings: self.settings.Ledger})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileNoState, err)
	}
	view.ledger = ledger
	if view.head != nil {
		// the block readers hold, though its signer stopped standing since they took it (QD-1205); a refused block
		// leaves none, so nothing that needs one is filed (D-BRIDGE-16)
		if block, err := readBridgeBlockInForce(view.head, state); err == nil {
			view.block = block
		}
		if !view.policy.community() {
			// the access policy's roles say where a device's address lies (§17.4's Role ranges)
			if view.policy, err = hostedBridgeAddressPolicyFor(view.head, state); err != nil {
				return nil, fmt.Errorf("%w: the team's roles: %w", ErrBridgeFileNoState, err)
			}
		}
	}
	return view, nil
}

// The config keys this device holds, as the ledger opens bodies: none where KEYS installed none.
func (self *BridgeFiler) repoKeyAt() func(generation uint64) *EvsRepoKey {
	keys := self.args.Sidecar.configKeys()
	return func(generation uint64) *EvsRepoKey {
		if keys == nil {
			return nil
		}
		return keys.ConfigKeyAt(generation)
	}
}

// The key a new body seals to: the config's current generation's. ErrBridgeFileNoState where none is held.
func (self *BridgeFiler) sealKey(ctx context.Context) (*EvsRepoKey, error) {
	keys := self.args.Sidecar.configKeys()
	if keys == nil {
		return nil, fmt.Errorf("%w: no config key: %w", ErrBridgeFileNoState, ErrConfigSealGenerationMissing)
	}
	repoKey, err := keys.CurrentConfigKey(ctx)
	if err != nil || repoKey == nil {
		return nil, fmt.Errorf("%w: no current config key: %w", ErrBridgeFileNoState, errors.Join(err, ErrConfigSealGenerationMissing))
	}
	return repoKey, nil
}

// The rule the ledger holds under ruleId as this host's, nil for none; refused for one another sidecar holds.
func (self *bridgeFileView) ownRule(ruleId []byte) (*BridgeLedgerRule, error) {
	rule := self.ledger.Rule(ruleId)
	if rule == nil {
		return nil, nil
	}
	if rule.Owner != self.self {
		return nil, fmt.Errorf("%w: another sidecar's rule holds the id", ErrBridgeFileRefused)
	}
	return rule, nil
}

// D-BRIDGE-8 for a route of this host's against every other host's in force, before anybody is asked for a body each
// reader would void. This host's own rule of the same body is the exposure asked again, which its use answers.
func (self *bridgeFileView) routeOverlap(route *bridge.BridgeRouteBody) error {
	for _, other := range self.ledger.Rules(bridge.SignedType_SIGNED_BRIDGE_ROUTE) {
		if other.Owner == self.self || !other.Active() {
			continue
		}
		if err := bridgeRouteOverlap(other.Route, route); err != nil {
			return fmt.Errorf("%w: another host routes one of these ranges, so both name one site and stand in for each other, or one is remapped: %w", ErrBridgeFileRefused, err)
		}
	}
	return nil
}

// Whether address, of block, lies in the exposed prefix of one of this host's subnet routes the ledger holds, read into
// block.
func (self *bridgeFileView) exposedHolds(block bridgePrefix, address uint32) bool {
	if self.ledger == nil {
		return false
	}
	for _, rule := range self.ledger.Rules(bridge.SignedType_SIGNED_BRIDGE_ROUTE) {
		exposed := rule.Route.GetExposedPrefix()
		if rule.Owner != self.self || exposed == nil {
			continue
		}
		first, _, err := bridgeUpperRangeOf(exposed)
		if err != nil {
			continue
		}
		if (bridgePrefix{address: bridgeCompileInBlock(block, first), length: exposed.GetLength()}).containsAddress(address) {
			return true
		}
	}
	return false
}

// This host's overlay address in the block in force, invalid where it holds none or no block is known.
func (self *bridgeFileView) address() netip.Addr {
	return self.addressOf(self.self)
}

// A sidecar's overlay address in the block in force, invalid where it holds none or no block is known.
func (self *bridgeFileView) addressOf(sidecarId Id) netip.Addr {
	held := self.ledger.Address(sidecarId)
	if held == nil || self.block == nil {
		return netip.Addr{}
	}
	return bridgeAddressOf(self.block.GetIpv4Prefix().GetAddress() | held.HostBits)
}

// A statement this host signs alone, as the log's signer rules read one at the view's time.
func (self *bridgeFileView) selfStatement() *configStatement {
	// a statement filed now takes effect past the view's position, which a rule gated on a feature reads
	return &configStatement{signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: self.self}}, timeMs: self.state.TimeMs(),
		n: self.state.Pin().GetVersion() + 1}
}

// Whether this host's own signature is an admin's device's at the view's state (bridgeSignerAdmin), as the log's
// BridgeAddress and BridgeEgress rows read it.
func (self *bridgeFileView) signerAdmin() bool {
	return bridgeSignerAdmin(self.state, self.selfStatement())
}

// An IPv4 address as bridge.proto's fixed32 holds one.
func bridgeAddressOf(ipv4 uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(ipv4 >> 24), byte(ipv4 >> 16), byte(ipv4 >> 8), byte(ipv4)})
}

// address as bridge.proto's fixed32, false for one that is no IPv4.
func bridgeIpv4Of(address netip.Addr) (uint32, bool) {
	address = address.Unmap()
	if !address.Is4() {
		return 0, false
	}
	octets := address.As4()
	return uint32(octets[0])<<24 | uint32(octets[1])<<16 | uint32(octets[2])<<8 | uint32(octets[3]), true
}

// A masked IPv4 prefix as the wire carries it.
func bridgePrefixWire(prefix netip.Prefix) (*bridge.BridgeIpv4Prefix, error) {
	ipv4, ok := bridgeIpv4Of(prefix.Addr())
	if !ok || !prefix.IsValid() || prefix.Masked() != prefix {
		return nil, fmt.Errorf("%w: a prefix that is no masked IPv4 prefix", ErrBridgeFileRefused)
	}
	return &bridge.BridgeIpv4Prefix{Address: ipv4, Length: uint32(prefix.Bits())}, nil
}

// Runs action through §5.4's gate with its effect, and reads what the gate answered: done with the effect's reference,
// or why not.
func (self *BridgeFiler) authorize(ctx context.Context, origin *BridgeFileOrigin, action *SidecarAction) ([]byte, error) {
	return bridgeFileOutcome(action, self.args.Sidecar.Authorize(ctx, action, origin.Decision))
}

// The reference of an action's effect once a gate ran it, or why there is none; err is the gate's own answer.
func bridgeFileOutcome(action *SidecarAction, err error) ([]byte, error) {
	if err != nil {
		return nil, err
	}
	outcome := action.Outcome
	switch {
	case outcome == nil:
		return nil, fmt.Errorf("%w: the gate answered no outcome", ErrBridgeFileUncertain)
	case outcome.State == ApprovalOutcomeDone:
		return bytes.Clone(outcome.EffectRef), nil
	case outcome.State == ApprovalOutcomeNotDone:
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, errors.Join(outcome.Err, ErrSidecarEffectNotDone))
	}
	return nil, fmt.Errorf("%w: %w", ErrBridgeFileUncertain, outcome.Err)
}

// The checks every filing's origin takes.
func bridgeFileCheckOrigin(origin *BridgeFileOrigin) error {
	if origin == nil {
		return fmt.Errorf("%w: no origin", ErrBridgeFileRefused)
	}
	switch origin.Act {
	case SidecarActConfirmed, SidecarActMcp, SidecarActHook, SidecarActUnconfirmed:
		return nil
	}
	return fmt.Errorf("%w: an origin %d", ErrBridgeFileRefused, origin.Act)
}

// An outward action of the kind for this filing, built as the daemon builds every action and bound to the origin's run.
func (self *BridgeFiler) newAction(origin *BridgeFileOrigin, stored *StoredCanonicalAction, effect SidecarEffect, detail *SidecarActionDetail) (*SidecarAction, error) {
	action, err := NewSidecarAction(stored, SidecarRiskNormal, origin.AgentRisk, origin.RunId, origin.AgentId)
	if err != nil {
		return nil, err
	}
	action.Effect = effect
	action.Summary = origin.Summary
	action.Detail = detail
	action.asksPerson = origin.AsksPerson
	return action, nil
}

// One BridgeRoute this host advertises (§17.7, §17.8): its subnets, or its exit.
type BridgeRouteRequest struct {
	// The subnets, masked IPv4 prefixes, none past /32 and none 0.0.0.0/0; empty for an exit.
	Prefixes []netip.Prefix
	// An exit route, 0.0.0.0/0 through this host, in place of subnets.
	Exit bool
	// A remap of the one prefix: senders reach it as a block of the upper /17 of the same length, keeping host bits
	// (§17.7; plan-BRIDGE-small-readings #14), drawn first fit (AllocateBridgeUpperBlock).
	Remap bool
	// An HA replica's site, at most 32 bytes (D-BRIDGE-8); empty for none.
	SiteId []byte
	// The route's rendezvous weight (D-BRIDGE-9): 0 takes 1.
	Weight uint32
	// How long a withdrawn or edited route drains, at most 3,600 s; 0 takes §17.8's floor.
	DrainSeconds uint32
}

// The CanonicalAction a route asks for: this host as the target, and its prefixes, 0.0.0.0/0 for an exit, which the
// readers hold the body to (CheckBridgeApproval).
func bridgeRouteAction(target Id, route *bridge.BridgeRouteBody) (*StoredCanonicalAction, error) {
	action := &protocol.CanonicalAction{Kind: uint32(SidecarActionExpose), TargetSidecarId: target.Bytes()}
	if route.GetKind() == bridge.BridgeRouteKind_BRIDGE_ROUTE_KIND_EXIT {
		action.Cidrs = []string{"0.0.0.0/0"}
	}
	for _, wirePrefix := range route.GetPrefixes() {
		action.Cidrs = append(action.Cidrs, bridgePrefix{address: wirePrefix.GetAddress(), length: wirePrefix.GetLength()}.String())
	}
	return NewCanonicalAction(action)
}

// Files a BridgeRoute of this host's (the file's Expose row): its id under the gate's spend, or a standing grant's.
func (self *BridgeFiler) Expose(ctx context.Context, origin *BridgeFileOrigin, request *BridgeRouteRequest) (*BridgeFiling, error) {
	if err := bridgeFileCheckOrigin(origin); err != nil {
		return nil, err
	}
	if request == nil {
		return nil, fmt.Errorf("%w: no route", ErrBridgeFileRefused)
	}
	view, err := self.view(ctx)
	if err != nil {
		return nil, err
	}
	self.appendOwedRoutes(view)
	route := &bridge.BridgeRouteBody{
		SiteId: bytes.Clone(request.SiteId), Weight: max(1, request.Weight), DrainSeconds: request.DrainSeconds,
		Kind: bridge.BridgeRouteKind_BRIDGE_ROUTE_KIND_SUBNET,
	}
	if request.Exit {
		if len(request.Prefixes) != 0 || request.Remap {
			return nil, fmt.Errorf("%w: an exit with prefixes", ErrBridgeFileRefused)
		}
		route.Kind = bridge.BridgeRouteKind_BRIDGE_ROUTE_KIND_EXIT
	}
	for _, prefix := range request.Prefixes {
		wirePrefix, err := bridgePrefixWire(prefix)
		if err != nil {
			return nil, err
		}
		// /0 keeps its own refusal below: it is an exit's
		if 0 < prefix.Bits() && prefix.Bits() < self.settings.SubnetPrefixMinLength {
			return nil, fmt.Errorf("%w: %s is too wide for a subnet, which is a /%d at most; 0.0.0.0/0 alone advertises this host as an exit", ErrBridgeFileRefused, prefix, self.settings.SubnetPrefixMinLength)
		}
		route.Prefixes = append(route.Prefixes, wirePrefix)
	}
	if request.Remap {
		if len(route.GetPrefixes()) != 1 || view.block == nil {
			return nil, fmt.Errorf("%w: a remap maps one prefix into a block the head carries", ErrBridgeFileRefused)
		}
		plan, err := NewBridgeAddressPlan(view.block, view.ledger)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrBridgeFileNoState, err)
		}
		exposed, err := AllocateBridgeUpperBlockAt(plan, route.GetPrefixes()[0].GetLength(), self.clock.Now())
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, err)
		}
		route.ExposedPrefix = exposed
	}
	// the shape every reader holds a body to, so no approval is asked for a body they would void
	if err := bridgeCheckRouteBody(route, self.settings.Ledger); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, err)
	}
	if err := view.routeOverlap(route); err != nil {
		return nil, err
	}
	stored, err := bridgeRouteAction(view.self, route)
	if err != nil {
		return nil, err
	}
	effect := &bridgeRuleEffect{
		filer: self, action: stored, origin: origin, owner: view.self, signedType: bridge.SignedType_SIGNED_BRIDGE_ROUTE,
		route: route, routeRuleIds: self.routeRuleIds(view, route),
	}
	action, err := self.newAction(origin, stored, effect, nil)
	if err != nil {
		return nil, err
	}
	ruleId, err := self.authorize(ctx, origin, action)
	if errors.Is(err, ErrAclRequestNoMatch) {
		// no request was filed, so the refusal itself names the ranges
		return nil, fmt.Errorf("nobody in the network may approve routing %s through this device: %w", strings.Join(stored.Action.GetCidrs(), ", "), err)
	}
	if err != nil {
		return nil, err
	}
	return self.exposed(ctx, effect, ruleId)
}

// The §8 route rules of the head that hold route for this advertiser, each one alone by the predicate every reader
// judges a standing route by (AclLocalPolicy.StandingCovers), at most a statement's 64, in rule order: a rule whose
// prefixes hold it, or for a subnet route one with no prefix of its own whose via and subject destinations name this
// advertiser (owner decision 575), so the route's row names the rule a member's own devices reach it by. None without
// a compiled policy where a document stands.
func (self *BridgeFiler) routeRuleIds(view *bridgeFileView, route *bridge.BridgeRouteBody) [][]byte {
	acl, err := view.state.Acl()
	if err != nil {
		return nil
	}
	var local *AclLocalPolicy
	if self.args.AclLocal != nil {
		local = self.args.AclLocal()
	}
	if local == nil {
		if acl.HasDocument() {
			return nil
		}
		local = aclImplicitLocalPolicy()
	}
	advertiser := acl.sidecarState(view.self)
	if advertiser == nil {
		return nil
	}
	nowMs := view.state.TimeMs()
	ruleIds := [][]byte{}
	for i := range acl.rules {
		ruleId := acl.rules[i].row.GetRuleId()
		if len(ruleIds) == bridgeRouteRuleIdMaxCount {
			break
		}
		if len(ruleId) != len(Id{}) && len(ruleId) != sha256.Size {
			continue
		}
		if local.routeCovered(acl, advertiser, [][]byte{ruleId}, route, nowMs) {
			ruleIds = append(ruleIds, bytes.Clone(ruleId))
		}
	}
	return ruleIds
}

// One BridgeMap of a port of this host's overlay address (§17.6's rule 1; §17.11's expose :<port>[=<ip>:<port>]).
type BridgeMapRequest struct {
	// 6 TCP or 17 UDP, 0 taking TCP; 1 ICMP maps every echo and takes no port.
	Protocol uint32
	// The ports of this host's address the map answers, first to last; LastPort 0 is FirstPort.
	FirstPort uint32
	LastPort  uint32
	// Where the map dials, never an address of the block but one of this host's exposed prefixes, which the hook dials
	// at its served address (§17.6's exposed prefixes): 127.0.0.1 when invalid (§17.6's ':5432' -> 127.0.0.1:5432).
	Target netip.Addr
	// The port it dials, 0 for the port matched; with a range, the range maps by offset onto it.
	TargetPort uint32
	// When the map ends; zero for none.
	Expires time.Time
	// How long an edited map drains, at most 3,600 s.
	DrainSeconds uint32
}

// A map's body but for its match prefix, which is the host's address once the ledger shows it.
type bridgeMapPlan struct {
	protocol   uint32
	ports      []*bridge.BridgePortRange
	target     []byte
	targetPort uint32
	expiresMs  int64
	drain      uint32
}

// The body over the address it matches.
func (self *bridgeMapPlan) body(address uint32) *bridge.BridgeMapBody {
	body := &bridge.BridgeMapBody{
		MatchPrefix:  &bridge.BridgeIpv4Prefix{Address: address, Length: 32},
		Protocol:     self.protocol,
		Target:       bytes.Clone(self.target),
		TargetPort:   self.targetPort,
		DrainSeconds: self.drain,
	}
	for _, ports := range self.ports {
		body.Ports = append(body.Ports, proto.Clone(ports).(*bridge.BridgePortRange))
	}
	return body
}

// A map's plan from its request, held to the shape every reader holds a map's body to and to §17.6's rule that a map
// never targets an address of the network's block.
func (self *BridgeFiler) mapPlan(view *bridgeFileView, request *BridgeMapRequest) (*bridgeMapPlan, error) {
	plan := &bridgeMapPlan{protocol: request.Protocol, targetPort: request.TargetPort, drain: request.DrainSeconds}
	if plan.protocol == 0 {
		plan.protocol = bridgeProtocolTcp
	}
	if !request.Expires.IsZero() {
		plan.expiresMs = request.Expires.UnixMilli()
		if plan.expiresMs <= self.clock.Now().UnixMilli() {
			return nil, fmt.Errorf("%w: a map that has expired", ErrBridgeFileRefused)
		}
	}
	switch plan.protocol {
	case bridgeProtocolTcp, bridgeProtocolUdp:
		lastPort := request.LastPort
		if lastPort == 0 {
			lastPort = request.FirstPort
		}
		if own := self.settings.DeviceSshPort; plan.protocol == bridgeProtocolTcp && 0 < own && request.FirstPort <= own && own <= lastPort {
			return nil, fmt.Errorf("%w: port %d of this device's address is its daemon's own, which `ur ssh` reaches; expose another port, as in ur bridge expose :2222=127.0.0.1:%d", ErrBridgeFileRefused, own, own)
		}
		plan.ports = []*bridge.BridgePortRange{{First: request.FirstPort, Last: lastPort}}
		// one port's target is written out, so the approval binds the port the map dials
		if plan.targetPort == 0 && request.FirstPort == lastPort {
			plan.targetPort = request.FirstPort
		}
	case bridgeProtocolIcmp:
		if request.FirstPort != 0 || request.LastPort != 0 || request.TargetPort != 0 {
			return nil, fmt.Errorf("%w: an ICMP map with ports", ErrBridgeFileRefused)
		}
	default:
		return nil, fmt.Errorf("%w: protocol %d", ErrBridgeFileRefused, plan.protocol)
	}
	target := request.Target.Unmap()
	if !target.IsValid() {
		target = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	plan.target = target.AsSlice()
	if view.block != nil {
		blocks := []*bridge.BridgeIpv4Prefix{view.block.GetIpv4Prefix()}
		if previous := view.block.GetPreviousPrefix(); previous != nil {
			blocks = append(blocks, previous)
		}
		if ipv4, ok := bridgeIpv4Of(target); ok {
			for _, block := range blocks {
				blockPrefix := bridgePrefix{address: block.GetAddress(), length: block.GetLength()}
				// one of this host's exposed prefixes dials its served address at the hook (§17.6's exposed prefixes;
				// owner decision 778); any other address of the block is another host's or a hop away (rule 2)
				if blockPrefix.containsAddress(ipv4) && !view.exposedHolds(blockPrefix, ipv4) {
					return nil, fmt.Errorf("%w: a map onto an address of the network's block outside this host's exposed prefixes", ErrBridgeFileRefused)
				}
			}
		}
	}
	// the shape, over a placeholder /32: the match prefix is the host's address once the ledger shows it
	if err := bridgeCheckMapBody(plan.body(0x7f000001), self.settings.Ledger); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, err)
	}
	return plan, nil
}

// The CanonicalAction a map asks for: this host as the target, the machine, protocol and port it dials and its expiry,
// which the readers hold the body to (CheckBridgeApproval). So the approver reads which machine a port opens, and a
// yes for a port of this host spends on no other machine's.
func bridgeMapAction(target Id, plan *bridgeMapPlan) (*StoredCanonicalAction, error) {
	return NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(SidecarActionExpose), TargetSidecarId: target.Bytes(), Host: bridgeMapDial(plan.body(0)), TargetPort: plan.targetPort,
		ExpiresMillis: plan.expiresMs,
	})
}

// Files a BridgeMap of a port of this host's address (the file's ExposeMap row), its address filed first where the
// ledger holds none for it.
func (self *BridgeFiler) ExposeMap(ctx context.Context, origin *BridgeFileOrigin, request *BridgeMapRequest) (*BridgeFiling, error) {
	if err := bridgeFileCheckOrigin(origin); err != nil {
		return nil, err
	}
	if request == nil {
		return nil, fmt.Errorf("%w: no map", ErrBridgeFileRefused)
	}
	view, err := self.view(ctx)
	if err != nil {
		return nil, err
	}
	self.appendOwedRoutes(view)
	if view.block == nil {
		return nil, fmt.Errorf("%w: the network has no block yet", ErrBridgeFileNoState)
	}
	plan, err := self.mapPlan(view, request)
	if err != nil {
		return nil, err
	}
	stored, err := bridgeMapAction(view.self, plan)
	if err != nil {
		return nil, err
	}
	effect := &bridgeRuleEffect{
		filer: self, action: stored, origin: origin, owner: view.self, signedType: bridge.SignedType_SIGNED_BRIDGE_MAP,
		mapPlan: plan, heldAddress: view.address(),
	}
	// the request binds the port the map exposes on this host, as an approver sees it beside the action's target port
	var detail *SidecarActionDetail
	if 0 < request.FirstPort {
		detail = &SidecarActionDetail{LocalPort: request.FirstPort}
	}
	action, err := self.newAction(origin, stored, effect, detail)
	if err != nil {
		return nil, err
	}
	ruleId, err := self.authorize(ctx, origin, action)
	if err != nil {
		return nil, err
	}
	return self.exposed(ctx, effect, ruleId)
}

// What an exposure answers, with a remapped route's exposed prefix. The gate knows a use by its action's bytes, which
// name no remap, site, weight, drain or range of ports, so the exposure asked with another of those answers the rule
// filed before: that is refused with the rule's id, since the person would read that what they asked for is served. A
// rule the view does not show yet, or a state that does not read, answers the id as the gate gave it.
func (self *BridgeFiler) exposed(ctx context.Context, effect *bridgeRuleEffect, ruleId []byte) (*BridgeFiling, error) {
	filing := effect.result(ruleId)
	view, err := self.view(ctx)
	if err != nil {
		return filing, nil
	}
	route := effect.filedRoute
	if rule := view.ledger.Rule(ruleId); rule != nil && rule.Owner == effect.owner {
		asked := effect.StandingRule()
		// the route rules of the policy when each was asked
		asked.RouteRuleIds = rule.RouteRuleIds
		askedKey, askedOk := bridgeStandingEffectKey(asked)
		if heldKey, ok := bridgeStandingEffectKey(rule); ok && askedOk && heldKey != askedKey {
			id := hex.EncodeToString(ruleId)
			return nil, fmt.Errorf("%w: this device exposes this already as rule %s, but not with the remap, site or other options asked now; ur bridge close %s ends it, and exposing it again files it as asked", ErrBridgeFileRefused, id, id)
		}
		if rule.Route != nil {
			route = rule.Route
		}
	}
	if exposed := route.GetExposedPrefix(); exposed != nil && view.block != nil {
		if first, _, err := bridgeUpperRangeOf(exposed); err == nil {
			block := bridgePrefix{address: view.block.GetIpv4Prefix().GetAddress(), length: view.block.GetIpv4Prefix().GetLength()}
			filing.Exposed = netip.PrefixFrom(bridgeAddressOf(bridgeCompileInBlock(block, first)), int(exposed.GetLength()))
		}
	}
	return filing, nil
}

// The bridge component's effect for one exposure (§16.6's bridge row): a route or a map under the rule id the spend
// fixes, or under a standing grant one of random bytes, which StandingRule names for the gate to judge first. Run once
// per call by the gate; what it filed is kept for the caller.
type bridgeRuleEffect struct {
	filer  *BridgeFiler
	action *StoredCanonicalAction
	origin *BridgeFileOrigin
	// this host, the rule's advertiser or host
	owner      Id
	signedType bridge.SignedType
	// a route's body without its approval, and the route rules it names
	route        *bridge.BridgeRouteBody
	routeRuleIds [][]byte
	// a map's plan, and this host's address as the ledger held it when the map was asked, invalid for none yet
	mapPlan     *bridgeMapPlan
	heldAddress netip.Addr

	// what the run filed or found
	approvalId   Id
	address      netip.Addr
	addressFiled bool
	// the route's body this run filed, nil for a map and for a rule filed before
	filedRoute *bridge.BridgeRouteBody
}

// What the call filed, with the rule id the gate answered.
func (self *bridgeRuleEffect) result(ruleId []byte) *BridgeFiling {
	return &BridgeFiling{RuleId: ruleId, ApprovalId: self.approvalId, Address: self.address, AddressFiled: self.addressFiled}
}

var _ SidecarStandingRuleEffect = (*bridgeRuleEffect)(nil)
var _ SidecarEndedEffect = (*bridgeRuleEffect)(nil)

// Whether the rule a use filed serves no more: withdrawn, or void, which no reader ever serves. Its id never returns
// (AD2), so the exposure asked again is a new one. One the ledger does not hold may still be on its way, until
// StandingMarkerKeepTimeout has passed, by when the rows have dropped a withdrawn id's.
func (self *bridgeRuleEffect) Ended(ctx context.Context, effectRef []byte, doneAt time.Time) bool {
	view, err := self.filer.view(ctx)
	if err != nil {
		return false
	}
	rule := view.ledger.Rule(effectRef)
	if rule == nil {
		return doneAt.Add(self.filer.settings.StandingMarkerKeepTimeout).UnixMilli() < view.state.TimeMs()
	}
	return rule.Owner == self.owner && (rule.Withdrawn != nil || rule.Void)
}

// The rule this exposure files under a standing grant (§17.8's approval row: none), as every reader judges it: this
// host its owner, a route's body and the route rules it names, a map's body and expiry. A map's match prefix is this
// host's address where the ledger held one when the map was asked, and none before its first map claims one, which no
// reader's coverage reads: a standing grant covers a map by its host, protocol and ports
// (AclLocalPolicy.StandingCovers). §16.6's gate asks whether one covers it before it asks a person
// (record_gate_standing.go).
func (self *bridgeRuleEffect) StandingRule() *BridgeLedgerRule {
	rule := &BridgeLedgerRule{SignedType: self.signedType, Owner: self.owner, Standing: true}
	switch {
	case self.signedType == bridge.SignedType_SIGNED_BRIDGE_ROUTE && self.route != nil:
		rule.Route = proto.Clone(self.route).(*bridge.BridgeRouteBody)
		for _, ruleId := range self.routeRuleIds {
			rule.RouteRuleIds = append(rule.RouteRuleIds, bytes.Clone(ruleId))
		}
	case self.signedType == bridge.SignedType_SIGNED_BRIDGE_MAP && self.mapPlan != nil:
		ipv4, held := bridgeIpv4Of(self.heldAddress)
		rule.Map = self.mapPlan.body(ipv4)
		if !held {
			rule.Map.MatchPrefix = nil
		}
		rule.Expires = self.mapPlan.expiresMs
	default:
		return nil
	}
	return rule
}

// What an exposure files under: the rule id and the BridgeApproval the spend in ctx fixes for effectKey, or under a
// standing grant, an empty key, nil for both. ErrSidecarEffectNotDone where the spend is missing or fixes another key.
func (self *BridgeFiler) ruleApproval(ctx context.Context, action *StoredCanonicalAction, effectKey []byte) ([]byte, *bridge.BridgeApproval, Id, error) {
	if len(effectKey) == 0 {
		return nil, nil, Id{}, nil
	}
	if len(effectKey) != sha256.Size {
		return nil, nil, Id{}, fmt.Errorf("%w: an effect key of %d bytes", ErrSidecarEffectNotDone, len(effectKey))
	}
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok {
		return nil, nil, Id{}, fmt.Errorf("%w: no spend to file a rule under", ErrSidecarEffectNotDone)
	}
	fixed := ApprovalEffectKey(spend.ApprovalId, action.ActionId(spend.ApprovalId))
	if !bytes.Equal(fixed[:], effectKey) {
		return nil, nil, Id{}, fmt.Errorf("%w: an effect key the spend does not fix", ErrSidecarEffectNotDone)
	}
	approval := &bridge.BridgeApproval{CanonicalAction: bytes.Clone(action.Bytes)}
	if !bytes.Equal(spend.Action, action.Bytes) {
		// a multi-use decision's template, which this use falls inside (owner decision 218)
		approval.TemplateAction = bytes.Clone(spend.Action)
	}
	for _, decisionBytes := range spend.Decisions {
		decision := &bridge.Signed{}
		if err := proto.Unmarshal(decisionBytes, decision); err != nil {
			return nil, nil, Id{}, fmt.Errorf("%w: a decision that is no Signed", ErrSidecarEffectNotDone)
		}
		approval.Decisions = append(approval.Decisions, decision)
	}
	ruleId := BridgeRuleId([sha256.Size]byte(effectKey))
	return ruleId[:], approval, spend.ApprovalId, nil
}

// Files the exposure (§16.6's step 5): nothing when the ledger holds its rule id already, which answers the id again.
// An error wrapping ErrSidecarEffectNotDone proves nothing was filed; any other leaves the use uncertain.
func (self *bridgeRuleEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	filer := self.filer
	ruleId, approval, approvalId, err := filer.ruleApproval(ctx, self.action, effectKey)
	if err != nil {
		return nil, err
	}
	self.approvalId = approvalId
	view, err := filer.view(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
	}
	// under a standing grant, the marker the act's signed bytes are kept in
	markerName := ""
	if ruleId != nil {
		held, err := view.ownRule(ruleId)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
		}
		if held != nil {
			// the filing landed before: a retry or a restart files no second one, and appends the entry a kill left owed
			self.address = view.address()
			filer.appendOwedRoutes(view)
			return ruleId, nil
		}
	} else {
		standing, err := filer.standingId(ctx, view, self)
		if err != nil {
			return nil, err
		}
		if standing.answered {
			// filed before: held in the view, or its kept bytes landed when posted again
			self.address = view.address()
			return standing.ruleId, nil
		}
		ruleId, markerName = standing.ruleId, standing.markerName
	}

	var statement proto.Message
	var body proto.Message
	owed := newBridgeRouteOwed(self.origin, bridgeRouteRecordOpened)
	owed.RuleId, owed.TargetSidecarId = ruleId, &view.self
	if approval != nil {
		approvalIdCopy := approvalId
		actionId := self.action.ActionId(approvalId)
		owed.ApprovalId, owed.ActionId = &approvalIdCopy, actionId[:]
	}
	switch self.signedType {
	case bridge.SignedType_SIGNED_BRIDGE_ROUTE:
		routeBody := proto.Clone(self.route).(*bridge.BridgeRouteBody)
		routeBody.Approval = approval
		statement = &bridge.BridgeRoute{RouteId: ruleId, Advertiser: view.self.Bytes(), RouteRuleIds: self.routeRuleIds}
		body = routeBody
		owed.Kind = bridgeRouteRecordRoute
		for _, wirePrefix := range routeBody.GetPrefixes() {
			owed.Cidrs = append(owed.Cidrs, bridgePrefix{address: wirePrefix.GetAddress(), length: wirePrefix.GetLength()}.String())
		}
	case bridge.SignedType_SIGNED_BRIDGE_MAP:
		address, err := self.hostAddress(ctx, view)
		if err != nil {
			return nil, err
		}
		ipv4, _ := bridgeIpv4Of(address)
		mapBody := self.mapPlan.body(ipv4)
		mapBody.Approval = approval
		statement = &bridge.BridgeMap{MapId: ruleId, Host: view.self.Bytes(), Expires: self.mapPlan.expiresMs}
		body = mapBody
		owed.Kind = bridgeRouteRecordMap
		owed.TargetPort = mapBody.GetTargetPort()
		owed.ExpiresMillis = self.mapPlan.expiresMs
	default:
		return nil, fmt.Errorf("%w: %s is no exposure", ErrSidecarEffectNotDone, self.signedType)
	}
	// the entry is owed before the act, so a kill between the filing and its entry leaves it to pay
	if err := filer.oweRoute(owed); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
	}
	barrierKey := hex.EncodeToString(ruleId)
	testHookBarrier("bridge_file.rule.before", barrierKey)
	act, err := filer.statementAct(ctx, self.origin, self.signedType, statement, body)
	if err == nil {
		_, err = filer.runAct(ctx, act, self.origin)
		if markerName != "" {
			// landed, pending or refused alike: a filing asked again posts these bytes before it signs anew
			filer.keepStandingSigned(markerName, ruleId, act.Signed())
		}
	}
	testHookBarrier("bridge_file.rule.after", barrierKey)
	if err != nil {
		filer.settleRoute(owed, err)
		return nil, err
	}
	filer.payRoute(owed)
	self.filedRoute = self.route
	return ruleId, nil
}

// Under a standing grant: a route or map of this host's the view holds in force, filed with no approval, with the
// effect this one files (bridgeStandingEffectKey), a map's match prefix this host's address by its host bits, which the
// compile reads into the block in force, so a map filed before a block change still counts; so asking again files
// nothing. Nil for none.
func (self *bridgeRuleEffect) standingRule(view *bridgeFileView) *BridgeLedgerRule {
	want, ok := bridgeStandingEffectKey(self.StandingRule())
	if !ok {
		return nil
	}
	held := view.ledger.Address(view.self)
	for _, rule := range view.ledger.Rules(self.signedType) {
		if rule.Owner != view.self || !rule.Standing || !rule.Active() {
			continue
		}
		if key, ok := bridgeStandingEffectKey(rule); !ok || key != want {
			continue
		}
		if rule.Map != nil {
			match := view.ledger.MapMatch(rule)
			if held == nil || match.GetLength() != 32 || match.GetAddress()&0xffff != held.HostBits {
				continue
			}
		}
		return rule
	}
	return nil
}

// The key of the rule a standing exposure files (the file's comment), by which a filing asked again finds the one it
// filed before: SHA-256 over the domain, the rule's kind and owner, the deterministic bytes of its body with its
// approval cleared, and a route's route rule ids or a map's expiry. A route's exposed prefix counts only as present,
// since a remap draws the first free one each time it is asked; a map's match prefix not at all, since it is the
// host's one address, which a first map files. False for a rule that is no route or map with a body. The key names a
// marker in the filer's store and nothing else, so no reader computes it.
func bridgeStandingEffectKey(rule *BridgeLedgerRule) ([sha256.Size]byte, bool) {
	if rule == nil {
		return [sha256.Size]byte{}, false
	}
	var body proto.Message
	switch {
	case rule.SignedType == bridge.SignedType_SIGNED_BRIDGE_ROUTE && rule.Route != nil:
		route := proto.Clone(rule.Route).(*bridge.BridgeRouteBody)
		route.Approval = nil
		if route.ExposedPrefix != nil {
			route.ExposedPrefix = &bridge.BridgeIpv4Prefix{}
		}
		body = route
	case rule.SignedType == bridge.SignedType_SIGNED_BRIDGE_MAP && rule.Map != nil:
		mapBody := proto.Clone(rule.Map).(*bridge.BridgeMapBody)
		mapBody.Approval, mapBody.MatchPrefix = nil, nil
		body = mapBody
	default:
		return [sha256.Size]byte{}, false
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil {
		return [sha256.Size]byte{}, false
	}
	hash := sha256.New()
	hash.Write([]byte(bridgeStandingEffectDomain))
	hash.Write(binary.BigEndian.AppendUint32(nil, uint32(rule.SignedType)))
	hash.Write(rule.Owner.Bytes())
	hash.Write(binary.BigEndian.AppendUint64(nil, uint64(len(encoded))))
	hash.Write(encoded)
	hash.Write(binary.BigEndian.AppendUint64(nil, uint64(len(rule.RouteRuleIds))))
	for _, routeRuleId := range rule.RouteRuleIds {
		hash.Write(binary.BigEndian.AppendUint64(nil, uint64(len(routeRuleId))))
		hash.Write(routeRuleId)
	}
	hash.Write(binary.BigEndian.AppendUint64(nil, uint64(rule.Expires)))
	var key [sha256.Size]byte
	hash.Sum(key[:0])
	return key, true
}

// What a standing filing's marker keeps (the store's standing/<effect key>), JSON, its bytes in base64.
type bridgeStandingMarker struct {
	Version int `json:"version"`
	// The rule id drawn for the effect, 32 random bytes.
	RuleId []byte `json:"rule_id"`
	// The Signed bytes of the newest statement filed under the id once its act signed them; empty before.
	Signed []byte `json:"signed,omitempty"`
	// When the marker was written, or its newest statement signed.
	WrittenMs int64 `json:"written_ms"`
}

// What a standing exposure files under: answered, the id of the rule its effect filed before, which the view holds
// or which posting its kept bytes again landed; else the id to file under, a marker's or one drawn and kept in a new
// marker, and the marker's name, which keeps the bytes the act signs.
type bridgeStandingId struct {
	ruleId     []byte
	answered   bool
	markerName string
}

// The id a standing exposure files under (the file's comment), or the rule it filed before. An error wrapping
// ErrSidecarEffectNotDone proves this run filed nothing; any other leaves it uncertain.
func (self *BridgeFiler) standingId(ctx context.Context, view *bridgeFileView, effect *bridgeRuleEffect) (*bridgeStandingId, error) {
	if held := effect.standingRule(view); held != nil {
		return &bridgeStandingId{ruleId: bytes.Clone(held.RuleId), answered: true}, nil
	}
	key, ok := bridgeStandingEffectKey(effect.StandingRule())
	if !ok {
		return nil, fmt.Errorf("%w: %s names no rule", ErrSidecarEffectNotDone, effect.signedType)
	}
	markerName := bridgeFileStandingPrefix + hex.EncodeToString(key[:])
	testHookBarrier("bridge_file.standing.before", markerName)
	ruleId, signed, answered, err := self.takeStandingId(view, effect.signedType, key, markerName)
	testHookBarrier("bridge_file.standing.after", markerName)
	if err != nil {
		return nil, err
	}
	if answered {
		return &bridgeStandingId{ruleId: ruleId, answered: true}, nil
	}
	if len(signed) != 0 {
		_, err := self.postAgain(ctx, signed)
		switch {
		case err == nil:
			// the entry a kill or the lost answer left owed, appended once
			kind := bridgeRouteRecordRoute
			if effect.signedType == bridge.SignedType_SIGNED_BRIDGE_MAP {
				kind = bridgeRouteRecordMap
			}
			self.payRoute(&bridgeRouteOwed{Event: bridgeRouteRecordOpened, Kind: kind, RuleId: ruleId})
			return &bridgeStandingId{ruleId: ruleId, answered: true}, nil
		case !errors.Is(err, errBridgeStatementNeverLands):
			return nil, err
		}
		// api refuses those bytes and the log does not hold them: the effect files again under the same id
	}
	return &bridgeStandingId{ruleId: ruleId, markerName: markerName}, nil
}

// Under standingLock, after dropping the spent and aged markers: the id a standing filing of the effect key takes,
// with the Signed bytes to post again first, none for none, or answered where the view holds the marker's rule in
// force or pending. The marker's id where the view holds no rule under it, its kept bytes, else those of a statement
// still pending under it; with no marker, or one the view holds spent (withdrawn or void), the id and bytes of a
// statement of the effect still pending that the view holds nothing under, else 32 random bytes, kept in a new marker
// before any act. A marker or a pending record that does not read refuses, since a filing of the effect may be in
// flight.
func (self *BridgeFiler) takeStandingId(view *bridgeFileView, signedType bridge.SignedType, key [sha256.Size]byte, markerName string) ([]byte, []byte, bool, error) {
	self.standingLock.Lock()
	defer self.standingLock.Unlock()
	self.pruneStandingMarkersWithLock(view)
	marker := &bridgeStandingMarker{}
	found, err := self.loadRecord(markerName, marker)
	if err != nil {
		return nil, nil, false, fmt.Errorf("%w: the standing filing's marker does not read: %w", ErrSidecarEffectNotDone, err)
	}
	// a marker of an id no statement can carry (bridgeLogStatementOf) names no filing, and is written over
	if found && len(marker.RuleId) == bridgeRuleIdByteCount {
		held, err := view.ownRule(marker.RuleId)
		switch {
		case err != nil:
			return nil, nil, false, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
		case held == nil:
			// pending, posted and not yet followed, or never filed
			signed := marker.Signed
			if len(signed) == 0 {
				// a kill between the act's pending record and the marker: what it left pending, if anything
				if signed, _, err = self.pendingStandingStatement(view, signedType, marker.RuleId, key); err != nil {
					return nil, nil, false, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
				}
			}
			return bytes.Clone(marker.RuleId), signed, false, nil
		case held.Withdrawn == nil && !held.Void:
			return bytes.Clone(marker.RuleId), nil, true, nil
		}
		// spent: a filing of the effect now is a new rule, under a new id
	}
	signed, ruleId, err := self.pendingStandingStatement(view, signedType, nil, key)
	if err != nil {
		return nil, nil, false, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
	}
	if ruleId == nil {
		ruleId = make([]byte, bridgeRuleIdByteCount)
		if _, err := io.ReadFull(self.random, ruleId); err != nil {
			return nil, nil, false, fmt.Errorf("%w: no randomness for a rule id: %w", ErrSidecarEffectNotDone, err)
		}
	}
	kept := &bridgeStandingMarker{Version: bridgeFileRecordVersion, RuleId: ruleId, Signed: signed, WrittenMs: self.clock.Now().UnixMilli()}
	if err := self.saveRecord(markerName, kept); err != nil {
		return nil, nil, false, fmt.Errorf("%w: the standing filing's marker: %w", ErrSidecarEffectNotDone, err)
	}
	return bytes.Clone(ruleId), signed, false, nil
}

// Keeps the Signed bytes a standing filing's act signed in its marker, with the time, so an exposure asked again posts
// them before it signs anew: under standingLock, and only while the marker names ruleId, since another filing may have
// found it spent and drawn another. An act that signed nothing leaves the marker as it was. A store that does not take
// them is logged: an exposure asked again then files anew under the marker's id, which readers hold once.
func (self *BridgeFiler) keepStandingSigned(markerName string, ruleId []byte, signed [][]byte) {
	if len(signed) != 1 {
		return
	}
	self.standingLock.Lock()
	defer self.standingLock.Unlock()
	marker := &bridgeStandingMarker{}
	if found, err := self.loadRecord(markerName, marker); err != nil || !found || !bytes.Equal(marker.RuleId, ruleId) {
		return
	}
	marker.Signed, marker.WrittenMs = bytes.Clone(signed[0]), self.clock.Now().UnixMilli()
	if err := self.saveRecord(markerName, marker); err != nil {
		self.log.Warningf("[bridge]a standing filing's statement was not kept in its marker: %v", err)
	}
}

// Drops each standing filing's marker whose rule the view holds withdrawn or void, which no later filing of the id can
// change, and each kept StandingMarkerKeepTimeout past its newest filing. Called with standingLock held. A store that
// does not list or remove is logged: a marker kept longer gives its effect the same id, which readers hold once.
func (self *BridgeFiler) pruneStandingMarkersWithLock(view *bridgeFileView) {
	names, err := self.recordNames(bridgeFileStandingPrefix)
	if err != nil {
		self.log.Warningf("[bridge]the standing filings' markers do not list: %v", err)
		return
	}
	nowMs := self.clock.Now().UnixMilli()
	keepMs := self.settings.StandingMarkerKeepTimeout.Milliseconds()
	for _, name := range names {
		marker := &bridgeStandingMarker{}
		if found, err := self.loadRecord(name, marker); err != nil || !found {
			continue
		}
		spent := false
		if held, err := view.ownRule(marker.RuleId); err == nil && held != nil {
			spent = held.Withdrawn != nil || held.Void
		}
		if !spent && (keepMs <= 0 || nowMs-marker.WrittenMs < keepMs) {
			continue
		}
		if err := self.removeRecord(name); err != nil {
			self.log.Warningf("[bridge]a standing filing's marker was not dropped: %v", err)
		}
	}
}

// Drops each standing filing's marker naming ruleId, under standingLock, once Close withdrew the rule or tried to: Close
// found the rule in the view, which from then on answers its effect asked again, by the rule in force or, withdrawn,
// by a new one; a marker it left would name the withdrawn id until a filing found it spent or it aged out, past which the
// rows may drop the id. A store that does not list or remove is logged: the next standing filing's pass drops it.
func (self *BridgeFiler) spendStandingMarkers(ruleId []byte) {
	self.standingLock.Lock()
	defer self.standingLock.Unlock()
	names, err := self.recordNames(bridgeFileStandingPrefix)
	if err != nil {
		self.log.Warningf("[bridge]the standing filings' markers do not list: %v", err)
		return
	}
	for _, name := range names {
		marker := &bridgeStandingMarker{}
		if found, err := self.loadRecord(name, marker); err != nil || !found || !bytes.Equal(marker.RuleId, ruleId) {
			continue
		}
		if err := self.removeRecord(name); err != nil {
			self.log.Warningf("[bridge]a standing filing's marker was not dropped: %v", err)
		}
	}
}

// A statement in the sidecar's pending records, signed and not yet seen landed, that files a rule of signedType for
// this host: the one under ruleId where it is set, else one under an id the view holds nothing under whose body, opened
// under the config keys held, has the effect key and carries no approval. Its Signed bytes and its rule id; nil for
// none. A record that does not parse, or a body that does not open here, is passed over.
func (self *BridgeFiler) pendingStandingStatement(view *bridgeFileView, signedType bridge.SignedType, ruleId []byte, key [sha256.Size]byte) ([]byte, []byte, error) {
	pendings, err := self.args.Sidecar.pendingStatements()
	if err != nil {
		return nil, nil, err
	}
	keys := self.args.Sidecar.configKeys()
	for _, pending := range pendings {
		rule, sealed := bridgePendingRule(pending.signed, signedType)
		if rule == nil || rule.Owner != view.self {
			continue
		}
		if ruleId != nil {
			if bytes.Equal(rule.RuleId, ruleId) {
				return bytes.Clone(pending.signed), bytes.Clone(rule.RuleId), nil
			}
			continue
		}
		if keys == nil || view.ledger.Rule(rule.RuleId) != nil {
			continue
		}
		var approval *bridge.BridgeApproval
		if signedType == bridge.SignedType_SIGNED_BRIDGE_ROUTE {
			routeBody := &bridge.BridgeRouteBody{}
			if _, err := OpenConfigBody(sealed.body, sealed.seal, keys.ConfigKeyAt, routeBody); err != nil {
				continue
			}
			approval, rule.Route = routeBody.GetApproval(), bridgeBodyWithoutApproval(routeBody)
		} else {
			mapBody := &bridge.BridgeMapBody{}
			if _, err := OpenConfigBody(sealed.body, sealed.seal, keys.ConfigKeyAt, mapBody); err != nil {
				continue
			}
			approval, rule.Map = mapBody.GetApproval(), bridgeBodyWithoutApproval(mapBody)
		}
		if approval != nil {
			continue
		}
		if held, ok := bridgeStandingEffectKey(rule); ok && held == key {
			return bytes.Clone(pending.signed), bytes.Clone(rule.RuleId), nil
		}
	}
	return nil, nil, nil
}

// A rule statement's sealed body and what it is bound to.
type bridgePendingSealed struct {
	body []byte
	seal *ConfigSealContext
}

// The rule a pending statement's Signed bytes file at id level, a BridgeRoute's or a BridgeMap's of signedType, with
// its sealed body; nil for bytes that are no such statement.
func bridgePendingRule(signedBytes []byte, signedType bridge.SignedType) (*BridgeLedgerRule, *bridgePendingSealed) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil || bridge.SignedType(signed.GetType()) != signedType {
		return nil, nil
	}
	rule := &BridgeLedgerRule{SignedType: signedType}
	var owner []byte
	var header *bridge.StatementHeader
	sealed := &bridgePendingSealed{}
	switch signedType {
	case bridge.SignedType_SIGNED_BRIDGE_ROUTE:
		route := &bridge.BridgeRoute{}
		if err := proto.Unmarshal(signed.GetBody(), route); err != nil {
			return nil, nil
		}
		rule.RuleId, owner, header, sealed.body = route.GetRouteId(), route.GetAdvertiser(), route.GetHeader(), route.GetSealedBody()
		for _, routeRuleId := range route.GetRouteRuleIds() {
			rule.RouteRuleIds = append(rule.RouteRuleIds, bytes.Clone(routeRuleId))
		}
	case bridge.SignedType_SIGNED_BRIDGE_MAP:
		statement := &bridge.BridgeMap{}
		if err := proto.Unmarshal(signed.GetBody(), statement); err != nil {
			return nil, nil
		}
		rule.RuleId, owner, header, sealed.body = statement.GetMapId(), statement.GetHost(), statement.GetHeader(), statement.GetSealedBody()
		rule.Expires = statement.GetExpires()
	default:
		return nil, nil
	}
	ownerId, err := IdFromBytes(owner)
	if err != nil || len(rule.RuleId) != bridgeRuleIdByteCount || header == nil {
		return nil, nil
	}
	rule.Owner, rule.RuleId = ownerId, bytes.Clone(rule.RuleId)
	sealed.seal = NewConfigSealContext(signedType, header)
	return rule, sealed
}

// This host's overlay address for its map: the ledger's, or one this run claims (§17.4's "the host's first map"),
// waiting for each claim to apply and reading the ledger again, since the first claim in log order wins.
func (self *bridgeRuleEffect) hostAddress(ctx context.Context, view *bridgeFileView) (netip.Addr, error) {
	if address := view.address(); address.IsValid() {
		self.address = address
		return address, nil
	}
	filer := self.filer
	for range max(1, filer.settings.AddressClaimAttemptCount) {
		plan, err := NewBridgeAddressPlan(view.block, view.ledger)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
		}
		proposed, err := view.policy.claim(plan, view.self, filer.random)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
		}
		next, err := filer.claimAddress(ctx, self.origin, view, view.self, proposed, 0)
		if err != nil {
			return netip.Addr{}, err
		}
		self.addressFiled = true
		view = next
		if address := view.address(); address.IsValid() {
			self.address = address
			return address, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%w: every address this host proposed was another's first", ErrSidecarEffectNotDone)
}

// Files sidecarId's BridgeAddress at ipv4 and answers the view once its entry applied. This host's own address, or,
// on a person's confirmed command from an admin's device, another admitted sidecar's (§17.8's BridgeAddress row, "the
// sidecar or an admin"): one for another sidecar_id from any other origin or device, for a sidecar no longer admitted,
// or a second for a host the ledger addresses, is refused before any act, as every verifier refuses it from a device
// that may not sign it. replaces is 0 for a first claim, or for a move the address the host holds, which the view names
// (bridgeFileView.replaced). ErrSidecarEffectNotDone wraps a refusal that proves nothing was filed.
func (self *BridgeFiler) claimAddress(ctx context.Context, origin *BridgeFileOrigin, view *bridgeFileView, sidecarId Id, ipv4 uint32, replaces uint32) (*bridgeFileView, error) {
	row, held := view.state.SidecarRow(sidecarId), view.ledger.Address(sidecarId)
	switch {
	case sidecarId != view.self && (origin.Act != SidecarActConfirmed || !view.signerAdmin()):
		return nil, fmt.Errorf("%w: %w: a BridgeAddress for another sidecar_id", ErrSidecarEffectNotDone, ErrBridgeFileRefused)
	case sidecarId != view.self && (row == nil || row.GetRevokedAt() != 0):
		return nil, fmt.Errorf("%w: %w: a BridgeAddress for no admitted sidecar", ErrSidecarEffectNotDone, ErrBridgeFileRefused)
	case (held != nil) != (replaces != 0) || held != nil && held.HostBits != replaces&0xffff:
		return nil, fmt.Errorf("%w: %w: a second BridgeAddress for an addressed host", ErrSidecarEffectNotDone, ErrBridgeFileRefused)
	}
	barrierKey := sidecarId.String()
	testHookBarrier("bridge_file.address.before", barrierKey)
	pins, err := self.fileSealed(ctx, origin, bridge.SignedType_SIGNED_BRIDGE_ADDRESS,
		&bridge.BridgeAddress{SidecarId: sidecarId.Bytes()}, &bridge.BridgeAddressBody{Ipv4: ipv4, Replaces: replaces})
	testHookBarrier("bridge_file.address.after", barrierKey)
	if err != nil {
		return nil, err
	}
	if len(pins) == 0 || pins[0] == nil {
		return nil, fmt.Errorf("%w: the address's entry is not known", ErrBridgeFileUncertain)
	}
	waitCtx, cancel := context.WithTimeout(ctx, self.settings.AddressLandTimeout)
	defer cancel()
	if _, err := self.args.Config.WaitFor(waitCtx, pins[0].GetVersion()); err != nil {
		return nil, fmt.Errorf("%w: the address's entry did not apply: %w", ErrBridgeFileUncertain, err)
	}
	return self.view(ctx)
}

// Signs and posts one statement whose body seals to the config's current generation, as origin's act. Answers the
// entries. A refusal before or at the post wraps ErrSidecarEffectNotDone, since nothing was sequenced; a lost answer
// leaves the statement pending, the same bytes posting again.
func (self *BridgeFiler) fileSealed(ctx context.Context, origin *BridgeFileOrigin, signedType bridge.SignedType, statement proto.Message, body proto.Message) ([]*bridge.AuthPin, error) {
	act, err := self.statementAct(ctx, origin, signedType, statement, body)
	if err != nil {
		return nil, err
	}
	return self.runAct(ctx, act, origin)
}

// One statement as origin's act, not yet run: its body, nil for a bodiless one, sealed to the config's current
// generation. A refusal wraps ErrSidecarEffectNotDone, since nothing was signed.
func (self *BridgeFiler) statementAct(ctx context.Context, origin *BridgeFileOrigin, signedType bridge.SignedType, statement proto.Message, body proto.Message) (*sidecarAct, error) {
	act, err := self.args.Sidecar.newAct(origin.Act)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
	}
	if body == nil {
		if err := act.Add(signedType, statement); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
		}
		return act, nil
	}
	repoKey, err := self.sealKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
	}
	err = act.AddSealed(signedType, statement, func(header *bridge.StatementHeader, withHeader proto.Message) error {
		sealed, err := SealConfigBody(repoKey, NewConfigSealContext(signedType, header), body, self.random)
		if err != nil {
			return err
		}
		field := withHeader.ProtoReflect().Descriptor().Fields().ByName("sealed_body")
		if field == nil {
			return fmt.Errorf("%s carries no sealed body", signedType)
		}
		withHeader.ProtoReflect().Set(field, protoreflect.ValueOfBytes(sealed))
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
	}
	return act, nil
}

// Runs an act and maps its answer: a refusal proves nothing was sequenced; a pending statement may still land.
func (self *BridgeFiler) runAct(ctx context.Context, act *sidecarAct, origin *BridgeFileOrigin) ([]*bridge.AuthPin, error) {
	pins, err := act.Run(ctx, origin.Check)
	switch {
	case err == nil:
		return pins, nil
	case errors.Is(err, ErrSidecarActPending):
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileUncertain, err)
	}
	return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
}

// What the filer owes RECORD.md for one filing (the file's comment): its route entry, as RecordRouteArgs holds one, and
// the run binding and ids its header carries. JSON in the filer's store under route/<opened|closed>-<id in hex>, a
// route's or map's rule id or a forward's grant id: kept before the filing's act, dropped once its entry is appended or
// the filing proves nothing filed, so a kill between a filing landing and its entry leaves it for AppendOwedRoutes.
type bridgeRouteOwed struct {
	Version int `json:"version"`
	// RecordRouteArgs's fields
	Event           uint32   `json:"event"`
	Kind            uint32   `json:"kind"`
	RuleId          []byte   `json:"rule_id,omitempty"`
	TargetSidecarId *Id      `json:"target_sidecar_id,omitempty"`
	TargetPort      uint32   `json:"target_port,omitempty"`
	Cidrs           []string `json:"cidrs,omitempty"`
	ExpiresMillis   int64    `json:"expires_millis,omitempty"`
	ApprovalId      *Id      `json:"approval_id,omitempty"`
	Reason          uint32   `json:"reason,omitempty"`
	// the entry's header
	RunId    *Id    `json:"run_id,omitempty"`
	AgentId  *Id    `json:"agent_id,omitempty"`
	ActionId []byte `json:"action_id,omitempty"`
	GrantId  []byte `json:"grant_id,omitempty"`
	// when the filer kept it, before its filing's act
	WrittenMs int64 `json:"written_ms"`
}

// An owed entry for event, bound to origin's run.
func newBridgeRouteOwed(origin *BridgeFileOrigin, event uint32) *bridgeRouteOwed {
	owed := &bridgeRouteOwed{Version: bridgeFileRecordVersion, Event: event}
	if origin.RunId != nil {
		runId := *origin.RunId
		owed.RunId = &runId
	}
	if origin.AgentId != nil {
		agentId := *origin.AgentId
		owed.AgentId = &agentId
	}
	return owed
}

// Its name in the filer's store.
func (self *bridgeRouteOwed) name() string {
	event := "opened"
	if self.Event == bridgeRouteRecordClosed {
		event = "closed"
	}
	id := self.RuleId
	if self.Kind == bridgeRouteRecordForward {
		id = self.GrantId
	}
	return bridgeFileRoutePrefix + event + "-" + hex.EncodeToString(id)
}

// Whether owed's filing shows in view: for a route or a map, its rule held as this host's, and withdrawn for a closing;
// for a forward, its grant held or spent, and no longer standing for a closing.
func (self *bridgeFileView) routeLanded(owed *bridgeRouteOwed) bool {
	switch owed.Kind {
	case bridgeRouteRecordRoute, bridgeRouteRecordMap:
		rule, err := self.ownRule(owed.RuleId)
		if err != nil || rule == nil {
			return false
		}
		return owed.Event == bridgeRouteRecordOpened || rule.Withdrawn != nil
	case bridgeRouteRecordForward:
		acl, err := self.state.Acl()
		if err != nil {
			return false
		}
		standing := acl.grantRule(owed.GrantId) != nil
		if owed.Event == bridgeRouteRecordOpened {
			return standing || acl.spentGrant(owed.GrantId) != nil
		}
		return !standing
	}
	return false
}

// Keeps owed in the filer's store before its filing's act. An error refuses the filing, since nothing was filed.
func (self *BridgeFiler) oweRoute(owed *bridgeRouteOwed) error {
	owed.WrittenMs = self.clock.Now().UnixMilli()
	return self.saveRecord(owed.name(), owed)
}

// Appends the entry owed for a filing that landed and drops it, under owedLock so two passes append it once; one the
// store no longer keeps was appended already. A record that does not take it leaves it owed, logged, and one that can
// never be built is dropped, logged.
func (self *BridgeFiler) payRoute(owed *bridgeRouteOwed) {
	self.owedLock.Lock()
	defer self.owedLock.Unlock()
	name := owed.name()
	kept := &bridgeRouteOwed{}
	if found, err := self.loadRecord(name, kept); err != nil || !found {
		if err != nil {
			self.log.Warningf("[bridge]an owed route entry does not read, and stays owed: %v", err)
		}
		return
	}
	body, err := NewRecordRouteBody(&RecordRouteArgs{
		Event: kept.Event, Kind: kept.Kind, RuleId: kept.RuleId, TargetSidecarId: kept.TargetSidecarId, TargetPort: kept.TargetPort,
		Cidrs: kept.Cidrs, ExpiresMillis: kept.ExpiresMillis, ApprovalId: kept.ApprovalId, Reason: kept.Reason,
	})
	if err != nil {
		self.log.Warningf("[bridge]a route entry was not built, and is dropped: %v", err)
		self.dropRoute(name)
		return
	}
	writer, err := self.records()
	if err == nil {
		_, err = writer.Append(&RecordDraft{
			Kind:      RecordKindRoute,
			Source:    RecordSourceObserved,
			RunId:     kept.RunId,
			NoSession: kept.RunId == nil,
			AgentId:   kept.AgentId,
			ActionId:  bytes.Clone(kept.ActionId),
			GrantId:   bytes.Clone(kept.GrantId),
			Body:      body,
		})
	}
	if err != nil {
		self.log.Warningf("[bridge]the route entry was not appended, and stays owed: %v", err)
		return
	}
	self.dropRoute(name)
}

// Settles owed after its filing failed: dropped where the error proves nothing was filed, kept while the filing may
// still land.
func (self *BridgeFiler) settleRoute(owed *bridgeRouteOwed, err error) {
	if !errors.Is(err, ErrSidecarEffectNotDone) {
		return
	}
	self.owedLock.Lock()
	defer self.owedLock.Unlock()
	self.dropRoute(owed.name())
}

// Removes an owed entry under owedLock; a store that does not is logged, the entry appended again at worst.
func (self *BridgeFiler) dropRoute(name string) {
	if err := self.removeRecord(name); err != nil {
		self.log.Warningf("[bridge]an owed route entry was not dropped: %v", err)
	}
}

// Appends every route entry the filer owes whose filing shows in view, and drops each kept RouteOwedKeepTimeout or
// longer whose filing does not, since it can no longer land. A store that fails leaves the entries owed, logged.
func (self *BridgeFiler) appendOwedRoutes(view *bridgeFileView) {
	names, err := self.recordNames(bridgeFileRoutePrefix)
	if err != nil {
		self.log.Warningf("[bridge]the owed route entries do not list: %v", err)
		return
	}
	nowMs := self.clock.Now().UnixMilli()
	for _, name := range names {
		owed := &bridgeRouteOwed{}
		found, err := self.loadRecord(name, owed)
		if err != nil {
			self.log.Warningf("[bridge]an owed route entry does not read: %v", err)
			continue
		}
		switch {
		case !found:
		case view.routeLanded(owed):
			self.payRoute(owed)
		case self.settings.RouteOwedKeepTimeout.Milliseconds() <= nowMs-owed.WrittenMs:
			func() {
				self.owedLock.Lock()
				defer self.owedLock.Unlock()
				self.dropRoute(name)
			}()
		}
	}
}

// Appends every route entry the filer owes for a filing that has since landed, what a kill between a filing landing and
// its entry leaves, at the newest verified state (the file's comment). A host runs it at start, and each filing runs it
// first. An error where no state reads, the entries left owed.
func (self *BridgeFiler) AppendOwedRoutes(ctx context.Context) error {
	view, err := self.view(ctx)
	if err != nil {
		return err
	}
	self.appendOwedRoutes(view)
	return nil
}

// AppendOwedRoutes where the store keeps any, as each filing runs it first; a state that does not read leaves them.
func (self *BridgeFiler) payOwedRoutes(ctx context.Context) {
	if names, err := self.recordNames(bridgeFileRoutePrefix); err != nil || len(names) == 0 {
		return
	}
	if err := self.AppendOwedRoutes(ctx); err != nil {
		self.log.Warningf("[bridge]the owed route entries wait for a state: %v", err)
	}
}

// The record route entries go to.
func (self *BridgeFiler) records() (RecordWriter, error) {
	if self.args.Records != nil {
		return self.args.Records()
	}
	record, err := self.args.Sidecar.Record()
	if err != nil {
		return nil, err
	}
	return record.Writer(), nil
}

// One forward (§17.9, R-BRIDGE-6): a requested dial grant to one target sidecar's port, for one agent, which
// `ur bridge forward` and bridge_forward listen for locally and dial over the userspace stack.
type BridgeForwardRequest struct {
	Target Id
	// 6 TCP or 17 UDP, 0 taking TCP.
	Protocol uint32
	Port     uint32
	// The local port the forward listens on, which the request binds (QD-740); 0 for none.
	LocalPort uint32
	// How long the grant lives; 0 takes the requests rule's lifetime, 1 h by default (owner decision 74), or ExpiresAt.
	Lifetime time.Duration
	// When the grant ends, as a tool's call names it (RFC 3339), so the call made again asks the same end where a
	// lifetime from now would ask a later one each call, and finds the action its request was filed with
	// (forwardApprovalAction). In ms, any part of a ms rounded up so the grant never ends before the time asked. Zero
	// takes Lifetime; both set is refused, and so is an end not ahead.
	ExpiresAt time.Time
}

// The ms a forward's grant asks to end at, ExpiresAt's with any part of a ms rounded up, so the grant never ends
// before the time asked; 0 for none.
func bridgeForwardEndMs(expiresAt time.Time) int64 {
	if expiresAt.IsZero() {
		return 0
	}
	endMs := expiresAt.UnixMilli()
	if time.UnixMilli(endMs).Before(expiresAt) {
		endMs += 1
	}
	return endMs
}

// Files a forward's GrantActivate under the gate (the file's Forward row): its grant_id, or none under a standing grant
// that already covers it.
func (self *BridgeFiler) Forward(ctx context.Context, origin *BridgeFileOrigin, request *BridgeForwardRequest) (*BridgeFiling, error) {
	if err := bridgeFileCheckOrigin(origin); err != nil {
		return nil, err
	}
	grants := self.args.Grants
	if grants == nil {
		return nil, fmt.Errorf("%w: no grant filer", ErrBridgeFileRefused)
	}
	identity := self.args.Sidecar.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	if request == nil || request.Target == (Id{}) || request.Target == identity.SidecarId {
		return nil, fmt.Errorf("%w: a forward names another sidecar", ErrBridgeFileRefused)
	}
	self.payOwedRoutes(ctx)
	protocolName := map[uint32]string{0: "tcp", bridgeProtocolTcp: "tcp", bridgeProtocolUdp: "udp"}[request.Protocol]
	if protocolName == "" || request.Port == 0 || 65535 < request.Port || 65535 < request.LocalPort {
		return nil, fmt.Errorf("%w: a forward's protocol or port", ErrBridgeFileRefused)
	}
	now := self.clock.Now()
	expiresMs := bridgeForwardEndMs(request.ExpiresAt)
	switch {
	case expiresMs != 0 && request.Lifetime != 0:
		return nil, fmt.Errorf("%w: a forward's grant asks a lifetime or an end, not both", ErrBridgeFileRefused)
	case expiresMs != 0 && expiresMs <= now.UnixMilli():
		return nil, fmt.Errorf("%w: a forward's end that is not ahead", ErrBridgeFileRefused)
	case 0 < request.Lifetime:
		expiresMs = now.Add(request.Lifetime).UnixMilli()
	}
	destination := "sidecar:" + hex.EncodeToString(request.Target.Bytes())
	ask := &AclGrantRequest{
		Subject:    identity.SidecarId,
		GrantDst:   []string{destination},
		GrantAllow: []string{"dial"},
		ExpiresMs:  expiresMs,
		Detail: &protocol.CanonicalActionDetail{
			TargetPort: request.Port,
			GrantDst:   []string{destination + ":" + protocolName + ":" + strconv.FormatUint(uint64(request.Port), 10)},
		},
	}
	stored, err := grants.Action(ctx, &protocol.CanonicalAction{Kind: uint32(SidecarActionForward)}, ask, now)
	if err != nil {
		return nil, err
	}
	// A person may answer after a restart. The gate and the log verify the originally sealed bytes and deadline.
	if gate, err := self.args.Sidecar.ApprovalGate(); err == nil {
		stored, err = self.forwardApprovalAction(ctx, gate, origin, request, stored, ask.Detail, now)
		if err != nil {
			return nil, err
		}
	}
	return self.presentForward(ctx, origin, request, stored)
}

// Presents a forward's sealed action to the gate: its request is filed the first time, and its grant once that is
// approved.
func (self *BridgeFiler) presentForward(ctx context.Context, origin *BridgeFileOrigin, request *BridgeForwardRequest, stored *StoredCanonicalAction) (*BridgeFiling, error) {
	grants := self.args.Grants
	if grants == nil {
		return nil, fmt.Errorf("%w: no grant filer", ErrBridgeFileRefused)
	}
	grant := &aclGrantEffect{filer: grants, action: stored, confirm: self.confirmForwardGrant}
	effect := &bridgeForwardEffect{filer: self, inner: grant, origin: origin, request: request, action: stored}
	var detail *SidecarActionDetail
	if 0 < request.LocalPort {
		detail = &SidecarActionDetail{LocalPort: request.LocalPort}
	}
	action, err := self.newAction(origin, stored, effect, detail)
	if err != nil {
		return nil, err
	}
	grantId, err := self.authorize(ctx, origin, action)
	if err != nil {
		return nil, err
	}
	filing := &BridgeFiling{ApprovalId: effect.approvalId}
	if len(grantId) != 0 {
		filing.GrantId = grantId
	}
	return filing, nil
}

// A retry must present exactly the seal and absolute deadline the member reviewed. The local store is per network.
type bridgeForwardApproval struct {
	Version   int    `json:"version"`
	Canonical []byte `json:"canonical"`
	ExpiresMs int64  `json:"expires_ms"`
}

// The post's receipt lets the listener ask the follower to catch up immediately. Only a grant accepted on this
// chain can enable the listener, even if posting the statement returned success.
func (self *BridgeFiler) confirmForwardGrant(ctx context.Context, pin *bridge.AuthPin, signed, id []byte) error {
	if pin == nil || pin.GetVersion() == 0 || len(pin.GetChain()) != sha256.Size {
		return fmt.Errorf("%w: no receipt for the forward grant", ErrBridgeFileUncertain)
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.AddressLandTimeout)
	defer cancel()
	state, err := self.args.Config.WaitFor(ctx, pin.GetVersion())
	if err != nil {
		return fmt.Errorf("%w: waiting for the forward grant: %w", ErrBridgeFileUncertain, err)
	}
	if state == nil || !state.OnChain(pin) {
		return fmt.Errorf("%w: the forward receipt is off the verified log", ErrBridgeFileUncertain)
	}
	at, err := state.StateAt(pin)
	if err != nil {
		return fmt.Errorf("%w: checking the forward receipt: %w", ErrBridgeFileUncertain, err)
	}
	statementId, err := bridgeSignedStatementId(signed)
	if err != nil {
		return err
	}
	if n, held := at.ringFind(pin.GetVersion()+1, statementId); !held || n != pin.GetVersion() {
		return fmt.Errorf("%w: the receipt does not identify the accepted forward statement", ErrBridgeFileRefused)
	}
	acl, err := at.Acl()
	if err != nil || acl.grantRule(id) == nil {
		return fmt.Errorf("%w: the verified log does not hold the grant at the receipt", ErrBridgeFileRefused)
	}
	return nil
}

// The record of a forward's sealed action, by who asked for it and what they asked.
func bridgeForwardRecordName(subject []byte, origin *BridgeFileOrigin, request *BridgeForwardRequest) (string, error) {
	// Separate origins, users, run bindings, local listeners and requested lifetimes or ends, even when a remote port
	// matches. An end is keyed as the instant it names, in ms, so the same end named again finds this record whatever
	// zone it was written in, as a lifetime asked again does; a lifetime the caller worked out from an end would differ
	// at each call.
	keyed := *request
	keyed.ExpiresAt = time.Time{}
	intent, err := json.Marshal(struct {
		Subject        []byte
		Act            SidecarActOrigin
		RunId, AgentId *Id
		Risk           SidecarRisk
		Summary        string
		Request        BridgeForwardRequest
		EndMs          int64 `json:",omitempty"`
	}{
		Subject: subject,
		Act:     origin.Act,
		RunId:   origin.RunId,
		AgentId: origin.AgentId,
		Risk:    origin.AgentRisk,
		Summary: origin.Summary,
		Request: keyed,
		EndMs:   bridgeForwardEndMs(request.ExpiresAt),
	})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(intent)
	return bridgeFileForwardPrefix + hex.EncodeToString(digest[:]), nil
}

// Whether origin asked for request with exactly these sealed bytes.
func (self *BridgeFiler) askedForward(origin *BridgeFileOrigin, request *BridgeForwardRequest, stored *StoredCanonicalAction) (bool, error) {
	name, err := bridgeForwardRecordName(stored.Action.GetSubject(), origin, request)
	if err != nil {
		return false, err
	}
	self.forwardLock.Lock()
	defer self.forwardLock.Unlock()
	kept := &bridgeForwardApproval{}
	found, err := self.loadRecord(name, kept)
	return err == nil && found && bytes.Equal(kept.Canonical, stored.Bytes), err
}

// Reuses a matching forward request's sealed action until its deadline passes or a matching grant is withdrawn.
func (self *BridgeFiler) forwardApprovalAction(ctx context.Context, gate *ApprovalGate, origin *BridgeFileOrigin, request *BridgeForwardRequest, fresh *StoredCanonicalAction, detail *protocol.CanonicalActionDetail, now time.Time) (*StoredCanonicalAction, error) {
	name, err := bridgeForwardRecordName(fresh.Action.GetSubject(), origin, request)
	if err != nil {
		return nil, err
	}
	self.forwardLock.Lock()
	defer self.forwardLock.Unlock()
	kept := &bridgeForwardApproval{}
	found, err := self.loadRecord(name, kept)
	if err != nil {
		return nil, err
	}
	if found && now.UnixMilli() < kept.ExpiresMs && kept.ExpiresMs <= fresh.Action.GetExpiresMillis() {
		original, err := ParseStoredCanonicalAction(kept.Canonical)
		if err != nil {
			return nil, err
		}
		clear := proto.Clone(fresh.Action).(*protocol.CanonicalAction)
		clear.ExpiresMillis, clear.SealedDetail = kept.ExpiresMs, original.Action.GetSealedDetail()
		opened, err := self.args.Sidecar.OpenActionDetail(original)
		if err == nil && proto.Equal(original.Action, clear) && proto.Equal(opened, detail) {
			ended, err := self.forwardGrantWithdrawn(ctx, gate, origin, request.LocalPort, original)
			if err != nil {
				return nil, err
			}
			if !ended {
				return original, nil
			}
		}
	}
	// Bound the retained seals by the lifetime of the grants. Unreadable records never authorize a retry.
	if names, err := self.recordNames(bridgeFileForwardPrefix); err == nil {
		for _, expired := range names {
			record := &bridgeForwardApproval{}
			if exists, err := self.loadRecord(expired, record); err == nil && exists && record.ExpiresMs <= now.UnixMilli() {
				_ = self.removeRecord(expired)
			}
		}
	}
	err = self.saveRecord(name, &bridgeForwardApproval{Version: bridgeFileRecordVersion, Canonical: fresh.Bytes, ExpiresMs: fresh.Action.GetExpiresMillis()})
	return fresh, err
}

// Reports whether a matching approval's grant was spent and its rule is absent from the current policy, or this device
// withdrew it and the policy does not show that yet (bridgeForwardEffect.Stands), so the action the gate asks with now is
// the one it finds asked once the log shows it.
func (self *BridgeFiler) forwardGrantWithdrawn(ctx context.Context, gate *ApprovalGate, origin *BridgeFileOrigin, localPort uint32, action *StoredCanonicalAction) (bool, error) {
	if err := gate.inbox.ensureLoaded(); err != nil {
		return false, err
	}
	state := self.args.Config.State()
	if state == nil {
		return false, ErrBridgeFileNoState
	}
	acl, err := state.Acl()
	if err != nil {
		return false, err
	}
	var local *SidecarActionDetail
	if localPort != 0 {
		local = &SidecarActionDetail{LocalPort: localPort}
	}
	for _, candidate := range gate.inbox.candidates(action, local, origin.RunId, origin.AgentId) {
		id := AclGrantId(candidate.request.ApprovalId(), action.PayloadSha256())
		if acl.spentGrant(id[:]) == nil {
			continue
		}
		if acl.grantRule(id[:]) == nil {
			return true, nil
		}
		if stands, err := (&bridgeForwardEffect{filer: self}).Stands(ctx, nil, id[:]); err == nil && !stands {
			return true, nil
		}
	}
	return false, nil
}

// The grant component's effect for a forward, with the route entry beside it once a grant this run filed lands.
type bridgeForwardEffect struct {
	filer   *BridgeFiler
	inner   SidecarEffect
	origin  *BridgeFileOrigin
	request *BridgeForwardRequest
	action  *StoredCanonicalAction

	approvalId Id
}

// The grant component's Run, its route entry owed first for a grant the log does not hold yet and appended once it
// lands; a retry of a grant that landed files nothing and appends the entry a kill left owed.
func (self *bridgeForwardEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if len(effectKey) == 0 || !ok {
		return self.inner.Run(ctx, effectKey)
	}
	filer := self.filer
	self.approvalId = spend.ApprovalId
	grantId := AclGrantId(spend.ApprovalId, sha256.Sum256(spend.Action))
	if filer.args.Grants.held(grantId[:]) {
		filer.payOwedRoutes(ctx)
		return self.inner.Run(ctx, effectKey)
	}
	approvalId := spend.ApprovalId
	actionId := self.action.ActionId(approvalId)
	target := self.request.Target
	owed := newBridgeRouteOwed(self.origin, bridgeRouteRecordOpened)
	owed.Kind, owed.GrantId, owed.TargetSidecarId, owed.TargetPort = bridgeRouteRecordForward, grantId[:], &target, self.request.Port
	owed.ExpiresMillis, owed.ApprovalId, owed.ActionId = self.action.Action.GetExpiresMillis(), &approvalId, actionId[:]
	if err := filer.oweRoute(owed); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
	}
	grantRef, err := self.inner.Run(ctx, effectKey)
	if err != nil {
		filer.settleRoute(owed, err)
		return grantRef, err
	}
	filer.payRoute(owed)
	return grantRef, nil
}

// Closes a forward's grant or one of this host's rules by its id (the file's Close row): a BridgeWithdraw that drains,
// or resets with reset, or a GrantRevoke. Neither widens reach, so neither takes an approval, from any mode (§5.8).
func (self *BridgeFiler) Close(ctx context.Context, origin *BridgeFileOrigin, id []byte, reset bool) (*BridgeFiling, error) {
	if err := bridgeFileCheckOrigin(origin); err != nil {
		return nil, err
	}
	if len(id) != sha256.Size {
		return nil, fmt.Errorf("%w: an id of %d bytes", ErrBridgeFileRefused, len(id))
	}
	view, err := self.view(ctx)
	if err != nil {
		return nil, err
	}
	self.appendOwedRoutes(view)
	rule, err := view.ownRule(id)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, errBridgeFileNotOwn)
	}
	if rule != nil {
		if rule.Withdrawn != nil {
			return nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, errBridgeFileWithdrawn)
		}
		mode := bridge.BridgeWithdrawMode_BRIDGE_WITHDRAW_MODE_DRAIN
		if reset {
			mode = bridge.BridgeWithdrawMode_BRIDGE_WITHDRAW_MODE_RESET
		}
		owed := newBridgeRouteOwed(origin, bridgeRouteRecordClosed)
		owed.Kind, owed.RuleId, owed.TargetSidecarId, owed.Reason = bridgeRouteRecordRoute, bytes.Clone(id), &view.self, bridgeRouteRecordWithdrawn
		if rule.SignedType == bridge.SignedType_SIGNED_BRIDGE_MAP {
			owed.Kind = bridgeRouteRecordMap
		}
		// bodiless, so it never waits on a seal (§17.8)
		act, err := self.statementAct(ctx, origin, bridge.SignedType_SIGNED_BRIDGE_WITHDRAW, &bridge.BridgeWithdraw{RuleId: bytes.Clone(id), Mode: mode}, nil)
		if err != nil {
			return nil, err
		}
		if err := self.oweRoute(owed); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, err)
		}
		pins, err := self.runAct(ctx, act, origin)
		// the view that found the rule answers its effect asked again from here, in force or withdrawn
		self.spendStandingMarkers(id)
		if err != nil {
			self.settleRoute(owed, err)
			return nil, err
		}
		self.payRoute(owed)
		self.awaitWithdraw(ctx, pins)
		return &BridgeFiling{RuleId: bytes.Clone(id)}, nil
	}

	acl, err := view.state.Acl()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileNoState, err)
	}
	grant := acl.grantRule(id)
	if grant == nil || !acl.grantSubjectIs(grant, view.self) ||
		!(grant.allows(protocol.AclAction_ACL_ACTION_DIAL) || grant.allows(protocol.AclAction_ACL_ACTION_ROUTE)) {
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, errBridgeFileNotHeld)
	}
	if self.args.Grants == nil {
		return nil, fmt.Errorf("%w: no grant filer", ErrBridgeFileRefused)
	}
	owed := newBridgeRouteOwed(origin, bridgeRouteRecordClosed)
	owed.Kind, owed.GrantId, owed.Reason = bridgeRouteRecordForward, bytes.Clone(id), bridgeRouteRecordRevoked
	if err := self.oweRoute(owed); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, err)
	}
	if err := self.args.Grants.Revoke(ctx, id, origin.Act, origin.Check); err != nil {
		if !errors.Is(err, ErrSidecarActPending) {
			// refused, or nothing signed: the revocation never lands
			self.settleRoute(owed, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err))
		}
		return nil, err
	}
	self.payRoute(owed)
	return &BridgeFiling{GrantId: bytes.Clone(id)}, nil
}

// Waits up to AddressLandTimeout for a posted withdrawal to reach this host's own view, so the exposure asked again
// right after its close is judged by it (bridgeRuleEffect.Ended). The withdrawal stands either way.
func (self *BridgeFiler) awaitWithdraw(ctx context.Context, pins []*bridge.AuthPin) {
	if len(pins) == 0 || pins[0] == nil {
		return
	}
	waitCtx, cancel := context.WithTimeout(ctx, self.settings.AddressLandTimeout)
	defer cancel()
	if _, err := self.args.Config.WaitFor(waitCtx, pins[0].GetVersion()); err != nil && self.log.V(1).Enabled() {
		self.log.Infof("[bridge]the withdrawal at %d is posted and has not reached this host's view: %v", pins[0].GetVersion(), err)
	}
}

// Files this host's BridgeAddress (the file's ClaimAddress row): at address, which must lie in the block's lower /17 and
// be free (ValidateBridgeAddress), or, invalid, at the allocator's draw. A person's command alone, never an agent's or a
// hook's: an agent's host is addressed only by its approved first map.
func (self *BridgeFiler) ClaimAddress(ctx context.Context, origin *BridgeFileOrigin, address netip.Addr) (*BridgeFiling, error) {
	if err := bridgeFileCheckOrigin(origin); err != nil {
		return nil, err
	}
	if origin.Act == SidecarActMcp || origin.Act == SidecarActHook {
		return nil, fmt.Errorf("%w: %w: an address is claimed by a person's command", ErrBridgeFileRefused, ErrSidecarActMode)
	}
	identity := self.args.Sidecar.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	return self.fileAddress(ctx, origin, identity.SidecarId, address)
}

// Files another admitted sidecar's BridgeAddress as an admin (§17.4's assignment by an admin; §17.8's BridgeAddress row,
// "the sidecar or an admin"): at address, in the block's lower /17 and free, or, invalid, at the allocator's draw. A
// person's confirmed command on an admin's device alone: from MCP, a hook or an unconfirmed call, from a device that is
// no admin's, for a sidecar that is not admitted, or for one the ledger addresses already, it is refused before any act,
// but where that one's address lies outside its first role's range and addresses move in the network: then it is a move,
// which an admin files for a device that is off (bridge_address_move.go). This host's own address is ClaimAddress's.
func (self *BridgeFiler) AssignAddress(ctx context.Context, origin *BridgeFileOrigin, sidecarId Id, address netip.Addr) (*BridgeFiling, error) {
	if err := bridgeFileCheckOrigin(origin); err != nil {
		return nil, err
	}
	if origin.Act != SidecarActConfirmed {
		return nil, fmt.Errorf("%w: %w: an admin assigns an address by a person's confirmed command", ErrBridgeFileRefused, ErrSidecarActMode)
	}
	identity := self.args.Sidecar.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	if sidecarId == (Id{}) || sidecarId == identity.SidecarId {
		return nil, fmt.Errorf("%w: an admin assigns another sidecar's address, and this host claims its own", ErrBridgeFileRefused)
	}
	return self.fileAddress(ctx, origin, sidecarId, address)
}

// Files sidecarId's BridgeAddress at address or the allocator's draw (ClaimAddress, AssignAddress, MoveAddress), its
// rules claimAddress's, and answers the address the ledger then holds for it.
func (self *BridgeFiler) fileAddress(ctx context.Context, origin *BridgeFileOrigin, sidecarId Id, address netip.Addr) (*BridgeFiling, error) {
	view, err := self.view(ctx)
	if err != nil {
		return nil, err
	}
	if view.block == nil {
		return nil, fmt.Errorf("%w: the network has no block yet", ErrBridgeFileNoState)
	}
	plan, err := NewBridgeAddressPlan(view.block, view.ledger)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileNoState, err)
	}
	replaces, err := view.replaced(sidecarId)
	if err != nil {
		return nil, err
	}
	var ipv4 uint32
	if address.IsValid() {
		var ok bool
		if ipv4, ok = bridgeIpv4Of(address); !ok {
			return nil, fmt.Errorf("%w: %w: an address that is no IPv4", ErrBridgeFileRefused, ErrBridgeAddressInvalid)
		}
		if err := view.policy.mayChooseAddress(plan, sidecarId, ipv4); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, err)
		}
	} else if replaces != 0 {
		if ipv4, err = view.drawMove(plan, sidecarId, self.random); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, err)
		}
	} else if ipv4, err = view.policy.claim(plan, sidecarId, self.random); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, err)
	}
	if replaces != 0 && !view.mayLeave(sidecarId, ipv4) {
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, ErrBridgeAddressMovesHeld)
	}
	next, err := self.claimAddress(ctx, origin, view, sidecarId, ipv4, replaces)
	if err != nil {
		return nil, err
	}
	held := next.addressOf(sidecarId)
	if held != bridgeAddressOf(ipv4) {
		// another claim came first in log order (§17.4)
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, ErrBridgeAddressTaken)
	}
	return &BridgeFiling{Address: held, AddressFiled: true}, nil
}

// A paired device's reach answer (Sidecar.IslandPairReach) as the compile and PairedRoutes take it: its address,
// derivation and routes, its sockets left out, every field still to check (bridge_community_paired.go). Nil for none.
func BridgePairedPeerOf(peerId Id, reach *PairReach) *BridgePairedPeer {
	if reach == nil {
		return nil
	}
	return &BridgePairedPeer{
		SidecarId: peerId, Address: reach.Address, Derivation: reach.Derivation, Routes: slices.Clone(reach.Routes),
		ForwardDelegationId: bytes.Clone(reach.ForwardDelegationId), ForwardKeySha256: bytes.Clone(reach.ForwardKeySha256),
	}
}

// The compile's settings for paired devices' answers (BridgeFilerSettings.Compile).
func (self *BridgeFiler) compileSettings() *BridgeCompileSettings {
	if self.settings.Compile != nil {
		return self.settings.Compile
	}
	return DefaultBridgeCompileSettings()
}

// What the view makes of paired devices' answers, as the compile does at its state (bridge_community_paired.go): those
// of sidecars it admits with bit 5, standing, in pairing order. This host's own answer is none of them.
func (self *BridgeFiler) pairedRoutes(view *bridgeFileView, peers []*BridgePairedPeer) ([]*BridgePairedRoute, error) {
	acl, err := view.state.Acl()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileNoState, err)
	}
	var local *AclLocalPolicy
	if self.args.AclLocal != nil {
		local = self.args.AclLocal()
	}
	t := view.state.TimeMs()
	settings := self.compileSettings()
	classifier := bridgeCompiler{acl: acl, aclLocal: local, t: t, now: time.UnixMilli(t), settings: settings}
	answers, _ := bridgePairedAnswers(peers)
	answers = slices.DeleteFunc(answers, func(peer *BridgePairedPeer) bool { return peer.SidecarId == view.self })
	candidates := bridgePairedCandidates(view.state, acl, answers, t)
	island := newBridgePairedIsland(view.state, bridgePairedBlocks(view.block, t), view.ledger, settings.PairedRouteMaxCount, classifier.ruleInForce)
	return island.check(candidates), nil
}

// Whether this host is the island's Owner's device at the view's state: an admin's device, standing, whose member is an
// Owner, as §17.4's meet row has the move filed.
func (self *bridgeFileView) ownerDevice() bool {
	row, standing := self.state.standingSidecar(self.self, self.state.TimeMs())
	if !standing {
		return false
	}
	memberId, untagged := configRowMember(row)
	return untagged && self.state.Member(memberId).GetRole() == bridge.MemberRole_MEMBER_ROLE_OWNER && self.signerAdmin()
}

// What the bridge routes of the devices this island is paired with at the newest verified state, as its compile does
// (bridge_community_paired.go): each answer's checked address, the routes it gives, and what is dropped or met, for ur
// bridge's listing. A read that files nothing; none on Pro and Team, where no device is paired.
func (self *BridgeFiler) PairedRoutes(ctx context.Context, peers []*BridgePairedPeer) ([]*BridgePairedRoute, error) {
	view, err := self.view(ctx)
	if err != nil {
		return nil, err
	}
	if !view.policy.community() {
		return []*BridgePairedRoute{}, nil
	}
	return self.pairedRoutes(view, peers)
}

// A meeting's move (§17.4's meet row): the sidecar of this island whose address a paired device's derived address
// meets, the greater sidecar_id of the two, from the derivation it holds to its next free one.
type BridgeAddressMove struct {
	SidecarId Id
	// The paired device whose address it meets.
	PeerId Id
	// The derivation it holds, -1 for an address that is none of its derivations, and the one it moves to.
	From int
	To   int
	// Its address now and the one it would hold, in the block in force.
	FromAddress netip.Addr
	ToAddress   netip.Addr
}

// Settles a meeting as §17.4's meet row has it (the file's SettleAddressMeeting row), peer being the paired device's
// reach answer as the pairing route verified it: where its checked address meets a live sidecar of this island whose
// sidecar_id is the greater, the move of that sidecar to its next derivation that the ledger leaves free, filed as the
// island's admin assignment from its Owner's device by a person's confirmed command. Refused before any act on Pro and
// Team, from any other origin or device, for a peer this island does not hold paired or whose answer is refused, for
// no meeting, a meeting with a released address or another paired device, and where the peer's id is the greater, its
// own island moving it. Held: it files nothing, and answers the move it would file with ErrBridgeAddressMoveHeld.
func (self *BridgeFiler) SettleAddressMeeting(ctx context.Context, origin *BridgeFileOrigin, peer *BridgePairedPeer) (*BridgeAddressMove, error) {
	if err := bridgeFileCheckOrigin(origin); err != nil {
		return nil, err
	}
	if origin.Act != SidecarActConfirmed {
		return nil, fmt.Errorf("%w: %w: an address meeting is settled by a person's confirmed command", ErrBridgeFileRefused, ErrSidecarActMode)
	}
	if peer == nil {
		return nil, fmt.Errorf("%w: no paired device", ErrBridgeFileRefused)
	}
	view, err := self.view(ctx)
	if err != nil {
		return nil, err
	}
	switch {
	case !view.policy.community():
		return nil, fmt.Errorf("%w: an address meets a paired device's on Community alone", ErrBridgeFileRefused)
	case !view.ownerDevice():
		return nil, fmt.Errorf("%w: a meeting's move is the island's Owner's device's", ErrBridgeFileRefused)
	}
	routes, err := self.pairedRoutes(view, []*BridgePairedPeer{peer})
	if err != nil {
		return nil, err
	}
	if len(routes) != 1 {
		return nil, fmt.Errorf("%w: not a device this island is paired with", ErrBridgeFileRefused)
	}
	route := routes[0]
	meeting := route.Meeting
	switch {
	case route.Refused != nil:
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, route.Refused)
	case meeting == nil:
		return nil, fmt.Errorf("%w: the paired device's address meets no sidecar of this island", ErrBridgeFileRefused)
	case meeting.Paired:
		return nil, fmt.Errorf("%w: two paired devices meet: each one's own island moves it", ErrBridgeFileRefused)
	case meeting.Released:
		return nil, fmt.Errorf("%w: a released address moves nowhere: it frees when its tombstone runs out", ErrBridgeFileRefused)
	case meeting.MoverId != meeting.HolderId:
		return nil, fmt.Errorf("%w: the paired device's sidecar_id is the greater: its own island moves it", ErrBridgeFileRefused)
	case view.block == nil:
		return nil, fmt.Errorf("%w: the network has no block yet", ErrBridgeFileNoState)
	}
	held := view.ledger.Address(meeting.HolderId)
	if held == nil {
		return nil, fmt.Errorf("%w: the sidecar holds no address", ErrBridgeFileRefused)
	}
	plan, err := NewBridgeAddressPlan(view.block, view.ledger)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileNoState, err)
	}
	networkId := view.state.NetworkId()
	from, err := CommunityBridgeDerivationOf(networkId, meeting.HolderId, held.HostBits)
	if err != nil {
		from = -1
	}
	move := &BridgeAddressMove{SidecarId: meeting.HolderId, PeerId: route.SidecarId, From: from, To: -1, FromAddress: view.addressOf(meeting.HolderId)}
	for i := from + 1; i < CommunityBridgeDerivationCount; i += 1 {
		hostBits, err := CommunityBridgeAddress(networkId, meeting.HolderId, i)
		if err == nil && hostBits != held.HostBits && plan.lowerHostFree(hostBits) {
			move.To, move.ToAddress = i, bridgeAddressOf(plan.block.address|hostBits)
			break
		}
	}
	if move.To < 0 {
		return nil, fmt.Errorf("%w: %w: no derivation of the sidecar is free past the one it holds", ErrBridgeFileRefused, ErrBridgeAddressesExhausted)
	}
	// the move would file here, as AssignAddress files, with the old address draining: held (the file's comment)
	return move, fmt.Errorf("%w: %w", ErrBridgeFileRefused, ErrBridgeAddressMoveHeld)
}

// One subject's egress spec (§17.9): auto, exits through the sidecars named or tagged, or none.
type BridgeEgressRequest struct {
	Subject Id
	Mode    bridge.BridgeEgressMode
	// Under exits, the exits by id or their tag, not both.
	ExitSidecarIds []Id
	ExitTagId      Id
	// Under exits, whether the subject's devices must keep default egress on (QD-1053), sealed in the exits body.
	RequireDefaultEgress bool
	// An enclave leaving none after it took tainted input there (DESIGN-COMPUTE §7.10, §16.3's field 49), from its
	// daemon's flag: the action is version 5's, its card saying so. Never with the requirement, which version 5 never
	// sets.
	TookTainted bool
	// The enclave sponsor's current review, where one was required. Called
	// only for a new signature, never when reconciling an existing filing.
	recheck func(context.Context) error
}

// The statement and the body an egress spec files: the mode in the clear, and under exits only a sealed body, nil
// under auto and none, which never wait on a seal, the requirement of default egress among its fields (QD-1053), which
// auto and none refuse. Exits named twice, an exit of zero, or more exits than the ledger's settings allow (nil, the
// defaults), are refused, as the readers void such a body.
func bridgeEgressStatement(request *BridgeEgressRequest, settings *BridgeLedgerSettings) (*bridge.BridgeEgress, *bridge.BridgeEgressBody, error) {
	if request == nil || request.Subject == (Id{}) {
		return nil, nil, fmt.Errorf("%w: an egress spec names its subject", ErrBridgeFileRefused)
	}
	statement := &bridge.BridgeEgress{Subject: request.Subject.Bytes(), Mode: request.Mode}
	if request.TookTainted && (request.RequireDefaultEgress || request.Mode == bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE) {
		return nil, nil, fmt.Errorf("%w: field 49 is an enclave's leaving none, never with the requirement", ErrBridgeFileRefused)
	}
	switch request.Mode {
	case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE:
		if len(request.ExitSidecarIds) != 0 || request.ExitTagId != (Id{}) {
			return nil, nil, fmt.Errorf("%w: exits under mode %s", ErrBridgeFileRefused, request.Mode)
		}
		if request.RequireDefaultEgress {
			return nil, nil, fmt.Errorf("%w: default egress required under mode %s", ErrBridgeFileRefused, request.Mode)
		}
		return statement, nil, nil
	case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS:
		if (len(request.ExitSidecarIds) == 0) == (request.ExitTagId == (Id{})) {
			return nil, nil, fmt.Errorf("%w: exits names its sidecars or one tag, not both", ErrBridgeFileRefused)
		}
		if bridgeLedgerSettingsOrDefault(settings).BodyListMaxCount < len(request.ExitSidecarIds) {
			return nil, nil, fmt.Errorf("%w: %d exits", ErrBridgeFileRefused, len(request.ExitSidecarIds))
		}
		body := &bridge.BridgeEgressBody{RequireDefaultEgress: request.RequireDefaultEgress}
		for i, exitId := range request.ExitSidecarIds {
			if exitId == (Id{}) || slices.Contains(request.ExitSidecarIds[:i], exitId) {
				return nil, nil, fmt.Errorf("%w: an exit of zero or named twice", ErrBridgeFileRefused)
			}
			body.ExitSidecarIds = append(body.ExitSidecarIds, exitId.Bytes())
		}
		if request.ExitTagId != (Id{}) {
			body.ExitTagId = request.ExitTagId.Bytes()
		}
		return statement, body, nil
	}
	return nil, nil, fmt.Errorf("%w: egress mode %d", ErrBridgeFileRefused, request.Mode)
}

// The CanonicalAction an egress change asks for (QD-799): its subject and mode, and under exits its exits in grant_dst,
// sidecar:<id> entries in the request's order or one tag:<id>, and its requirement of default egress (QD-1060), which
// approvers render and every parser holds to that shape (checkEgressChangeAction). A filing with the requirement and
// one without are two actions, so the gate never spends one's decision on the other.
func bridgeEgressAction(request *BridgeEgressRequest) (*StoredCanonicalAction, error) {
	action := &protocol.CanonicalAction{
		Kind:                 uint32(SidecarActionEgressChange),
		Subject:              request.Subject.Bytes(),
		EgressMode:           uint32(request.Mode),
		RequireDefaultEgress: request.RequireDefaultEgress,
	}
	if request.TookTainted {
		// field 49 is what makes an egress_change version 5's (DESIGN-COMPUTE §16.3)
		action.Version = canonicalActionVersionCompute
		action.TookTainted = true
	}
	for _, exitId := range request.ExitSidecarIds {
		action.GrantDst = append(action.GrantDst, "sidecar:"+hex.EncodeToString(exitId.Bytes()))
	}
	if request.ExitTagId != (Id{}) {
		action.GrantDst = append(action.GrantDst, "tag:"+hex.EncodeToString(request.ExitTagId.Bytes()))
	}
	return NewCanonicalAction(action)
}

// Whether this host's own signature on a BridgeEgress for subject passes the log's signer rule at the view's state
// (bridgeCheckSigner's egress row): this device is a standing device of an admin, or of the member that owns the
// subject, an untagged sidecar, or sponsors it, a tagged one.
func (self *bridgeFileView) egressSigner(subject Id) bool {
	return self.signerAdmin() || bridgeEgressOwnerOrSponsor(self.state, self.selfStatement(), subject)
}

// Files a subject's egress spec (the file's SetEgress row): a person's confirmed command alone, and then §5.4's gate
// (kind egress_change, QD-799), whose decision the effect spends. What the log's signer rule refuses, a device that is
// no admin's and not the subject's owner's or sponsor's, is refused before any approval is asked.
func (self *BridgeFiler) SetEgress(ctx context.Context, origin *BridgeFileOrigin, request *BridgeEgressRequest) (*BridgeFiling, error) {
	if err := bridgeFileCheckOrigin(origin); err != nil {
		return nil, err
	}
	if origin.Act != SidecarActConfirmed {
		return nil, fmt.Errorf("%w: %w: egress is set by a person's confirmed command", ErrBridgeFileRefused, ErrSidecarActMode)
	}
	if _, _, err := bridgeEgressStatement(request, self.settings.Ledger); err != nil {
		return nil, err
	}
	view, err := self.view(ctx)
	if err != nil {
		return nil, err
	}
	if !view.egressSigner(request.Subject) {
		return nil, fmt.Errorf("%w: this device is no admin's, nor its subject's owner's or sponsor's", ErrBridgeFileRefused)
	}
	stored, err := bridgeEgressAction(request)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, err)
	}
	effect := &bridgeEgressEffect{filer: self, origin: origin, request: request}
	action, err := self.newAction(origin, stored, effect, nil)
	if err != nil {
		return nil, err
	}
	if _, err := self.authorize(ctx, origin, action); err != nil {
		return nil, err
	}
	return &BridgeFiling{ApprovalId: effect.approvalId}, nil
}

// An egress change's effect: the BridgeEgress, as a person's confirmed act. Run once per call by the gate.
type bridgeEgressEffect struct {
	filer   *BridgeFiler
	origin  *BridgeFileOrigin
	request *BridgeEgressRequest

	// the decision the run spent under, zero for none
	approvalId Id
}

var _ SidecarEndedEffect = (*bridgeEgressEffect)(nil)

// Whether another egress has taken the place of the one a use filed: none asked again after auto is a new change, which
// takes a decision and files a statement of its own, where the first none's outcome would say done and change nothing.
// A change this device's config does not show yet has not ended: its statement, effectRef's, may still be on its way to
// the log here, until StandingMarkerKeepTimeout has passed, by when the ring may have dropped it too.
func (self *bridgeEgressEffect) Ended(ctx context.Context, effectRef []byte, doneAt time.Time) bool {
	view, err := self.filer.view(ctx)
	if err != nil || self.request.stands(view.ledger.Egress()) {
		return false
	}
	if len(effectRef) == sha256.Size && view.state.ringHolds(view.state.Pin().GetVersion()+1, [sha256.Size]byte(effectRef)) {
		return true
	}
	return doneAt.Add(self.filer.settings.StandingMarkerKeepTimeout).UnixMilli() < view.state.TimeMs()
}

// Whether specs hold for the subject just what the request files; auto leaves its subject no spec.
func (self *BridgeEgressRequest) stands(specs []*BridgeLedgerEgress) bool {
	index := slices.IndexFunc(specs, func(spec *BridgeLedgerEgress) bool { return spec.Subject == self.Subject })
	if index < 0 {
		return self.Mode == bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO
	}
	exitTagId := []byte{}
	if self.ExitTagId != (Id{}) {
		exitTagId = self.ExitTagId.Bytes()
	}
	spec := specs[index]
	return spec.Mode == self.Mode && slices.Equal(spec.ExitSidecarIds, self.ExitSidecarIds) &&
		bytes.Equal(spec.ExitTagId, exitTagId) && spec.RequireDefaultEgress == self.RequireDefaultEgress
}

// What an egress change's marker keeps (the store's egress/<effect key>), JSON, its bytes in base64.
type bridgeEgressMarker struct {
	Version int `json:"version"`
	// The statement's Signed bytes once its act signed them; empty while the act runs.
	Signed    []byte `json:"signed,omitempty"`
	WrittenMs int64  `json:"written_ms"`
}

// The bytes of a statement posted again never land, an egress change's or a standing filing's: api refused them and the
// log does not hold them.
var errBridgeStatementNeverLands = errors.New("the statement posted again never lands")

// Files the BridgeEgress (§16.6's step 5), once per effect key: its marker, written before the act signs, keeps the
// statement's Signed bytes once signed, so a second run under the key posts those same bytes again, which api answers
// with their entry where it holds them (§7.9's retry identity), or finds them in the log's replay ring, and signs anew
// only where they never land. Under a standing grant, an empty key, it keeps no marker. Answers the statement's id, §7.9's
// SHA-256 over its signed bytes. An error wrapping ErrSidecarEffectNotDone proves nothing was filed, and leaves no
// marker.
func (self *bridgeEgressEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	filer := self.filer
	if self.origin.Act != SidecarActConfirmed {
		return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, ErrSidecarActMode)
	}
	statement, body, err := bridgeEgressStatement(self.request, filer.settings.Ledger)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
	}
	if spend, ok := ApprovalSpendFromContext(ctx); ok {
		self.approvalId = spend.ApprovalId
	}
	filer.pruneEgressMarkers()
	markerName := ""
	if len(effectKey) != 0 {
		markerName = bridgeFileEgressPrefix + hex.EncodeToString(effectKey)
		marker := &bridgeEgressMarker{}
		found, err := filer.loadRecord(markerName, marker)
		if err != nil {
			return nil, fmt.Errorf("%w: the egress change's marker: %w", ErrBridgeFileUncertain, err)
		}
		if found && len(marker.Signed) != 0 {
			statementId, err := filer.postAgain(ctx, marker.Signed)
			if !errors.Is(err, errBridgeStatementNeverLands) {
				return statementId, err
			}
			// those bytes never land, so this run signs anew under the same key
		}
		if err := filer.saveRecord(markerName, &bridgeEgressMarker{Version: bridgeFileRecordVersion, WrittenMs: filer.clock.Now().UnixMilli()}); err != nil {
			return nil, fmt.Errorf("%w: the egress change's marker: %w", ErrSidecarEffectNotDone, err)
		}
	}
	// nothing was signed: no marker stays, so a lookup proves the use not done
	notDone := func(err error) ([]byte, error) {
		if markerName != "" {
			if removeErr := filer.removeRecord(markerName); removeErr != nil {
				return nil, fmt.Errorf("%w: %w", ErrBridgeFileUncertain, errors.Join(err, removeErr))
			}
		}
		return nil, err
	}
	var sealedBody proto.Message
	if body != nil {
		sealedBody = body
	}
	testHookBarrier("bridge_file.egress.before", markerName)
	if self.request.recheck != nil {
		if err := self.request.recheck(ctx); err != nil {
			return notDone(fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err))
		}
	}
	act, err := filer.statementAct(ctx, self.origin, bridge.SignedType_SIGNED_BRIDGE_EGRESS, statement, sealedBody)
	if err != nil {
		return notDone(err)
	}
	_, runErr := filer.runAct(ctx, act, self.origin)
	testHookBarrier("bridge_file.egress.after", markerName)
	signed := act.Signed()
	if errors.Is(runErr, ErrSidecarEffectNotDone) || len(signed) != 1 {
		return notDone(errors.Join(runErr, ErrSidecarEffectNotDone))
	}
	statementId, err := bridgeSignedStatementId(signed[0])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileUncertain, err)
	}
	if markerName != "" {
		marker := &bridgeEgressMarker{Version: bridgeFileRecordVersion, Signed: signed[0], WrittenMs: filer.clock.Now().UnixMilli()}
		if err := filer.saveRecord(markerName, marker); err != nil {
			// the statement stands or is pending; with its bytes unkept a lookup answers uncertain
			filer.log.Warningf("[bridge]an egress change's marker was not kept: %v", err)
		}
	}
	if runErr != nil {
		return nil, runErr
	}
	return statementId[:], nil
}

// §7.9's id of a statement from its Signed bytes: SHA-256 over its purpose, type and body.
func bridgeSignedStatementId(signedBytes []byte) ([sha256.Size]byte, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("a statement that is no Signed: %w", err)
	}
	signedType := bridge.SignedType(signed.GetType())
	purpose, ok := sidecarIdentitySignedPurpose(signedType)
	if !ok {
		return [sha256.Size]byte{}, fmt.Errorf("a statement of type %#x", int32(signedType))
	}
	return bridge.SignedBytesSha256(purpose, signedType, signed.GetBody()), nil
}

// The pending statement whose Signed bytes are signed, nil where none is pending: it landed, was refused, or passed
// its not_after. Here, on every leg the filer and forwarding's setup run on, both of which post a statement again.
func (self *Sidecar) pendingStatement(signed []byte) (*sidecarPendingStatement, error) {
	pendings, err := self.pendingStatements()
	if err != nil {
		return nil, err
	}
	for _, pending := range pendings {
		if bytes.Equal(pending.signed, signed) {
			return pending, nil
		}
	}
	return nil, nil
}

// Posts a statement's Signed bytes again, as §7.9's retry identity takes them: through the pending records where they
// are still kept there, which drops them once api answers, else straight to POST /network/config/delta. Answers the
// entry api holds them at. ErrSidecarActRefused where api refuses them, the pending record dropped; any other error
// leaves them as they were, their answer lost.
func (self *Sidecar) postSignedAgain(ctx context.Context, signedBytes []byte) (*bridge.AuthPin, error) {
	pending, err := self.pendingStatement(signedBytes)
	if err != nil {
		return nil, err
	}
	if pending != nil {
		return self.postPendingInOrder(ctx, pending)
	}
	logClient, err := self.storeLogClient()
	if err != nil {
		return nil, fmt.Errorf("no log to post the statement again: %w", err)
	}
	pin, err := logClient.PostConfigDelta(ctx, signedBytes)
	if err == nil {
		self.noteLanded(pin, signedBytes)
	}
	if err != nil {
		apiErr := &SidecarApiError{}
		if errors.As(err, &apiErr) && (apiErr.Status == http.StatusForbidden || apiErr.Status == http.StatusConflict || apiErr.Status == http.StatusBadRequest) {
			return nil, fmt.Errorf("%w: %w", ErrSidecarActRefused, err)
		}
		return nil, err
	}
	return pin, nil
}

// Whether the newest verified state's replay ring holds the statement: it took effect among the log's last 4,096
// entries.
func (self *BridgeFiler) logHolds(statementId [sha256.Size]byte) bool {
	state := self.args.Config.State()
	return state != nil && state.ringHolds(state.Pin().GetVersion()+1, statementId)
}

// Posts a statement's Signed bytes again (Sidecar.postSignedAgain): its id once the log holds it, by api's answer to
// the same bytes or by the replay ring; errBridgeStatementNeverLands where api refuses them and the log does not hold
// them, which they never will; any other error leaves the use uncertain.
func (self *BridgeFiler) postAgain(ctx context.Context, signedBytes []byte) ([]byte, error) {
	statementId, err := bridgeSignedStatementId(signedBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileUncertain, err)
	}
	if self.logHolds(statementId) {
		return statementId[:], nil
	}
	_, err = self.args.Sidecar.postSignedAgain(ctx, signedBytes)
	switch {
	case err == nil:
		return statementId[:], nil
	case errors.Is(err, ErrSidecarActRefused):
		if self.logHolds(statementId) {
			// a replay of bytes the log holds, which its replay row refuses
			return statementId[:], nil
		}
		return nil, fmt.Errorf("%w: %w", errBridgeStatementNeverLands, err)
	}
	return nil, fmt.Errorf("%w: %w", ErrBridgeFileUncertain, err)
}

// Each subject's egress spec at the newest verified state (BridgeLedger.Egress), in subject order: what an enclave's
// default egress at create and its current mode are read from (DESIGN-COMPUTE §11.8, enclave_egress.go).
func (self *BridgeFiler) EgressSpecs(ctx context.Context) ([]*BridgeLedgerEgress, error) {
	view, err := self.view(ctx)
	if err != nil {
		return nil, err
	}
	return view.ledger.Egress(), nil
}

// The bridge component's Lookup for an egress change (§16.6's step 5), from its effect key's marker: done with the
// statement's id once the log's replay ring holds the bytes the marker keeps; not done where no marker was kept, since
// the effect writes one before it signs and removes it only where nothing was filed; else uncertain, since a pending
// post may still land.
func (self *BridgeFiler) LookupEgress(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	uncertain := &SidecarOutcome{State: ApprovalOutcomeUncertain}
	if len(effectKey) != sha256.Size {
		return uncertain, nil
	}
	marker := &bridgeEgressMarker{}
	found, err := self.loadRecord(bridgeFileEgressPrefix+hex.EncodeToString(effectKey), marker)
	switch {
	case err != nil:
		return uncertain, nil
	case !found:
		return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
	case len(marker.Signed) == 0:
		return uncertain, nil
	}
	statementId, err := bridgeSignedStatementId(marker.Signed)
	if err != nil || !self.logHolds(statementId) {
		return uncertain, nil
	}
	return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: statementId[:]}, nil
}

// Drops the egress markers older than EgressMarkerKeepTimeout, past which no use is reconciled. A store that does not
// list or remove is logged: a marker kept longer answers no lookup wrongly.
func (self *BridgeFiler) pruneEgressMarkers() {
	names, err := self.recordNames(bridgeFileEgressPrefix)
	if err != nil {
		self.log.Warningf("[bridge]the egress markers do not list: %v", err)
		return
	}
	nowMs := self.clock.Now().UnixMilli()
	for _, name := range names {
		marker := &bridgeEgressMarker{}
		if found, err := self.loadRecord(name, marker); err != nil || !found {
			continue
		}
		if nowMs-marker.WrittenMs < self.settings.EgressMarkerKeepTimeout.Milliseconds() {
			continue
		}
		if err := self.removeRecord(name); err != nil {
			self.log.Warningf("[bridge]an egress marker was not dropped: %v", err)
		}
	}
}

// The filer's store (BridgeFilerArgs.Store).
func (self *BridgeFiler) store() (SidecarStore, error) {
	if self.args.Store != nil {
		return self.args.Store, nil
	}
	return self.args.Sidecar.LocalStore().Directory(bridgeFileDirectory, bridgeFileClass)
}

// Reads the record name into value, false where none is kept. A record of another version is an error.
func (self *BridgeFiler) loadRecord(name string, value any) (bool, error) {
	store, err := self.store()
	if err != nil {
		return false, err
	}
	reader, err := store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer reader.Close()
	encoded, err := io.ReadAll(reader)
	if err != nil {
		return false, err
	}
	version := &struct {
		Version int `json:"version"`
	}{}
	if err := json.Unmarshal(encoded, version); err != nil || version.Version != bridgeFileRecordVersion {
		return false, fmt.Errorf("the bridge record %s does not read at version %d", name, bridgeFileRecordVersion)
	}
	if err := json.Unmarshal(encoded, value); err != nil {
		return false, err
	}
	return true, nil
}

// Replaces the record name with value, whole, at once.
func (self *BridgeFiler) saveRecord(name string, value any) error {
	store, err := self.store()
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	writer, err := store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(encoded); err != nil {
		return err
	}
	return writer.Commit()
}

// Takes the record name away; nothing there is no error.
func (self *BridgeFiler) removeRecord(name string) error {
	store, err := self.store()
	if err != nil {
		return err
	}
	return store.Remove(name)
}

// The records under prefix, in name order.
func (self *BridgeFiler) recordNames(prefix string) ([]string, error) {
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	entries, err := store.List(prefix)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name)
	}
	return names, nil
}

// The writer that saves a head for a person's confirmed act, the block's and a share's: this device's general one, else
// the one for confirmed saves alone. Nil where neither runs. Its callers have checked the origin.
func (self *BridgeFiler) confirmedHeadWriter() BridgeHeadWriter {
	if self.args.HeadWriter != nil {
		if writer := self.args.HeadWriter(); writer != nil {
			return writer
		}
	}
	if self.args.ConfirmedHeadWriter != nil {
		return self.args.ConfirmedHeadWriter()
	}
	return nil
}

// What SetBlock writes: a block drawn at random (cycle), or an admin's /16 of 100.64.0.0/10 or RFC 1918.
type BridgeBlockRequest struct {
	Cycle  bool
	Prefix netip.Prefix
}

// Writes the network's BridgeBlock into a config head (the file's SetBlock row) and answers it. The block in force, if
// any, becomes its previous_prefix, draining for BlockDrainTimeout. Refused what CheckBridgeBlock refuses, and before any
// head is written where this device's own signature would not pass a reader's admin check.
func (self *BridgeFiler) SetBlock(ctx context.Context, origin *BridgeFileOrigin, request *BridgeBlockRequest) (*bridge.BridgeBlock, error) {
	if err := bridgeFileCheckOrigin(origin); err != nil {
		return nil, err
	}
	if origin.Act != SidecarActConfirmed {
		return nil, fmt.Errorf("%w: %w: the block is set by a person's confirmed command", ErrBridgeFileRefused, ErrSidecarActMode)
	}
	if request == nil || request.Cycle == request.Prefix.IsValid() {
		return nil, fmt.Errorf("%w: cycle, or a block, not both", ErrBridgeFileRefused)
	}
	writer := self.confirmedHeadWriter()
	if writer == nil {
		return nil, fmt.Errorf("%w: no config writer runs for this network on this device", ErrBridgeFileRefused)
	}
	view, err := self.view(ctx)
	if err != nil {
		return nil, err
	}
	// D-BRIDGE-30: on Community the block stays the derived one, `ur bridge block` refused (QD-1681)
	if err := view.policy.mayChooseBlock(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, err)
	}
	current := view.block.GetIpv4Prefix()
	var prefix *bridge.BridgeIpv4Prefix
	if request.Cycle {
		for range max(1, self.settings.BlockDrawAttemptCount) {
			drawn, err := ChooseBridgeBlock(self.random)
			if err != nil {
				return nil, err
			}
			if !proto.Equal(drawn, current) {
				prefix = drawn
				break
			}
		}
		if prefix == nil {
			return nil, fmt.Errorf("%w: every draw gave the block in force", ErrBridgeFileRefused)
		}
	} else {
		ipv4, ok := bridgeIpv4Of(request.Prefix.Addr())
		if !ok || request.Prefix.Masked() != request.Prefix {
			return nil, fmt.Errorf("%w: %w: a block is a masked IPv4 /16", ErrBridgeFileRefused, ErrBridgeBlockRefused)
		}
		prefix = &bridge.BridgeIpv4Prefix{Address: ipv4, Length: uint32(request.Prefix.Bits())}
	}
	block := &bridge.BridgeBlock{Ipv4Prefix: prefix}
	if current != nil {
		block.PreviousPrefix = proto.Clone(current).(*bridge.BridgeIpv4Prefix)
		block.DrainUntil = self.clock.Now().Add(self.settings.BlockDrainTimeout).UnixMilli()
	}
	if err := CheckBridgeBlock(block); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, err)
	}
	signedBytes, err := configSignRecord(func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
		return self.args.Sidecar.Sign(purpose, signedType, body, nil)
	}, bridge.SignedType_SIGNED_BRIDGE_BLOCK, block)
	if err != nil {
		return nil, err
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		return nil, err
	}
	// every reader keeps the previous block where the record's signer is no admin's device: write no head they refuse
	if err := configHeadRecordSignedByAdmin(view.state, signed, bridge.SignedType_SIGNED_BRIDGE_BLOCK); err != nil {
		return nil, fmt.Errorf("%w: %w: %w", ErrBridgeFileRefused, ErrBridgeBlockRefused, err)
	}
	if _, err := writer.SaveHead(ctx, func(head *ConfigHead) (*ConfigHead, error) {
		return head.WithFile(ConfigHeadBridgeBlockPath, signedBytes)
	}); err != nil {
		return nil, err
	}
	return block, nil
}

// The rule the authorization log holds under ruleId as this host's (the file's FindRule row), in force, held, pending,
// void or withdrawn alike, as the ledger reads it at the newest verified state; nil for none. Refused for an id another
// sidecar's rule holds.
func (self *BridgeFiler) FindRule(ctx context.Context, ruleId []byte) (*BridgeLedgerRule, error) {
	if len(ruleId) != bridgeRuleIdByteCount {
		return nil, fmt.Errorf("%w: a rule id of %d bytes", ErrBridgeFileRefused, len(ruleId))
	}
	view, err := self.view(ctx)
	if err != nil {
		return nil, err
	}
	return view.ownRule(ruleId)
}

// The bridge component's Lookup (§16.6's step 5), from the stored action and its effect key: done with the rule id once
// the log holds the rule the key fixes, uncertain while it does not, since a pending post may still land.
func (self *BridgeFiler) Lookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	if len(effectKey) != sha256.Size {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	ruleId := BridgeRuleId([sha256.Size]byte(effectKey))
	rule, err := self.FindRule(ctx, ruleId[:])
	if err != nil || rule == nil {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: ruleId[:]}, nil
}

// Registers the bridge component's Lookups on the sidecar's gate, Lookup for bridge_expose and LookupEgress for
// egress_change, so the gate reserves their uses; the answer removes both. MCP-M4-01's bridge component may register
// its own in their place.
func (self *BridgeFiler) Register() func() {
	expose := self.args.Sidecar.RegisterEffectLookup(SidecarActionExpose, self.Lookup)
	egress := self.args.Sidecar.RegisterEffectLookup(SidecarActionEgressChange, self.LookupEgress)
	return func() {
		egress()
		expose()
	}
}
