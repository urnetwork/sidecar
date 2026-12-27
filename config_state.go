// §7.9's state S(n): the newest base's rows, the statements and ticks re-applied on them, and every entry since, as
// one immutable value per position. ConfigLog (config_apply.go) builds each state from the one before it and swaps it
// in atomically, so a reader holds a state with no lock and every answer it gives stays the same.
//
// A state is what ACL's AclState reads through AclAuthView and gkm's client through GkmAuthView, and what every rule
// of config_apply.go's table judges a statement against. Its rows are ProjectionRows' (§7.9), indexed by id; its acl
// part is ACL's AclState, built on first use from the rows' AclRows with this state as its view, so the acl part of
// S(n) is a function of the log alone.
//
// Safe for concurrent use. Nothing here creates, derives or unwraps a key, so nothing calls testHookSecret.
//
// On every leg, the sidecar_http page Worker's included: root Id, no connect type.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// §7.9's protocol constants, which every reader holds alike.
const (
	// A statement's at lies within this many positions of the entry that carries it, and its id is refused while
	// a statement applied among the last this many entries has it (§7.9's replay and retain rows).
	configStatementWindow = 4096
	// A StatementHeader's not_after_ms is at most this long after signing (§7.9).
	configStatementMaxLifetimeMs = int64(7 * 24 * 60 * 60 * 1000)
	// A base's rows are at most this many bytes (§8.8).
	configRowsMaxByteCount = 4 * 1024 * 1024
	// A StatementHeader's nonce (§7.9).
	configNonceByteCount = 16
	// A delegation_id, a SHA-256 (§10.5's d).
	configDelegationIdByteCount = sha256.Size
	// SidecarAdmit.identity_alg, the one value (§7.9): the double key, ML-DSA-65 and Ed25519 (§6.9; owner decision
	// 821).
	configIdentityAlgDouble = "mldsa65-ed25519"
)

// Tunables of a ConfigLog. §7.9's 4,096, 1,024, 4 MiB and 7 days are protocol constants, not these.
type ConfigLogSettings struct {
	// How long, by entries' times, each base's (n, A_n) stays retained after its own entry: 30 days (§7.9's retain
	// row), so a pin a gate or a peer names at a recent base still checks. The current and previous bases stay
	// whatever this says. Non-positive keeps only those two.
	BasePinRetention time.Duration
	// Where refusals and forks are logged, ids only (I-13). Nil is the leg's default: glog, or nowhere on the
	// sidecar_http leg.
	Log Logger
	// How many positions apart StateAt keeps a state between bases (config_state_at.go): S(k) at each base and at
	// every multiple of this, the rest rebuilt on demand from the nearest kept one below, at most this many minus
	// one entries a call. 64 keeps a window of two fold spans (§7.9's fold, about 2,048 entries) to some 32 states,
	// each holding its own copy of every map an entry wrote, while a rebuild stays short. One or less keeps every
	// state.
	StateAtCheckpointInterval int
	// How many rebuilt states StateAt keeps for the next call at the same position, since checks at one pin come in
	// runs, a push's or a delivery's. 8. Non-positive keeps none.
	StateAtCacheCount int
	// §16.6's spend check, which each decision a GrantActivate carries must pass at every reader and at api (ACL-M2-07).
	// The default is NewSpendCheck's on every leg that builds it, so no verifier of ours has to remember it. Nil, as on
	// the ios_extension leg, refuses every decision and holds no verdict on it: the grant waits for the next base, whose
	// tail_verdicts say what it came to, as a new device takes them (applyEntry).
	AclSpendCheck AclSpendCheck
	// What judges a bridge route's or map's sealed body where its entry lands, and checks a base's bridge ledger
	// (bridge_ledger.go, DESIGN-DETAILS 12.2.3). Nil at every keyless verifier, which judges no body and checks no
	// ledger.
	BridgeBodyJudge *BridgeBodyJudge
	// §7.9's Recovery values, the window an activation waits out (config_recovery.go). Nil is
	// DefaultConfigRecoverySettings.
	Recovery *ConfigRecoverySettings
	// Maximum lifetime of a new ordinary Delegation from its entry time (§7.8). All readers of a log use the same
	// value. A non-positive value uses the default of 90 days.
	DelegationMaxLifetime time.Duration
	// The client-checked prefix write rules' settings, whose Enabled says whether the log takes a RepoPrefixRules
	// (acl_statement.go): off at launch, where the log refuses each at its position as a type whose rule this release
	// does not carry (QD-1032). Every verifier of one network's log, api's included, must hold the same switch. Nil is
	// DefaultAclPrefixSettings.
	AclPrefix *AclPrefixSettings
	// The network's signing keys by hash (signing_keys.go; §6.9's keys row; D-TEAM-44), which rows name by
	// bridge.SigningKeyHash alone: IdentityKey and DelegationKey read a row's hash, then this store, and the log
	// keeps here each key its Genesis, SidecarAdmits and Delegations carry. Nil gives the log a memory-only store of
	// its own that keeps every key it is handed (configLogSigningKeys), so a log with no store still finds each key
	// its entries named; a reader starting from a base's rows alone needs one that reads disk, the config head or api.
	SigningKeys *SigningKeyStore

	// The settings a sequencer copied these from, nil for no copy: whose AclSpendCheck they run, by which a run verified
	// under one copy is known to have passed the rules of another (configAdoptPolicyOf).
	copiedFrom *ConfigLogSettings
}

// §7.9's values.
func DefaultConfigLogSettings() *ConfigLogSettings {
	return &ConfigLogSettings{
		BasePinRetention:          30 * 24 * time.Hour,
		StateAtCheckpointInterval: 64,
		StateAtCacheCount:         8,
		Recovery:                  DefaultConfigRecoverySettings(),
		DelegationMaxLifetime:     90 * 24 * time.Hour,
		AclPrefix:                 DefaultAclPrefixSettings(),
		AclSpendCheck:             defaultAclSpendCheck(),
	}
}

// Who signed one statement, as §6.9's Signers and protos-bridge-recovery-key-carrier fix it from Signed's signer_id
// and key_id lengths: 16 and 0 a sidecar's identity key, 16 and 32 a member's recovery key, 32 and 32 a Delegation's.
type ConfigSignerKind int

const (
	// a sidecar's identity key: signer_id is its sidecar_id
	ConfigSignerSidecar ConfigSignerKind = iota + 1
	// a member's recovery key: signer_id is the member_id and key_id is the double key's hash
	ConfigSignerRecovery
	// a Delegation's key: signer_id is the delegation_id, key_id the SHA-256 of Delegation.pubkey
	ConfigSignerDelegation
)

// One signer of a statement.
type ConfigSigner struct {
	Kind ConfigSignerKind
	// ConfigSignerSidecar's sidecar.
	SidecarId Id
	// ConfigSignerRecovery's member.
	MemberId Id
	// ConfigSignerRecovery's key hash, MemberRow.recovery_key_sha256's form.
	RecoveryKeySha256 []byte
	// ConfigSignerDelegation's delegation_id.
	DelegationId []byte
}

// The signer as rows name it in a *_signer field: a sidecar_id, a recovery key's hash or a delegation_id (§7.9's
// ProjectionRows comment).
func (self ConfigSigner) RowsSigner() []byte {
	switch self.Kind {
	case ConfigSignerSidecar:
		return self.SidecarId.Bytes()
	case ConfigSignerRecovery:
		return bytes.Clone(self.RecoveryKeySha256)
	case ConfigSignerDelegation:
		return bytes.Clone(self.DelegationId)
	}
	return nil
}

// A base a state stands on.
type configBase struct {
	recoveryBodies map[Id]*configRecoveryBody
	n              uint64
	chain          [sha256.Size]byte
	timeMs         int64
	header         *bridge.ProjectionHeader
}

// One base's (n, A_n) kept for ConfigLogSettings.BasePinRetention.
type configBasePin struct {
	n      uint64
	chain  [sha256.Size]byte
	timeMs int64
}

// One AuthorityProposal as a state holds it (§7.9's proposal row, DESIGN-DETAILS 5.2.2's ProposalRow): its row, the
// statement it proposes, and once it closed, where and why. Never changed once a state holds it: a cosign or a close
// makes a new one.
type configProposal struct {
	id [sha256.Size]byte
	// what rows carry while it is open: its entry, not_after, signers with their entries, window and kind
	row *bridge.ProposalRow
	// the proposed statement, its signers the proposal's and each cosign's so far, in log order
	statement *configStatement
	// the position it closed at, 0 while open, and why
	closedAt uint64
	closed   ConfigProposalClose
}

// Whether the proposal is open at timeMs: not closed, and not past its own header's not_after, which bounds every
// cosign and activation.
func (self *configProposal) open(timeMs int64) bool {
	return self.closedAt == 0 && timeMs <= self.row.GetNotAfterMs()
}

// Whether Recovery's window holds it: a recovery key signed it.
func (self *configProposal) windowed() bool {
	return self.row.GetWindowEntry() != 0
}

// §7.9's S(n).
type ConfigState struct {
	// The last verified projection's scope declarations, in label order and immutable between bases.
	teamScopes   []*bridge.TeamScopeRow
	networkId    Id
	genesis      *bridge.Genesis
	genesisChain [sha256.Size]byte
	// This in-memory lineage starts at Signed Genesis and extends only through checked replay and recompiled bases.
	// A checkpoint's rows and cached head facts do not establish it. Used to authorize a prospective EVS Store target.
	authReplayVerified bool

	n      uint64
	chain  [sha256.Size]byte
	timeMs int64

	// the newest base at or below n; nil before base 1
	base *configBase
	// the base before it; nil until a second base
	previousBase *configBase

	members     map[Id]*bridge.MemberRow
	sidecars    map[Id]*bridge.SidecarRow
	delegations map[string]*bridge.DelegationRow
	keys        map[string]*bridge.KeyRow
	aclRows     *protocol.AclRows
	// Canonical actions of port-limited grants this reader verified. The ciphertext stays bound to its grant id.
	grantActions map[string][]byte
	// the newest AdminSet's threshold as signed, 0 for the default (§7.9's authority row)
	threshold uint32
	// the ServiceSettings values every verifier judges by, from the newest base's rows; nil before base 1
	settings *bridge.ProjectionSettings
	// the ServiceSettings the base's config head holds, nil for none, and whether the head was opened to see them
	headSettings      *protocol.ServiceSettings
	headSettingsKnown bool
	recoveryBodies    map[Id]*configRecoveryBody
	// the VersioningRules the base's config head holds, nil for none; known by headSettingsKnown (config_versioning.go)
	headVersioningRules *protocol.VersioningRules
	// SHA-256 of the Signed ServiceSettings and VersioningRules the base's config head holds, verbatim, beside the
	// parsed records; nil for none, and where no head was opened. A later base's head that carries a record byte for
	// byte keeps it without its signer judged again (CheckConfigBase; QD-1207).
	headSettingsRecordSha256        []byte
	headVersioningRulesRecordSha256 []byte
	// SHA-256 of the Signed BridgeBlock readers of the newest base hold, verbatim: its head's where they take it, kept
	// unjudged where a head carries the one held before or judged where a head first holds it, and else, for a head
	// that drops it or holds one they refuse, the one held before; nil for none, and where no head was opened. What a
	// writer's next head signs again once its signer no longer stands, whichever base carried it (WithBridgeBlock;
	// QD-1205).
	bridgeBlockRecordSha256 []byte
	// SHA-256 over the policy files of the base's config head (ConfigHead.policySha256), and over the bridge's that an
	// admin alone changes (bridgeAdminSha256), whether readers hold its block or not; both nil where no head was opened.
	// What the next base's head is compared with where its signer may change neither (config_base_changes.go).
	headPolicySha256      []byte
	headBridgeAdminSha256 []byte
	proposals             map[[sha256.Size]byte]*configProposal
	// the IndexerSet designations that hold, by subject and scope
	indexers map[configIndexerKey]*bridge.IndexerRow
	// each enclave tag's claim by its first admission, by tag id (DESIGN-COMPUTE §11.4; config_enclave.go)
	tagClaims map[Id]*bridge.TagClaimRow
	// what each of the network's own roles lets its people manage, by role id (config_rights.go)
	roleRights map[Id]*bridge.RoleRightsRow
	// which roles a RoleLeave may take people out of (config_role_follow.go)
	roleFollows map[ConfigFollowRole]*bridge.RoleFollowRow
	// each store given over to the hosted store, by its Genesis, for the network's life (config_hosted_merge.go)
	hostedMerges map[[sha256.Size]byte]*bridge.HostedMergeRow
	// §17.8's bridge statements that took effect since the newest base's folded_through, nil for none
	// (bridge_statement.go). Rows carry none of them, so a base empties it and its tail re-applies.
	bridge *BridgeLog
	// §7.9's replay row as a function of the log (DESIGN-DETAILS 5.2.3's ring): the statements that took effect
	// among the 4,096 entries through n, in position order, the oldest trimmed as n moves. Later states append to
	// the same array past this slice's end and never write inside it, so states share it, as chains.
	ring []configRingEntry

	// A_k for k from chainsFrom to n. Later states append to the same array past this slice's end and never write
	// inside it, so states share it.
	chains     [][sha256.Size]byte
	chainsFrom uint64
	basePins   []configBasePin

	// the log's kept states, which StateAt reads; nil for a state no log made
	history *configStateHistory

	// set on the state a held log answers (config_held.go): the log's own state at n, which what was signed there is
	// judged by, while this one holds nobody that the log removed since
	judged *ConfigState
	// the newest entry past n that removed somebody from this state (configRemovedThrough), and on the state of a walk past
	// a hold the entry it read; 0 on every other
	removedThrough uint64

	aclOnce  sync.Once
	acl      *AclState
	aclError error

	// §7.9's leaves rank, built on first use
	leavesOnce  sync.Once
	leavesCache *configLeaves

	// each sidecar's live forwarding Delegation, built on first use (config_forwarding.go)
	forwardingOnce  sync.Once
	forwardingCache map[Id]*bridge.DelegationRow

	// the keys rows name by hash (ConfigLogSettings.SigningKeys), shared by every state of the log; nil for none,
	// where every look-up fails closed
	signingKeys *SigningKeyStore

	// Set in a replay of a head's records alone, which hold neither the settings nor the policy at their positions
	// (config_unrecorded.go). Nil for every other state.
	unrecorded *configUnrecorded
}

// The network the log is of.
func (self *ConfigState) NetworkId() Id {
	return self.networkId
}

// The network's Genesis, whose owner_sidecar_id signed it (§8.5's genesis clause). The caller must not change it.
func (self *ConfigState) Genesis() *bridge.Genesis {
	return self.genesis
}

// The chain's first link, bridge.GenesisChain over the stored Genesis: what a device's anchor and a StorageStoreRef's
// GenesisSha256 name the network's log by.
func (self *ConfigState) GenesisSha256() []byte {
	return bytes.Clone(self.genesisChain[:])
}

// (n, A_n).
func (self *ConfigState) Pin() *bridge.AuthPin {
	return &bridge.AuthPin{Version: self.n, Chain: bytes.Clone(self.chain[:])}
}

// The time api sequenced entry n at, ms since the epoch (§7.9's AuthEntry.time_ms); 0 at S(0).
func (self *ConfigState) TimeMs() int64 {
	return self.timeMs
}

// The newest base's header, or nil before base 1. The caller must not change it.
func (self *ConfigState) Base() *bridge.ProjectionHeader {
	if self.base == nil {
		return nil
	}
	return self.base.header
}

// §7.9's retention point: min(the previous base, the newest base's folded_through + 1), 0 before base 1. A statement
// whose at is before it is refused, and every reader holds A_k from it on, so equal pins give equal verdicts.
func (self *ConfigState) RetentionPoint() uint64 {
	if self.base == nil {
		return 0
	}
	return configRetentionPointAt(self.previousBase, self.base.header.GetFoldedThrough())
}

// The retention point a base folding through foldedThrough sets, previous the base before it, nil for none:
// min(previous, foldedThrough + 1), or foldedThrough + 1 for the first base. What a state on that base reports, and
// what the base compile drops forwarding rows by (config_base.go's foldRows).
func configRetentionPointAt(previous *configBase, foldedThrough uint64) uint64 {
	point := foldedThrough + 1
	if previous != nil && previous.n < point {
		point = previous.n
	}
	return point
}

// A_k, false when k is above this state or before what it retains.
func (self *ConfigState) chainAt(k uint64) ([sha256.Size]byte, bool) {
	if k < self.chainsFrom || self.n < k {
		return [sha256.Size]byte{}, false
	}
	return self.chains[k-self.chainsFrom], true
}

// (k, A_k), nil when k is above this state or before what it retains.
func (self *ConfigState) pinAt(k uint64) *bridge.AuthPin {
	chain, ok := self.chainAt(k)
	if !ok {
		return nil
	}
	return &bridge.AuthPin{Version: k, Chain: chain[:]}
}

// Whether pin lies on this state's chain, at or below its position: an A_k it retains, or a kept base's (n, A_n).
func (self *ConfigState) OnChain(pin *bridge.AuthPin) bool {
	if pin == nil || len(pin.GetChain()) != sha256.Size {
		return false
	}
	chain, ok := self.chainAt(pin.GetVersion())
	if ok {
		return bytes.Equal(chain[:], pin.GetChain())
	}
	for _, basePin := range self.basePins {
		if basePin.n == pin.GetVersion() && basePin.n <= self.n {
			return bytes.Equal(basePin.chain[:], pin.GetChain())
		}
	}
	return pin.GetVersion() == 0 && bytes.Equal(self.genesisChain[:], pin.GetChain())
}

// GkmAuthView's state at pin: StateAt's, any pin from the previous base to this state's position
// (config_state_at.go). Its errors wrap ErrGkmAuthAhead, ErrGkmAuthNotRetained and ErrGkmAuthOffChain.
func (self *ConfigState) At(pin *bridge.AuthPin) (GkmAuthView, error) {
	state, err := self.StateAt(pin)
	if err != nil {
		return nil, err
	}
	return state, nil
}

// A member's row, or nil when the id names no member of this state. The caller must not change it.
func (self *ConfigState) Member(memberId Id) *bridge.MemberRow {
	return self.members[memberId]
}

// Every member, in id order.
func (self *ConfigState) MemberIds() []Id {
	memberIds := make([]Id, 0, len(self.members))
	for memberId := range self.members {
		memberIds = append(memberIds, memberId)
	}
	slices.SortFunc(memberIds, Id.Cmp)
	return memberIds
}

// A sidecar's row, revoked tombstones included, or nil when the state never admitted it. The caller must not
// change it.
func (self *ConfigState) SidecarRow(sidecarId Id) *bridge.SidecarRow {
	return self.sidecars[sidecarId]
}

// AclAuthView's admission of a sidecar: its row and what the row says it names. Nil when the state never admitted
// it, or holds a row whose member or tag ids are malformed, which a base refuses to carry.
func (self *ConfigState) Sidecar(sidecarId Id) *AclSidecar {
	sidecar := self.sidecarAdmission(sidecarId)
	if sidecar != nil {
		sidecar.IdentityKey = self.IdentityKey(sidecarId)
	}
	return sidecar
}

// Reads the admission and its subject fields from the verified row.
func (self *ConfigState) sidecarAdmission(sidecarId Id) *AclSidecar {
	row := self.sidecars[sidecarId]
	if row == nil {
		return nil
	}
	sidecar := &AclSidecar{Row: row, Ephemeral: row.GetEphemeral()}
	if len(row.GetMemberId()) != 0 {
		memberId, err := IdFromBytes(row.GetMemberId())
		if err != nil {
			return nil
		}
		sidecar.MemberId = memberId
	}
	for _, tagBytes := range row.GetTagIds() {
		tagId, err := IdFromBytes(tagBytes)
		if err != nil {
			return nil
		}
		sidecar.TagIds = append(sidecar.TagIds, tagId)
	}
	return sidecar
}

// Every sidecar the state holds a row for, revoked tombstones included, in id order.
func (self *ConfigState) SidecarIds() []Id {
	sidecarIds := make([]Id, 0, len(self.sidecars))
	for sidecarId := range self.sidecars {
		sidecarIds = append(sidecarIds, sidecarId)
	}
	slices.SortFunc(sidecarIds, Id.Cmp)
	return sidecarIds
}

// A Delegation's row by its 32-byte delegation_id, or nil. The caller must not change it.
func (self *ConfigState) Delegation(delegationId []byte) *bridge.DelegationRow {
	return self.delegations[string(delegationId)]
}

// Every Delegation's row, ended ones included, in delegation_id order. The caller must not change them.
func (self *ConfigState) Delegations() []*bridge.DelegationRow {
	delegationIds := make([]string, 0, len(self.delegations))
	for delegationId := range self.delegations {
		delegationIds = append(delegationIds, delegationId)
	}
	slices.Sort(delegationIds)
	delegations := make([]*bridge.DelegationRow, 0, len(delegationIds))
	for _, delegationId := range delegationIds {
		delegations = append(delegations, self.delegations[delegationId])
	}
	return delegations
}

// A KeyRegister's row by its key_id, or nil. The caller must not change it.
func (self *ConfigState) RegisteredKey(keyId []byte) *bridge.KeyRow {
	return self.keys[string(keyId)]
}

// The identity key the log admits for a sidecar, by its SidecarAdmit or, for a network's first device, the
// Genesis; nil for none. A revoked sidecar keeps it, for what it signed before (§10.9's history row). The row holds
// the key's hash alone (identity_key_sha256; D-TEAM-44): the key is the Genesis's where it hashes to the row's, and
// else the signing-key store's (signingKey), so a key the store cannot find, or bytes that hash to another, are no
// key and every check under it fails closed. Before base 1 the Genesis owner's device has no row, and the Genesis
// names its key.
func (self *ConfigState) IdentityKey(sidecarId Id) []byte {
	identityKey, _ := self.findIdentityKey(sidecarId)
	return identityKey
}

// IdentityKey, with findSigningKey's error where a source of the row's key could not answer.
func (self *ConfigState) findIdentityKey(sidecarId Id) ([]byte, error) {
	// a Genesis owner's row may hold no hash (configLoadRows), and the Genesis then names its key
	if row := self.sidecars[sidecarId]; row != nil && len(row.GetIdentityKeySha256()) != 0 {
		return self.findSigningKey(row.GetIdentityKeySha256())
	}
	if self.genesis != nil && bytes.Equal(self.genesis.GetOwnerSidecarId(), sidecarId.Bytes()) {
		return self.genesis.GetOwnerIdentityPublicKey(), nil
	}
	return nil, nil
}

// The hash of the key IdentityKey answers, which the sidecar's row holds, so a caller that keeps the hash alone reads no
// key from a store; false for a sidecar the state does not know.
func (self *ConfigState) IdentityKeyHash(sidecarId Id) ([bridge.SigningKeyHashSize]byte, bool) {
	if row := self.sidecars[sidecarId]; row != nil && len(row.GetIdentityKeySha256()) != 0 {
		if len(row.GetIdentityKeySha256()) != bridge.SigningKeyHashSize {
			return [bridge.SigningKeyHashSize]byte{}, false
		}
		return [bridge.SigningKeyHashSize]byte(row.GetIdentityKeySha256()), true
	}
	if self.genesis != nil && bytes.Equal(self.genesis.GetOwnerSidecarId(), sidecarId.Bytes()) {
		return bridge.SigningKeyHash(self.genesis.GetOwnerIdentityPublicKey()), true
	}
	return [bridge.SigningKeyHashSize]byte{}, false
}

// Whether publicKey is the identity key the log admits sidecarId under, judged by its row's hash alone
// (identity_key_sha256; D-TEAM-44), so a caller that presents its key needs no look-up and no store: the key is the
// row's when it hashes to it. A Genesis owner's row that holds no hash, and the owner's device before base 1, take
// the Genesis's key, as IdentityKey does. False for an empty key or a sidecar the state does not know.
func (self *ConfigState) IdentityKeyMatches(sidecarId Id, publicKey []byte) bool {
	if len(publicKey) == 0 {
		return false
	}
	if row := self.sidecars[sidecarId]; row != nil && len(row.GetIdentityKeySha256()) != 0 {
		keyHash := bridge.SigningKeyHash(publicKey)
		return bytes.Equal(row.GetIdentityKeySha256(), keyHash[:])
	}
	if self.genesis != nil && bytes.Equal(self.genesis.GetOwnerSidecarId(), sidecarId.Bytes()) {
		return bytes.Equal(self.genesis.GetOwnerIdentityPublicKey(), publicKey)
	}
	return false
}

// The signing key of a Delegation's row, by its pubkey_sha256 (QD-1729), as IdentityKey finds an admission's; nil
// for no row or no key found.
func (self *ConfigState) DelegationKey(delegationId []byte) []byte {
	row := self.delegations[string(delegationId)]
	if row == nil {
		return nil
	}
	return self.signingKey(row.GetPubkeySha256())
}

// findSigningKey's key; nil for none, whatever the reason.
func (self *ConfigState) signingKey(keyHash []byte) []byte {
	publicKey, _ := self.findSigningKey(keyHash)
	return publicKey
}

// The key whose bridge.SigningKeyHash is keyHash: the Genesis owner's where it is that key, else the store's, held
// to the hash again here. Nil with no error where there is none: a malformed hash, no store, no source that has it, or
// one that names another's bytes for it. An error is a source that could not answer, which says nothing about the key.
func (self *ConfigState) findSigningKey(keyHash []byte) ([]byte, error) {
	if len(keyHash) != bridge.SigningKeyHashSize {
		return nil, nil
	}
	hash := [bridge.SigningKeyHashSize]byte(keyHash)
	if self.genesis != nil {
		if genesisKey := self.genesis.GetOwnerIdentityPublicKey(); len(genesisKey) != 0 && bridge.SigningKeyHash(genesisKey) == hash {
			return genesisKey, nil
		}
	}
	if self.signingKeys == nil {
		return nil, nil
	}
	publicKey, err := self.signingKeys.Lookup(context.Background(), hash)
	switch {
	case errors.Is(err, ErrSigningKeyUnknown), errors.Is(err, ErrSigningKeyMismatch):
		return nil, nil
	case err != nil:
		return nil, err
	case !signingKeyHashes(publicKey, hash):
		return nil, nil
	}
	return publicKey, nil
}

// The hash a row holds of publicKey (bridge.SigningKeyHash), after keeping publicKey in the log's store so the row's
// readers find it. The store keeps it in memory before its disk, so a disk that fails costs only that copy, never
// the entry, which every reader applies alike.
func (self *ConfigState) keepSigningKey(publicKey []byte) []byte {
	keyHash := bridge.SigningKeyHash(publicKey)
	if self.signingKeys != nil {
		_, _ = self.signingKeys.Keep(publicKey)
	}
	return keyHash[:]
}

// The store a log keeps its keys in: settings', or else one of the log's own, in memory and unbounded, since its keys
// have nowhere else to come from.
func configLogSigningKeys(settings *ConfigLogSettings) *SigningKeyStore {
	if settings.SigningKeys != nil {
		return settings.SigningKeys
	}
	return newConfigSigningKeyStore(nil)
}

// A store in memory alone that keeps every key it is handed, reading keys/<hex hash> from config's head, if any, at
// each miss: a log's own, whose keys have nowhere else to stay.
func newConfigSigningKeyStore(config func() SigningKeyConfigReader) *SigningKeyStore {
	return newConfigSigningKeyStoreOn(nil, config, nil)
}

// A log's store: sealed on disk under SidecarSigningKeySettings' memory bound where disk is given, else in memory
// alone and unbounded, since its keys then have nowhere else to stay; at each miss it reads keys/<hex hash> from
// config's head, then api, each where given.
func newConfigSigningKeyStoreOn(disk SidecarStore, config func() SigningKeyConfigReader, api SigningKeyFetcher) *SigningKeyStore {
	keySettings := DefaultSidecarSigningKeySettings()
	if disk == nil {
		keySettings.MemoryKeyCount = math.MaxInt
	}
	store, err := NewSigningKeyStore(&SigningKeyStoreArgs{Settings: keySettings, Disk: disk, Config: config, Api: api})
	if err == nil {
		return store
	}
	// a disk the store cannot narrow keeps the keys in memory instead
	keySettings.MemoryKeyCount = math.MaxInt
	store, err = NewSigningKeyStore(&SigningKeyStoreArgs{Settings: keySettings, Config: config, Api: api})
	if err != nil {
		panic(err)
	}
	return store
}

// The member an untagged row names, false for a tagged row or a malformed id.
func configRowMember(row *bridge.SidecarRow) (Id, bool) {
	if row == nil || len(row.GetTagIds()) != 0 || len(row.GetMemberId()) == 0 {
		return Id{}, false
	}
	memberId, err := IdFromBytes(row.GetMemberId())
	return memberId, err == nil
}

// Whom an active Suspend stops at a sidecar's row: the sidecar itself, and the person whose untagged device it is. The
// one rule for it: the config judges signatures by it (suspendedSidecar) and the acl every access (newSidecarState). A
// tagged sidecar is stopped by a Suspend of its own alone, whoever owns or sponsors it.
func configRowSuspended(sidecarId Id, row *bridge.SidecarRow, suspends func(subjectId Id) bool) (itself bool, person bool) {
	memberId, untagged := configRowMember(row)
	return suspends(sidecarId), untagged && suspends(memberId)
}

// The member this device is of, as the newest verified state admits it: false for a tagged sidecar, one that is revoked
// or not admitted yet, and where no state reads.
func (self *Sidecar) OwnMemberId() (Id, bool) {
	identity := self.Identity()
	state, err := self.configState()
	if identity == nil || err != nil {
		return Id{}, false
	}
	row := state.SidecarRow(identity.SidecarId)
	if row.GetRevokedAt() != 0 {
		return Id{}, false
	}
	return configRowMember(row)
}

// The session of the sign-in that this device works by, which the person's own list of sessions names: false for a token
// that names none.
func (self *Sidecar) OwnSessionId() (Id, bool) {
	if self.sidecarApi == nil {
		return Id{}, false
	}
	sessionId, err := ParseId(parseSidecarJwt(self.sidecarApi.currentByJwt()).stringClaim("session_id"))
	if err != nil || sessionId == (Id{}) {
		return Id{}, false
	}
	return sessionId, true
}

// Whether the row is a member device: untagged, not ephemeral and no paired admission (§7.9's leaves row). A paired
// device (capability bit 5) is admitted for reach alone (D-TEAM-41, D-TEAM-42), so it is no member device at any reader:
// no signer, leaf, live_since, consent, approval, directory writer or remote search requester.
func configRowMemberDevice(row *bridge.SidecarRow) bool {
	_, untagged := configRowMember(row)
	return untagged && !row.GetEphemeral() && !configRowPaired(row)
}

// Whether the removal of the row's device as lost or as used by somebody else signs its app out of URnetwork too (owner
// decision 1592): a person's device, which lives on their own sign-in. A server's, a quick burner's and one that an auth
// key let in live on none.
func configRowSignsOut(row *bridge.SidecarRow) bool {
	_, untagged := configRowMember(row)
	return untagged && !row.GetEphemeral() && len(row.GetDelegationId()) == 0
}

// Whether the row carries the read_only capability (D-TEAM-24).
func configRowReadOnly(row *bridge.SidecarRow) bool {
	return row.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY) != 0
}

// Whether a member's role is one of the AdminSet's four, which sign config records (§7.5).
func configRoleInAdminSet(role bridge.MemberRole) bool {
	switch role {
	case bridge.MemberRole_MEMBER_ROLE_OWNER, bridge.MemberRole_MEMBER_ROLE_ADMIN,
		bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN, bridge.MemberRole_MEMBER_ROLE_IT_ADMIN:
		return true
	}
	return false
}

// The row of a sidecar that may sign at timeMs: admitted, not revoked or parked, its not_after unpassed, and an
// untagged one's member still a member.
func (self *ConfigState) standingSidecar(sidecarId Id, timeMs int64) (*bridge.SidecarRow, bool) {
	row := self.sidecars[sidecarId]
	if row == nil || row.GetRevokedAt() != 0 || row.GetParkedAt() != 0 {
		return nil, false
	}
	if row.GetNotAfter() != 0 && row.GetNotAfter() <= timeMs {
		return nil, false
	}
	if memberId, untagged := configRowMember(row); untagged {
		if self.members[memberId] == nil {
			return nil, false
		}
	} else if len(row.GetTagIds()) == 0 {
		return nil, false
	}
	return row, true
}

// The other devices of sidecarId's member that stand at timeMs, in the state's order: whom POST /sidecar/wake may summon
// for it. None for an agent, a paired device, an ephemeral page or a sidecar that does not stand.
func (self *ConfigState) otherMemberDevices(sidecarId Id, timeMs int64) []Id {
	own, stands := self.standingSidecar(sidecarId, timeMs)
	if !stands || !configRowMemberDevice(own) {
		return nil
	}
	var devices []Id
	for _, otherId := range self.SidecarIds() {
		row, stands := self.standingSidecar(otherId, timeMs)
		if stands && otherId != sidecarId && configRowMemberDevice(row) && bytes.Equal(row.GetMemberId(), own.GetMemberId()) {
			devices = append(devices, otherId)
		}
	}
	return devices
}

// Whether the sidecar writes config heads: a member device, not read_only and no agents' enclave (configRowSigner,
// DESIGN-COMPUTE §16.6), standing (§7.9's Repo paragraph, §8.8), of an AdminSet member or of one whom an own role gives
// policy. A base changes only what its signer may change (config_base_changes.go). Before base 1 the genesis owner's
// device alone, which signs base 1 (§7.9's bootstrap).
func (self *ConfigState) IsConfigWriter(sidecarId Id) bool {
	if self.base == nil {
		return self.genesis != nil && bytes.Equal(self.genesis.GetOwnerSidecarId(), sidecarId.Bytes())
	}
	row, standing := self.standingSidecar(sidecarId, self.timeMs)
	if !standing || !configRowSigner(row) {
		return false
	}
	memberId, _ := configRowMember(row)
	return configRoleInAdminSet(self.members[memberId].GetRole()) || self.GivenRights(memberId).Has(MemberRightPolicy)
}

// Whether §7.9's compromise cascade, or a leaked bundle's DelegationRevoke, parks the sidecar now, as its row's
// parked_at says (config_cascade.go): parked until a confirmation from outside P lifts it.
func (self *ConfigState) Parked(sidecarId Id) bool {
	row := self.sidecars[sidecarId]
	return row != nil && row.GetParkedAt() != 0
}

// A tagged sidecar's sponsor, its admitting member or the one an admin's SponsorSet names (owner decision 83), and
// false once that member is removed, when autogroup:admin stands in, or for an untagged sidecar.
func (self *ConfigState) Sponsor(sidecarId Id) (Id, bool) {
	row := self.sidecars[sidecarId]
	if row == nil || len(row.GetTagIds()) == 0 || len(row.GetSponsor()) == 0 {
		return Id{}, false
	}
	sponsorId, err := IdFromBytes(row.GetSponsor())
	if err != nil || self.members[sponsorId] == nil {
		return Id{}, false
	}
	return sponsorId, true
}

// The acl part of this state: ACL's AclState over the rows' AclRows with this state as its view, built once on first
// use. An error when the rows do not build, which a base refuses before any state holds them.
func (self *ConfigState) Acl() (*AclState, error) {
	self.aclOnce.Do(func() {
		rows := self.aclRows
		if rows == nil {
			rows = &protocol.AclRows{}
		}
		self.acl, self.aclError = NewAclState(rows, self)
	})
	return self.acl, self.aclError
}

// §8.8's row of a repo, holders_shrunk_at among its fields; nil for a repo this state does not hold.
func (self *ConfigState) Repo(repoId Id) *protocol.AclRepo {
	acl, err := self.Acl()
	if err != nil {
		return nil
	}
	return acl.Repo(repoId)
}

// §8.12's RepoReaders at this state's time: every sidecar §8.6 lets read the repo.
func (self *ConfigState) RepoReaders(repoId Id) []Id {
	acl, err := self.Acl()
	if err != nil {
		return nil
	}
	return acl.RepoReaders(repoId, time.UnixMilli(self.timeMs))
}

// Every sidecar §8.6 lets write the repo at this state's time.
func (self *ConfigState) RepoWriters(repoId Id) []Id {
	acl, err := self.Acl()
	if err != nil {
		return nil
	}
	return acl.RepoWriters(repoId, time.UnixMilli(self.timeMs))
}

// §8.12's RepoReaders at this state and the time given, which §10.5's KeyHolders(R, S, t) reads.
func (self *ConfigState) RepoReadersAt(repoId Id, at time.Time) []Id {
	acl, err := self.Acl()
	if err != nil {
		return nil
	}
	return acl.RepoReaders(repoId, at)
}

// The repos a read, write or admin grant naming one of the atoms reads at the time given: ACL's part of §10.5's
// reach(d).
func (self *ConfigState) ReposGrantedToAtoms(atoms []Id, at time.Time) []Id {
	acl, err := self.Acl()
	if err != nil {
		return nil
	}
	return acl.ReposGrantedToAtoms(atoms, at)
}

// Whether an active Suspend stops the subject (§8.8), as the acl part folds them: one that names it, or for a person's
// untagged device one that names the person.
func (self *ConfigState) Suspended(subjectId Id) bool {
	acl, err := self.Acl()
	return err == nil && acl.Suspended(subjectId)
}

// Whether an active Suspend names the subject itself, which the log's checks ask (AclState.suspendNames).
func (self *ConfigState) suspendNames(subjectId Id) bool {
	acl, err := self.Acl()
	return err == nil && acl.suspendNames(subjectId)
}

// The state's rows in ProjectionRows' form, each list in id order and acl deterministically encoded, so two states
// that hold the same rows give the same bytes. Rows that compile a config head are TEAM-M2-08's
// CompileProjectionRows; these are what this state holds.
func (self *ConfigState) Rows() *bridge.ProjectionRows {
	rows := self.logRows()
	if self.aclRows != nil {
		aclBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(self.aclRows)
		if err == nil {
			rows.Acl = aclBytes
		}
	}
	rows.Settings = proto.Clone(self.Settings()).(*bridge.ProjectionSettings)
	for _, scope := range self.teamScopes {
		rows.TeamScopes = append(rows.TeamScopes, proto.Clone(scope).(*bridge.TeamScopeRow))
	}
	return rows
}

// The rows that the log alone gives (configLogPart), as Rows has them.
func (self *ConfigState) logRows() *bridge.ProjectionRows {
	rows := &bridge.ProjectionRows{}
	for _, memberId := range self.MemberIds() {
		rows.Members = append(rows.Members, proto.Clone(self.members[memberId]).(*bridge.MemberRow))
	}
	for _, sidecarId := range self.SidecarIds() {
		rows.Sidecars = append(rows.Sidecars, proto.Clone(self.sidecars[sidecarId]).(*bridge.SidecarRow))
	}
	delegationIds := make([]string, 0, len(self.delegations))
	for delegationId := range self.delegations {
		delegationIds = append(delegationIds, delegationId)
	}
	slices.Sort(delegationIds)
	for _, delegationId := range delegationIds {
		rows.Delegations = append(rows.Delegations, proto.Clone(self.delegations[delegationId]).(*bridge.DelegationRow))
	}
	keyIds := make([]string, 0, len(self.keys))
	for keyId := range self.keys {
		keyIds = append(keyIds, keyId)
	}
	slices.Sort(keyIds)
	for _, keyId := range keyIds {
		rows.RegisteredKeys = append(rows.RegisteredKeys, proto.Clone(self.keys[keyId]).(*bridge.KeyRow))
	}
	rows.Proposals = self.openProposalRows()
	rows.Ring = self.ringRows()
	for _, key := range self.indexerKeys() {
		rows.Indexers = append(rows.Indexers, proto.Clone(self.indexers[key]).(*bridge.IndexerRow))
	}
	rows.TagClaims = self.tagClaimRows()
	rows.RoleRights = self.roleRightsRows()
	rows.RoleFollows = self.roleFollowRows()
	rows.HostedMerges = self.hostedMergeRows()
	return rows
}

// The enclave tags' claims, in tag id order.
func (self *ConfigState) tagClaimRows() []*bridge.TagClaimRow {
	tagIds := make([]Id, 0, len(self.tagClaims))
	for tagId := range self.tagClaims {
		tagIds = append(tagIds, tagId)
	}
	slices.SortFunc(tagIds, Id.Cmp)
	claims := make([]*bridge.TagClaimRow, 0, len(tagIds))
	for _, tagId := range tagIds {
		claims = append(claims, proto.Clone(self.tagClaims[tagId]).(*bridge.TagClaimRow))
	}
	return claims
}

// The replay ring as rows carry it at this state's position: each statement that took effect among the 4,096 entries
// through n, in position order (DESIGN-DETAILS 5.2.2's RingRow).
func (self *ConfigState) ringRows() []*bridge.RingRow {
	rows := []*bridge.RingRow{}
	for _, ringEntry := range self.ring {
		if ringEntry.n <= self.n && self.n-ringEntry.n < configStatementWindow {
			rows = append(rows, &bridge.RingRow{StatementId: bytes.Clone(ringEntry.id[:]), N: ringEntry.n})
		}
	}
	return rows
}

// Whether a statement with this id took effect among the 4,096 entries before position n (§7.9's replay row): the
// ring holds only what took effect, so a refused statement resubmitted is judged anew.
func (self *ConfigState) ringHolds(n uint64, statementId [sha256.Size]byte) bool {
	_, found := self.ringFind(n, statementId)
	return found
}

// The position of the newest statement with this id that took effect among the 4,096 entries before position n.
func (self *ConfigState) ringFind(n uint64, statementId [sha256.Size]byte) (uint64, bool) {
	id := RetainedStatementId(statementId)
	for i := len(self.ring) - 1; 0 <= i; i -= 1 {
		ringEntry := self.ring[i]
		if n <= ringEntry.n {
			continue
		}
		if configStatementWindow < n-ringEntry.n {
			break
		}
		if ringEntry.id == id {
			return ringEntry.n, true
		}
	}
	return 0, false
}

// Every proposal this state holds, closed ones included, in id order.
func (self *ConfigState) proposalIds() [][sha256.Size]byte {
	proposalIds := make([][sha256.Size]byte, 0, len(self.proposals))
	for proposalId := range self.proposals {
		proposalIds = append(proposalIds, proposalId)
	}
	slices.SortFunc(proposalIds, func(a [sha256.Size]byte, b [sha256.Size]byte) int {
		return bytes.Compare(a[:], b[:])
	})
	return proposalIds
}

// The open proposals' ids at this state's time, in id order (§7.9's proposal row).
func (self *ConfigState) OpenProposalIds() [][]byte {
	proposalIds := [][]byte{}
	for _, proposalId := range self.proposalIds() {
		if self.proposals[proposalId].open(self.timeMs) {
			proposalIds = append(proposalIds, bytes.Clone(proposalId[:]))
		}
	}
	return proposalIds
}

// The rows of the proposals open at this state's time, in id order, cloned: what rows at this position carry.
func (self *ConfigState) openProposalRows() []*bridge.ProposalRow {
	rows := []*bridge.ProposalRow{}
	for _, proposalId := range self.proposalIds() {
		if proposal := self.proposals[proposalId]; proposal.open(self.timeMs) {
			rows = append(rows, proto.Clone(proposal.row).(*bridge.ProposalRow))
		}
	}
	return rows
}

// Checks the full key's form. Genesis and authenticated callers carry the key without an algorithm field.
func configIdentityKeyValid(identityKey []byte) bool {
	return len(identityKey) == bridge.SigningPublicKeySize
}

// A hashless Genesis owner's row may omit the algorithm because its key comes from Genesis itself.
func configIdentityRowAlgValid(row *bridge.SidecarRow, genesisDevice bool) bool {
	return row.GetIdentityAlg() == configIdentityAlgDouble ||
		(genesisDevice && len(row.GetIdentityKeySha256()) == 0 && row.GetIdentityAlg() == "")
}

// A new base supplies every row in each nonempty index. Other builders
// start with shared rows, so only the IDs actually copied need tracking.
type configCopiedRows[K comparable] struct {
	all bool
	ids map[K]bool
}

// Whether the builder may change this row in place.
func (self *configCopiedRows[K]) has(id K) bool {
	return self.all || self.ids[id]
}

// Whether any row was supplied by the base or written since the last snapshot.
func (self *configCopiedRows[K]) any() bool {
	return self.all || len(self.ids) != 0
}

// Marks a row as the builder's until the next snapshot.
func (self *configCopiedRows[K]) add(id K) {
	if self.all {
		return
	}
	if self.ids == nil {
		self.ids = map[K]bool{}
	}
	self.ids[id] = true
}

// A snapshot shares even the rows the builder just wrote.
func (self *configCopiedRows[K]) reset() {
	self.all = false
	clear(self.ids)
}

// A state being built from the one before it: each map is copied on its first write and each row on its own, so the
// earlier state, which readers may hold, never changes. finish publishes nothing; ConfigLog swaps the result in.
type configStateBuilder struct {
	state *ConfigState

	membersOwned     bool
	sidecarsOwned    bool
	delegationsOwned bool
	keysOwned        bool
	proposalsOwned   bool
	indexersOwned    bool
	tagClaimsOwned   bool
	roleRightsOwned  bool
	roleFollowsOwned bool
	// rows this builder already copied, so a second write changes the copy
	membersCopied     configCopiedRows[Id]
	sidecarsCopied    configCopiedRows[Id]
	delegationsCopied configCopiedRows[string]
	keysCopied        configCopiedRows[string]
}

// A new state sharing every field of state but its acl part, which builds again on first use.
func configCopyState(state *ConfigState) *ConfigState {
	return &ConfigState{
		networkId:           state.networkId,
		teamScopes:          state.teamScopes,
		genesis:             state.genesis,
		genesisChain:        state.genesisChain,
		authReplayVerified:  state.authReplayVerified,
		n:                   state.n,
		chain:               state.chain,
		timeMs:              state.timeMs,
		base:                state.base,
		previousBase:        state.previousBase,
		members:             state.members,
		sidecars:            state.sidecars,
		delegations:         state.delegations,
		keys:                state.keys,
		aclRows:             state.aclRows,
		grantActions:        state.grantActions,
		threshold:           state.threshold,
		settings:            state.settings,
		headSettings:        state.headSettings,
		headSettingsKnown:   state.headSettingsKnown,
		recoveryBodies:      state.recoveryBodies,
		headVersioningRules: state.headVersioningRules,
		proposals:           state.proposals,
		indexers:            state.indexers,
		tagClaims:           state.tagClaims,
		roleRights:          state.roleRights,
		roleFollows:         state.roleFollows,
		hostedMerges:        state.hostedMerges,
		bridge:              state.bridge,
		ring:                state.ring,
		chains:              state.chains,
		chainsFrom:          state.chainsFrom,
		basePins:            state.basePins,
		history:             state.history,
		signingKeys:         state.signingKeys,
		judged:              state.judged,
		removedThrough:      state.removedThrough,
		unrecorded:          state.unrecorded,

		headSettingsRecordSha256:        state.headSettingsRecordSha256,
		headVersioningRulesRecordSha256: state.headVersioningRulesRecordSha256,
		bridgeBlockRecordSha256:         state.bridgeBlockRecordSha256,
		headPolicySha256:                state.headPolicySha256,
		headBridgeAdminSha256:           state.headBridgeAdminSha256,
	}
}

// The state at entry n, starting as previous's rows with n's pin, its chain appended.
func newConfigStateBuilder(previous *ConfigState, n uint64, chain [sha256.Size]byte, timeMs int64) *configStateBuilder {
	state := configCopyState(previous)
	state.n, state.chain, state.timeMs = n, chain, timeMs
	state.chains = append(previous.chains, chain)
	return &configStateBuilder{state: state}
}

// An immutable state holding the builder's rows so far, to judge the next entry by. The builder then copies each map
// and row again on its next write, so the snapshot never changes.
func (self *configStateBuilder) snapshot() *ConfigState {
	snapshot := configCopyState(self.state)
	self.membersOwned, self.sidecarsOwned, self.delegationsOwned, self.keysOwned, self.proposalsOwned = false, false, false, false, false
	self.indexersOwned = false
	self.tagClaimsOwned = false
	self.roleRightsOwned = false
	self.roleFollowsOwned = false
	self.membersCopied.reset()
	self.sidecarsCopied.reset()
	self.delegationsCopied.reset()
	self.keysCopied.reset()
	return snapshot
}

// A member's row as the state being built holds it. The caller must not change it.
func (self *configStateBuilder) member(memberId Id) *bridge.MemberRow {
	return self.state.members[memberId]
}

// A member's row to change, nil when there is none.
func (self *configStateBuilder) memberForWrite(memberId Id) *bridge.MemberRow {
	row := self.state.members[memberId]
	if row == nil {
		return nil
	}
	if !self.membersCopied.has(memberId) {
		row = proto.Clone(row).(*bridge.MemberRow)
		self.putMember(memberId, row)
	}
	return row
}

// Sets a member's row, which the builder then owns.
func (self *configStateBuilder) putMember(memberId Id, row *bridge.MemberRow) {
	if !self.membersOwned {
		self.state.members = configCloneMap(self.state.members)
		self.membersOwned = true
	}
	self.state.members[memberId] = row
	self.membersCopied.add(memberId)
}

// Removes a member's row.
func (self *configStateBuilder) deleteMember(memberId Id) {
	if !self.membersOwned {
		self.state.members = configCloneMap(self.state.members)
		self.membersOwned = true
	}
	delete(self.state.members, memberId)
}

// A sidecar's row as the state being built holds it. The caller must not change it.
func (self *configStateBuilder) sidecar(sidecarId Id) *bridge.SidecarRow {
	return self.state.sidecars[sidecarId]
}

// A sidecar's row to change, nil when there is none.
func (self *configStateBuilder) sidecarForWrite(sidecarId Id) *bridge.SidecarRow {
	row := self.state.sidecars[sidecarId]
	if row == nil {
		return nil
	}
	if !self.sidecarsCopied.has(sidecarId) {
		row = proto.Clone(row).(*bridge.SidecarRow)
		self.putSidecar(sidecarId, row)
	}
	return row
}

// Sets a sidecar's row, which the builder then owns.
func (self *configStateBuilder) putSidecar(sidecarId Id, row *bridge.SidecarRow) {
	if !self.sidecarsOwned {
		self.state.sidecars = configCloneMap(self.state.sidecars)
		self.sidecarsOwned = true
	}
	self.state.sidecars[sidecarId] = row
	self.sidecarsCopied.add(sidecarId)
}

// Sets a new Delegation's row, which the builder then owns.
func (self *configStateBuilder) putDelegation(row *bridge.DelegationRow) {
	if !self.delegationsOwned {
		self.state.delegations = configCloneMap(self.state.delegations)
		self.delegationsOwned = true
	}
	key := string(row.GetDelegationId())
	self.state.delegations[key] = row
	self.delegationsCopied.add(key)
}

// A Delegation's row to change, nil when there is none.
func (self *configStateBuilder) delegationForWrite(delegationId []byte) *bridge.DelegationRow {
	key := string(delegationId)
	row := self.state.delegations[key]
	if row == nil {
		return nil
	}
	if !self.delegationsCopied.has(key) {
		if !self.delegationsOwned {
			self.state.delegations = configCloneMap(self.state.delegations)
			self.delegationsOwned = true
		}
		row = proto.Clone(row).(*bridge.DelegationRow)
		self.state.delegations[key] = row
		self.delegationsCopied.add(key)
	}
	return row
}

// Sets a new key's row, which the builder then owns.
func (self *configStateBuilder) putKey(row *bridge.KeyRow) {
	if !self.keysOwned {
		self.state.keys = configCloneMap(self.state.keys)
		self.keysOwned = true
	}
	key := string(row.GetKeyId())
	self.state.keys[key] = row
	self.keysCopied.add(key)
}

// A key's row to change, nil when there is none.
func (self *configStateBuilder) keyForWrite(keyId []byte) *bridge.KeyRow {
	key := string(keyId)
	row := self.state.keys[key]
	if row == nil {
		return nil
	}
	if !self.keysCopied.has(key) {
		row = proto.Clone(row).(*bridge.KeyRow)
		self.putKey(row)
	}
	return row
}

// Sets the designation of a subject at a scope, or removes it for nil.
func (self *configStateBuilder) putIndexer(key configIndexerKey, row *bridge.IndexerRow) {
	if !self.indexersOwned {
		self.state.indexers = configCloneMap(self.state.indexers)
		self.indexersOwned = true
	}
	if row == nil {
		delete(self.state.indexers, key)
		return
	}
	self.state.indexers[key] = row
}

// Sets an enclave tag's claim, which the builder then owns.
func (self *configStateBuilder) putTagClaim(row *bridge.TagClaimRow) {
	if !self.tagClaimsOwned {
		self.state.tagClaims = configCloneMap(self.state.tagClaims)
		self.tagClaimsOwned = true
	}
	self.state.tagClaims[Id(row.GetTagId())] = row
}

// Sets an own role's rights, whole. The row is new or a copy, since earlier states hold the one before.
func (self *configStateBuilder) putRoleRights(row *bridge.RoleRightsRow) {
	if !self.roleRightsOwned {
		self.state.roleRights = configCloneMap(self.state.roleRights)
		self.roleRightsOwned = true
	}
	self.state.roleRights[Id(row.GetRoleId())] = row
}

// A proposal, open or closed, or nil.
func (self *configStateBuilder) proposal(proposalId [sha256.Size]byte) *configProposal {
	return self.state.proposals[proposalId]
}

// Sets a proposal.
func (self *configStateBuilder) putProposal(proposal *configProposal) {
	if !self.proposalsOwned {
		self.state.proposals = configCloneMap(self.state.proposals)
		self.proposalsOwned = true
	}
	self.state.proposals[proposal.id] = proposal
}

// Closes an open proposal at n: it stays held, with where and why, and leaves rows (DESIGN-DETAILS 5.2.3).
func (self *configStateBuilder) closeProposal(proposalId [sha256.Size]byte, n uint64, reason ConfigProposalClose) {
	proposal := self.state.proposals[proposalId]
	if proposal == nil || proposal.closedAt != 0 {
		return
	}
	closed := *proposal
	closed.closedAt, closed.closed = n, reason
	self.putProposal(&closed)
}

// Drops the proposals that dropped names.
func (self *configStateBuilder) dropProposals(dropped func(proposal *configProposal) bool) {
	for proposalId, proposal := range self.state.proposals {
		if !dropped(proposal) {
			continue
		}
		if !self.proposalsOwned {
			self.state.proposals = configCloneMap(self.state.proposals)
			self.proposalsOwned = true
		}
		delete(self.state.proposals, proposalId)
	}
}

// Drops the Delegations that dropped names.
func (self *configStateBuilder) dropDelegations(dropped func(row *bridge.DelegationRow) bool) {
	for key, row := range self.state.delegations {
		if !dropped(row) {
			continue
		}
		if !self.delegationsOwned {
			self.state.delegations = configCloneMap(self.state.delegations)
			self.delegationsOwned = true
		}
		delete(self.state.delegations, key)
	}
}

// Sets the AclRows, which ACL's statement rules write (configAclRules).
func (self *configStateBuilder) setAclRows(rows *protocol.AclRows) {
	self.state.aclRows = rows
}

// Adds a statement that took effect at n to the replay ring, dropping the ids that fall out of the 4,096 entries
// before position n + 1. Appends past the shared array's end, as chains do: a state is built from the one before it
// by one builder at a time, and a rebuild starts from a slice whose capacity ends where it does.
func (self *configStateBuilder) addRing(n uint64, statementId [sha256.Size]byte) {
	ring := append(self.state.ring, configRingEntry{n: n, id: RetainedStatementId(statementId)})
	dropCount := 0
	for dropCount < len(ring) && configStatementWindow < n+1-ring[dropCount].n {
		dropCount += 1
	}
	self.state.ring = ring[dropCount:]
}

// Lets this builder write into the maps from made, which nothing reads any more but the state it began with. Copying
// them for every entry would cost a long log the square of its length.
func (self *configStateBuilder) takeMaps(from *configStateBuilder) {
	self.membersOwned, self.sidecarsOwned, self.delegationsOwned, self.keysOwned = from.membersOwned, from.sidecarsOwned, from.delegationsOwned, from.keysOwned
	self.proposalsOwned, self.indexersOwned, self.tagClaimsOwned = from.proposalsOwned, from.indexersOwned, from.tagClaimsOwned
	self.roleRightsOwned = from.roleRightsOwned
	self.roleFollowsOwned = from.roleFollowsOwned
}

// The built state, which the builder must not change afterward.
func (self *configStateBuilder) finish() *ConfigState {
	state := self.state
	self.state = nil
	return state
}

// A shallow copy of a map, the rows shared until each is copied on write.
func configCloneMap[K comparable, V any](values map[K]V) map[K]V {
	cloned := make(map[K]V, len(values)+1)
	for key, value := range values {
		cloned[key] = value
	}
	return cloned
}
