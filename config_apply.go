// §7.9's apply(e): one reader's walk of the authorization log, entry by entry, from its genesis. An entry chains
// onto the reader's own pin or is a fork; a base replaces the rows (config_base.go); a statement passes its header,
// its presence row and its type's rule at S(my.n) or is refused at its position; a tick passes its content checks.
// Each entry yields the next immutable ConfigState, published with one atomic swap.
//
// The rule table holds one rule per statement type, so api's verifier and every reader reach one verdict for one
// entry: §7's 0x12xx and §17.8's 0x19xx register here from their own files, and §8.8's 0x11xx go to ACL's rules
// through configAclRules. A type with no rule is refused, so nothing passes unchecked while a rule is unbuilt, and a
// rule hook that is not wired yet refuses too.
//
// A refused statement keeps its position, its verdict and its place in the chain, and the log goes on, so every
// reader refuses it alike (FS-102). A fork stops the log: Apply refuses every later entry and keeps the evidence.
// Nothing here reads a clock: every time is an entry's own, so a verdict depends on the log alone.
//
// Apply, Retained and the checks are for one goroutine, the log's follower, which alone records a fork. State and Pin
// are safe for concurrent use and take no lock; Fork is safe for concurrent use under the log's stateLock, since a
// client's waits and readers ask for the fork on their own goroutines while the follower records it. Nothing here
// creates, derives or unwraps a key, so nothing calls testHookSecret.
//
// On every leg, the sidecar_http page Worker's included: root Id, no connect type.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The log does not continue this reader's chain: an entry at the next position that does not chain onto its pin,
	// a second A_n at a position it holds, or a base off the chain or missing a folded statement (§7.9's apply row).
	// ConfigForkError carries the evidence.
	ErrConfigFork = errors.New("config log fork")
	// The entry is further on than the next position: the entries between are missing, which is no fork.
	ErrConfigEntryAhead = errors.New("config log entry ahead of the reader")
	// The bytes are no entry of this network's log.
	ErrConfigEntryMalformed = errors.New("config log entry malformed")
	// A statement or tick refused at its position. Each refusal below wraps it.
	ErrConfigRefused = errors.New("config statement refused")
	// The header is off the chain, too old, before the retention point, expired, from another network or
	// malformed, or the id was applied among the last 4,096 entries (§7.9's replay row).
	ErrConfigReplay = fmt.Errorf("%w: replay", ErrConfigRefused)
	// The signer is no one this state knows, or the signature does not verify.
	ErrConfigSigner = fmt.Errorf("%w: signer", ErrConfigRefused)
	// The state admits the signer, its row holding its key's hash (D-TEAM-44), and where this reader asks for the key
	// itself did not answer. It is no refusal: another reader holds the key and judges the entry, so a verdict here would
	// set the two apart.
	ErrConfigSignerKeyWaits = errors.New("config signer's key not found yet")
	// The signer lacks the role the type's rule asks, or the signers lack authority (§7.9's authority row).
	ErrConfigAuthority = fmt.Errorf("%w: authority", ErrConfigRefused)
	// The body breaks its type's rule.
	ErrConfigRule = fmt.Errorf("%w: rule", ErrConfigRefused)
	// The type's rule, or a hook it needs, is not built yet: refused until it is.
	ErrConfigRuleMissing = fmt.Errorf("%w: rule not built", ErrConfigRefused)
	// A read_only device signed what D-TEAM-24 refuses from one.
	ErrConfigReadOnly = fmt.Errorf("%w: read_only", ErrConfigRefused)
	// §7.9's presence row asks a countersignature by a live presence key of the signer that the statement does not
	// carry, or that does not verify (config_presence.go).
	ErrConfigPresence = fmt.Errorf("%w: presence", ErrConfigRefused)
)

// Evidence of a fork (§7.9's apply row): the position, what this reader holds there and what the entry presented.
type ConfigForkError struct {
	// The position.
	N uint64
	// A_N as this reader holds it, when it holds one.
	LocalChain    [sha256.Size]byte
	HasLocalChain bool
	// A_N of the entry presented, or for a base off the chain the digest it would have had.
	RemoteChain [sha256.Size]byte
	// The entry as received.
	Entry []byte
	// What did not hold, ids and positions only (I-13).
	Reason string
	// Whether the entry is a base that links and that this reader refused, rather than a second log.
	RefusedBase bool
	// The sidecar whose signature a refused base carries, verified at the state it lands on. Nil for any other fork, and
	// for a base refused before its signature was checked, which proves nothing about the sidecar it names.
	BaseSignerId *Id
	// Set on a hold, not a fork (§16.6's hold; acl_compute_features.go): the authorization features the base at N turns
	// on that this release does not implement. The log stops there as at a fork, so every path the fork stop stops
	// stops, but nothing forked: no head_alarm is raised, the client raises upgrade_required, and the hold is no
	// ErrConfigFork, which it does not unwrap to.
	UpgradeRequired AuthFeature
	// Set on a hold of the other kind (owner decision 1247): the policy of the base at N holds a word this release does
	// not know, an action, a key or a value that a newer one brought. It stops the log as a feature does.
	UnknownWord bool
	// Set on a re-derivation's wait (§16.6's update row), never on a stop the log applies nothing past: a restore
	// found its kept state past a base turning on UpgradeRequired, which the release that kept it did not implement, a
	// faulty build's. The log applies on, but answers this as its fork until a base past N applies, so nothing acts on
	// the re-derived state before the network's next base confirms its rows and its verdicts.
	Rederiving bool
	// The proposal whose activation this reader refuses, holding a valid veto of it (§7.9's precedence row): the stop
	// ends once the log past N reverses that activation. Nil for every other fork.
	Refused []byte
	// N is a base whose rows hold that activation, its own entry not among those served
	refusedAtBase bool
}

// The position and both digests, which HeadCheck's alarm carries; a hold's position and the features it lacks.
func (self *ConfigForkError) Error() string {
	if self.Rederiving {
		return fmt.Sprintf("%s from base %d: %s (%s)", ErrConfigRederiving, self.N, self.Reason, self.UpgradeRequired)
	}
	if self.UpgradeRequired != 0 {
		return fmt.Sprintf("%s at %d: %s (%s)", ErrConfigUpgradeRequired, self.N, self.Reason, self.UpgradeRequired)
	}
	if self.UnknownWord {
		return fmt.Sprintf("%s at %d: %s", ErrConfigUpgradeRequired, self.N, self.Reason)
	}
	if self.Refused != nil {
		return fmt.Sprintf("%s at %d: %s, and this device goes no further until the log reverses that (%x)", ErrConfigFork, self.N, self.Reason, self.RemoteChain[:8])
	}
	reason := self.Reason
	if self.BaseSignerId != nil {
		reason = fmt.Sprintf("%s, a base %s signed", reason, *self.BaseSignerId)
	}
	return fmt.Sprintf("%s at %d: %s (local %x, remote %x)", ErrConfigFork, self.N, reason, self.LocalChain[:8], self.RemoteChain[:8])
}

// ErrConfigFork, or for a hold ErrConfigUpgradeRequired, or for a re-derivation's wait ErrConfigRederiving.
func (self *ConfigForkError) Unwrap() error {
	if self.Rederiving {
		return ErrConfigRederiving
	}
	if self.UpgradeRequired != 0 || self.UnknownWord {
		return ErrConfigUpgradeRequired
	}
	return ErrConfigFork
}

// Whether the stop is a hold for what this release cannot read, or a re-derivation's wait, not a fork (§16.6's hold and
// update rows): neither raises a fork alarm.
func (self *ConfigForkError) Held() bool {
	return self != nil && (self.UpgradeRequired != 0 || self.UnknownWord || self.Rederiving)
}

// What one entry came to at its position.
type ConfigVerdict struct {
	// The entry's (n, A_n).
	Pin *bridge.AuthPin
	// AuthEntry.kind.
	Kind uint32
	// A statement's type and id (its signed bytes' hash, protos-bridge-statement-id-wrapper).
	SignedType  bridge.SignedType
	StatementId [sha256.Size]byte
	// Nil when the entry took effect; else why not, wrapping ErrConfigRefused.
	Refusal error
	// The proposal this entry completed, an AuthorityProposal at k = 1 or the cosign holding the k-th counted
	// signature, whose statement takes effect here (§7.9's completion row).
	CompletedProposalId []byte
}

// Whether the entry took effect.
func (self ConfigVerdict) Accepted() bool {
	return self.Refusal == nil
}

// Whether the entry took effect and completed a proposal: an AuthorityProposal at k = 1 or the k-th counted
// AuthorityCosign, the 2 a base's tail_verdicts carries (DESIGN-DETAILS 5.2.2).
func (self ConfigVerdict) Completed() bool {
	return self.Refusal == nil && len(self.CompletedProposalId) != 0
}

// The two bits a base's tail_verdicts carries for this entry: 0 refused or a BASE, 1 took effect, 2 took effect and
// completed a proposal (DESIGN-DETAILS 5.2.2).
func (self ConfigVerdict) tailBits() uint8 {
	switch {
	case self.Kind == bridge.AuthEntryKindBase || self.Refusal != nil:
		return configTailRefused
	case self.Completed():
		return configTailCompleted
	}
	return configTailEffect
}

// One statement as a rule judges it: the body as signed, its header, its signers, and the entry it takes effect at.
// For a proposal's statement the body is AuthorityProposal.statement, the signers are the proposal's and its cosigns',
// and the entry is the completing one.
type configStatement struct {
	signedType bridge.SignedType
	purpose    string
	body       proto.Message
	bodyBytes  []byte
	header     *bridge.StatementHeader
	// bridge.SignedBytesSha256 of purpose, type and bodyBytes
	id      [sha256.Size]byte
	signers []ConfigSigner
	// the entry it takes effect at
	n      uint64
	timeMs int64
	// its signature, header and signer passed, so its type's rule alone can refuse it (judgeStatement)
	stands bool
	// the Signed as received; nil for a proposal's statement
	signed *bridge.Signed
	// a proposal or cosign that completed its proposal here: the proposed statement as it took effect, which a base's
	// re-application applies again rather than counting anew (§7.9's base row keeps each verdict)
	completes *configStatement
	// a proposal or cosign that left its proposal open: the proposed statement with its signers so far
	proposed *configStatement
	// the signer a row keeps as the one that did it, as the check found it: an admission's sponsor, a confirmation's
	// confirm_signer
	rowSigner ConfigSigner
	// an acl statement's verdict: its check's, which its apply folds, or on a base's re-application the body's
	// (configAclBodyVerdict), from which ACL's ReapplyStatement derives the rest (configAclRules)
	aclVerdict *AclStatementVerdict
	// an AuthorityProposal's kind, fixed at its entry (DESIGN-DETAILS 5.2.2's ProposalKind)
	proposalKind bridge.ProposalKind
	// whether it takes effect at an ApiTick's activation, Recovery's window having held it (§7.9's activation row)
	activated bool
	// whether the recovery key alone lets its device in there (recoversAlone)
	alone bool
}

// One proposal an ApiTick activates, and its statement as it takes effect at the tick.
type configActivation struct {
	proposalId [sha256.Size]byte
	statement  *configStatement
}

// What every statement that enters the log begins with (§7.9's StatementHeader).
type configHeaderMessage interface {
	GetHeader() *bridge.StatementHeader
}

// One statement type's rule (§7.9): how its body parses, what it needs to take effect at a state, and what it writes.
type configStatementRule struct {
	signedType bridge.SignedType
	purpose    string
	// the body as its type; nil parses with ParseConfigStatement
	decode func(body []byte) (proto.Message, error)
	// the verdict at the state the entry lands on: nil to take effect
	check func(state *ConfigState, statement *configStatement) error
	// writes the effect on the next state; on a base's re-application an error drops the effect and keeps the verdict
	apply func(next *configStateBuilder, statement *configStatement) error
	// what the statement acts on, which never counts toward its own authority (§7.9's counted row); nil for a type
	// no AuthorityProposal may carry
	targets func(state *ConfigState, statement *configStatement) ConfigTargets
}

// The rules by type: §7's 0x12xx and §17.8's 0x19xx. Written only by init.
var configStatementRules = map[bridge.SignedType]*configStatementRule{}

// Adds a type's rule from its file's init. A second rule for a type, a type the log does not carry or a purpose
// other than the one it registers is a programming error, so it panics at init.
func registerConfigStatementRule(rule configStatementRule) {
	purpose, ok := ConfigStatementPurpose(rule.signedType)
	if !ok || purpose != rule.purpose || rule.check == nil || rule.apply == nil {
		panic(fmt.Sprintf("config statement rule for %s does not match its registration", rule.signedType))
	}
	if rule.signedType>>8 == 0x11 {
		panic(fmt.Sprintf("%s is an acl statement, which configAclRules takes", rule.signedType))
	}
	if _, found := configStatementRules[rule.signedType]; found {
		panic(fmt.Sprintf("a second config statement rule for %s", rule.signedType))
	}
	if rule.decode == nil {
		signedType := rule.signedType
		rule.decode = func(body []byte) (proto.Message, error) {
			return ParseConfigStatement(purpose, signedType, body)
		}
	}
	configStatementRules[rule.signedType] = &rule
}

// §8.8's statements, 0x11xx, which ACL's rules judge (ACL-M2-06): CheckStatement at the state the entry lands on,
// ApplyStatement's new AclRows and its effect on §7's rows, and ReapplyStatement over a new base, keeping the
// verdict while effects that depend on rows follow the new rows; and what a k-of-n proposal of one acts on, false for
// a type no proposal carries. TEAM declares this and ACL implements it (C-05), so neither waits on the other.
type configAclRules interface {
	check(state *ConfigState, statement *configStatement) error
	apply(next *configStateBuilder, statement *configStatement) error
	reapply(next *configStateBuilder, statement *configStatement) error
	targets(state *ConfigState, statement *configStatement) (ConfigTargets, bool)
}

// What judges 0x11xx statements. ACL-M2-06 replaces it from its own init.
var configAcl configAclRules = configAclRulesUnwired{}

// Refuses every acl statement until ACL's rules are wired in, so none passes unchecked.
type configAclRulesUnwired struct{}

// Refused.
func (self configAclRulesUnwired) check(state *ConfigState, statement *configStatement) error {
	return fmt.Errorf("%w: %s waits on ACL's statement rules", ErrConfigRuleMissing, statement.signedType)
}

// Refused.
func (self configAclRulesUnwired) apply(next *configStateBuilder, statement *configStatement) error {
	return fmt.Errorf("%w: %s", ErrConfigRuleMissing, statement.signedType)
}

// Refused.
func (self configAclRulesUnwired) reapply(next *configStateBuilder, statement *configStatement) error {
	return fmt.Errorf("%w: %s", ErrConfigRuleMissing, statement.signedType)
}

// None: no proposal carries an acl statement.
func (self configAclRulesUnwired) targets(state *ConfigState, statement *configStatement) (ConfigTargets, bool) {
	return ConfigTargets{}, false
}

// One authorization log as one reader walks it.
type ConfigLog struct {
	settings *ConfigLogSettings
	log      Logger

	networkId     Id
	signedGenesis []byte

	state atomic.Pointer[ConfigState]

	// entries from the retention point on, kept[i] at position keptFrom + i. The follower alone writes them, under
	// stateLock (setKept), so its own reads, and those under its client's followLock, may skip the lock; every other
	// reader goes through keptEntries
	kept     []*configKeptEntry
	keptFrom uint64
	// the rows of the current and previous bases, verbatim, by rows_sha256; none in an indexed replay. Written and read as
	// kept is (setBaseRows, keptRows): a map once here is replaced whole, never changed
	baseRows map[[sha256.Size]byte][]byte
	// A transient keyless verifier for a run already indexed on disk: another device's log, as a store join reads it.
	// Its rows source provides private buffers, and the run owns their storage. It retains nothing (Retained).
	indexedReplay bool
	// an indexed replay's newest base's rows without their acl, which the next base's log part is compared with
	// (checkBaseLogPart). They don't hash to that base's rows_sha256, so they are never kept in baseRows.
	indexedLogRows []byte
	// and that base's acl, which the next base's is compared with
	indexedAcl *protocol.AclRows
	// guards fork, which the follower records while other goroutines read it through Fork, kept and baseRows
	stateLock sync.Mutex
	// once set, every Apply returns it. The follower alone writes it, under stateLock, so its own reads may skip the
	// lock; every other reader goes through Fork
	fork *ConfigForkError
	// the run refused last, which the log names once however often it is served again (applyRun); the applying
	// goroutine's alone
	refusedRun ConfigRunError
	// a rows-only reader opens no config head (config_rows_only.go): its bases skip the head check and its settings
	// are unknown
	rowsOnly bool
	// the states StateAt serves, shared with every state this log makes (config_state_at.go)
	history *configStateHistory
	// the valid vetoes this device holds off the log (HoldVeto), its follower's where one builds this log
	vetoes *configHeldVetoes
	// the activation this log refused and goes on past, the log having reversed it, under stateLock; nil for none
	passing *configVetoPassing
	// the authorization features this release implements (AuthFeaturesImplemented), which a base's bits are held to:
	// a bit outside them holds the log at that base (§16.6's hold). An internal test may set a log's own
	authFeatures AuthFeature
	// a re-derivation's wait, under stateLock (ConfigForkError.Rederiving): answered by Fork until a base past it
	// applies, while the log applies on
	rederive *ConfigForkError
	// what this log learned past a hold, its own or the one it was kept with; nil for none (config_held.go)
	held atomic.Pointer[configHeld]
	// the walk past the hold, nil before it began: the follower's alone
	walk *configHeldWalk
}

// One retained entry and what it came to.
type configKeptEntry struct {
	n          uint64
	chain      [sha256.Size]byte
	entry      *bridge.AuthEntry
	entryBytes []byte
	verdict    ConfigVerdict
	// whether this reader holds the entry's verdict: it judged it, or took it from a base's tail_verdicts. A new
	// device holds none for the entries its first base folded (DESIGN-DETAILS 5.2.4's V)
	verdictHeld bool
	// a base's signer, once its signature verified on the state it lands on
	baseSignerId *Id
	// a statement that took effect, judged here or taken with a base's verdict, as a base re-applies it; nil for what the
	// first base folded
	statement *configStatement
	// a tick that took effect, and the proposals it activated
	tick        *bridge.ApiTick
	activations []configActivation
	// what the shrink step found where this log judged the entry, as a rebuild of the state takes it; nil where it didn't
	shrinks *configShrinks
}

// One id in the replay ring, in position order, with the entry that carried it (ProjectionRows' RingRow).
type configRingEntry struct {
	n  uint64
	id [configRetainedIdSize]byte
}

// A log at S(0), from its Signed Genesis as received: A_0 = SHA-256 of those bytes, and before base 1 the genesis
// owner's device is the one config writer. The Genesis's own signature must verify under the key it names (TOFU,
// §7.9's Anchor); which genesis to trust is the caller's, from an invite's or a bundle's hash (CORE-M2-06).
func NewConfigLog(settings *ConfigLogSettings, signedGenesis []byte) (*ConfigLog, error) {
	genesis, err := configParseGenesis(signedGenesis)
	if err != nil {
		return nil, err
	}
	return newConfigLog(settings, genesis, bridge.GenesisChain(signedGenesis), bytes.Clone(signedGenesis)), nil
}

// signedGenesis is owned by the log. A private rows-only join can discard the
// envelope after it has verified Genesis and hashed the exact wire bytes.
func newConfigLog(settings *ConfigLogSettings, genesis *bridge.Genesis, genesisChain [sha256.Size]byte, signedGenesis []byte) *ConfigLog {
	if settings == nil {
		settings = DefaultConfigLogSettings()
	}
	networkId, _ := IdFromBytes(genesis.GetNetworkId())
	self := &ConfigLog{
		settings:      settings,
		log:           loggerOrDefault(settings.Log),
		networkId:     networkId,
		signedGenesis: signedGenesis,
		keptFrom:      1,
		baseRows:      map[[sha256.Size]byte][]byte{},
		authFeatures:  AuthFeaturesImplemented(),
		vetoes:        &configHeldVetoes{},
	}
	self.history = newConfigStateHistory(settings, networkId, self.log)
	state := &ConfigState{
		networkId:          networkId,
		genesis:            genesis,
		genesisChain:       genesisChain,
		chain:              genesisChain,
		members:            map[Id]*bridge.MemberRow{},
		sidecars:           map[Id]*bridge.SidecarRow{},
		delegations:        map[string]*bridge.DelegationRow{},
		keys:               map[string]*bridge.KeyRow{},
		proposals:          map[[sha256.Size]byte]*configProposal{},
		indexers:           map[configIndexerKey]*bridge.IndexerRow{},
		chains:             [][sha256.Size]byte{genesisChain},
		chainsFrom:         0,
		history:            self.history,
		signingKeys:        configLogSigningKeys(settings),
		authReplayVerified: true,
	}
	state.keepSigningKey(genesis.GetOwnerIdentityPublicKey())
	self.history.reset(state, nil)
	self.state.Store(state)
	return self
}

// Decodes the complete Signed Genesis before checking its contents.
func configParseGenesis(signedGenesis []byte) (*bridge.Genesis, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedGenesis, signed); err != nil {
		return nil, fmt.Errorf("%w: genesis: %w", ErrConfigEntryMalformed, err)
	}
	return configVerifyGenesis(signed)
}

// Checks a Signed Genesis's fields, owner identity signer and signature under the key the body names.
func configVerifyGenesis(signed *bridge.Signed) (*bridge.Genesis, error) {
	message, err := ParseConfigStatement(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_GENESIS, signed.GetBody())
	if err != nil {
		return nil, fmt.Errorf("%w: genesis: %w", ErrConfigEntryMalformed, err)
	}
	genesis := message.(*bridge.Genesis)
	if len(genesis.GetNetworkId()) != len(Id{}) || len(genesis.GetConfigRepoId()) != len(Id{}) ||
		len(genesis.GetOwnerMemberId()) != len(Id{}) || len(genesis.GetOwnerSidecarId()) != len(Id{}) ||
		!configIdentityKeyValid(genesis.GetOwnerIdentityPublicKey()) {
		return nil, fmt.Errorf("%w: genesis fields", ErrConfigEntryMalformed)
	}
	if genesis.GetOwnerCapabilities()&^configCapabilityBrowser != 0 {
		// the first device is a full one, which only says that it is a browser
		return nil, fmt.Errorf("%w: genesis capability bits %#x", ErrConfigEntryMalformed, genesis.GetOwnerCapabilities())
	}
	if !bytes.Equal(signed.GetSignerId(), genesis.GetOwnerSidecarId()) || len(signed.GetKeyId()) != 0 {
		return nil, fmt.Errorf("%w: genesis identity signer", ErrConfigEntryMalformed)
	}
	if err := bridge.VerifySigned(signed, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_GENESIS,
		bridge.SignedKeyAlgDouble, genesis.GetOwnerIdentityPublicKey()); err != nil {
		return nil, fmt.Errorf("%w: genesis: %w", ErrConfigEntryMalformed, err)
	}
	return genesis, nil
}

// The current S(n), past a hold without the people and devices removed since (config_held.go). Safe for concurrent use,
// with no lock.
func (self *ConfigLog) State() *ConfigState {
	if held := self.held.Load(); held != nil && held.state != nil {
		return held.state
	}
	return self.state.Load()
}

// The current (n, A_n). Safe for concurrent use, with no lock.
func (self *ConfigLog) Pin() *bridge.AuthPin {
	return self.state.Load().Pin()
}

// The fork that stopped this log, or nil: a hold too, a re-derivation's wait while it lasts, a refused activation until
// the log stands at its reversal, and the hold this log was kept with until it stood where that one had read to, which
// stop every path that acts on the log as a fork does. Safe for concurrent use.
func (self *ConfigLog) Fork() *ConfigForkError {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.forkWithLock()
}

// The same with the log's lock held.
func (self *ConfigLog) forkWithLock() *ConfigForkError {
	if self.fork != nil {
		return self.fork
	}
	if self.passing != nil && self.state.Load().n < self.passing.through.GetVersion() {
		return self.passing.fork
	}
	if self.rederive != nil {
		return self.rederive
	}
	return self.keptHold()
}

// The stop this log applies nothing past, a fork or a hold, never a re-derivation's wait or a refused activation the log
// reversed. Safe for concurrent use.
func (self *ConfigLog) stopped() *ConfigForkError {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.fork
}

// Starts a re-derivation's wait (§16.6's update row) at the newest base this log stands on, for faulty, features a
// base it holds turned on that the release that kept it did not implement: nothing acts on the log until a base past
// that one applies, the network's next, whose rows check and tail verdicts confirm the state re-derived here. For the
// log's applying goroutine.
func (self *ConfigLog) startRederive(faulty AuthFeature) {
	base := self.State().Base()
	if base == nil {
		return
	}
	rederive := &ConfigForkError{
		N:               base.GetVersion(),
		Reason:          "the kept log turned on authorization features the release that kept it did not implement",
		UpgradeRequired: faulty,
		Rederiving:      true,
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.rederive = rederive
	}()
	self.log.Warningf("[config]%s re-derives from base %d: the kept log turned on %s, which the release that kept it did not implement", self.networkId, rederive.N, faulty)
}

// Ends a re-derivation's wait once a base past it applied. For the log's applying goroutine.
func (self *ConfigLog) endRederive(baseN uint64) {
	ended := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.rederive == nil || baseN <= self.rederive.N {
			return false
		}
		self.rederive = nil
		return true
	}()
	if ended {
		self.log.Infof("[config]%s base %d confirms the re-derived log", self.networkId, baseN)
	}
}

// The verdict a statement would get at the next position, sequenced at timeMs, judged on the current state as §7.9's
// statement row has api verify a statement before it appends one (else 403 with the tip): Apply's judgment, with
// nothing kept and no state changed. A statement applied among the last 4,096 entries is refused here as a repeat,
// which api answers with FindStatement's entry instead. For the goroutine that applies, as Apply is.
func (self *ConfigLog) Check(signedBytes []byte, timeMs int64) ConfigVerdict {
	state := self.state.Load()
	entry := &bridge.AuthEntry{
		NetworkId: self.networkId.Bytes(),
		N:         state.n + 1,
		PrevChain: bytes.Clone(state.chain[:]),
		Kind:      bridge.AuthEntryKindStatement,
		TimeMs:    timeMs,
		Body:      signedBytes,
	}
	verdict := ConfigVerdict{Kind: bridge.AuthEntryKindStatement}
	if chain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), timeMs, signedBytes); err == nil {
		verdict.Pin = &bridge.AuthPin{Version: entry.GetN(), Chain: bytes.Clone(chain[:])}
	}
	if self.stopped() != nil {
		verdict.Refusal = fmt.Errorf("%w: the log stopped at a fork", ErrConfigRefused)
		return verdict
	}
	statement, err := self.judgeStatement(state, entry, state.RetentionPoint())
	if statement != nil {
		verdict.SignedType, verdict.StatementId = statement.signedType, statement.id
		if err == nil && statement.completes != nil {
			verdict.CompletedProposalId = configCompletedProposalId(statement)
		}
	}
	verdict.Refusal = err
	return verdict
}

// Where a retry of the same statement landed: the position of an applied statement with this id among the last
// 4,096 entries, which api answers a retry with (§7.9's statement row), from the state's replay ring where this log
// retains A_n there (DESIGN-DETAILS 5.4's api row). False when none.
func (self *ConfigLog) FindStatement(statementId [sha256.Size]byte) (*bridge.AuthPin, bool) {
	state := self.state.Load()
	n, found := state.ringFind(state.n+1, statementId)
	if !found {
		return nil, false
	}
	chain, ok := state.chainAt(n)
	if !ok {
		return nil, false
	}
	if kept := self.keptEntry(n); kept != nil && kept.verdictHeld && kept.verdict.StatementId != statementId {
		return nil, false
	}
	return &bridge.AuthPin{Version: n, Chain: bytes.Clone(chain[:])}, true
}

// The kept entry at n, or nil.
func (self *ConfigLog) keptEntry(n uint64) *configKeptEntry {
	if n < self.keptFrom || self.keptFrom+uint64(len(self.kept)) <= n {
		return nil
	}
	return self.kept[n-self.keptFrom]
}

// Whether entry n is the statement of that id, or a cosign or the activation of the proposal of that id. An entry this
// log retains no more is known by the replay ring, which names a statement's position and not what a cosign completed.
func (self *ConfigLog) entryCarries(n uint64, statementId [sha256.Size]byte) bool {
	kept := self.keptEntry(n)
	if kept == nil {
		state := self.state.Load()
		at, found := state.ringFind(state.n+1, statementId)
		return found && at == n
	}
	if slices.ContainsFunc(kept.activations, func(activation configActivation) bool { return activation.proposalId == statementId }) {
		return true
	}
	if kept.entry.GetKind() != bridge.AuthEntryKindStatement {
		return false
	}
	signedType, id := configEntryStatementId(kept.entry)
	if id == statementId {
		return true
	}
	if signedType != bridge.SignedType_SIGNED_AUTHORITY_COSIGN {
		return false
	}
	signed, cosign := &bridge.Signed{}, &protocol.AuthorityCosign{}
	return proto.Unmarshal(kept.entry.GetBody(), signed) == nil && proto.Unmarshal(signed.GetBody(), cosign) == nil &&
		bytes.Equal(cosign.GetProposalId(), statementId[:])
}

// Stops the log at a fork, logs it and returns its evidence.
func (self *ConfigLog) stopAtFork(fork *ConfigForkError) error {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.fork = fork
	}()
	self.log.Errorf("[config]%s %v", self.networkId, fork)
	return fork
}

// Applies the entry at the next position, as §7.9's apply(e) says, fetching a base's rows from rowsSource, and
// returns its verdict. An entry already applied returns its kept verdict when it carries the same A_n, and is a fork
// when it does not. An error is ErrConfigFork, ErrConfigEntryAhead or ErrConfigEntryMalformed, and leaves the state
// as it was.
func (self *ConfigLog) Apply(entryBytes []byte, rowsSource ConfigRowsSource) (ConfigVerdict, error) {
	return self.applyEntry(nil, entryBytes, rowsSource)
}

// A replay supplying a decoded entry transfers its own verbatim bytes
// with it. A private join supplies no raw envelope. Public Apply supplies
// only the caller's bytes and must copy them before retention.
func (self *ConfigLog) applyEntry(entry *bridge.AuthEntry, entryBytes []byte, rowsSource ConfigRowsSource) (ConfigVerdict, error) {
	barrierKey := self.networkId.String()
	testHookBarrier("config.apply.before", barrierKey)
	defer testHookBarrier("config.apply.after", barrierKey)

	if fork := self.stopped(); fork != nil {
		return ConfigVerdict{}, fork
	}
	owned := entry != nil
	if entry == nil {
		entry = &bridge.AuthEntry{}
		if err := proto.Unmarshal(entryBytes, entry); err != nil {
			return ConfigVerdict{}, fmt.Errorf("%w: %w", ErrConfigEntryMalformed, err)
		}
	}
	if !bytes.Equal(entry.GetNetworkId(), self.networkId.Bytes()) {
		return ConfigVerdict{}, fmt.Errorf("%w: another network's entry", ErrConfigEntryMalformed)
	}
	chain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
	if err != nil {
		return ConfigVerdict{}, fmt.Errorf("%w: %w", ErrConfigEntryMalformed, err)
	}

	state := self.state.Load()
	switch {
	case entry.GetN() <= state.n:
		return self.applied(state, entry, entryBytes, chain)
	case state.n+1 < entry.GetN():
		return ConfigVerdict{}, fmt.Errorf("%w: %d after %d", ErrConfigEntryAhead, entry.GetN(), state.n)
	case !bytes.Equal(entry.GetPrevChain(), state.chain[:]):
		return ConfigVerdict{}, self.stopAtFork(&ConfigForkError{
			N: entry.GetN(), RemoteChain: chain, Entry: bytes.Clone(entryBytes), Reason: "prev_chain is not this reader's A_{n-1}",
		})
	}
	if fork := self.heldFork(entry, chain, entryBytes); fork != nil {
		return ConfigVerdict{}, self.stopAtFork(fork)
	}

	if passing := self.passingRefused(); passing != nil && entry.GetN() == passing.through.GetVersion() && !bytes.Equal(chain[:], passing.through.GetChain()) {
		return ConfigVerdict{}, self.stopAtFork(&ConfigForkError{
			N: entry.GetN(), LocalChain: [sha256.Size]byte(passing.through.GetChain()), HasLocalChain: true, RemoteChain: chain, Entry: bytes.Clone(entryBytes),
			Reason: "not the entry at which this reader saw the activation it refused reversed",
		})
	}

	var next *ConfigState
	if !owned {
		entryBytes = bytes.Clone(entryBytes)
	}
	kept := &configKeptEntry{n: entry.GetN(), chain: chain, entry: entry, entryBytes: entryBytes, verdictHeld: true}
	kept.verdict = ConfigVerdict{Pin: &bridge.AuthPin{Version: entry.GetN(), Chain: bytes.Clone(chain[:])}, Kind: entry.GetKind()}
	switch entry.GetKind() {
	case bridge.AuthEntryKindBase:
		next, err = self.applyBase(state, kept, rowsSource)
		if err != nil {
			return ConfigVerdict{}, err
		}
		// a base past a re-derivation's start confirms what this log re-derived: its rows hashed to the base's and
		// its verdicts equal the base's tail verdicts (§16.6's update row)
		self.endRederive(kept.n)
	case bridge.AuthEntryKindStatement:
		next = self.applyStatement(state, kept)
	case bridge.AuthEntryKindTick:
		next, err = self.applyTick(state, kept)
		if err != nil {
			return ConfigVerdict{}, err
		}
	default:
		return ConfigVerdict{}, self.stopAtFork(&ConfigForkError{
			N: entry.GetN(), RemoteChain: chain, Entry: bytes.Clone(entryBytes), Reason: fmt.Sprintf("kind %d", entry.GetKind()),
		})
	}
	if errors.Is(kept.verdict.Refusal, ErrConfigSignerKeyWaits) {
		// no verdict: every reader's is the same, and this one lacks what it is judged by. The entry is read again
		return ConfigVerdict{}, fmt.Errorf("entry %d: %w", kept.n, kept.verdict.Refusal)
	}

	if !kept.verdict.Accepted() {
		self.log.Infof("[config]%s refused entry %d (%s): %v", self.networkId, entry.GetN(), kept.verdict.SignedType, kept.verdict.Refusal)
	}
	self.keep(kept)
	testHookBarrier("config.apply", barrierKey)
	self.history.push(next, kept)
	self.storeState(next)
	return kept.verdict, nil
}

// An entry at a position this reader passed: its kept verdict when it chains as the one applied there, a fork when it
// does not, and ErrConfigEntryMalformed when the position is before what this reader keeps.
func (self *ConfigLog) applied(state *ConfigState, entry *bridge.AuthEntry, entryBytes []byte, chain [sha256.Size]byte) (ConfigVerdict, error) {
	local, ok := state.chainAt(entry.GetN())
	if !ok {
		return ConfigVerdict{}, fmt.Errorf("%w: %d is before what this reader keeps", ErrConfigEntryMalformed, entry.GetN())
	}
	if local != chain {
		return ConfigVerdict{}, self.stopAtFork(&ConfigForkError{
			N: entry.GetN(), LocalChain: local, HasLocalChain: true, RemoteChain: chain, Entry: bytes.Clone(entryBytes),
			Reason: "a second entry at a position this reader holds",
		})
	}
	if kept := self.keptEntry(entry.GetN()); kept != nil {
		return kept.verdict, nil
	}
	return ConfigVerdict{Pin: &bridge.AuthPin{Version: entry.GetN(), Chain: bytes.Clone(chain[:])}, Kind: entry.GetKind()}, nil
}

// Keeps an applied entry and its verdict. The replay ring is the state's (config_state.go), a function of the log.
func (self *ConfigLog) keep(kept *configKeptEntry) {
	from := self.keptFrom
	if len(self.kept) == 0 {
		from = kept.n
	}
	self.setKept(append(self.kept, kept), from)
}

// Replaces the kept entries, the first at position from. The follower's alone.
func (self *ConfigLog) setKept(kept []*configKeptEntry, from uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.kept, self.keptFrom = kept, from
}

// Replaces the rows of the current and previous bases. The follower's alone.
func (self *ConfigLog) setBaseRows(baseRows map[[sha256.Size]byte][]byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.baseRows = baseRows
}

// The rows this log keeps for a base, false for one whose rows it doesn't, for a reader that waits for no follow, as
// keptEntries'.
func (self *ConfigLog) keptRows(rowsSha256 [sha256.Size]byte) ([]byte, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	rows, kept := self.baseRows[rowsSha256]
	return rows, kept
}

// The kept entries as they stand, for a reader that waits for no follow, as a person's list of devices does while the
// log's holder answers nothing. An entry in it never changes its position or its time, and later ones are not in it.
func (self *ConfigLog) keptEntries() []*configKeptEntry {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.kept
}

// A statement entry: judged at state, then applied, or refused at its position.
func (self *ConfigLog) applyStatement(state *ConfigState, kept *configKeptEntry) *ConfigState {
	statement, err := self.judgeStatement(state, kept.entry, state.RetentionPoint())
	if statement != nil {
		kept.verdict.SignedType = statement.signedType
		kept.verdict.StatementId = statement.id
		if statement.stands && (self.restsOnUnjudged(state, statement) || err != nil && self.refusalRestsOnUnjudged(state, statement)) {
			err = fmt.Errorf("%w: it rests on a grant this reader could not judge: %w", ErrConfigAuthority, ErrAclSpendCheckUnbuilt)
		}
	}
	// A reader with no spend check can't say what an approval came to where nothing else refuses it, nor what a later
	// statement about its grant did. It holds nothing against the next base, and changes nothing before that.
	if errors.Is(err, ErrAclSpendCheckUnbuilt) {
		kept.verdictHeld = false
	}
	if err == nil {
		next, waiting := newConfigStateBuilder(state, kept.n, kept.chain, kept.entry.GetTimeMs()), state.waitingCodes()
		if err = configApplyStatement(next, statement, false); err == nil {
			configCloseWaitingCodes(next, waiting)
			kept.statement = statement
			if statement.completes != nil {
				kept.verdict.CompletedProposalId = configCompletedProposalId(statement)
			}
			kept.shrinks = configAdvanceShrinks(state, next, configEntryEffects(statement, nil))
			next.addRing(kept.n, statement.id)
			return next.finish()
		}
	}
	kept.verdict.Refusal = err
	return newConfigStateBuilder(state, kept.n, kept.chain, kept.entry.GetTimeMs()).finish()
}

// Whether statement is about a grant that a statement since the newest base is about whose verdict this reader left open.
func (self *ConfigLog) restsOnUnjudged(state *ConfigState, statement *configStatement) bool {
	grantIds := configStatementGrantIds(statement)
	if len(grantIds) == 0 {
		return false
	}
	return self.unjudgedSinceBase(state, func(open *configStatement) bool {
		for _, openId := range configStatementGrantIds(open) {
			if slices.ContainsFunc(grantIds, func(grantId []byte) bool { return bytes.Equal(grantId, openId) }) {
				return true
			}
		}
		return false
	})
}

// Whether the refusal of statement by its type's rule may come of a verdict this reader left open since the newest base:
// an access statement's authority can be a grant, as a tagged device's that creates a repo. Which grant it was isn't
// read, so any open verdict will do: the next base says what the statement came to, and it changes nothing before that.
func (self *ConfigLog) refusalRestsOnUnjudged(state *ConfigState, statement *configStatement) bool {
	return statement.purpose == bridge.SignedPurposeAcl && self.unjudgedSinceBase(state, func(open *configStatement) bool { return true })
}

// Whether match holds for a statement since the newest base whose verdict this reader left open.
func (self *ConfigLog) unjudgedSinceBase(state *ConfigState, match func(open *configStatement) bool) bool {
	baseN := uint64(0)
	if state.base != nil {
		baseN = state.base.n
	}
	for n := state.n; baseN < n; n -= 1 {
		kept := self.keptEntry(n)
		if kept == nil {
			return false
		}
		if kept.verdictHeld || kept.entry.GetKind() != bridge.AuthEntryKindStatement {
			continue
		}
		open, err := configParseStatementUnverified(kept.entry)
		if err == nil && match(open) {
			return true
		}
	}
	return false
}

// The grants a statement's rule reads and its effect changes: a GrantActivate's own and the one its fold retires, and
// the one a GrantRevoke ends. None for every other type, and for a GrantActivate that doesn't hold together, which every
// reader refuses.
func configStatementGrantIds(statement *configStatement) [][]byte {
	switch body := statement.body.(type) {
	case *bridge.GrantRevoke:
		return [][]byte{body.GetGrantId()}
	case *protocol.GrantActivate:
		activation, err := aclParseGrantActivate(body)
		if err != nil || !bytes.Equal(body.GetGrantId(), activation.grantId[:]) {
			return nil
		}
		grantIds := [][]byte{activation.grantId[:]}
		if retiredId := aclGrantRetireOf(activation); retiredId != nil {
			grantIds = append(grantIds, retiredId)
		}
		return grantIds
	}
	return nil
}

// The id of the proposal a statement completed: its own for an AuthorityProposal, its proposal_id for a cosign.
func configCompletedProposalId(statement *configStatement) []byte {
	if cosign, ok := statement.body.(*protocol.AuthorityCosign); ok {
		return bytes.Clone(cosign.GetProposalId())
	}
	return bytes.Clone(statement.id[:])
}

// §7.9's statement row at state: the Signed parses as a type the log carries and verifies under its signer's key,
// then the header's replay rules, at no older than retentionPoint, then read_only, the presence row and the type's
// rule. Returns the statement, as far as it parsed, and nil or the refusal.
func (self *ConfigLog) judgeStatement(state *ConfigState, entry *bridge.AuthEntry, retentionPoint uint64) (*configStatement, error) {
	return self.judgeStatementBy(state, entry, func(statement *configStatement) error {
		return self.checkHeader(state, statement, retentionPoint)
	})
}

// judgeStatement, checkHeader judging the header's replay rules.
func (self *ConfigLog) judgeStatementBy(state *ConfigState, entry *bridge.AuthEntry, checkHeader func(statement *configStatement) error) (*configStatement, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(entry.GetBody(), signed); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfigRule, err)
	}
	signedType := bridge.SignedType(signed.GetType())
	purpose, ok := ConfigStatementPurpose(signedType)
	if !ok {
		return nil, fmt.Errorf("%w: type %d", ErrConfigRule, signed.GetType())
	}
	statement := &configStatement{
		signedType: signedType,
		purpose:    purpose,
		bodyBytes:  signed.GetBody(),
		id:         bridge.SignedBytesSha256(purpose, signedType, signed.GetBody()),
		n:          entry.GetN(),
		timeMs:     entry.GetTimeMs(),
		signed:     signed,
	}
	message, err := ParseConfigStatement(purpose, signedType, signed.GetBody())
	if err != nil {
		return statement, fmt.Errorf("%w: %w", ErrConfigRule, err)
	}
	statement.body = message
	headerMessage, ok := message.(configHeaderMessage)
	if !ok || headerMessage.GetHeader() == nil {
		return statement, fmt.Errorf("%w: %s carries no StatementHeader and rides config heads only", ErrConfigRule, signedType)
	}
	statement.header = headerMessage.GetHeader()

	signer, err := state.verifySigner(signed, purpose, signedType, entry.GetTimeMs())
	if err != nil {
		return statement, err
	}
	statement.signers = []ConfigSigner{signer}
	if err := checkHeader(statement); err != nil {
		return statement, err
	}
	if err := configReadOnlyCheck(state, statement); err != nil {
		return statement, err
	}
	if err := configPresenceCheck(state, statement); err != nil {
		return statement, err
	}
	statement.stands = true
	return statement, configCheckStatement(state, statement)
}

// §7.9's replay row for a statement carried at statement.n, landing on state: its network; a 16-byte nonce; at on
// this chain, within 4,096 positions of the entry and not before the retention point of the state it lands on;
// unexpired at the entry's time and expiring at most 7 days after it; and an id no statement applied among the last
// 4,096 entries had.
func (self *ConfigLog) checkHeader(state *ConfigState, statement *configStatement, retentionPoint uint64) error {
	if at := statement.header.GetAt(); at != nil && state.n < at.GetVersion() {
		return fmt.Errorf("%w: at is ahead of the entry", ErrConfigReplay)
	}
	return self.checkHeaderPast(state, statement, retentionPoint)
}

// checkHeader for a statement that may lie further past state than the next entry (checkRemoval): an at past state's own
// position is below the entry's, and nothing this device holds can say more of it.
func (self *ConfigLog) checkHeaderPast(state *ConfigState, statement *configStatement, retentionPoint uint64) error {
	header := statement.header
	at := header.GetAt()
	switch {
	case !bytes.Equal(header.GetNetworkId(), state.networkId.Bytes()):
		return fmt.Errorf("%w: another network's statement", ErrConfigReplay)
	case len(header.GetNonce()) != configNonceByteCount:
		return fmt.Errorf("%w: a nonce of %d bytes", ErrConfigReplay, len(header.GetNonce()))
	case at == nil || statement.n <= at.GetVersion():
		return fmt.Errorf("%w: at is ahead of the entry", ErrConfigReplay)
	case configStatementWindow < statement.n-at.GetVersion():
		return fmt.Errorf("%w: at is %d positions old", ErrConfigReplay, statement.n-at.GetVersion())
	case at.GetVersion() < retentionPoint:
		return fmt.Errorf("%w: at is before the retention point %d", ErrConfigReplay, retentionPoint)
	}
	if at.GetVersion() <= state.n {
		chain, ok := state.chainAt(at.GetVersion())
		// a walk past a hold that api's retention point overtook holds no A_at before it, which refuses no removal
		// (config_held.go)
		unread := !ok && state.removedThrough != 0 && at.GetVersion() < state.chainsFrom
		if !unread && (!ok || !bytes.Equal(chain[:], at.GetChain())) {
			return fmt.Errorf("%w: at is off this chain", ErrConfigReplay)
		}
	}
	switch {
	case header.GetNotAfterMs() < statement.timeMs:
		return fmt.Errorf("%w: expired", ErrConfigReplay)
	case statement.timeMs+configStatementMaxLifetimeMs < header.GetNotAfterMs():
		return fmt.Errorf("%w: not_after more than 7 days on", ErrConfigReplay)
	case state.ringHolds(statement.n, statement.id):
		return fmt.Errorf("%w: a repeat of a statement applied among the last %d entries", ErrConfigReplay, configStatementWindow)
	}
	return nil
}

// Resolves and verifies a statement's signer from Signed's signer_id and key_id (§6.9's Signers). A sidecar's
// identity key must be one this state admits or the Genesis names; a Delegation's key one a Delegation this state
// holds names (config_delegation.go); a recovery key its member's binding in effect (config_recovery.go).
func (self *ConfigState) verifySigner(signed *bridge.Signed, purpose string, signedType bridge.SignedType, timeMs int64) (ConfigSigner, error) {
	signerIdSize, keyIdSize := len(signed.GetSignerId()), len(signed.GetKeyId())
	switch {
	case signerIdSize == len(Id{}) && keyIdSize == 0:
		sidecarId, _ := IdFromBytes(signed.GetSignerId())
		identityKey, err := self.findIdentityKey(sidecarId)
		if err != nil {
			return ConfigSigner{}, fmt.Errorf("%w: %w", ErrConfigSignerKeyWaits, err)
		}
		if identityKey == nil {
			return ConfigSigner{}, fmt.Errorf("%w: no sidecar admitted with this id", ErrConfigSigner)
		}
		genesisDevice := bytes.Equal(signed.GetSignerId(), self.genesis.GetOwnerSidecarId())
		if row := self.sidecars[sidecarId]; row != nil && !configIdentityRowAlgValid(row, genesisDevice) {
			return ConfigSigner{}, fmt.Errorf("%w: identity algorithm %q", ErrConfigSigner, row.GetIdentityAlg())
		}
		if err := bridge.VerifySigned(signed, purpose, signedType, bridge.SignedKeyAlgDouble, identityKey); err != nil {
			return ConfigSigner{}, fmt.Errorf("%w: %w", ErrConfigSigner, err)
		}
		return ConfigSigner{Kind: ConfigSignerSidecar, SidecarId: sidecarId}, nil
	case signerIdSize == len(Id{}) && keyIdSize == sha256.Size:
		return self.verifyRecoverySigner(signed, purpose, signedType)
	case signerIdSize == configDelegationIdByteCount && keyIdSize == sha256.Size:
		return self.verifyDelegationSigner(signed, purpose, signedType)
	}
	return ConfigSigner{}, fmt.Errorf("%w: signer_id of %d bytes and key_id of %d", ErrConfigSigner, signerIdSize, keyIdSize)
}

// The type's rule at state: 0x11xx by ACL's rules, the rest by the table, a type with no rule refused.
func configCheckStatement(state *ConfigState, statement *configStatement) error {
	if statement.signedType>>8 == 0x11 {
		if statement.signedType == bridge.SignedType_SIGNED_SUSPEND || statement.signedType == bridge.SignedType_SIGNED_UNSUSPEND {
			// one that would end an Owner's recovery (config_recovery_owner.go), or shut out who manages the network
			if err := configCheckOwnerSigned(state, statement); err != nil {
				return err
			}
		}
		return configAcl.check(state, statement)
	}
	rule := configStatementRules[statement.signedType]
	if rule == nil {
		return fmt.Errorf("%w: no rule for %s yet", ErrConfigRuleMissing, statement.signedType)
	}
	return rule.check(state, statement)
}

// The type's effect on next. reapply is a base's re-application of a statement that took effect at its own position.
func configApplyStatement(next *configStateBuilder, statement *configStatement, reapply bool) error {
	if statement.signedType>>8 == 0x11 {
		if reapply {
			return configAcl.reapply(next, statement)
		}
		return configAcl.apply(next, statement)
	}
	rule := configStatementRules[statement.signedType]
	if rule == nil {
		return fmt.Errorf("%w: no rule for %s yet", ErrConfigRuleMissing, statement.signedType)
	}
	return rule.apply(next, statement)
}

// A tick entry (§7.9's tick row): every reaped id an ephemeral admission, each revoked at the tick; every activated
// proposal meeting Recovery's window (config_recovery.go), its statement taking effect at the tick. A refused tick
// changes nothing; an accepted one activating a proposal this device holds a valid veto of is a fork (HoldVeto).
func (self *ConfigLog) applyTick(state *ConfigState, kept *configKeptEntry) (*ConfigState, error) {
	next := newConfigStateBuilder(state, kept.n, kept.chain, kept.entry.GetTimeMs())
	tick := &bridge.ApiTick{}
	if err := proto.Unmarshal(kept.entry.GetBody(), tick); err != nil {
		kept.verdict.Refusal = fmt.Errorf("%w: tick: %w", ErrConfigRule, err)
		return next.finish(), nil
	}
	activations, err := configCheckTick(state, tick, kept.n, kept.entry.GetTimeMs(), self.settings.recovery())
	if err != nil {
		kept.verdict.Refusal = err
		return next.finish(), nil
	}
	waiting := state.waitingCodes()
	if err := configApplyTick(next, tick, activations); err != nil {
		kept.verdict.Refusal = err
		return newConfigStateBuilder(state, kept.n, kept.chain, kept.entry.GetTimeMs()).finish(), nil
	}
	configCloseWaitingCodes(next, waiting)
	// only one that takes effect: a refused tick activates nothing, and a reader that stopped at it would stop alone
	if err := self.heldVetoFork(state, kept, tick); err != nil {
		return nil, err
	}
	kept.shrinks = configAdvanceShrinks(state, next, configEntryEffects(nil, activations))
	kept.tick, kept.activations = tick, activations
	return next.finish(), nil
}

// The checks a tick's content passes at state, for a tick at position n and time timeMs: each reaped id an ephemeral
// admission, and each activation, none repeated, as checkActivation says by the log's Recovery values. Returns the
// activations.
func configCheckTick(state *ConfigState, tick *bridge.ApiTick, n uint64, timeMs int64, recovery *ConfigRecoverySettings) ([]configActivation, error) {
	for _, reapedBytes := range tick.GetReapedSidecarIds() {
		sidecarId, err := IdFromBytes(reapedBytes)
		if err != nil {
			return nil, fmt.Errorf("%w: a reaped id of %d bytes", ErrConfigRule, len(reapedBytes))
		}
		row := state.sidecars[sidecarId]
		if row == nil || !row.GetEphemeral() {
			return nil, fmt.Errorf("%w: a reaped id names no ephemeral admission", ErrConfigRule)
		}
	}
	activations := []configActivation{}
	for _, proposalId := range tick.GetActivatedProposalIds() {
		statement, err := state.checkActivation(proposalId, n, timeMs, recovery)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(activations, func(activation configActivation) bool { return bytes.Equal(activation.proposalId[:], proposalId) }) {
			return nil, fmt.Errorf("%w: a proposal activated twice", ErrConfigRule)
		}
		activations = append(activations, configActivation{proposalId: [sha256.Size]byte(proposalId), statement: statement})
	}
	return activations, nil
}

// A tick's effect: each reaped ephemeral admission revoked at the tick's position, an already revoked one left; then
// each activation's proposal closed and its statement applied there.
func configApplyTick(next *configStateBuilder, tick *bridge.ApiTick, activations []configActivation) error {
	for _, reapedBytes := range tick.GetReapedSidecarIds() {
		sidecarId, err := IdFromBytes(reapedBytes)
		if err != nil {
			continue
		}
		if row := next.sidecar(sidecarId); row != nil && row.GetRevokedAt() == 0 {
			configRevokeRow(next.sidecarForWrite(sidecarId), next.state.n, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REAPED)
			// a reaped device's forwarding Delegations end with it (D-TEAM-33)
			configEndForwarding(next, sidecarId, next.state.n)
		}
	}
	for _, activation := range activations {
		if proposal := next.proposal(activation.proposalId); proposal == nil || proposal.closedAt != 0 {
			return fmt.Errorf("%w: an activation of a proposal not open here", ErrConfigRule)
		}
		next.closeProposal(activation.proposalId, next.state.n, ConfigProposalActivated)
		if err := configApplyStatement(next, activation.statement, false); err != nil {
			return err
		}
	}
	return nil
}
