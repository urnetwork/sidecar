//go:build !ios_extension && !sidecar_http

// Forwarding's setup in the sidecar role (BRIDGE-M8-06; D-SDK-32, D-TEAM-33, D-CORE-13, I-6, I-7, I-8, owner decision
// 197, DESIGN-DETAILS 4.2.6): the one act a sidecar S runs for its app's VPN component in its network, after which the
// component's forwarding role needs nothing of S. The component generates its keys and gives S their public halves
// (bridge.ForwardingKeys); S answers a bridge.ForwardingHandOff. Six steps, each idempotent, with the record
// forward/setup in S's network store written before step 1 and after each step:
//
//	1 sign      S's forwarding Delegation {pubkey, reader_xwing_public_key, forward: S, and where S's client is the
//	            device client's child, that client and its key}, through sidecarAct as S's own confirmed act; its
//	            Signed bytes recorded, which the act keeps pending until they land
//	2 file      the act posts them, and the log is followed to their entry; a repeat finds the Delegation's row by its
//	            id or posts the same bytes again, which api answers with their entry where it holds them, and a
//	            refusal at a moved tip (409) signs anew at the new pin
//	3 key       the reader key's object at gkm (UploadDelegationKey), which gkm takes once its state holds the row, and
//	            which the key upkeep puts there again after a store's move (gkm_upkeep.go)
//	4 wrap      the late DelegationWrap of the config's current generation to that key (DeliverDelegationWraps)
//	5 mint      F, forward_only, a child of S's client under S's own token and DPoP proof, with the component's
//	            client public key, its answer confirming admin_refused, strict_exp and forward_only: api answers a
//	            repeat for the same key with F again, so a resume mints no second F
//	6 hand off  Pending, the key set, F's id, token and strict_exp, the config repo and group, the Signed Delegation
//	            and the position that carried it, and the zones the component's names answer under (§12.9), none before
//	            the network's label is known: the witness carries them as they change
//
// A repeat with the record's key_set_id resumes after the steps done, and always mints and hands off again, since the
// record keeps no token; one with another key set starts over, and its Delegation supersedes the earlier one where it
// lands (§7.9's forwarding row). So does one in another log than the record's: a device that joined another store of its
// network (owner decision 816) follows a log that holds nothing of the earlier steps, and its component may still offer
// the same key set. One setup runs at a time on a sidecar.
//
// When it is due (ForwardingSetupDue): while no forwarding Delegation of S is live, at each new client generation of S
// (enrollment, re-enrollment, pairing), and at any run RotationInterval (90 days) or more after the last; after a
// DelegationRevoke of S's Delegation by any signer but S, only once S's person confirms in the app's UI
// (ConfirmForwardingSetup), never through MCP. A revocation whose entry this device no longer keeps reads as another's,
// so the person decides where the device cannot tell.
//
// The hand-off carries no key of S: the component's keys stay in the component and S's in S (DESIGN-DETAILS 4.3's
// KeysStayPut). F's token is in it for the component alone: nothing logs it, the record never holds it, and no caller
// but the setup's gets it (I-7). The setup is reached by the app's own sidecar role in process and, for a paired
// remote-mode app, by the daemon's control methods (daemon_bridge.go); MCP has no path to it.
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// No setup is installed on this sidecar, the network is not its own, or it holds no identity, config state or
	// config key: nothing was signed.
	ErrForwardingSetupUnavailable = errors.New("forwarding setup unavailable")
	// The keys are not a set a setup takes, or another set was recorded under their key_set_id: nothing was signed.
	ErrForwardingSetupRefused = errors.New("forwarding setup refused")
	// A step did not finish: the record keeps the steps done, and a repeat with the same keys resumes after them.
	ErrForwardingSetupIncomplete = errors.New("forwarding setup incomplete")
	// Another signer revoked this sidecar's forwarding Delegation: a setup waits for its person's confirmation in the app.
	ErrForwardingSetupNeedsConfirm = errors.New("forwarding setup waits for the person's confirmation after another's revocation")
)

// Why a sidecar's forwarding setup is due (DESIGN-DETAILS 4.2.6's when row).
type ForwardingSetupReason string

const (
	// Not due.
	ForwardingSetupNotDue ForwardingSetupReason = ""
	// S runs a client generation newer than the last setup's: an enrollment, a re-enrollment or a pairing.
	ForwardingSetupNewClientGeneration ForwardingSetupReason = "new_client_generation"
	// The last setup is RotationInterval old.
	ForwardingSetupNinetyDays ForwardingSetupReason = "ninety_days"
	// No forwarding Delegation of S is live.
	ForwardingSetupNoneLive ForwardingSetupReason = "none_live"
	// Another signer revoked S's forwarding Delegation, and S's person has not confirmed setting it up again.
	ForwardingSetupForeignRevocation ForwardingSetupReason = "foreign_revocation"
)

// The store directory, its class and the record's name: format values of the setup's own state.
const (
	forwardingSetupDirectory     = "forward"
	forwardingSetupClass         = "forward"
	forwardingSetupRecordName    = "setup"
	forwardingSetupRecordVersion = 1
)

// The forwarding client's name and spec as api lists it to the network's admins.
const (
	forwardingClientDescription = "forwarding"
	forwardingClientDeviceSpec  = "sidecar forwarding"
)

// Tunables of forwarding's setup.
type ForwardingSetupSettings struct {
	// How long a setup waits for its Delegation's entry to apply before it answers incomplete: 60 s, a follow's round
	// trips with room. Non-positive waits not at all, so a setup resumes at its next call unless the entry applied.
	LandTimeout time.Duration
	// How long after a setup an app's run sets it up again: 90 days (DESIGN-DETAILS 4.2.6's when row), which bounds
	// how long one forwarding key serves. Non-positive makes every run's setup due.
	RotationInterval time.Duration
	// How many Delegations a setup signs when api refuses one at a tip that moved past its pin: 3, since each refusal
	// means another entry landed first. Non-positive signs one.
	FileAttemptCount int
}

// DESIGN-DETAILS 4.2.6's values.
func DefaultForwardingSetupSettings() *ForwardingSetupSettings {
	return &ForwardingSetupSettings{
		LandTimeout:      60 * time.Second,
		RotationInterval: 90 * 24 * time.Hour,
		FileAttemptCount: 3,
	}
}

// What the setup reads of the network's config: TEAM-M2-10's ConfigClient is one.
type ForwardingSetupConfig interface {
	// The newest verified state, nil before one.
	State() *ConfigState
	// The state at or past n, once the follow reaches it.
	WaitFor(ctx context.Context, n uint64) (*ConfigState, error)
	// The entries the log keeps in [from, through], read safely beside the follower.
	BridgeEntries(from uint64, through uint64) []*BridgeConfigEntry
}

var _ ForwardingSetupConfig = (*ConfigClient)(nil)

// A config that tells of each entry it applies, as ConfigClient does.
type forwardingEntries interface {
	AddEntryCallback(callback SidecarAuthorityEntryFunction) func()
}

var _ forwardingEntries = (*ConfigClient)(nil)

// What a host gives the setup beyond the sidecar itself.
type ForwardingSetupSources struct {
	// The network's verified config.
	Config ForwardingSetupConfig
	// PUT /gkm/delegation-keys/<delegation_id>: GkmApi.UploadDelegationKey.
	UploadDelegationKey func(ctx context.Context, delegationId []byte, readerKey []byte) error
	// The late DelegationWraps of the config's current generation: GkmGroupClient.DeliverDelegationWraps.
	DeliverDelegationWraps func(ctx context.Context, delegationId []byte) error
	// Where the record lives; nil is this sidecar's network store's forward/ directory.
	Store SidecarStore
	// Nil is the defaults.
	Settings *ForwardingSetupSettings
}

// The installed setup: its sources, and one setup at a time.
type sidecarForwardingSetup struct {
	sources  *ForwardingSetupSources
	settings *ForwardingSetupSettings
	runLock  sync.Mutex
}

// What a setup keeps between its steps. JSON in the sealed store, its byte fields in base64.
type forwardingSetupRecord struct {
	Version int `json:"version"`
	// The Genesis of the log the steps are in; empty in a record an earlier version kept.
	GenesisSha256 []byte `json:"genesis_sha256,omitempty"`
	// The key set the steps are for, and its public halves as given, deterministically encoded.
	KeySetId []byte `json:"key_set_id"`
	Keys     []byte `json:"keys"`
	// The last step done, 0 to 6.
	Step int `json:"step"`
	// Step 1's Signed Delegation and its delegation_id.
	SignedDelegation []byte `json:"signed_delegation,omitempty"`
	DelegationId     []byte `json:"delegation_id,omitempty"`
	// The entry that carried it: its position as api answered it, or as the Delegation's row names it, and A_n once
	// step 2 has followed the log to it.
	DelegationAtN     uint64 `json:"delegation_at_n,omitempty"`
	DelegationAtChain []byte `json:"delegation_at_chain,omitempty"`
	// Step 5's forwarding client.
	ForwardClientId *Id `json:"forward_client_id,omitempty"`
	// The client generation and the time of the last setup that handed off.
	Generation  int64 `json:"generation,omitempty"`
	CompletedMs int64 `json:"completed_ms,omitempty"`
	// The position of another signer's DelegationRevoke the person confirmed setting up past.
	ConfirmedRevocationAt uint64 `json:"confirmed_revocation_at,omitempty"`
	// A confirmation is for this exact stored key set even after the ended row ages out of the retained log.
	ConfirmedWithdrawal bool `json:"confirmed_withdrawal,omitempty"`
}

// Installs forwarding's setup over sources, replacing any before; the answer removes it, if it is still installed.
// With none installed every setup is refused. The callbacks hear of it, and of each entry of a Community network's log
// that sources' config applies.
func (self *Sidecar) InstallForwardingSetup(sources *ForwardingSetupSources) func() {
	setup := &sidecarForwardingSetup{sources: sources, settings: DefaultForwardingSetupSettings()}
	if sources != nil && sources.Settings != nil {
		setup.settings = sources.Settings
	}
	self.forwardingSetup.Store(setup)
	removeEntries := func() {}
	if sources != nil {
		if log, ok := sources.Config.(forwardingEntries); ok {
			removeEntries = log.AddEntryCallback(func(*SidecarAuthorityEntry) {
				if mode := self.PairedBridgeStorageMode(); mode == StorageModeIsland || mode == StorageModeNetwork {
					self.forwardingChanged()
				}
			})
		}
	}
	self.forwardingChanged()
	var once sync.Once
	return func() {
		once.Do(func() {
			removeEntries()
			self.forwardingSetup.CompareAndSwap(setup, &sidecarForwardingSetup{})
		})
	}
}

// Calls callback, which must not block, each time the app's VPN component may lack something this role holds: a setup
// was installed, or a Community network's log applied an entry, which no server tells the component of (§18.6's
// community row). On hosted api tells it. Until the answer is called.
func (self *Sidecar) AddForwardingCallback(callback func()) func() {
	callbackId := self.forwardingCallbacks.Add(callback)
	return func() {
		self.forwardingCallbacks.Remove(callbackId)
	}
}

// Tells each forwarding callback that a VPN component may lack something of this role's.
func (self *Sidecar) forwardingChanged() {
	// before the callbacks, so one that reads the count finds this change in it
	self.forwardingChangeCount.Add(1)
	for _, callback := range self.forwardingCallbacks.Get() {
		callback()
	}
}

// The installed setup for networkId, with this sidecar's identity. ErrForwardingSetupUnavailable with none, for another
// network, or before an identity.
func (self *Sidecar) forwardingSetupFor(networkId Id) (*sidecarForwardingSetup, *SidecarIdentity, error) {
	setup, _ := self.forwardingSetup.Load().(*sidecarForwardingSetup)
	if setup == nil || setup.sources == nil || setup.sources.Config == nil {
		return nil, nil, fmt.Errorf("%w: no setup is installed", ErrForwardingSetupUnavailable)
	}
	identity := self.currentIdentity()
	if identity == nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrForwardingSetupUnavailable, ErrSidecarNoIdentity)
	}
	if identity.NetworkId != networkId {
		return nil, nil, fmt.Errorf("%w: another network's", ErrForwardingSetupUnavailable)
	}
	return setup, identity, nil
}

// The store the record lives in.
func (self *Sidecar) forwardingSetupStore(setup *sidecarForwardingSetup) (SidecarStore, error) {
	if setup.sources.Store != nil {
		return setup.sources.Store, nil
	}
	return self.LocalStore().Directory(forwardingSetupDirectory, forwardingSetupClass)
}

// The record, nil for none.
func (self *Sidecar) loadForwardingSetupRecord(setup *sidecarForwardingSetup) (*forwardingSetupRecord, error) {
	store, err := self.forwardingSetupStore(setup)
	if err != nil {
		return nil, err
	}
	reader, err := store.Open(forwardingSetupRecordName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	record := &forwardingSetupRecord{}
	if err := json.NewDecoder(reader).Decode(record); err != nil {
		return nil, fmt.Errorf("the forwarding setup record does not read: %w", err)
	}
	if record.Version != forwardingSetupRecordVersion {
		return nil, fmt.Errorf("the forwarding setup record is version %d", record.Version)
	}
	return record, nil
}

// The record where its steps are in state's log; nil for none, and for one whose steps are in another store's log, which
// says nothing of a setup in this one.
func (self *Sidecar) forwardingSetupRecordIn(setup *sidecarForwardingSetup, state *ConfigState) (*forwardingSetupRecord, error) {
	record, err := self.loadForwardingSetupRecord(setup)
	if err != nil || record == nil || !record.in(state) {
		return nil, err
	}
	return record, nil
}

// Whether the record's steps are in state's log. A record that names no Genesis is told by its Delegation: the log that
// carried it holds its row, an ended one too, until the retention point has passed it.
func (self *forwardingSetupRecord) in(state *ConfigState) bool {
	if len(self.GenesisSha256) != 0 {
		return bytes.Equal(self.GenesisSha256, state.GenesisSha256())
	}
	return self.Step < 2 || self.DelegationAtN < state.RetentionPoint() || state.Pin().GetVersion() < self.DelegationAtN ||
		state.Delegation(self.DelegationId) != nil
}

// Replaces the record, whole, at once.
func (self *Sidecar) saveForwardingSetupRecord(setup *sidecarForwardingSetup, record *forwardingSetupRecord) error {
	store, err := self.forwardingSetupStore(setup)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return err
	}
	writer, err := store.Create(forwardingSetupRecordName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(encoded); err != nil {
		return err
	}
	return writer.Commit()
}

// Joins the forwarding reader key to what serves it, which builds without this file too.
func init() {
	sidecarForwardingReaderKey = (*Sidecar).forwardingReaderKey
}

// This sidecar's forwarding Delegation in force in networkId and its reader key, as the setup recorded them, which the key
// upkeep keeps at gkm; nil where none is in force, or the one that is came of no record of this sidecar's.
func (self *Sidecar) forwardingReaderKey(networkId Id) (delegationId []byte, readerKey []byte, err error) {
	setup, identity, err := self.forwardingSetupFor(networkId)
	if errors.Is(err, ErrForwardingSetupUnavailable) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	state := setup.sources.Config.State()
	if state == nil {
		return nil, nil, nil
	}
	live := state.ForwardingDelegation(identity.SidecarId)
	if live == nil {
		return nil, nil, nil
	}
	record, err := self.forwardingSetupRecordIn(setup, state)
	if err != nil || record == nil || !bytes.Equal(record.DelegationId, live.GetDelegationId()) {
		return nil, nil, err
	}
	keys := &bridge.ForwardingKeys{}
	if err := proto.Unmarshal(record.Keys, keys); err != nil {
		return nil, nil, fmt.Errorf("the forwarding setup record's keys do not read: %w", err)
	}
	return bytes.Clone(record.DelegationId), keys.GetReaderXwingPublicKey(), nil
}

// Holds the keys to the forms §7.9's forwarding row takes and a setup hands off: a 16-byte key_set_id, a forwarding
// key that is a double signing key's whole 1,984-byte public key (§6.9; owner decision 821), a 1,216-byte X-Wing reader
// key, F's Ed25519 ClientKey, and a host client both named or neither, which only a child of a device client names. The
// keys deterministically encoded, as the record keeps them.
func (self *Sidecar) checkForwardingKeys(keys *bridge.ForwardingKeys) ([]byte, error) {
	if keys == nil {
		return nil, fmt.Errorf("%w: no keys", ErrForwardingSetupRefused)
	}
	hostIdSize, hostKeySize := len(keys.GetHostClientId()), len(keys.GetHostClientPublicKey())
	switch {
	case len(keys.GetKeySetId()) != len(Id{}):
		return nil, fmt.Errorf("%w: a key_set_id of %d bytes", ErrForwardingSetupRefused, len(keys.GetKeySetId()))
	case len(keys.GetForwardPublicKey()) != bridge.SigningPublicKeySize:
		return nil, fmt.Errorf("%w: a forwarding key of %d bytes", ErrForwardingSetupRefused, len(keys.GetForwardPublicKey()))
	case len(keys.GetReaderXwingPublicKey()) != configXwingPublicKeyByteCount:
		return nil, fmt.Errorf("%w: a reader key of %d bytes", ErrForwardingSetupRefused, len(keys.GetReaderXwingPublicKey()))
	case len(keys.GetClientPublicKey()) != ed25519.PublicKeySize:
		return nil, fmt.Errorf("%w: a client key of %d bytes", ErrForwardingSetupRefused, len(keys.GetClientPublicKey()))
	case hostIdSize == 0 && hostKeySize == 0:
	case hostIdSize != len(Id{}) || hostKeySize != configHostClientPublicKeyByteCount:
		return nil, fmt.Errorf("%w: a host client of %d bytes and its key of %d", ErrForwardingSetupRefused, hostIdSize, hostKeySize)
	case !self.Paired():
		// only a child of a device client forwards for that device in its network; api checks which client it is
		return nil, fmt.Errorf("%w: a host client named by a sidecar that is no device client's child", ErrForwardingSetupRefused)
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(keys)
}

// Whether the entry at n that ended delegationId is a DelegationRevoke of it that this sidecar signed itself: false
// for another signer, for an end of any other kind, and for an entry the log no longer keeps.
func forwardingEndedBySelf(config ForwardingSetupConfig, n uint64, sidecarId Id, delegationId []byte) bool {
	entries := config.BridgeEntries(n, n)
	if len(entries) != 1 || entries[0].N != n {
		return false
	}
	entry := &bridge.AuthEntry{}
	if err := proto.Unmarshal(entries[0].EntryBytes, entry); err != nil || entry.GetKind() != bridge.AuthEntryKindStatement {
		return false
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(entry.GetBody(), signed); err != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_DELEGATION_REVOKE {
		return false
	}
	revoke := &protocol.DelegationRevoke{}
	if err := proto.Unmarshal(signed.GetBody(), revoke); err != nil || !bytes.Equal(revoke.GetDelegationId(), delegationId) {
		return false
	}
	return bytes.Equal(signed.GetSignerId(), sidecarId.Bytes()) && len(signed.GetKeyId()) == 0
}

// Why a setup is due at state for the record (the file's when row), in that order. A record's generation and time are
// its last setup that handed off, which a new key set's record keeps, so a setup started and not finished is due only
// as the one before it would be; a sidecar with no record reads as generation 0, set up never. An end of the record's
// Delegation while this sidecar is itself revoked is no revocation to confirm: nothing of it can set up again.
func (self *Sidecar) forwardingDue(setup *sidecarForwardingSetup, state *ConfigState, record *forwardingSetupRecord, identity *SidecarIdentity) ForwardingSetupReason {
	if record == nil {
		record = &forwardingSetupRecord{}
	}
	if len(record.DelegationId) != 0 {
		row := state.Delegation(record.DelegationId)
		admission := state.Sidecar(identity.SidecarId)
		if admission != nil && admission.Row.GetRevokedAt() == 0 {
			if row != nil && row.GetEndedAt() != 0 && record.ConfirmedRevocationAt != row.GetEndedAt() &&
				!forwardingEndedBySelf(setup.sources.Config, row.GetEndedAt(), identity.SidecarId, record.DelegationId) {
				return ForwardingSetupForeignRevocation
			}
			// A live forwarding row is never pruned. After a long app absence its ended row and signer can
			// both be outside retention. Losing that evidence must not authorize an automatic replacement.
			if row == nil && record.Step >= 2 && record.DelegationAtN < state.RetentionPoint() &&
				state.ForwardingDelegation(identity.SidecarId) == nil && !record.ConfirmedWithdrawal {
				return ForwardingSetupForeignRevocation
			}
		}
	}
	switch {
	case state.ForwardingDelegation(identity.SidecarId) == nil:
		return ForwardingSetupNoneLive
	case record.Generation < identity.Generation:
		return ForwardingSetupNewClientGeneration
	case setup.settings.RotationInterval <= self.clock.Now().Sub(time.UnixMilli(record.CompletedMs)):
		return ForwardingSetupNinetyDays
	}
	return ForwardingSetupNotDue
}

// Why a setup is due in networkId (the file's when row), ForwardingSetupNotDue when it is not; an error where no setup
// is installed or no state is verified yet.
func (self *Sidecar) ForwardingSetupDue(networkId Id) (ForwardingSetupReason, error) {
	setup, identity, err := self.forwardingSetupFor(networkId)
	if err != nil {
		return ForwardingSetupNotDue, err
	}
	state := setup.sources.Config.State()
	if state == nil {
		return ForwardingSetupNotDue, fmt.Errorf("%w: no verified state", ErrForwardingSetupUnavailable)
	}
	record, err := self.forwardingSetupRecordIn(setup, state)
	if err != nil {
		return ForwardingSetupNotDue, err
	}
	return self.forwardingDue(setup, state, record, identity), nil
}

// The person's confirmation in the app that the setup may run again after another signer revoked this sidecar's
// forwarding Delegation (the file's when row): it holds for that revocation alone. Nothing where none waits. An app's UI
// calls it, and a paired remote-mode app's confirmed control call; MCP has no path to it.
func (self *Sidecar) ConfirmForwardingSetup(networkId Id) error {
	setup, identity, err := self.forwardingSetupFor(networkId)
	if err != nil {
		return err
	}
	setup.runLock.Lock()
	defer setup.runLock.Unlock()
	state := setup.sources.Config.State()
	if state == nil {
		return fmt.Errorf("%w: no verified state", ErrForwardingSetupUnavailable)
	}
	record, err := self.forwardingSetupRecordIn(setup, state)
	if err != nil || record == nil || self.forwardingDue(setup, state, record, identity) != ForwardingSetupForeignRevocation {
		return err
	}
	record.ConfirmedRevocationAt = state.Delegation(record.DelegationId).GetEndedAt()
	record.ConfirmedWithdrawal = true
	return self.saveForwardingSetupRecord(setup, record)
}

// Runs forwarding's setup in networkId for the VPN component's keys and answers its hand-off (the file's six steps).
// ErrForwardingSetupIncomplete where a step did not finish, which a repeat with the same keys resumes;
// ErrForwardingSetupNeedsConfirm after another signer's revocation the person has not confirmed.
func (self *Sidecar) SetUpForwarding(ctx context.Context, networkId Id, keys *bridge.ForwardingKeys) (*bridge.ForwardingHandOff, error) {
	setup, identity, err := self.forwardingSetupFor(networkId)
	if err != nil {
		return nil, err
	}
	keysBytes, err := self.checkForwardingKeys(keys)
	if err != nil {
		return nil, err
	}
	if self.sidecarApi == nil {
		return nil, fmt.Errorf("%w: no api client to mint the forwarding client", ErrForwardingSetupUnavailable)
	}
	setup.runLock.Lock()
	defer setup.runLock.Unlock()
	config := setup.sources.Config
	state := config.State()
	if state == nil {
		return nil, fmt.Errorf("%w: no verified state", ErrForwardingSetupUnavailable)
	}
	if forks, ok := config.(interface{ Fork() *ConfigForkError }); ok && forks.Fork() != nil {
		return nil, fmt.Errorf("%w: the config log is forked", ErrForwardingSetupRefused)
	}
	record, err := self.forwardingSetupRecordIn(setup, state)
	if err != nil {
		return nil, err
	}
	if self.forwardingDue(setup, state, record, identity) == ForwardingSetupForeignRevocation {
		return nil, ErrForwardingSetupNeedsConfirm
	}
	configKeys := self.configKeys()
	if configKeys == nil {
		return nil, fmt.Errorf("%w: no config key", ErrForwardingSetupUnavailable)
	}
	repoKey, err := configKeys.CurrentConfigKey(ctx)
	if err != nil || repoKey == nil {
		return nil, fmt.Errorf("%w: no current config key: %w", ErrForwardingSetupUnavailable, errors.Join(err, ErrConfigSealGenerationMissing))
	}
	sameSet := record != nil && bytes.Equal(record.KeySetId, keys.GetKeySetId())
	if sameSet && !bytes.Equal(record.Keys, keysBytes) {
		return nil, fmt.Errorf("%w: another key set was recorded under its key_set_id", ErrForwardingSetupRefused)
	}
	// A component that never received its hand-off still has its generated keys. Once a withdrawal is confirmed,
	// those same public halves need a new signed Delegation, even if the old setup reached its mint.
	endedSet := sameSet && record.Step >= 2 && state.ForwardingDelegation(identity.SidecarId) == nil &&
		(state.Delegation(record.DelegationId).GetEndedAt() != 0 || record.DelegationAtN < state.RetentionPoint())
	if !sameSet || endedSet {
		fresh := &forwardingSetupRecord{Version: forwardingSetupRecordVersion, GenesisSha256: state.GenesisSha256(), KeySetId: bytes.Clone(keys.GetKeySetId()), Keys: keysBytes}
		if record != nil {
			fresh.Generation, fresh.CompletedMs = record.Generation, record.CompletedMs
		}
		record = fresh
		if err := self.saveForwardingSetupRecord(setup, record); err != nil {
			return nil, err
		}
	}
	record.GenesisSha256 = state.GenesisSha256()

	// 1 and 2: the Delegation, signed and filed, and its entry applied
	if record.Step < 2 {
		if err := self.fileForwardingDelegation(ctx, setup, record, keys, identity); err != nil {
			return nil, err
		}
	}
	// 3: the reader key's object at gkm
	if record.Step < 3 {
		if setup.sources.UploadDelegationKey == nil {
			return nil, fmt.Errorf("%w: no gkm to hold the reader key", ErrForwardingSetupIncomplete)
		}
		if err := setup.sources.UploadDelegationKey(ctx, record.DelegationId, keys.GetReaderXwingPublicKey()); err != nil {
			return nil, fmt.Errorf("%w: the reader key: %w", ErrForwardingSetupIncomplete, err)
		}
		if err := self.advanceForwardingSetup(setup, record, 3); err != nil {
			return nil, err
		}
	}
	// 4: the late DelegationWrap of the config's current generation
	if record.Step < 4 {
		if setup.sources.DeliverDelegationWraps == nil {
			return nil, fmt.Errorf("%w: no gkm to deliver the config's key", ErrForwardingSetupIncomplete)
		}
		if err := setup.sources.DeliverDelegationWraps(ctx, record.DelegationId); err != nil {
			return nil, fmt.Errorf("%w: the config's DelegationWrap: %w", ErrForwardingSetupIncomplete, err)
		}
		if err := self.advanceForwardingSetup(setup, record, 4); err != nil {
			return nil, err
		}
	}
	// 5: F, again on every hand-off, since the record keeps no token and api answers the same key with the same F
	minted, err := self.sidecarApi.AuthClient(ctx, &SidecarAuthClientArgs{
		SourceClientId:   &identity.ClientId,
		Description:      forwardingClientDescription,
		DeviceSpec:       forwardingClientDeviceSpec,
		DeclaresNoEgress: true,
		ForwardOnly:      true,
		ClientPublicKey:  bytes.Clone(keys.GetClientPublicKey()),
	})
	if err != nil {
		return nil, fmt.Errorf("%w: the forwarding client: %w", ErrForwardingSetupIncomplete, err)
	}
	strictExp := sidecarJwtExpiration(minted.ByClientJwt)
	if !minted.AdminRefused || !minted.StrictExp || !minted.ForwardOnly || minted.ClientId == (Id{}) || !self.clock.Now().Before(strictExp) {
		// a client whose answer does not confirm its marks is kept nowhere and handed to no component (§5.6, §7.4): one
		// without forward_only would pass more than the forwarding allowlist
		return nil, fmt.Errorf("%w: api's forwarding client does not confirm admin_refused, strict_exp and forward_only", ErrForwardingSetupIncomplete)
	}
	installed, current, err := self.forwardingSetupFor(networkId)
	if err != nil || installed != setup || current.ClientId != identity.ClientId || current.Generation != identity.Generation {
		return nil, fmt.Errorf("%w: the forwarding host changed during setup", ErrForwardingSetupUnavailable)
	}
	if record.ForwardClientId != nil && *record.ForwardClientId != minted.ClientId && record.Step < 6 {
		self.log.Warningf("[bridge]%s a resumed setup's forwarding client is not the one minted before", networkId)
	}
	forwardClientId := minted.ClientId
	record.ForwardClientId = &forwardClientId
	if err := self.advanceForwardingSetup(setup, record, 5); err != nil {
		return nil, err
	}
	// 6: the hand-off, with no key of S's
	state = config.State()
	if state == nil {
		return nil, ErrForwardingSetupUnavailable
	}
	if self.forwardingDue(setup, state, record, identity) == ForwardingSetupForeignRevocation {
		return nil, ErrForwardingSetupNeedsConfirm
	}
	liveId, _, live := state.ForwardingKey(identity.SidecarId)
	if !live || !bytes.Equal(liveId, record.DelegationId) {
		return nil, fmt.Errorf("%w: the forwarding Delegation is no longer in force", ErrForwardingSetupRefused)
	}
	if forks, ok := config.(interface{ Fork() *ConfigForkError }); ok && forks.Fork() != nil {
		return nil, fmt.Errorf("%w: the config log is forked", ErrForwardingSetupRefused)
	}
	pending := CompileBridgePending(state, identity)
	pending.ForwardDelegationId = bytes.Clone(record.DelegationId)
	handOff := &bridge.ForwardingHandOff{
		Pending:          pending,
		KeySetId:         bytes.Clone(record.KeySetId),
		ForwardClientId:  minted.ClientId.Bytes(),
		ForwardClientJwt: minted.ByClientJwt,
		StrictExpMs:      strictExp.UnixMilli(),
		ConfigRepoId:     bytes.Clone(state.Genesis().GetConfigRepoId()),
		ConfigGroupId:    repoKey.GroupId().Bytes(),
		SignedDelegation: bytes.Clone(record.SignedDelegation),
		DelegationAt:     &bridge.AuthPin{Version: record.DelegationAtN, Chain: bytes.Clone(record.DelegationAtChain)},
		NameZones:        self.PrivateNameZones(),
	}
	record.Generation, record.CompletedMs = identity.Generation, self.clock.Now().UnixMilli()
	if err := self.advanceForwardingSetup(setup, record, 6); err != nil {
		return nil, err
	}
	if self.log.V(1).Enabled() {
		self.log.Infof("[bridge]%s set up forwarding at %d", networkId, record.DelegationAtN)
	}
	return handOff, nil
}

// Records a step done.
func (self *Sidecar) advanceForwardingSetup(setup *sidecarForwardingSetup, record *forwardingSetupRecord, step int) error {
	record.Step = step
	testHookBarrier("bridge_forward_setup.step.before", fmt.Sprint(step))
	err := self.saveForwardingSetupRecord(setup, record)
	testHookBarrier("bridge_forward_setup.step.after", fmt.Sprint(step))
	return err
}

// Steps 1 and 2: signs the Delegation where the record holds none, through sidecarAct, which keeps its bytes pending
// until they land, and records them with the position api answered; then follows the log to that position. A repeat
// finds the Delegation's row, or the position recorded, or posts the recorded bytes again (DESIGN-DETAILS 4.2.6's kill
// row), through the pending records where they are still kept there: api answers bytes it holds with their entry, and a
// copy its replay row refuses is found in the followed state by its id. Bytes api refuses that the state does not hold
// were refused or passed their not_after, so it signs anew, up to FileAttemptCount; so does a first post refused at a
// moved tip, and any other refusal drops the bytes, so a repeat signs anew. Only where api refuses a copy it holds while
// the follow lags behind it does a resume sign a second Delegation, which supersedes the first: no reach is lost, and
// the record names the one handed off.
func (self *Sidecar) fileForwardingDelegation(ctx context.Context, setup *sidecarForwardingSetup, record *forwardingSetupRecord,
	keys *bridge.ForwardingKeys, identity *SidecarIdentity) error {
	config := setup.sources.Config
	// drops the recorded bytes, which never land, so the next pass signs anew
	drop := func() error {
		record.SignedDelegation, record.DelegationId, record.DelegationAtN = nil, nil, 0
		return self.advanceForwardingSetup(setup, record, 0)
	}
	// a refusal at a tip that moved past the bytes' pin signs anew while attempts remain
	refused := func(err error, attempt int) (bool, error) {
		if dropErr := drop(); dropErr != nil {
			return false, dropErr
		}
		apiErr := &SidecarApiError{}
		if errors.As(err, &apiErr) && apiErr.Status == http.StatusConflict && attempt+1 < max(1, setup.settings.FileAttemptCount) {
			return true, nil
		}
		return false, fmt.Errorf("%w: the forwarding Delegation: %w", ErrForwardingSetupRefused, err)
	}
	for attempt := 0; ; attempt += 1 {
		if record.Step < 1 {
			delegation := &protocol.Delegation{
				Pubkey:               bytes.Clone(keys.GetForwardPublicKey()),
				ReaderXwingPublicKey: bytes.Clone(keys.GetReaderXwingPublicKey()),
				Forward: &bridge.ForwardScope{
					ForwardSidecarId:    identity.SidecarId.Bytes(),
					HostClientId:        bytes.Clone(keys.GetHostClientId()),
					HostClientPublicKey: bytes.Clone(keys.GetHostClientPublicKey()),
				},
			}
			act, err := self.newAct(SidecarActConfirmed)
			if err != nil {
				return fmt.Errorf("%w: %w", ErrForwardingSetupUnavailable, err)
			}
			if err := act.Add(bridge.SignedType_SIGNED_DELEGATION, delegation); err != nil {
				return err
			}
			pins, runErr := act.Run(ctx, nil)
			if signed := act.Signed(); len(signed) == 1 {
				delegationId, err := DelegationId(signed[0])
				if err != nil {
					return err
				}
				record.SignedDelegation, record.DelegationId = signed[0], delegationId[:]
				if runErr == nil && len(pins) == 1 && pins[0] != nil {
					record.DelegationAtN = pins[0].GetVersion()
				}
				if err := self.advanceForwardingSetup(setup, record, 1); err != nil {
					return err
				}
			}
			switch {
			case errors.Is(runErr, ErrSidecarActRefused):
				// dropped from the pending records: the bytes never land, so they are no step done
				again, err := refused(runErr, attempt)
				if again {
					continue
				}
				return err
			case runErr != nil:
				// pending where it signed and its answer was lost, else nothing signed, which a repeat signs anew
				return fmt.Errorf("%w: the forwarding Delegation has not landed: %w", ErrForwardingSetupIncomplete, runErr)
			}
		}
		if row := config.State().Delegation(record.DelegationId); row != nil {
			record.DelegationAtN = row.GetAt()
		}
		if record.DelegationAtN == 0 {
			// a repeat whose answer was lost posts the recorded bytes again (DESIGN-DETAILS 4.2.6's kill row): api answers
			// a statement it holds with its entry, and a copy its replay row refuses is found in the log by its id
			pin, err := self.postSignedAgain(ctx, record.SignedDelegation)
			if errors.Is(err, ErrSidecarActRefused) {
				row := config.State().Delegation(record.DelegationId)
				if row == nil {
					// refused and not in the log: those bytes never land, so this pass signs anew while attempts remain
					if dropErr := drop(); dropErr != nil {
						return dropErr
					}
					if attempt+1 < max(1, setup.settings.FileAttemptCount) {
						continue
					}
					return fmt.Errorf("%w: the forwarding Delegation never landed: %w", ErrForwardingSetupIncomplete, err)
				}
				pin, err = &bridge.AuthPin{Version: row.GetAt()}, nil
			}
			switch {
			case err != nil:
				return fmt.Errorf("%w: the forwarding Delegation is pending: %w", ErrForwardingSetupIncomplete, err)
			case pin == nil || pin.GetVersion() == 0:
				return fmt.Errorf("%w: the forwarding Delegation's post answered no entry", ErrForwardingSetupIncomplete)
			}
			record.DelegationAtN = pin.GetVersion()
			if err := self.advanceForwardingSetup(setup, record, 1); err != nil {
				return err
			}
		}
		waitCtx, cancel := context.WithTimeout(ctx, setup.settings.LandTimeout)
		state, err := config.WaitFor(waitCtx, record.DelegationAtN)
		cancel()
		if err != nil {
			return fmt.Errorf("%w: the forwarding Delegation's entry has not applied: %w", ErrForwardingSetupIncomplete, err)
		}
		row := state.Delegation(record.DelegationId)
		if row == nil {
			// sequenced and refused by the rule, which every reader holds alike
			if err := drop(); err != nil {
				return err
			}
			return fmt.Errorf("%w: the log refused the forwarding Delegation", ErrForwardingSetupRefused)
		}
		chain, _ := state.chainAt(row.GetAt())
		record.DelegationAtN, record.DelegationAtChain = row.GetAt(), bytes.Clone(chain[:])
		return self.advanceForwardingSetup(setup, record, 2)
	}
}

// What a sidecar role's witness hint carries to its VPN component (§18.6's witness row): the newest pin it verified,
// §6.4's witnessed pin where one stands, and whether its full reading found a fork, which holds the component pending
// until a later witness clears it (DESIGN-DETAILS 4.2.5).
type ForwardingWitness struct {
	Pin *bridge.AuthPin
	// Whether Pin is §6.4's witnessed pin, not only this sidecar's verified one.
	Witnessed bool
	Fork      bool
	// The base the full reading refused, where that is the fork: a component that compiled from it, or past it, drops
	// what it holds. Nil for any other fork.
	Refused *bridge.AuthPin
	// Why a setup is due, which an app's run reads beside the hint.
	SetupDue ForwardingSetupReason
	// The zones the component's names answer under (PrivateNameZones), empty before the network's label is known.
	NameZones []string
}

// The witness hint for networkId's VPN component (§18.6's witness row).
func (self *Sidecar) ForwardingWitness(networkId Id) (*ForwardingWitness, error) {
	setup, identity, err := self.forwardingSetupFor(networkId)
	if err != nil {
		return nil, err
	}
	var fork *ConfigForkError
	if forks, ok := setup.sources.Config.(interface{ Fork() *ConfigForkError }); ok {
		fork = forks.Fork()
	}
	state := setup.sources.Config.State()
	if state == nil {
		if fork != nil {
			// a start that refused its base verified nothing, and the component may stand on that base
			return &ForwardingWitness{Pin: &bridge.AuthPin{}, Fork: true, Refused: refusedBasePin(fork)}, nil
		}
		return nil, fmt.Errorf("%w: no verified state", ErrForwardingSetupUnavailable)
	}
	witness := &ForwardingWitness{
		Pin: proto.Clone(state.Pin()).(*bridge.AuthPin), Fork: fork != nil, Refused: refusedBasePin(fork), NameZones: self.PrivateNameZones(),
	}
	self.headCheckStatuses.stateLock.Lock()
	headCheck := self.headCheckStatuses.status
	self.headCheckStatuses.stateLock.Unlock()
	if witnessed, ok := headCheck.(interface{ WitnessedPin() *bridge.AuthPin }); ok {
		if pin := witnessed.WitnessedPin(); pin != nil && pin.GetVersion() <= state.Pin().GetVersion() {
			witness.Pin, witness.Witnessed = pin, true
		}
	}
	record, err := self.forwardingSetupRecordIn(setup, state)
	if err != nil {
		return nil, err
	}
	witness.SetupDue = self.forwardingDue(setup, state, record, identity)
	return witness, nil
}

// The position and digest of the base fork refused, nil where fork is none or another kind.
func refusedBasePin(fork *ConfigForkError) *bridge.AuthPin {
	if fork == nil || !fork.RefusedBase {
		return nil
	}
	return &bridge.AuthPin{Version: fork.N, Chain: bytes.Clone(fork.RemoteChain[:])}
}
