//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An ordinary or reserved tag from the selected network's locally verified config head.
type ImplicitTagInventoryEntry struct {
	Name   string `json:"name"`
	AtomId Id     `json:"atom_id"`
}

// A prospective feature inventory at one locally verified config head.
type ImplicitTagInventoryPreview struct {
	NetworkId     Id                          `json:"network_id"`
	ConfigVersion uint64                      `json:"config_version"`
	Dormant       bool                        `json:"dormant"`
	Direct        []ImplicitTagInventoryEntry `json:"direct"`
	Reserved      []ImplicitTagInventoryEntry `json:"reserved"`
	ReviewSha256  string                      `json:"review_sha256"`
}

// The implicit tag inventory an Owner's or Admin's review would sign, read from an accepted local head and its
// published authorization state. A currently verified Owner or Admin device on the selected network is required.
func (self *Sidecar) PreviewImplicitTagInventory(ctx context.Context, networkId Id) (*ImplicitTagInventoryPreview, error) {
	review, err := self.reviewImplicitTagInventory(ctx, networkId)
	if err != nil {
		return nil, err
	}
	return review.preview, nil
}

// A preview with what it was read from: the checked head, the inventory and its commitment, the state, and the
// authority and device that read it, which an activation files against.
type implicitTagReview struct {
	preview   *ImplicitTagInventoryPreview
	checked   *configClientLocalHead
	inventory *aclImplicitTagInventory
	state     *ConfigState
	authority *ConfigAuthority
	identity  *SidecarIdentity
}

// PreviewImplicitTagInventory's read, keeping what the preview was made from.
func (self *Sidecar) reviewImplicitTagInventory(ctx context.Context, networkId Id) (*implicitTagReview, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	scope, err := self.implicitTagPreviewScope(networkId)
	if err != nil {
		return nil, err
	}
	identity, client := scope.identity, scope.authority.client
	state := client.State()
	if state == nil {
		return nil, ErrConfigHeadUnavailable
	}
	repoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil || repoId == (Id{}) {
		return nil, ErrConfigHeadUnavailable
	}
	state, checked, err := client.implicitTagPreviewCheckedBase(ctx, repoId)
	if err != nil {
		return nil, implicitTagPreviewHeadError(ctx)
	}
	if !bytes.Equal(state.IdentityKey(identity.SidecarId), identity.IdentityPublicKey) ||
		!implicitTagPreviewAdminDevice(state, identity.SidecarId, self.clock.Now().UnixMilli()) {
		return nil, ErrServiceSettingsSigner
	}
	projection := scope.projectionFor(checked)
	var inventory *aclImplicitTagInventory
	if projection != nil {
		inventory, err = projection.review(state)
	} else {
		inventory, err = aclReadImplicitTagPreviewInventory(state, checked.head)
	}
	if err != nil {
		return nil, err
	}
	result := implicitTagPreviewOf(networkId, identity.SidecarId, checked, inventory)

	currentState, currentHead, err := client.implicitTagPreviewCheckedBase(ctx, repoId)
	if err != nil {
		return nil, implicitTagPreviewHeadError(ctx)
	}
	if currentState != state || currentHead != checked {
		return nil, ErrConfigHeadMismatch
	}
	if !implicitTagPreviewAdminDevice(currentState, identity.SidecarId, self.clock.Now().UnixMilli()) {
		return nil, ErrServiceSettingsSigner
	}
	// A follow that started after the checked read can fetch or publish a new head.
	if !client.followLock.TryLock() {
		return nil, ErrConfigHeadUnavailable
	}
	defer client.followLock.Unlock()
	current, err := self.implicitTagPreviewScope(networkId)
	if err != nil {
		return nil, err
	}
	if !scope.sameOwner(current) {
		return nil, ErrConfigHeadMismatch
	}
	if projection != nil && current.projectionFor(checked) != projection {
		return nil, ErrConfigHeadUnavailable
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := client.checkImplicitTagPreviewFrontierWithLock(state, checked); err != nil {
		return nil, err
	}
	// The local scope and frontier checks can wait. Use the live clock once more on the same accepted state.
	if _, standing := state.standingSidecar(identity.SidecarId, max(state.TimeMs(), self.clock.Now().UnixMilli())); !standing {
		return nil, ErrServiceSettingsSigner
	}
	// The instance and follower can change after the scope check releases their locks.
	select {
	case <-ctx.Done():
	case <-self.ctx.Done():
	case <-current.generation.ctx.Done():
	case <-current.instance.ctx.Done():
	case <-current.instanceChanged:
	case <-current.follower.ctx.Done():
	case <-current.followerChanged:
	case <-current.aclFollowerDone:
	case <-client.ctx.Done():
	default:
		return &implicitTagReview{preview: result, checked: checked, inventory: inventory, state: state,
			authority: scope.authority, identity: identity}, nil
	}
	return nil, implicitTagPreviewHeadError(ctx)
}

var (
	// implicit_tag_owners turns on only by an Owner's or Admin's activation of the inventory they reviewed
	// (ActivateImplicitTagOwners), never by a settings change or TurnOnAuthFeature: nothing was signed.
	ErrImplicitTagActivationRequired = errors.New("implicit_tag_owners turns on only by activating a reviewed tag inventory")
	// An activation no person confirmed, or one asked under a harness: nothing was signed.
	ErrImplicitTagActivationUnconfirmed = fmt.Errorf("%w: activating implicit tag owners", ErrSidecarActMode)
	// The inventory, its head or this device changed since the review the activation names: nothing was signed, and
	// the person reviews again.
	ErrImplicitTagReviewStale = fmt.Errorf("%w: the implicit tag inventory changed since its review", ErrConfigHeadMismatch)
)

// What activating implicit tag owners asks (QD-1754, QD-1801): the network, the review_sha256 of the preview the person
// was shown (PreviewImplicitTagInventory), and the person's confirmation.
type ImplicitTagActivationArgs struct {
	NetworkId Id
	// The preview's ReviewSha256, as shown.
	ReviewSha256 string
	// A person confirmed it on /dev/tty or in an app's UI (D-CORE-13).
	Confirmed bool
	// The caller has a harness process among its ancestors: refused.
	HarnessAncestor bool
}

// Turns implicit_tag_owners on for a network with the inventory an Owner or Admin reviewed: the person's confirmed act
// on an Owner's or Admin's standing, untagged device, bound to the preview's review digest. It reads the preview again
// at the same accepted head and refuses, signing nothing, unless that preview's review_sha256 is the one the person was
// shown; then it files the head's ServiceSettings with the bit set and implicit_tag_inventory_sha256 sealing that
// inventory's commitment, through this network's config writer, on that very head (a head that moved refuses, for the
// person to review again), so the base that names the head projects the reviewed list. A bit services serving the
// network do not implement, as the current core answer says, is refused as TurnOnAuthFeature refuses it. With the bit
// already on and this inventory already sealed, it files nothing. Answers the preview it filed.
func (self *Sidecar) ActivateImplicitTagOwners(ctx context.Context, args *ImplicitTagActivationArgs) (*ImplicitTagInventoryPreview, error) {
	if args == nil || !args.Confirmed || args.HarnessAncestor {
		return nil, ErrImplicitTagActivationUnconfirmed
	}
	review, err := self.reviewImplicitTagInventory(ctx, args.NetworkId)
	if err != nil {
		return nil, err
	}
	return review.activate(ctx, args.ReviewSha256, AuthFeaturesImplemented(), self.authFeatureCore)
}

// ActivateImplicitTagOwners past the person's confirmation and the review, apart from the Sidecar, so a test supplies
// the release's implemented features and the current core answer (nil while none is current), read only where the
// feature is off: reviewSha256 is the review the person was shown.
func (self *implicitTagReview) activate(ctx context.Context, reviewSha256 string, implemented AuthFeature, core func() *SidecarSyncCore) (*ImplicitTagInventoryPreview, error) {
	if subtle.ConstantTimeCompare([]byte(self.preview.ReviewSha256), []byte(reviewSha256)) != 1 {
		return nil, ErrImplicitTagReviewStale
	}
	if err := configServiceSettingsSigner(self.state, self.identity.SidecarId); err != nil {
		return nil, err
	}
	current, _, err := self.checked.head.ServiceSettings()
	if err != nil {
		return nil, ErrConfigHeadUnavailable
	}
	commitment := self.inventory.commitment
	if current.GetAuthFeatures()&uint32(AuthFeatureImplicitTagOwners) != 0 &&
		aclImplicitTagSealMatches(current.GetImplicitTagInventorySha256(), commitment) {
		return self.preview, nil
	}
	if !self.state.AuthFeatureOn(AuthFeatureImplicitTagOwners) {
		if err := checkAuthFeaturesFiling(AuthFeatureImplicitTagOwners, implemented, core()); err != nil {
			return nil, err
		}
	}
	writer := self.authority.client.ConfirmedWriter()
	if writer == nil {
		return nil, errors.New("no config writer runs for this network on this device")
	}
	networkId := self.preview.NetworkId
	expected := &ConfigHeadTip{Version: self.checked.version, Chain: self.checked.chain}
	_, err = writer.publish(ctx, false, func(head *ConfigHead) (*ConfigHead, error) {
		return configHeadWithImplicitTagSeal(head, networkId, commitment, writer.args.Sign)
	}, expected)
	if err != nil {
		return nil, err
	}
	return self.preview, nil
}

// head with its ServiceSettings turning implicit_tag_owners on and sealing commitment, every other field kept, signed by
// sign: refused where head's own tags file is not the inventory commitment names.
func configHeadWithImplicitTagSeal(head *ConfigHead, networkId Id, commitment [sha256.Size]byte, sign ConfigSignFunction) (*ConfigHead, error) {
	headCommitment, err := aclImplicitTagHeadCommitment(networkId, head)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrImplicitTagReviewStale, err)
	}
	if headCommitment != commitment {
		return nil, ErrImplicitTagReviewStale
	}
	current, _, err := head.ServiceSettings()
	if err != nil {
		return nil, err
	}
	settings := &protocol.ServiceSettings{}
	if current != nil {
		settings = proto.Clone(current).(*protocol.ServiceSettings)
	}
	settings.AuthFeatures |= uint32(AuthFeatureImplicitTagOwners)
	settings.ImplicitTagInventorySha256 = bytes.Clone(commitment[:])
	if err := CheckServiceSettings(settings); err != nil {
		return nil, err
	}
	signed, err := configSignRecord(sign, bridge.SignedType_SIGNED_SERVICE_SETTINGS, settings)
	if err != nil {
		return nil, err
	}
	return head.WithFile(ConfigHeadServiceSettingsPath, signed)
}

// Reads only the already published log and its exact checked base, without consulting a head provider.
func (self *ConfigClient) implicitTagPreviewCheckedBase(ctx context.Context, repoId Id) (*ConfigState, *configClientLocalHead, error) {
	observed := self.State()
	if observed == nil || observed.Base() == nil {
		return nil, nil, ErrConfigHeadUnavailable
	}
	base := observed.Base()
	version := base.GetConfigVersion()
	chain, err := EvsChainFromBytes(base.GetConfigHeadSha256())
	if err != nil || version == 0 {
		return nil, nil, ErrConfigHeadUnavailable
	}
	log, networkId := self.Log(), self.NetworkId()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	self.followLock.Lock()
	defer self.followLock.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if self.ctx.Err() != nil || log == nil || self.Log() != log || log.RowsOnly() || self.Fork() != nil {
		return nil, nil, ErrConfigHeadUnavailable
	}
	state := log.State()
	if state == nil || state.n != observed.n || state.chain != observed.chain || state.NetworkId() != networkId {
		return nil, nil, ErrConfigHeadUnavailable
	}
	self.stateLock.Lock()
	hasGap := self.implicitTagPreviewFrontierGapWithLock(state)
	self.stateLock.Unlock()
	if hasGap {
		return nil, nil, ErrConfigHeadUnavailable
	}

	base, checked := state.Base(), self.localHead.Load()
	if base == nil || checked == nil || checked.head == nil || base.GetConfigVersion() != version ||
		!bytes.Equal(base.GetConfigHeadSha256(), chain[:]) || checked.version != version || checked.chain != chain {
		return nil, nil, ErrConfigHeadUnavailable
	}
	genesis := checked.head.genesis
	if !bytes.Equal(genesis.GetNetworkId(), networkId.Bytes()) || !bytes.Equal(genesis.GetConfigRepoId(), repoId.Bytes()) ||
		bridge.GenesisChain(checked.head.signedGenesis) != state.genesisChain || state.genesisChain != self.args.GenesisChain {
		return nil, nil, ErrConfigHeadUnavailable
	}
	return state, checked, nil
}

// Uses the accepted role and ordinary standing-device guard at the live preview clock.
func implicitTagPreviewAdminDevice(state *ConfigState, sidecarId Id, nowMs int64) bool {
	row, standing := state.standingSidecar(sidecarId, max(state.TimeMs(), nowMs))
	if !standing || !configRowSigner(row) {
		return false
	}
	memberId, _ := configRowMember(row)
	if !configAdminSignerRole(state.Member(memberId).GetRole()) {
		return false
	}
	acl, err := state.Acl()
	return err == nil && !acl.Suspended(sidecarId)
}

// Only the native follower's exact, already verified spill-backed head may supply a projection.
func (self *ConfigClient) implicitTagProjectionHead(head *ConfigHead, version uint64, chain [sha256.Size]byte) *configClientLocalHead {
	if runtime.GOOS == "js" || self.ctx == nil || self.ctx.Err() != nil || head == nil {
		return nil
	}
	checked := self.localHead.Load()
	if checked == nil || checked.head != head || checked.version != version || checked.chain != chain || !implicitTagHeadSpilled(head) {
		return nil
	}
	return checked
}

// followLock holds the published log and head steady. Team hints also arrive outside a follow.
func (self *ConfigClient) checkImplicitTagPreviewFrontierWithLock(state *ConfigState, head *configClientLocalHead) error {
	log := self.Log()
	if self.ctx.Err() != nil || log == nil || log.RowsOnly() || self.Fork() != nil {
		return ErrConfigHeadUnavailable
	}
	if log.State() != state || self.localHead.Load() != head {
		return ErrConfigHeadMismatch
	}
	if !self.stateLock.TryLock() {
		return ErrConfigHeadUnavailable
	}
	defer self.stateLock.Unlock()
	if self.ctx.Err() != nil || self.implicitTagPreviewFrontierGapWithLock(state) {
		return ErrConfigHeadUnavailable
	}
	return nil
}

// Whether state trails what the client has accepted or been told of: a newer hint or floor, a withheld read, or a
// floor at state's version on another chain. Caller holds stateLock.
func (self *ConfigClient) implicitTagPreviewFrontierGapWithLock(state *ConfigState) bool {
	floor := self.floor
	return state.n < max(self.hinted, floor.GetVersion()) || !self.withheldSince.IsZero() ||
		(state.n == floor.GetVersion() && !bytes.Equal(state.chain[:], floor.GetChain()))
}

// A transient authority gap does not return cached names and its details stay local.
func implicitTagPreviewHeadError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return ErrConfigHeadUnavailable
}

// The running device, already open store, and current follower for one local read.
type implicitTagPreviewScope struct {
	identity         *SidecarIdentity
	generation       *sidecarGeneration
	instance         *SidecarInstance
	instanceChanged  <-chan struct{}
	keychain         *keychain
	record           SidecarNetworkRecord
	follower         *SidecarConfigFollower
	followerChanged  <-chan struct{}
	aclFollowerDone  <-chan struct{}
	projection       *aclImplicitTagProjection
	projectionAt     *configClientLocalHead
	authority        *ConfigAuthority
	authorityChanges uint64
}

// Whether current is the same device, store, follower and authority this scope read under, none replaced since.
func (self implicitTagPreviewScope) sameOwner(current implicitTagPreviewScope) bool {
	return self.generation == current.generation && self.instance == current.instance &&
		self.instanceChanged == current.instanceChanged && self.keychain == current.keychain &&
		self.record == current.record && self.follower == current.follower &&
		self.followerChanged == current.followerChanged && self.authority == current.authority &&
		self.authorityChanges == current.authorityChanges && self.aclFollowerDone == current.aclFollowerDone &&
		sameImplicitTagPreviewIdentity(self.identity, current.identity)
}

// The follower's projection when it was taken at checked and its follower still runs, else nil.
func (self implicitTagPreviewScope) projectionFor(checked *configClientLocalHead) *aclImplicitTagProjection {
	if self.projectionAt != checked || self.projection == nil || self.aclFollowerDone == nil {
		return nil
	}
	select {
	case <-self.aclFollowerDone:
		return nil
	default:
		return self.projection
	}
}

// Checks the live follower and its installed authority before and after reading the inventory.
func (self *Sidecar) implicitTagPreviewScope(networkId Id) (implicitTagPreviewScope, error) {
	if self == nil || self.instance == nil || self.ctx == nil || self.ctx.Err() != nil || networkId == (Id{}) {
		return implicitTagPreviewScope{}, ErrServiceSettingsSigner
	}
	if !self.enrollLock.TryLock() {
		return implicitTagPreviewScope{}, ErrConfigHeadUnavailable
	}
	defer self.enrollLock.Unlock()
	if !self.instance.operationLock.TryLock() {
		return implicitTagPreviewScope{}, ErrConfigHeadUnavailable
	}
	defer self.instance.operationLock.Unlock()

	scope, err := self.implicitTagPreviewDevice(networkId)
	if err != nil {
		return implicitTagPreviewScope{}, err
	}
	follower := self.ConfigFollower()
	if follower == nil || follower.sidecar != self || !follower.stateLock.TryLock() {
		return implicitTagPreviewScope{}, ErrConfigHeadUnavailable
	}
	defer follower.stateLock.Unlock()
	client, followerChanged := follower.implicitTagPreviewClientWithLock(networkId)
	if !self.authorities.stateLock.TryLock() {
		return implicitTagPreviewScope{}, ErrConfigHeadUnavailable
	}
	defer self.authorities.stateLock.Unlock()
	authority, _ := self.authorities.authority.(*ConfigAuthority)
	if client == nil || client.NetworkId() != networkId || authority == nil || authority.client != client ||
		self.ctx.Err() != nil || scope.instance.ctx.Err() != nil ||
		follower.ctx.Err() != nil || client.ctx.Err() != nil {
		return implicitTagPreviewScope{}, ErrConfigHeadUnavailable
	}
	// The run loop can stop a generation without taking either of the storage or enrollment locks.
	if !self.stateLock.TryLock() {
		return implicitTagPreviewScope{}, ErrConfigHeadUnavailable
	}
	defer self.stateLock.Unlock()
	identity, generation := self.implicitTagPreviewGenerationWithLock(networkId)
	if generation != scope.generation || !sameImplicitTagPreviewIdentity(identity, scope.identity) {
		return implicitTagPreviewScope{}, ErrServiceSettingsSigner
	}
	scope.follower, scope.followerChanged = follower, followerChanged
	if acl := follower.aclFollower; acl != nil {
		if acl.ctx == nil || acl.ctx.Err() != nil {
			return implicitTagPreviewScope{}, ErrConfigHeadUnavailable
		}
		scope.aclFollowerDone = acl.ctx.Done()
		// A preview must not hold the compiled policy or its socket keys while it waits.
		if local := acl.local.Load(); local != nil && local.preview != nil && local.previewAt != nil &&
			local.head == local.previewAt.head && local.headSha256 == local.previewAt.chain {
			scope.projection, scope.projectionAt = local.preview, local.previewAt
		}
	}
	scope.authority, scope.authorityChanges = authority, self.authorities.changes
	return scope, nil
}

// A follower marks a genesis refusal and cancellation before withdrawing its installed authority.
func (self *SidecarConfigFollower) implicitTagPreviewClientWithLock(networkId Id) (*ConfigClient, <-chan struct{}) {
	state, changed := self.state.Get()
	client := self.client
	if state != SidecarConfigFollowerStanding || self.genesisRefused || self.ctx == nil || self.ctx.Err() != nil ||
		self.networkId == nil || *self.networkId != networkId || self.removeAuthority == nil ||
		client == nil || client.ctx == nil || client.ctx.Err() != nil {
		return nil, nil
	}
	return client, changed
}

// Reads the committed identity from the keychain the running generation already opened.
// The caller holds enrollLock and the instance operation lock. This read cannot open a keychain or rewrite a wrap.
func (self *Sidecar) implicitTagPreviewDevice(networkId Id) (implicitTagPreviewScope, error) {
	identity, generation := self.implicitTagPreviewGeneration(networkId)
	if identity == nil {
		return implicitTagPreviewScope{}, ErrServiceSettingsSigner
	}
	instance := self.instance
	state, instanceChanged := instance.State()
	if state != SidecarInstanceOpen || instance.ctx.Err() != nil {
		return implicitTagPreviewScope{}, ErrConfigHeadUnavailable
	}
	row, ok := self.networkRecordOf(networkId)
	if !ok || row.ReplaceRequired || row.SidecarId != identity.SidecarId || row.ClientId != identity.ClientId ||
		(row.Generation != 0 && row.Generation != identity.Generation) || row.ConnectInstanceId != generation.connectInstanceId {
		return implicitTagPreviewScope{}, ErrServiceSettingsSigner
	}
	instance.stateLock.Lock()
	opened := instance.networkIdKeychains[networkId]
	instance.stateLock.Unlock()
	if opened == nil {
		return implicitTagPreviewScope{}, ErrConfigHeadUnavailable
	}
	encoded, err := opened.getRecord(sidecarCoreSecretsNamespace + "/" + sidecarIdentityRecordName)
	if err != nil {
		return implicitTagPreviewScope{}, ErrConfigHeadUnavailable
	}
	defer clear(encoded)
	record, err := decodeSidecarIdentityRecord(encoded)
	if err != nil {
		return implicitTagPreviewScope{}, ErrConfigHeadUnavailable
	}
	defer record.keys.erase()
	if !sameImplicitTagPreviewIdentity(identity, record.identity) || !bytes.Equal(record.binding, generation.binding) {
		return implicitTagPreviewScope{}, ErrServiceSettingsSigner
	}
	return implicitTagPreviewScope{
		identity: identity, generation: generation, instance: instance, instanceChanged: instanceChanged,
		keychain: opened, record: row,
	}, nil
}

// The running identity and generation on networkId, both nil where the sidecar is busy, closed or elsewhere.
func (self *Sidecar) implicitTagPreviewGeneration(networkId Id) (*SidecarIdentity, *sidecarGeneration) {
	if !self.stateLock.TryLock() {
		return nil, nil
	}
	defer self.stateLock.Unlock()
	return self.implicitTagPreviewGenerationWithLock(networkId)
}

// implicitTagPreviewGeneration's check: an online or offline generation on networkId whose identity and context
// still stand. Caller holds stateLock.
func (self *Sidecar) implicitTagPreviewGenerationWithLock(networkId Id) (*SidecarIdentity, *sidecarGeneration) {
	identity, generation := self.identity, self.generation
	if self.closed || self.networkId == nil || *self.networkId != networkId || identity == nil ||
		identity.NetworkId != networkId || identity.SidecarId == (Id{}) || identity.ClientId == (Id{}) ||
		identity.Generation <= 0 || self.lifecycle.generation != identity.Generation || self.endedGeneration >= identity.Generation ||
		(self.lifecycle.state != SidecarStateOnline && self.lifecycle.state != SidecarStateOffline) ||
		generation == nil || generation.networkId != networkId || generation.generation != identity.Generation ||
		generation.ctx == nil || generation.ctx.Err() != nil || !sameImplicitTagPreviewIdentity(identity, generation.identity) {
		return nil, nil
	}
	return identity, generation
}

// Whether a and b are one device's identity on one network and generation, keys included; nil is no identity.
func sameImplicitTagPreviewIdentity(a, b *SidecarIdentity) bool {
	return a != nil && b != nil && a.NetworkId == b.NetworkId && a.SidecarId == b.SidecarId &&
		a.ClientId == b.ClientId && a.Generation == b.Generation && bytes.Equal(a.IdentityPublicKey, b.IdentityPublicKey) &&
		bytes.Equal(a.ClientPublicKey, b.ClientPublicKey)
}

// Checks audit's conditional materialization using the current accepted tail and the original head time.
func (self *aclImplicitTagProjection) liveAudit(rows *protocol.AclRows) (*aclImplicitTagProjectionAudit, error) {
	raw := rows.GetAudit().GetAuditOptIn()
	if len(raw) == 0 {
		return nil, nil
	}
	optIn := &protocol.AuditOptIn{}
	if err := proto.Unmarshal(raw, optIn); err != nil {
		return nil, aclCompileRefusal("the log's AuditOptIn record does not parse")
	}
	if optIn.GetNotAfter() <= self.headTimeMs || self.audit == nil {
		return nil, nil
	}
	audit := self.audit
	if !audit.readerValid {
		return nil, aclCompileRefusal("the audit reader could not be resolved")
	}
	if !audit.reposValid && slices.ContainsFunc(optIn.GetReaderAtoms(), func(named []byte) bool {
		return bytes.Equal(named, audit.atom[:])
	}) {
		return nil, aclCompileRefusal("the audit reader's repos could not be resolved")
	}
	return audit, nil
}

// Reconciles only the typed summary with the current published state. It never reads the head or its store.
func (self *aclImplicitTagProjection) review(state *ConfigState) (*aclImplicitTagInventory, error) {
	if state == nil {
		return nil, ErrConfigHeadUnavailable
	}
	rows := state.aclRows
	if rows == nil {
		return nil, ErrConfigHeadUnavailable
	}
	if len(rows.GetAtoms()) > aclRowsMaxAtomCount {
		return nil, aclCompileRefusal("the preview could exceed the ACL atom limit")
	}
	if len(self.atoms) == 0 {
		return self.inventory, nil
	}
	audit, err := self.liveAudit(rows)
	if err != nil {
		return nil, err
	}
	bound := self.atomBound
	if audit != nil {
		bound++
	}
	if bound > aclRowsMaxAtomCount {
		return nil, aclCompileRefusal("the preview could exceed the ACL atom limit")
	}
	foreignAtoms := make(map[Id]struct{})
	for _, rule := range rows.GetRules() {
		if len(rule.GetSourceRuleId()) == 0 {
			continue
		}
		for _, raw := range rule.GetSrcAtoms() {
			id, err := IdFromBytes(raw)
			if err != nil {
				return nil, ErrConfigHeadUnavailable
			}
			foreignAtoms[id] = struct{}{}
			if bound+len(foreignAtoms) > aclRowsMaxAtomCount {
				return nil, aclCompileRefusal("the preview could exceed the ACL atom limit")
			}
		}
	}
	for _, atom := range rows.GetAtoms() {
		id, err := IdFromBytes(atom.GetAtom())
		if err != nil {
			return nil, ErrConfigHeadUnavailable
		}
		if facts, found := self.atoms[id]; found && !facts.materialized &&
			(audit == nil || audit.atom != id) {
			foreignAtoms[id] = struct{}{}
		}
	}
	for id, atom := range self.atoms {
		if atom.foreign {
			foreignAtoms[id] = struct{}{}
		}
	}
	namespaces := aclImplicitTagNamespaces{foreignIds: foreignAtoms, reservedTagNames: make(map[Id]string)}
	aclMarkImplicitTagPreviewClaims(state, self.inventory, namespaces)
	for index, tag := range self.inventory.table.GetAtoms() {
		name := tag.GetName()
		if err := aclImplicitTagCheckNamespace(index, name, Id(tag.GetAtomId()), aclImplicitTagReservedName(name), namespaces); err != nil {
			return nil, err
		}
	}
	return self.inventory, nil
}

// Marks the rows the state's current enclave claims hold, reserved or foreign by their names.
func aclMarkImplicitTagPreviewClaims(state *ConfigState, inventory *aclImplicitTagInventory, namespaces aclImplicitTagNamespaces) {
	aclImplicitTagMarkClaims(inventory.table, func(tagId Id) bool { return state.tagClaims[tagId] != nil }, namespaces)
}

// Checks the inventory against the signed group table, materialized rows and current claims.
func aclReadImplicitTagPreviewInventory(state *ConfigState, head *ConfigHead) (*aclImplicitTagInventory, error) {
	if state.aclRows == nil || implicitTagHeadSpilled(head) {
		return nil, ErrConfigHeadUnavailable
	}
	raw, err := head.fileBytes(ConfigHeadTagsPath)
	if err != nil {
		return nil, ErrConfigHeadUnavailable
	}
	present := head.HasFile(ConfigHeadTagsPath)
	networkId := state.NetworkId()
	namespaces := aclImplicitTagNamespaces{
		foreignIds:       make(map[Id]struct{}),
		reservedTagNames: make(map[Id]string),
	}
	inventory, err := aclReadImplicitTagInventory(networkId, present, raw, namespaces)
	if err != nil {
		return nil, err
	}
	if len(inventory.table.GetAtoms()) == 0 {
		return inventory, nil
	}
	// Compile the selected raw head over the same verified state. Record selector
	// provenance before two references with one id can merge into the same row.
	input, err := NewAclCompileInput(head, ConfigCompileRowsOf(state))
	if err != nil {
		return nil, aclCompileRefusal("the verified selector namespaces could not be read")
	}
	input.Tags = inventory.table
	compiler, err := newAclCompilerTables(input)
	if err != nil {
		return nil, aclCompileRefusal("the verified selector namespaces could not be opened")
	}
	compiler.observedDerivedAtoms = namespaces.foreignIds
	if err := compiler.compile(); err != nil {
		return nil, aclCompileRefusal("the verified selector namespaces could not be compiled")
	}
	for _, groupId := range compiler.groupIds {
		namespaces.foreignIds[groupId] = struct{}{}
	}
	// A GrantActivate can materialize a source after this head's fold. Its
	// source rule identifies that row even when its atom merged with a tag.
	for _, rule := range state.aclRows.GetRules() {
		if len(rule.GetSourceRuleId()) == 0 {
			continue
		}
		for _, rawAtom := range rule.GetSrcAtoms() {
			atomId, err := IdFromBytes(rawAtom)
			if err != nil {
				return nil, ErrConfigHeadUnavailable
			}
			namespaces.foreignIds[atomId] = struct{}{}
		}
	}
	// Refuse a collision with a materialized row this compile cannot explain.
	for _, atom := range state.aclRows.GetAtoms() {
		atomId, err := IdFromBytes(atom.GetAtom())
		if err != nil {
			return nil, ErrConfigHeadUnavailable
		}
		if compiler.atoms[atomId] == nil {
			namespaces.foreignIds[atomId] = struct{}{}
		}
	}
	aclMarkImplicitTagPreviewClaims(state, inventory, namespaces)
	return aclReadImplicitTagInventory(networkId, present, raw, namespaces)
}

// A spilled file can open a sealed store, which may reopen and write a cold keychain.
func implicitTagHeadSpilled(head *ConfigHead) bool {
	for _, file := range head.files {
		if file != nil && file.blob != nil {
			return true
		}
	}
	return false
}

// Makes the receipt over the same checked head and inventory shown by the preview.
func implicitTagPreviewOf(networkId, sidecarId Id, checked *configClientLocalHead, inventory *aclImplicitTagInventory) *ImplicitTagInventoryPreview {
	review := append([]byte("urnetwork-sidecar-v1/implicit-tag-review\x00"), networkId[:]...)
	review = append(review, sidecarId[:]...)
	review = binary.BigEndian.AppendUint64(review, checked.version)
	review = append(review, checked.chain[:]...)
	review = append(review, inventory.commitment[:]...)
	digest := sha256.Sum256(review)
	result := &ImplicitTagInventoryPreview{
		NetworkId: networkId, ConfigVersion: checked.version, Dormant: checked.head.HasFile(ConfigHeadPolicyPath),
		Direct: []ImplicitTagInventoryEntry{}, Reserved: []ImplicitTagInventoryEntry{},
		ReviewSha256: hex.EncodeToString(digest[:]),
	}
	eligible := make(map[Id]bool, len(inventory.admissionTagIds))
	for _, id := range inventory.admissionTagIds {
		eligible[id] = true
	}
	for _, tag := range inventory.table.GetAtoms() {
		entry := ImplicitTagInventoryEntry{Name: tag.GetName(), AtomId: Id(tag.GetAtomId())}
		if eligible[entry.AtomId] {
			result.Direct = append(result.Direct, entry)
		} else {
			result.Reserved = append(result.Reserved, entry)
		}
	}
	return result
}
