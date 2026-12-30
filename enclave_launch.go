//go:build !ios_extension && !sidecar_http

// A create or start on the member's device (§11.7). Get the offer before prompting,
// compare it again before asking for kind 19 and once more under the approved spend.
// Only the last step may provision anything. No provider is offered by default.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An empty StartId creates a new enclave. A start takes its terms from the saved
// settings, never from command options. Nil ReserveMonth uses the role and keeper.
type EnclaveLaunchSpec struct {
	Name         string `json:"name"`
	StartId      Id     `json:"start_id"`
	Shape        string `json:"shape,omitempty"`
	Provider     string `json:"provider,omitempty"`
	Role         string `json:"role,omitempty"`
	Egress       string `json:"egress,omitempty"`
	Store        bool   `json:"store,omitempty"`
	ReserveMonth *bool  `json:"reserve_month,omitempty"`
}

// Facts the device reads anew from the catalog and the lifecycle record. A start
// must answer for the stopped incarnation of the requested enclave.
type EnclaveLaunchQuote struct {
	Provider           string
	Label              string
	RegionClaim        string
	HourNanoUsd        int64
	StoppedIncarnation uint64
	Store              bool
}

// One review of the verified terms. No provisioning state crosses the daemon boundary.
type EnclaveLaunchReview struct {
	NetworkId         Id     `json:"network_id"`
	MemberId          Id     `json:"member_id"`
	DeviceId          Id     `json:"device_id"`
	EnclaveId         Id     `json:"enclave_id"`
	Incarnation       uint64 `json:"incarnation"`
	Name              string `json:"name"`
	Shape             string `json:"shape"`
	Role              string `json:"role"`
	Egress            string `json:"egress"`
	Store             bool   `json:"store"`
	Keeper            bool   `json:"keeper"`
	Provider          string `json:"provider"`
	Label             string `json:"label"`
	RegionClaim       string `json:"region_claim,omitempty"`
	HourNanoUsd       int64  `json:"hour_nano_usd"`
	ReserveMonth      bool   `json:"reserve_month"`
	ReserveNanoUsd    uint64 `json:"reserve_nano_usd"`
	DisclosureVersion uint32 `json:"disclosure_version"`
	NeedsDisclosure   bool   `json:"needs_disclosure"`
	// Its pill (§59.2). A review is refused where that tier is off or the tiers' page isn't accepted.
	Tier ModelTier `json:"tier,omitempty"`
	// Who reads the network's mail there, said before the yes: the mail indexer's alone (§11.10, owner decision 1499).
	MailAccess string `json:"mail_access,omitempty"`
}

// Local services provided by the host. Quote must check the current shape, price,
// placement and policy for this exact review. Decide waits for a signed decision.
// Run receives the approved bytes for the broker alongside the idempotent effect key.
type EnclaveLaunchHost interface {
	Quote(ctx context.Context, review EnclaveLaunchReview) (EnclaveLaunchQuote, error)
	Decide(ctx context.Context, canonical []byte) (*bridge.Signed, error)
	Run(ctx context.Context, review EnclaveLaunchReview, canonical []byte, effectKey []byte) ([]byte, error)
	Lookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error)
}

// A provider host may also supply the already configured lifecycle for
// this member's device. Stop and removal never use an unverified address.
type EnclaveLifecycleHost interface {
	DeviceLifecycle() *EnclaveLifecycle
}

// A sponsor device's review and approval path. Its dependencies are immutable; what is on its way is under starts' lock.
type EnclaveLauncher struct {
	device    *Sidecar
	store     *EnclaveSettingsStore
	state     func() (*ConfigState, error)
	check     func(ctx context.Context, id string, label string) (*ComputeDisclosureVerdict, error)
	seal      func(context.Context, *protocol.CanonicalAction, *protocol.CanonicalActionDetail5) (*StoredCanonicalAction, error)
	host      EnclaveLaunchHost
	lifecycle *EnclaveLifecycle
	egress    *EnclaveEgressChoices
	// The network's credit, and taking back a request nobody answered (enclave_again.go).
	balance  func(context.Context) (*ComputeBalance, error)
	withdraw func(approvalId Id) error
	starts   enclaveStarts
	// Whether the network's log is on its own devices, by api's own answer; nil and an unread answer say no, and the
	// broker refuses such a network itself.
	ownStorage func() bool
	// Whether an enclave may be given the network's mail (Sidecar.enclaveMailOpen); nil says no.
	mailOpen func() bool
	// Whether the network's mail is on (Sidecar.networkMailOn); nil says no.
	mailOn func(ctx context.Context) (bool, error)
	// Held while one more enclave is reviewed and its request filed, so that two taps read one another's name and cost.
	againLock sync.Mutex
	// Raises compute_needed for a start the balance can't cover; nil raises nothing.
	needed func(action string)
}

var (
	// Only an Owner or Admin may devote an enclave to the network's mail.
	ErrEnclaveIndexerAdmin = errors.New("an indexer enclave requires an Owner or Admin")
	// Another review is needed before anything can be charged.
	ErrEnclaveLaunchChanged = errors.New("the enclave or its terms changed, review it again")
	// The balance doesn't cover the 30 days that the network's mail indexer sets aside in advance.
	ErrEnclaveCreditFirst = errors.New("the balance doesn't cover the 30 days to set aside: add credit, or start it without setting them aside")
	// No successful outcome has been recorded yet.
	ErrEnclaveLaunchPending = errors.New("the enclave launch is awaiting confirmation")
)

// Binds one host to the member's own verified config, settings and disclosure checks.
// The returned closure only removes its own registration.
func (self *Sidecar) InstallEnclaveLaunchHost(host EnclaveLaunchHost) (func(), error) {
	if host == nil {
		return nil, ErrEnclaveNoProvider
	}
	client, err := self.EnclaveClient()
	if err != nil {
		return nil, err
	}
	store, err := self.EnclaveSettingsStore()
	if err != nil {
		return nil, err
	}
	check, err := self.ComputeDisclosureCheck()
	if err != nil {
		return nil, err
	}
	launch := &EnclaveLauncher{
		device: self, store: store, state: self.verifiedConfigState,
		check: func(ctx context.Context, id string, label string) (*ComputeDisclosureVerdict, error) {
			return self.enclaveCheck(ctx, check, id, ComputeLabel(label))
		},
		seal: self.SealActionDetail5, host: host, balance: self.enclaveBalance, withdraw: self.withdrawEnclaveRequest,
		ownStorage: self.enclaveOwnStorage, mailOpen: self.enclaveMailOpen, mailOn: self.networkMailOn, needed: sidecarComputeNeeded(self),
	}
	if controls, ok := host.(EnclaveLifecycleHost); ok {
		lifecycle := controls.DeviceLifecycle()
		if lifecycle == nil || lifecycle.Sidecar != self || lifecycle.Store != store || lifecycle.Keeper == nil || lifecycle.Keeper.Store != store {
			return nil, ErrEnclaveSettingsUnavailable
		}
		if lifecycle.Keeper.releaseMonth == nil {
			lifecycle.Keeper.releaseMonth = self.lostEnclaveMonths()
		}
		launch.lifecycle = lifecycle
	}
	var egressFiler *BridgeFiler
	controls, hasEgress := host.(EnclaveEgressHost)
	if p, ok := host.(*EnclaveProvisioner); ok {
		controls, hasEgress = enclaveProvisionSourceAs[EnclaveEgressHost](p.EnclaveProvisionSource)
	}
	if hasEgress {
		egress := controls.DeviceEgress()
		if egress == nil || egress.args == nil || egress.args.Gate != self || egress.args.Settings != store {
			return nil, ErrEnclaveSettingsUnavailable
		}
		filer, ok := egress.args.Filer.(*BridgeFiler)
		if !ok || filer == nil || filer.args == nil || filer.args.Sidecar != self {
			return nil, ErrEnclaveSettingsUnavailable
		}
		egressFiler = filer
		launch.egress = &EnclaveEgressChoices{launch: launch, egress: egress, host: controls, installed: self.EnclaveLauncher,
			// kind 5's lookup, which a bridge's own filer over the same store may hold instead
			lookup:        func() func() { return self.registerEffectLookup(SidecarActionEgressChange, filer.LookupEgress, true) },
			awaitApproval: self.awaitApproval, withdraw: self.withdrawEnclaveRequest}
	}
	client.launchLock.Lock()
	defer client.launchLock.Unlock()
	if client.closed {
		return nil, ErrEnclaveNoProvider
	}
	if client.launch != nil {
		return nil, errors.New("the enclave launch host is already installed")
	}
	var unregisterRemoval func()
	if launch.lifecycle.removalAvailable() {
		unregisterRemoval, err = launch.lifecycle.RegisterRemoval()
		if err != nil {
			return nil, err
		}
	}
	var unregisterRelease func()
	if controls, ok := host.(HarnessReleaseHost); ok {
		unregisterRelease, err = self.installHarnessRelease(store, controls)
		if err != nil {
			if unregisterRemoval != nil {
				unregisterRemoval()
			}
			return nil, err
		}
	}
	var unregisterEgress func()
	if launch.egress != nil {
		unregisterEgress = registerEnclaveEgressLookups(self, launch.egress.egress, egressFiler)
	}
	unregister := self.RegisterEffectLookup(SidecarActionEnclaveCreate, host.Lookup)
	client.launch = launch
	return func() {
		client.launchLock.Lock()
		defer client.launchLock.Unlock()
		if client.launch == launch {
			client.launch = nil
			unregister()
			if unregisterRelease != nil {
				unregisterRelease()
			}
			if unregisterEgress != nil {
				unregisterEgress()
			}
			if unregisterRemoval != nil {
				unregisterRemoval()
			}
		}
	}, nil
}

// No configured host means no eligible provider. Never try a broker request here.
func (self *Sidecar) EnclaveLauncher() (*EnclaveLauncher, error) {
	client, err := self.EnclaveClient()
	if err != nil {
		return nil, err
	}
	if err := client.provisionHost(self); err != nil {
		return nil, err
	}
	client.launchLock.Lock()
	defer client.launchLock.Unlock()
	if client.closed || client.launch == nil {
		return nil, &EnclaveNoProviderError{Gates: slices.Clone(enclaveProviderGates)}
	}
	return client.launch, nil
}

// The running member device's controls, registered alongside reconciliation.
func (self *Sidecar) EnclaveLifecycle() (*EnclaveLifecycle, error) {
	launch, err := self.EnclaveLauncher()
	if err != nil {
		return nil, err
	}
	if launch.lifecycle == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	return launch.lifecycle, nil
}

// A nonempty word safe to carry into a terminal confirmation.
func enclaveLaunchWord(value string) bool {
	return value != "" && utf8.ValidString(value) && strings.IndexFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || !unicode.IsPrint(r)
	}) < 0
}

// Direct egress is a separate kind 20 act. A named exit or a tag selects the
// exits mode and still requires the host to validate that route under policy.
func enclaveLaunchEgress(mode string) (uint32, error) {
	switch mode {
	case "auto":
		return uint32(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO), nil
	case "none":
		return uint32(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE), nil
	case "direct", "tag:":
		return 0, ErrEnclaveSettingsInvalid
	}
	if !enclaveLaunchWord(mode) {
		return 0, ErrEnclaveSettingsInvalid
	}
	return uint32(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS), nil
}

// A saved name must continue to name exactly one file. An unrelated file with
// the proposed new id is also a conflict, even if it has a different name.
func (self *EnclaveLauncher) resolve(ctx context.Context, spec EnclaveLaunchSpec, id Id) (*EnclaveLaunchReview, error) {
	if !enclaveLaunchWord(spec.Name) || id == (Id{}) || spec.Provider != "" && !enclaveLaunchWord(spec.Provider) {
		return nil, ErrEnclaveSettingsInvalid
	}
	found, err := self.store.ResolveName(ctx, spec.Name)
	if err != nil && !errors.Is(err, ErrEnclaveNameMissing) {
		return nil, err
	}
	read, err := self.store.Read(ctx, id)
	if err != nil {
		return nil, err
	}
	review := &EnclaveLaunchReview{
		EnclaveId: id, Name: spec.Name, Shape: spec.Shape, Provider: spec.Provider, Role: spec.Role, Egress: spec.Egress,
		Store: spec.Store, Incarnation: 1,
	}
	if spec.StartId == (Id{}) {
		if spec.Provider == "" || found != (Id{}) || read.Version != 0 {
			return nil, ErrEnclaveLaunchChanged
		}
		if review.Role == "" {
			review.Role = "agents"
		}
		if review.Egress == "" {
			review.Egress = "auto"
		}
	} else {
		file := read.File
		if found != id || spec.StartId != id || spec.Provider != "" || spec.Shape != "" || spec.Role != "" || spec.Egress != "" ||
			spec.Store || file == nil || file.Name != spec.Name || len(file.Incarnations) == 0 {
			return nil, ErrEnclaveLaunchChanged
		}
		next, err := self.nextIncarnation(ctx, file)
		if err != nil {
			return nil, err
		}
		review.Shape, review.Role, review.Egress = file.Shape, file.Role, enclaveEgressAtStart(file.Egress)
		review.Provider, review.Label = file.Provider, file.Label
		review.Incarnation, review.Keeper = next, file.Keeper != nil
	}
	if _, valid := enclaveSettingsRole(review.Role); !valid || !enclaveLaunchWord(review.Shape) ||
		(review.Store && review.Role != "indexer") {
		return nil, ErrEnclaveSettingsInvalid
	}
	if _, err := enclaveLaunchEgress(review.Egress); err != nil {
		return nil, err
	}
	return review, nil
}

// Resolve the device, member and network again at every step. The feature is
// normally on from genesis. Only an Owner or Admin may set up network mail.
func (self *EnclaveLauncher) actor(review *EnclaveLaunchReview) error {
	state, err := self.state()
	if err != nil {
		return err
	}
	deviceId, err := self.store.args.Self()
	if err != nil {
		return err
	}
	if state == nil || !state.AuthFeatureOn(AuthFeatureEnclaves) || state.Suspended(deviceId) || state.Parked(deviceId) {
		return ErrSidecarGateDenied
	}
	row, ok := state.standingSidecar(deviceId, self.device.clock.Now().UnixMilli())
	memberId, member := configRowMember(row)
	if !ok || !member || configRowEnclave(row) {
		return ErrSidecarGateDenied
	}
	acl, err := state.Acl()
	if err != nil || acl == nil || !acl.ApprovalCapable(deviceId) {
		return ErrSidecarGateDenied
	}
	if review.Role == "indexer" && !configRoleAdmitsMembers(state.Member(memberId).GetRole()) {
		return ErrEnclaveIndexerAdmin
	}
	review.DeviceId, review.MemberId, review.NetworkId = deviceId, memberId, state.NetworkId()
	if self.ownStorage != nil && self.ownStorage() {
		return ErrEnclaveOwnStorage
	}
	return nil
}

// nil where an enclave may take role: the network's mail needs its own switch, asked before a price and before each
// start. Turning one off, or changing how it is kept, never asks.
func (self *EnclaveLauncher) mailRole(role string) error {
	if role == "indexer" && (self.mailOpen == nil || !self.mailOpen()) {
		return fmt.Errorf("%w: %w", ErrEnclaveIndexerUnavailable, ErrIndexerEnclaveMail)
	}
	return nil
}

// nil where a start of the mail indexer can end in one that receives, asked before a price: the network's mail is on,
// without which no receiver is registered and the start would only run into its time limit, and its designation stands or
// the network takes one (else an *AuthFeatureRequiredError). One whose designation was taken back, and any beside another
// enclave's, could only fail once its computer is up (enclaveAttempt.designate).
func (self *EnclaveLauncher) mailReady(ctx context.Context, review *EnclaveLaunchReview) error {
	if review.Role != "indexer" {
		return nil
	}
	state, err := self.state()
	if err != nil {
		return err
	}
	if !state.enclaveIndexerNamed(review.EnclaveId) {
		_, named := state.EnclaveIndexer(self.device.clock.Now().UnixMilli(), 0, nil)
		if named || state.enclaveEverLetIn(review.EnclaveId, Id{}) {
			return ErrEnclaveIndexerUnavailable
		}
		if err := authFeatureRequired(state, self.device.authFeatureCore(), review.DeviceId, AuthFeaturesImplemented(), AuthFeatureEnclaveMail); err != nil {
			return err
		}
	}
	on := false
	if self.mailOn != nil {
		if on, err = self.mailOn(ctx); err != nil {
			return err
		}
	}
	if !on {
		return fmt.Errorf("%w: %w", ErrEnclaveIndexerUnavailable, ErrMailReceiveNetworkOff)
	}
	return nil
}

// Whether the network's mail is on, by api's own answer.
func (self *Sidecar) networkMailOn(ctx context.Context) (bool, error) {
	if self.sidecarApi == nil {
		return false, ErrMailUnbound
	}
	status, err := self.sidecarApi.MailStatus(ctx)
	if err != nil {
		return false, err
	}
	return status != nil && status.Enabled, nil
}

// Whether this network's log is on its own devices (storageLimitsStoreLocal), false before api has said it.
func (self *Sidecar) enclaveOwnStorage() bool {
	mode, _, _ := self.storageModeForNetwork(self.enrolledNetworkId())
	return mode != "" && mode != StorageModeHosted
}

// Whether the plan has room for more devices beside those connected, by api's own answer (QuotaDeviceRoom): nil for room,
// and where api didn't say, since the broker and the connection itself hold the limit. Else an *EnclaveDeviceLimitError.
func (self *Sidecar) deviceRoom(ctx context.Context, more int64) error {
	if self == nil || self.sidecarApi == nil {
		return nil
	}
	limits, err := self.sidecarApi.Limits(ctx)
	if err != nil {
		return ctx.Err()
	}
	if full := QuotaDeviceRoom(limits, more); full != nil {
		return &EnclaveDeviceLimitError{Limit: full.Limit, Used: full.Used}
	}
	return nil
}

// The first matching row identifies one local rule. A missing or stale
// rule cannot grant all shapes. Community uses this same current signed
// device projection, without sending its policy to the broker.
func (self *EnclaveLauncher) cathedralPolicy(review *EnclaveLaunchReview) error {
	if review.Provider != EnclaveProviderCathedral {
		return nil
	}
	if review.Incarnation == 0 {
		return ErrSidecarGateDenied
	}
	// An as-offered seller cannot assert a trust label. Classify the
	// malformed quote before consulting the signed grant, as fields does.
	if review.Label != "" {
		return ErrEnclaveShapeUnoffered
	}
	state, err := self.state()
	if err != nil || state == nil || state.NetworkId() != review.NetworkId {
		return ErrSidecarGateDenied
	}
	member, ok := configRowMember(state.SidecarRow(review.DeviceId))
	if !ok || member != review.MemberId {
		return ErrSidecarGateDenied
	}
	rule, err := state.CathedralLaunchRule(review.DeviceId, review.Shape, review.Incarnation > 1, self.device.clock.Now())
	if err != nil {
		return err
	}
	if review.Incarnation > 1 {
		return nil
	}
	acl, err := state.Acl()
	if err != nil || acl == nil {
		return ErrSidecarGateDenied
	}
	if !acl.HasDocument() {
		if rule != aclImplicitFeatureRuleId(AuthFeatureEnclaves, 0) {
			return ErrSidecarGateDenied
		}
		return nil
	}
	follower := self.device.ConfigFollower()
	if follower == nil {
		return ErrSidecarGateDenied
	}
	local := follower.AclLocal()
	if !follower.approvalPolicyCurrent(state, local) || !enclaveLocalShapeAllowed(local, rule, review.Shape) || !follower.approvalPolicyCurrent(state, local) {
		return ErrSidecarGateDenied
	}
	return nil
}

// cathedralPolicy, once the policy of the newest statement is installed. Any member's statement moves the head a moment
// before that, which refused a launch its rules allow (ENC-4).
func (self *EnclaveLauncher) settledCathedralPolicy(ctx context.Context, review *EnclaveLaunchReview) error {
	var settings *ModelsKeySettings
	if self.device.settings != nil {
		settings = self.device.settings.ModelsKey
	}
	return self.device.settledPolicy(ctx, settings, func() error { return self.cathedralPolicy(review) })
}

// A different matching permission cannot supply the selected rule's
// private shape list. Reject ambiguous or incomplete local projections.
func enclaveLocalShapeAllowed(local *AclLocalPolicy, id Id, shape string) bool {
	if local == nil || !local.HasDocument || id == (Id{}) || shape == "" {
		return false
	}
	found := false
	for _, rule := range local.Rules {
		if rule.RuleId == id {
			if found || rule.Shapes != nil && !slices.Contains(rule.Shapes, shape) {
				return false
			}
			found = true
		}
	}
	return found
}

// The fields the approver and the broker see. A new Cathedral launch never
// carries a TEE label, including when an older record with one can be read.
func (self EnclaveLaunchReview) fields() (*protocol.EnclaveFields, error) {
	if self.HourNanoUsd <= 0 || !enclaveLaunchWord(self.Provider) ||
		(self.Provider == EnclaveProviderCathedral) != (self.Label == "") ||
		(self.Label != "" && !enclaveLaunchWord(self.Label)) {
		return nil, ErrEnclaveShapeUnoffered
	}
	fields := &protocol.EnclaveFields{
		EnclaveId: self.EnclaveId.Bytes(), Incarnation: self.Incarnation,
		Shape: self.Shape, Provider: self.Provider, Label: self.Label, PricePerHour: uint64(self.HourNanoUsd),
	}
	if err := SetEnclaveReserveChoice(fields, &self.ReserveMonth, self.Role == "indexer", self.Keeper); err != nil {
		return nil, err
	}
	return fields, nil
}

// A first review picks an id. A later comparison always uses that same id.
func (self *EnclaveLauncher) Plan(ctx context.Context, spec EnclaveLaunchSpec) (*EnclaveLaunchReview, error) {
	id := spec.StartId
	if id == (Id{}) {
		id = NewEnclaveId()
	}
	return self.plan(ctx, spec, id)
}

// No provisioning or approval request is made while constructing the review.
func (self *EnclaveLauncher) plan(ctx context.Context, spec EnclaveLaunchSpec, id Id) (*EnclaveLaunchReview, error) {
	if self == nil || self.host == nil || self.device == nil || self.store == nil || self.state == nil || self.check == nil {
		return nil, ErrEnclaveNoProvider
	}
	review, err := self.resolve(ctx, spec, id)
	if err != nil {
		return nil, err
	}
	if err := self.actor(review); err != nil {
		return nil, err
	}
	if err := self.mailRole(review.Role); err != nil {
		return nil, err
	}
	if err := self.mailReady(ctx, review); err != nil {
		return nil, err
	}
	// one more device for a new enclave. A start takes its predecessor's place, which can still be counted
	more := int64(1)
	if review.Incarnation != 1 {
		more = 0
	}
	if err := self.device.deviceRoom(ctx, more); err != nil {
		return nil, err
	}
	quote, err := self.host.Quote(ctx, *review)
	if err != nil {
		return nil, err
	}
	if 1 < review.Incarnation && review.Incarnation <= quote.StoppedIncarnation && quote.StoppedIncarnation != ^uint64(0) {
		// The broker made a room that this enclave's settings never named, since its launch was cut off first. A start
		// follows that one, and the person approves its number.
		review.Incarnation = quote.StoppedIncarnation + 1
	}
	if !enclaveRegionClaim(quote.RegionClaim) || quote.StoppedIncarnation != review.Incarnation-1 || quote.Store && review.Role != "indexer" {
		return nil, ErrEnclaveLaunchChanged
	}
	if spec.StartId == (Id{}) {
		if quote.Store != review.Store || quote.Provider != spec.Provider {
			return nil, ErrEnclaveLaunchChanged
		}
	} else if quote.Provider != review.Provider || quote.Label != review.Label {
		return nil, ErrEnclaveLaunchChanged
	}
	review.Store, review.RegionClaim = quote.Store, quote.RegionClaim
	review.Provider, review.Label, review.HourNanoUsd = quote.Provider, quote.Label, quote.HourNanoUsd
	if review.Role == "indexer" {
		review.MailAccess = enclaveIndexerMailAccess(review.Provider)
	}
	if err := self.settledCathedralPolicy(ctx, review); err != nil {
		return nil, err
	}
	review.ReserveMonth = ComputeEnclaveReserveOn(spec.ReserveMonth, review.Role == "indexer", review.Keeper)
	fields, err := review.fields()
	if err != nil {
		return nil, err
	}
	review.ReserveNanoUsd = fields.GetReserveNanoUsd()
	if spec.StartId == (Id{}) && review.Role == "indexer" && review.Provider == EnclaveProviderCathedral {
		offer, err := self.indexerOffer(ctx, review)
		if err != nil {
			return nil, err
		}
		if offer.Store != review.Store || offer.Quote.Shape != review.Shape || offer.Quote.HourNanoUsd != review.HourNanoUsd ||
			offer.Quote.ReserveNanoUsd != review.ReserveNanoUsd {
			return nil, ErrEnclaveLaunchChanged
		}
		if offer.CreditFirst {
			return nil, ErrEnclaveCreditFirst
		}
	}
	disclosure := "enclave:" + quote.Provider
	verdict, err := self.check(ctx, disclosure, review.Label)
	if err != nil {
		return nil, err
	}
	if verdict == nil || verdict.Id != disclosure || !verdict.Asks || verdict.Version == 0 ||
		verdict.Scope != ComputeDisclosureScopePerson ||
		(quote.Provider == EnclaveProviderCathedral && verdict.Version < enclaveCathedralOfferedVersion) {
		return nil, &DisclosureRequiredError{Id: disclosure, Scope: ComputeDisclosureScopePerson}
	}
	if verdict.Page != nil && !verdict.Covered {
		return nil, verdict.Required("")
	}
	review.Tier = verdict.tier
	// The previous version's grace does not cover a fresh launch.
	review.DisclosureVersion = verdict.Version
	review.NeedsDisclosure = !verdict.Covered || verdict.Acknowledged < verdict.Version
	return review, nil
}

// A review can change from asking for acknowledgment to holding that exact
// version. Every other change requires the person to review new terms.
func (self *EnclaveLauncher) recheck(ctx context.Context, spec EnclaveLaunchSpec, reviewed EnclaveLaunchReview) error {
	current, err := self.plan(ctx, spec, reviewed.EnclaveId)
	if err != nil {
		return err
	}
	if current.NeedsDisclosure {
		return &DisclosureRequiredError{Id: "enclave:" + current.Provider, Version: current.DisclosureVersion, Scope: ComputeDisclosureScopePerson}
	}
	reviewed.NeedsDisclosure = false
	if *current != reviewed {
		return ErrEnclaveLaunchChanged
	}
	return nil
}

// Derive the same exact kind 19 terms and private role for tool
// approvals and confirmed human launches.
func (reviewed EnclaveLaunchReview) actionFields() (*protocol.CanonicalAction, *protocol.CanonicalActionDetail5, error) {
	fields, err := reviewed.fields()
	if err != nil {
		return nil, nil, err
	}
	egress, err := enclaveLaunchEgress(reviewed.Egress)
	if err != nil {
		return nil, nil, err
	}
	role, ok := enclaveSettingsRole(reviewed.Role)
	if !ok {
		return nil, nil, ErrEnclaveSettingsInvalid
	}
	clear := &protocol.CanonicalAction{Kind: uint32(SidecarActionEnclaveCreate), Enclave: fields, EgressMode: egress}
	detail := &protocol.CanonicalActionDetail5{Name: reviewed.Name, Role: uint32(role)}
	return clear, detail, nil
}

// A confirmed human request still needs kind 19. Bind the reserve and the
// price before sealing the private name and role. A request with no signed
// decision may not proceed as an automatic use of a grant.
func (self *EnclaveLauncher) Launch(ctx context.Context, spec EnclaveLaunchSpec, reviewed EnclaveLaunchReview, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed || self == nil || self.seal == nil {
		return ErrSidecarGateDenied
	}
	if spec.ReserveMonth != nil {
		choice := *spec.ReserveMonth
		spec.ReserveMonth = &choice
	}
	return self.launch(ctx, spec, reviewed, nil)
}

// Launch for a person's confirmed act. guard, nil for none, must hold too once the approval is there. A new enclave is
// among starts until its settings file holds it.
func (self *EnclaveLauncher) launch(ctx context.Context, spec EnclaveLaunchSpec, reviewed EnclaveLaunchReview, guard func(context.Context) error) error {
	if self == nil || self.seal == nil {
		return ErrSidecarGateDenied
	}
	if err := self.recheck(ctx, spec, reviewed); err != nil {
		return err
	}
	reviewed.NeedsDisclosure = false
	if spec.StartId != (Id{}) {
		return self.approveAndRun(ctx, spec, reviewed, guard)
	}
	self.starts.add(reviewed, self.device.clock.Now().UnixMilli())
	err := self.approveAndRun(ctx, spec, reviewed, guard)
	form := ""
	if start, ok := self.starts.get(reviewed.EnclaveId); err != nil && ok && start.state == EnclaveStartRequested && guard != nil {
		// what the next tap does, where the terms are why this one was refused
		if offer, _, _, offerErr := self.again(ctx, reviewed.EnclaveId); offerErr == nil {
			form = offer.Form
		}
	}
	self.starts.end(reviewed.EnclaveId, err, form, self.device.clock.Now().UnixMilli())
	return err
}

// Files the request, waits for the person's decision and runs the effect under it.
func (self *EnclaveLauncher) approveAndRun(ctx context.Context, spec EnclaveLaunchSpec, reviewed EnclaveLaunchReview, guard func(context.Context) error) error {
	clear, detail, err := reviewed.actionFields()
	if err != nil {
		return err
	}
	stored, err := self.seal(ctx, clear, detail)
	if err != nil {
		return err
	}
	action, err := NewSidecarAction(stored, SidecarRiskHigh, SidecarRiskNormal, nil, nil)
	if err != nil {
		return err
	}
	decision, err := self.host.Decide(ctx, bytes.Clone(stored.Bytes))
	if err != nil {
		return err
	}
	if decision == nil {
		return ErrSidecarGateDenied
	}
	action.Effect = &enclaveLaunchEffect{launch: self, spec: spec, review: reviewed, canonical: bytes.Clone(stored.Bytes), person: true, guard: guard}
	if err := self.device.Authorize(ctx, action, decision); err != nil {
		return err
	}
	return enclaveLaunchOutcome(action.Outcome)
}

// A create's or a start's machine that never proved it runs the enclave. The provider destroyed it and the try is used.
type EnclaveUnprovenStartError struct {
	// Which try this was since the enclave last ran, and how many there are.
	Try         int
	TryMaxCount int
	// What the device saw of it, for a log.
	cause error
}

// What happened and what to do about it, in the person's words.
func (self *EnclaveUnprovenStartError) Error() string {
	next := "start the enclave again"
	if self.TryMaxCount <= self.Try {
		next = "remove the enclave and create a new one"
	}
	return fmt.Sprintf("the new machine did not prove that it runs this enclave, so it was destroyed and nothing is running (try %d of %d); %s", self.Try, self.TryMaxCount, next)
}

// What the device saw of the machine.
func (self *EnclaveUnprovenStartError) Unwrap() error {
	return self.cause
}

// What an approved launch answers. A refusal that started nothing and a start whose machine is gone leave nothing to
// wait for, so each says what stopped it; only a launch whose effect isn't known is pending, with what kept it from
// being known.
func enclaveLaunchOutcome(outcome *SidecarOutcome) error {
	var unproven *EnclaveUnprovenStartError
	switch {
	case outcome == nil:
	case outcome.State == ApprovalOutcomeDone:
		return nil
	case outcome.Err == nil:
	case outcome.State == ApprovalOutcomeNotDone:
		return outcome.Err
	case errors.As(outcome.Err, &unproven):
		return unproven
	default:
		// in words alone: the launch is pending, whatever kept its answer away
		return fmt.Errorf("%w: %v", ErrEnclaveLaunchPending, outcome.Err)
	}
	return ErrEnclaveLaunchPending
}

// The broker refused the start's month or first interval because the balance can't cover it. The refusal is final and
// left nothing behind.
func enclaveBalanceRefused(err error) bool {
	var refused *ComputeServiceError
	return errors.As(err, &refused) && refused.Code == "insufficient_quota" && refused.Reason == InferQuotaReasonBalance
}

// Which of §11.13's limits a rate_limited refusal of a create or a start names. Identifiers of the wire.
const (
	// The network's enclaves running or on their way.
	EnclaveLimitReasonEnclaves = "enclaves"
	// The enclave's starts of the day.
	EnclaveLimitReasonStarts = "starts"
	// The network's failed creates and starts of the day.
	EnclaveLimitReasonFailedStarts = "failed_starts"
)

// The broker refused a create or a start at one of §11.13's limits, which left nothing behind.
type EnclaveLimitError struct {
	// One of the EnclaveLimitReason words.
	Reason string
	// When the limit ends, on the device's clock; zero where it ends once another enclave stops.
	RetryTime time.Time
	refused   *ComputeServiceError
}

// The limit in the person's words, with the time it ends (§43.7).
func (self *EnclaveLimitError) Error() string {
	switch self.Reason {
	case EnclaveLimitReasonEnclaves:
		return "enclave limit reached, stop another enclave or an idle import first"
	case EnclaveLimitReasonStarts:
		return "daily start limit reached, retry at " + self.RetryTime.UTC().Format(time.RFC3339)
	}
	return "daily limit of failed starts reached, retry at " + self.RetryTime.UTC().Format(time.RFC3339)
}

// The broker's own refusal.
func (self *EnclaveLimitError) Unwrap() error {
	if self.refused == nil {
		return nil
	}
	return self.refused
}

// The provider has no machine a create or a start may run on, which left nothing behind: none free, or none that the
// signed compute policy pins (QD-1698).
type EnclaveCapacityError struct {
	refused *ComputeServiceError
}

// What happened and what to do about it, in the person's words.
func (self *EnclaveCapacityError) Error() string {
	return "the provider has no machine open to a new enclave, so nothing started; try again later or choose another provider"
}

// The broker's own refusal.
func (self *EnclaveCapacityError) Unwrap() error {
	if self.refused == nil {
		return nil
	}
	return self.refused
}

// err, as an *EnclaveCapacityError where the broker has no machine for the start, as an *EnclaveDeviceLimitError where
// it would connect one device more than the plan lets connect, and as an *EnclaveLimitError where it refused at a limit
// this build knows and said when a day's one ends.
func enclaveLimitRefused(err error, now time.Time) error {
	var refused *ComputeServiceError
	if errors.As(err, &refused) && refused.Code == "capacity" {
		return &EnclaveCapacityError{refused: refused}
	}
	if refused != nil && refused.Code == enclaveDeviceLimitCode {
		return &EnclaveDeviceLimitError{Limit: refused.DeviceLimit, Used: refused.DevicesUsed, refused: refused}
	}
	if refused == nil || refused.Code != "rate_limited" {
		return err
	}
	limit := &EnclaveLimitError{Reason: refused.Reason, refused: refused}
	switch {
	case refused.Reason == EnclaveLimitReasonEnclaves:
	case (refused.Reason == EnclaveLimitReasonStarts || refused.Reason == EnclaveLimitReasonFailedStarts) && 0 < refused.RetryAfter:
		limit.RetryTime = now.Add(refused.RetryAfter)
	default:
		return err
	}
	return limit
}

// Whether err is a refusal of the broker's that started nothing, so the same start may be asked for again.
func enclaveStartRefused(err error) bool {
	var limit *EnclaveLimitError
	var capacity *EnclaveCapacityError
	var devices *EnclaveDeviceLimitError
	return errors.As(err, &limit) || errors.As(err, &capacity) || errors.As(err, &devices) || enclaveBalanceRefused(err)
}

// The exact review and action that reached the approval gate.
type enclaveLaunchEffect struct {
	launch    *EnclaveLauncher
	spec      EnclaveLaunchSpec
	review    EnclaveLaunchReview
	canonical []byte
	// Whether a person confirmed it on the page that showed these terms, which its file then keeps for the next one.
	person bool
	// What else must hold at the moment of the act, nil for nothing.
	guard func(context.Context) error
}

// Repricing, relabeling and a raced start all leave the effect undone. Only
// an approved spend for these bytes can reach the host's provisioner.
func (self *enclaveLaunchEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok || spend.ApprovalId == (Id{}) || len(effectKey) != sha256.Size || len(spend.Decisions) == 0 ||
		!bytes.Equal(spend.Action, self.canonical) {
		return nil, ErrSidecarEffectNotDone
	}
	if err := self.launch.recheck(ctx, self.spec, self.review); err != nil {
		return nil, errors.Join(ErrSidecarEffectNotDone, err)
	}
	stored, err := ParseStoredCanonicalAction(self.canonical)
	if err != nil {
		return nil, errors.Join(ErrSidecarEffectNotDone, err)
	}
	fields := stored.Action.GetEnclave()
	reserve, err := EnclaveReserveChoice(fields, self.review.HourNanoUsd)
	if err != nil || reserve != self.review.ReserveMonth || fields.GetReserveNanoUsd() != self.review.ReserveNanoUsd {
		return nil, errors.Join(ErrSidecarEffectNotDone, ErrEnclaveLaunchChanged)
	}
	if self.guard != nil {
		if err := self.guard(ctx); err != nil {
			return nil, errors.Join(ErrSidecarEffectNotDone, err)
		}
	}
	if self.person {
		ctx = context.WithValue(ctx, enclaveAcceptedContextKey{}, true)
		if self.spec.StartId == (Id{}) {
			// a start of an enclave made before is no launch under way: its settings file shows it, and nothing would end it here
			ctx = context.WithValue(ctx, enclaveAskedContextKey{}, func() {
				self.launch.starts.update(self.review.EnclaveId, func(start *enclaveStart) { start.state = EnclaveStartCreating })
			})
		}
	}
	ref, err := self.launch.host.Run(ctx, self.review, bytes.Clone(self.canonical), bytes.Clone(effectKey))
	if enclaveBalanceRefused(err) {
		// the person's devices offer a plan (DESIGN-COMPUTE.md §48.15)
		if self.launch.needed != nil {
			self.launch.needed(ComputeActionEnclave)
		}
	}
	if enclaveStartRefused(err) {
		return nil, errors.Join(ErrSidecarEffectNotDone, err)
	}
	return ref, err
}
