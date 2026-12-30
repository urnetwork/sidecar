//go:build !ios_extension && !sidecar_http

// ComputePolicyView (DESIGN-COMPUTE §16.4, §16.5; D-CACL-4; CACL-M12-03): the network's compute block as each area
// reads it, typed, with §16.5's defaults wherever the network has neither document nor block, or its block leaves a key
// out:
//
//	models        the network's assurance_floor (none) and providers (`*`), which ComputeModelGate holds a remote
//	              model to beside the person's tee_only and allow (INFER's router, through InferComputeBlockSource)
//	enclaves      the enclaves' floor (AP, Q-PROV-2) and the shapes members may create (every one the policy offers)
//	search        on, every mode, the broker's day cap (Q-SRCH-4)
//	fetch         on, through auto egress (Q-FETCH-2)
//	calendar      on, through auto egress (§23)
//	connect       on, every service, service_call offered, members' own definitions, through auto egress (§25)
//	support       egress on, agents writing and attaching the log, no grant for the indexer enclave's reports (§28.6)
//	approvals     one switch for the classifier, on by default (§27.10, QD-1676)
//	disclosures   the network's acknowledgments, none by default (§2.8, CO-41), CTRUST-M12-02's to verify
//	history       a member's share of the network's storage, auto (Q-CTXH-16)
//	budgets       the policy's own; the defaults are BudgetSettings', which apply whatever the block says (§16.4)
//	programs      who may see a member's shared program: anyone, unless the block narrows it to the team or turns it
//	              off (§29.12; QD-1521), which program_team.go turns into a share's audience and kind 28's refusal
//
// Sidecar.ComputePolicy reads the block the device's verified head compiled. A device that has not read its head yet
// answers ErrComputePolicyUnread rather than the defaults, so a block that narrows is never read as wide before it
// arrives: every remote call and every switch a consumer reads through it fails closed until then.
//
// A view is a value nothing changes: safe for concurrent use. Device legs only; the forwarding role and the page
// Worker run no compute.

package sidecar

import (
	"context"
	"errors"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The device has not read its network's verified config head yet, so it cannot say what the compute block allows.
var ErrComputePolicyUnread = errors.New("the network's compute policy has not been read on this device yet")

// The network's compute block as one device reads it.
type ComputePolicyView struct {
	// nil for none: §16.5's defaults
	block *AclComputeBlock
	// whether the network's compute_policy feature is on at the state the view read
	featureOn bool
	// The verified head may still be installing or require migration to an explicit choice.
	approvalPolicyHeld bool
}

// The view of block, nil for none, under a state where the compute_policy feature is on or off.
func NewComputePolicyView(block *AclComputeBlock, featureOn bool) *ComputePolicyView {
	return &ComputePolicyView{block: block, featureOn: featureOn}
}

// The view of this device's network, from the block its verified config head compiled: ErrComputePolicyUnread while
// no follower stands, no state is verified or no head compiled.
func (self *Sidecar) ComputePolicy() (*ComputePolicyView, error) {
	state, installed, err := self.computePolicySnapshot()
	if err != nil {
		return nil, err
	}
	view := NewComputePolicyView(installed.local.Compute, state.AuthFeatureOn(AuthFeatureComputePolicy))
	// automatic approvals as computePolicy reads them: held until the policy installed for this head is the follower's,
	// and while the head has yet to write the approvals switch explicitly
	follower := self.ConfigFollower()
	view.approvalPolicyHeld = follower == nil || !follower.approvalPolicyCurrent(state, installed.local) ||
		!installed.local.approvalPolicyKnown
	return view, nil
}

// Whether the policy installed here is of an older head than the one this device has applied, whose own is on its way.
func (self *Sidecar) computePolicyInstalling() bool {
	_, installing := self.computePolicyInstalls()
	return installing
}

// computePolicyInstalling, and the channel that closes once another policy is installed, nil where none ever was.
func (self *Sidecar) computePolicyInstalls() (changed <-chan struct{}, installing bool) {
	follower := self.ConfigFollower()
	if follower == nil {
		return nil, false
	}
	engine, client := follower.StandingPolicy()
	if engine == nil || client == nil || client.Fork() != nil || engine.installed.Load() == nil {
		return nil, false
	}
	// armed before the look, so an install that lands between them closes it
	_, changed = engine.installWake.Get()
	installed, state := engine.installed.Load(), client.State()
	return changed, installed.local != nil && state != nil && installed.state.Pin().GetVersion() < state.Pin().GetVersion()
}

// Reads effective signed config and its installed local ACL policy at one exact pin.
func (self *Sidecar) computePolicySnapshot() (*ConfigState, *aclEngineInstall, error) {
	identity := self.Identity()
	follower := self.ConfigFollower()
	if identity == nil || follower == nil {
		return nil, nil, ErrComputePolicyUnread
	}
	engine, client := follower.StandingPolicy()
	if engine == nil || client == nil || engine.sidecarId != identity.SidecarId {
		return nil, nil, ErrComputePolicyUnread
	}
	state := client.State()
	installed := engine.installed.Load()
	if state == nil || client.Fork() != nil || state.NetworkId() != identity.NetworkId ||
		installed == nil || installed.local == nil || !proto.Equal(installed.state.Pin(), state.Pin()) {
		return nil, nil, ErrComputePolicyUnread
	}

	current := self.Identity()
	currentEngine, currentClient := follower.StandingPolicy()
	if current == nil || current.SidecarId != identity.SidecarId || current.NetworkId != identity.NetworkId ||
		current.ClientId != identity.ClientId || current.Generation != identity.Generation ||
		self.ConfigFollower() != follower || currentEngine != engine || currentClient != client ||
		client.State() != state || client.Fork() != nil || engine.installed.Load() != installed {
		return nil, nil, ErrComputePolicyUnread
	}
	return state, installed, nil
}

// computePolicySnapshot for a model call, which waits out the installing of this device's head (settledPolicy).
func (self *Sidecar) settledPolicySnapshot(ctx context.Context) (state *ConfigState, installed *aclEngineInstall, returnErr error) {
	var settings *ModelsKeySettings
	if self.settings != nil {
		settings = self.settings.ModelsKey
	}
	returnErr = self.settledPolicy(ctx, settings, func() (err error) {
		state, installed, err = self.computePolicySnapshot()
		return err
	})
	return state, installed, returnErr
}

// Read the view and the policy for automatic approvals together. A new base takes effect before its local policy
// is installed, so withhold the previous head's switch until the installed policy matches the verified head.
func (self *Sidecar) computePolicy() (*ComputePolicyView, *AclLocalPolicy, error) {
	follower := self.ConfigFollower()
	if follower == nil {
		return nil, nil, ErrComputePolicyUnread
	}
	state := follower.VerifiedState()
	local := follower.AclLocal()
	if state == nil || local == nil {
		return nil, nil, ErrComputePolicyUnread
	}
	view := NewComputePolicyView(local.Compute, state.AuthFeatureOn(AuthFeatureComputePolicy))
	if !follower.approvalPolicyCurrent(state, local) {
		view.approvalPolicyHeld = true
		return view, nil, nil
	}
	view.approvalPolicyHeld = !local.approvalPolicyKnown
	return view, local, nil
}

// The block, nil for none. The caller must not change it.
func (self *ComputePolicyView) Block() *AclComputeBlock {
	return self.block
}

// Whether the network's compute_policy feature is on: before it, no block exists and every key reads its default.
func (self *ComputePolicyView) FeatureOn() bool {
	return self.featureOn
}

// The label a ComputeAssurance names, fallback for 0.
func computePolicyLabel(assurance protocol.ComputeAssurance, fallback ComputeLabel) ComputeLabel {
	switch assurance {
	case protocol.ComputeAssurance_COMPUTE_ASSURANCE_NONE:
		return ComputeLabelNone
	case protocol.ComputeAssurance_COMPUTE_ASSURANCE_AP:
		return ComputeLabelAp
	case protocol.ComputeAssurance_COMPUTE_ASSURANCE_A1:
		return ComputeLabelA1
	case protocol.ComputeAssurance_COMPUTE_ASSURANCE_A2:
		return ComputeLabelA2
	}
	return fallback
}

// The network's floor and providers for ComputeModelGate: none and `*` unless the block says (CO-18, Q-CACL-3's (a)).
func (self *ComputePolicyView) NetworkModels() *ComputeNetworkModels {
	models := DefaultComputeNetworkModels()
	if self.block == nil {
		return models
	}
	models.Egress = self.block.ModelEgress
	models.Residency = self.block.Residency
	// An ordinary policy edit can be an Admin's, so the block alone never proves the Owner's approval, which
	// sidecarComputeBlockSource reads from who signed it. Where the network is billed is not the policy's to say either
	// (Sidecar.computeNetworkModels).
	models.AnonymousEu = self.block.AnonymousEu != nil && *self.block.AnonymousEu
	models.Tiers = slices.Clone(self.block.Tiers)
	models.PrivateNamedOnly = self.block.Tiers == nil && self.block.AnonymousPrivate != nil && !*self.block.AnonymousPrivate
	models.Floor = computePolicyLabel(self.block.AssuranceFloor, models.Floor)
	models.DirectStopped = slices.Clone(self.block.DirectStopped)
	if self.block.Providers != nil {
		models.Providers = slices.Clone(self.block.Providers)
	}
	return models
}

// The network's model egress restriction, any where left out (§30.8).
func (self *ComputePolicyView) ModelEgressPolicy() AclComputeModelEgress {
	if self.block == nil || self.block.ModelEgress == "" {
		return AclComputeModelEgressAny
	}
	return self.block.ModelEgress
}

// The enclaves' floor: AP unless the block raises it (Q-PROV-2).
func (self *ComputePolicyView) EnclaveFloor() ComputeLabel {
	if self.block == nil {
		return ComputeLabelAp
	}
	return computePolicyLabel(self.block.EnclaveAssuranceFloor, ComputeLabelAp)
}

// The shapes members may create, nil for every one the policy offers.
func (self *ComputePolicyView) EnclaveShapes() []string {
	if self.block == nil {
		return nil
	}
	return slices.Clone(self.block.EnclaveShapes)
}

// Whether a shape may be created: any while the block names none.
func (self *ComputePolicyView) AllowsEnclaveShape(shape string) bool {
	shapes := self.EnclaveShapes()
	return shapes == nil || slices.Contains(shapes, shape)
}

// Search as the network allows it (§21.9).
type ComputeSearchPolicy struct {
	Enabled bool
	// Nil for every mode.
	Modes []string
	// 0 for the broker's own cap.
	DayMax uint32
	// Nil for every engine (decision 1498).
	Engines []string
	// The one engine the person's own settings hold their searches to, empty for the signed list's order. Set as refused
	// is.
	chosen string
	// Why no search may go out now though the network has it on: the settings of the person and the network that say
	// who may read their work don't read. Set for a device's own searches (webSearchSidecarNetworkPolicy).
	refused error
	// Nil where an engine of a pill may be asked, by the person and the network, else why not
	// (ComputeModelGate.AllowsSearch); nil itself for every one. Set as refused is.
	allowsTier func(tier ModelTier) error
}

// Why an engine of tier may not be asked, nil where it may.
func (self *ComputeSearchPolicy) tierRefusal(tier ModelTier) error {
	if self.allowsTier == nil {
		return nil
	}
	return self.allowsTier(tier)
}

// Search: on, every mode, the broker's cap, unless the block says.
func (self *ComputePolicyView) Search() *ComputeSearchPolicy {
	search := &ComputeSearchPolicy{Enabled: true}
	if self.block == nil || self.block.Search == nil {
		return search
	}
	if self.block.Search.Enabled != nil {
		search.Enabled = *self.block.Search.Enabled
	}
	search.Modes = slices.Clone(self.block.Search.Modes)
	search.DayMax = self.block.Search.DayMax
	search.Engines = slices.Clone(self.block.Search.Engines)
	return search
}

// Whether search runs in mode: search on, and the mode among the block's, or any where it names none.
func (self *ComputePolicyView) AllowsSearchMode(mode string) bool {
	search := self.Search()
	return search.Enabled && (search.Modes == nil || slices.Contains(search.Modes, mode))
}

// A tool's switch and egress (§22, §23.7, §25.8).
type ComputeRoutePolicy struct {
	Enabled bool
	Egress  AclComputeEgress
	// Under exits, the exit as the block writes it: a tag: or sidecar: selector; empty otherwise.
	Exit string
}

// A route's policy from the block's, its defaults on and auto.
func computeRoutePolicyOf(route *AclComputeRoute) *ComputeRoutePolicy {
	policy := &ComputeRoutePolicy{Enabled: true, Egress: AclComputeEgressAuto}
	if route == nil {
		return policy
	}
	if route.Enabled != nil {
		policy.Enabled = *route.Enabled
	}
	if route.Egress != "" {
		policy.Egress = route.Egress
	}
	if route.Exit != nil {
		policy.Exit = route.Exit.String()
	}
	return policy
}

// Fetch: on, through auto egress, unless the block says (Q-FETCH-2).
func (self *ComputePolicyView) Fetch() *ComputeRoutePolicy {
	if self.block == nil {
		return computeRoutePolicyOf(nil)
	}
	return computeRoutePolicyOf(self.block.Fetch)
}

// The calendar's tools: on, through auto egress, unless the block says.
func (self *ComputePolicyView) Calendar() *ComputeRoutePolicy {
	if self.block == nil {
		return computeRoutePolicyOf(nil)
	}
	return computeRoutePolicyOf(self.block.Calendar)
}

// The route to git hosts outside URnetwork (DESIGN-THIRD-PASS.md §57): on, through auto egress, unless the block says.
func (self *ComputePolicyView) Git() *ComputeRoutePolicy {
	if self.block == nil {
		return computeRoutePolicyOf(nil)
	}
	return computeRoutePolicyOf(self.block.Git)
}

// Connections as the network allows them (§25.8).
type ComputeConnectPolicy struct {
	ComputeRoutePolicy
	// Nil for every service the policy lists.
	Services []string
	// service_call offered, and members' own definitions on desktops.
	Generic bool
	Custom  bool
}

// Connections: on, every service, service_call and own definitions, through auto egress, unless the block says.
func (self *ComputePolicyView) Connect() *ComputeConnectPolicy {
	connect := &ComputeConnectPolicy{ComputeRoutePolicy: *computeRoutePolicyOf(nil), Generic: true, Custom: true}
	if self.block == nil || self.block.Connect == nil {
		return connect
	}
	block := self.block.Connect
	connect.ComputeRoutePolicy = *computeRoutePolicyOf(&block.AclComputeRoute)
	if block.Services != nil && !slices.Contains(block.Services, aclComputeEvery) {
		connect.Services = slices.Clone(block.Services)
	}
	if block.Generic != nil {
		connect.Generic = *block.Generic
	}
	if block.Custom != nil {
		connect.Custom = *block.Custom
	}
	return connect
}

// Whether members may connect service: connections on, and the service among the block's, or any where it names none.
func (self *ComputePolicyView) AllowsService(service string) bool {
	connect := self.Connect()
	return connect.Enabled && (connect.Services == nil || slices.Contains(connect.Services, service))
}

// Support as the network allows it (§28.6): it only narrows the person's own support key.
type ComputeSupportPolicy struct {
	// FB section 5's feedback.egress: on, persons, auto_only or off.
	Egress string
	Agents bool
	Logs   bool
	// The network's grant of its indexer enclave's reports, nil for none. Not a narrowing: nothing else lets them go.
	Indexer *AclComputeSupportIndexer
}

// Support: egress on, agents writing and attaching the log, unless the block says.
func (self *ComputePolicyView) Support() *ComputeSupportPolicy {
	support := &ComputeSupportPolicy{Egress: "on", Agents: true, Logs: true}
	if self.block == nil || self.block.Support == nil {
		return support
	}
	if self.block.Support.Egress != "" {
		support.Egress = self.block.Support.Egress
	}
	if self.block.Support.Agents != nil {
		support.Agents = *self.block.Support.Agents
	}
	if self.block.Support.Logs != nil {
		support.Logs = *self.block.Support.Logs
	}
	support.Indexer = self.block.Support.Indexer
	return support
}

// The protocol's eligible kinds when the network allows automatic approvals, or none when it asks.
func (self *ComputePolicyView) ApprovalsAuto() []SidecarActionKind {
	if !self.approvalAutoAllowed() {
		return nil
	}
	return slices.Clone(aclComputeApprovalKindsAll)
}

// The same network decision for every kind. The approval path checks channel eligibility separately.
func (self *ComputePolicyView) ApprovalAutoAllowed(_ SidecarActionKind) bool {
	return self.approvalAutoAllowed()
}

// The switch shared by the public boolean and the compatibility list of eligible kinds.
func (self *ComputePolicyView) approvalAutoAllowed() bool {
	return self != nil && !self.approvalPolicyHeld && self.block.approvalAutoAllowed()
}

// The network's acknowledgments, by id as the block writes them; none by default.
func (self *ComputePolicyView) Disclosures() []AclComputeDisclosure {
	if self.block == nil {
		return []AclComputeDisclosure{}
	}
	return slices.Clone(self.block.Disclosures)
}

// The statement the network holds for disclosure id, and whether it holds one: opaque here, CTRUST-M12-02's to verify.
func (self *ComputePolicyView) Disclosure(id string) (string, bool) {
	for _, disclosure := range self.Disclosures() {
		if disclosure.Id == id {
			return disclosure.Statement, true
		}
	}
	return "", false
}

// A member's share of the network's storage for history, as CTXH's caps read it (Q-CTXH-16): auto unless the block
// sets one.
func (self *ComputePolicyView) MemberShare() *SessionMemberShare {
	if self.block == nil || self.block.History == nil || self.block.History.MemberShareAuto {
		return &SessionMemberShare{Auto: true}
	}
	return &SessionMemberShare{Fraction: float64(self.block.History.MemberSharePpm) / float64(aclComputePpmWhole)}
}

// The policy's own budgets, in the order written; §16.5's defaults are BudgetSettings' (ComputeBudgetsFor).
func (self *ComputePolicyView) Budgets() []AclComputeBudget {
	if self.block == nil {
		return []AclComputeBudget{}
	}
	return slices.Clone(self.block.Budgets)
}

// programs.share as this device reads it (§29.12; QD-1521): anyone where the network has no block or its block names
// none, else as the block names it, read through ProgramsShareModeOf as every reader reads it. Never unspecified.
func (self *ComputePolicyView) ProgramsShare() protocol.ProgramsShareMode {
	if self.block == nil || self.block.Programs == nil {
		return protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE
	}
	return ProgramsShareModeOf(self.block.Programs.Share)
}

// The policy's part of the gate with what api says of the network's payments: outside the EEA and the UK an anonymous
// holder needs no exception (DESIGN-COMPUTE.md §4.3.1, §59.6).
func (self *Sidecar) computeNetworkModels(view *ComputePolicyView) *ComputeNetworkModels {
	models := view.NetworkModels()
	models.outsideEuAndUk = self.billedOutsideEuAndUk()
	return models
}

// Whether signerId is a device of the network's Owner that may write the config: a config writer's at this state, its
// member an Owner here. What the Owner's anonymous_eu needs of the device whose push turned it on (QD-2143): one an
// Admin turned on is nobody's approval, whoever saves the policy after, until an Owner turns it off and on again, and
// an Owner's ends when the device loses its standing or its member the role.
func (self *ConfigState) isOwnersConfigWriter(signerId Id) bool {
	if signerId == (Id{}) || self.base == nil || !self.IsConfigWriter(signerId) {
		return false
	}
	memberId, untagged := configRowMember(self.sidecars[signerId])
	return untagged && self.members[memberId].GetRole() == bridge.MemberRole_MEMBER_ROLE_OWNER
}

// The network's floor and providers for INFER's router (InferComputeBlockSource), read at each check.
type sidecarComputeBlockSource struct {
	sidecar *Sidecar
}

// See InferComputeBlockSource: ErrComputePolicyUnread until the device has read its head, which refuses every remote
// call and never a local one. A statement moves the head a moment before its policy is installed, and a call made in
// that moment waits for the policy.
func (self *sidecarComputeBlockSource) ComputeNetworkModels(ctx context.Context) (*ComputeNetworkModels, error) {
	state, installed, err := self.sidecar.settledPolicySnapshot(ctx)
	if err != nil {
		return nil, err
	}
	view := NewComputePolicyView(installed.local.Compute, state.AuthFeatureOn(AuthFeatureComputePolicy))
	models := self.sidecar.computeNetworkModels(view)
	if models.AnonymousEu && self.sidecar.ConfigFollower().approvalPolicyCurrent(state, installed.local) {
		models.ownerApprovedAnonymousEu = state.isOwnersConfigWriter(installed.local.anonymousEuSignerId)
		models.unapprovedAnonymousEu = !models.ownerApprovedAnonymousEu
	}
	if device, ok := any(self.sidecar).(interface{ pausedDirectProviders() []string }); ok {
		models.DirectPaused = device.pausedDirectProviders()
	}
	return models, nil
}

// Wires the network's compute block into the router's checks (§6.4, D-CACL-4): CACL-M12-03's InferComputeBlockSource.
func init() {
	registerInferCheckSources("cacl-compute-block", func(sidecar *Sidecar, sources *InferCheckSources) error {
		sources.ComputeBlock = &sidecarComputeBlockSource{sidecar: sidecar}
		return nil
	})
}
