//go:build !ios_extension && !sidecar_http

// Bridge's blocked endpoint (DESIGN-UI BR4; AN-21 without roles; Q-UI-30, decided as recommended: people who may edit
// access rules add the rule in place, signed by their device, and everyone else asks through DESIGN §8.6's requests):
// the one rule that would open a blocked entry to this device, who else that rule would open it to, and adding it.
//
//	plan    ListenersComponent.PlanRule takes an entry of List's answer by its device's sidecar id, kind, protocol and
//	        port, and judges it anew over the newest verified state this device holds, never over the app's copy:
//	        blocked by the hook's own evaluation (ListenersBadgeOf), with a fix a rule answers. The rule is the listeners
//	        rule of Team's starting document (DESIGN-COMPUTE §26.7) for a socket or map whose document has none, and
//	        otherwise the narrowest rule naming this device and the entry: dial on listener:sidecar:<host> for a socket
//	        or map past a narrowing, or on sidecar:<host> for a forward, which no listeners rule opens, at the entry's
//	        protocol and port. The rule joins the document's grants by an in-place edit (acl_hujson_edit.go) and the
//	        document is planned as a save plans it (PlanAclSave: validation, compile and tests), never signed. A plan
//	        stands only where its rules open the entry to this device, and lapses after RulePlanTimeout
//	opens   who else the rule opens the entry to, counted on this device over the whole signed policy: the host's state
//	        compiled for every other standing device of the network, under the head and under the plan, each device's
//	        badge judged by the hook's own code; a device the plan admits and the head does not counts, by whose it is
//	        beside this device: own (this person's), member (another member's) or tagged
//	add     AddRule saves the plan's document as the person confirmed it (D-CORE-13): never from MCP, a hook, a harness
//	        or an unconfirmed call; may_not_edit on a device that may not save the policy at the newest verified state,
//	        whose person asks instead; and only while the writer's head is the one the plan stood on, else stale, which a new
//	        plan answers. A plan is used once. In a browser the person's presence key confirms the document over that head,
//	        right before the save (owner decision 1165; harness_save.go), since whoever runs the page could add a rule
//	        otherwise
//
// "A role that may edit rules" is an Owner's, an Admin's or a Network admin's config writer at the newest verified state
// (CheckAclPolicyWriter; DESIGN §7.5), what every save checks. A policy save needs no k of n (DESIGN §7.9: only
// authority statements do), so no answer here is an approval pending. A network with no document plans nothing: a
// first document would end DESIGN's allow-all for every untagged device. Nothing here logs an address, a policy's text
// or an identity (I-7, I-13). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The version of PlanRule's and AddRule's answers.
const ListenersRulePlanVersion = 1

// Why PlanRule plans no rule (ListenersRulePlan.Unplanned).
const (
	// the entry is not blocked from this device over the newest verified state
	ListenersRuleUnplannedNotBlocked = "not_blocked"
	// an Owner's or Admin's acknowledgment of listeners:publish for the network opens it, not a rule (§26.6)
	ListenersRuleUnplannedNetworkAck = "network_ack"
	// nothing judged the entry here: no reach function, or no compile of its host
	ListenersRuleUnplannedUnevaluated = "unevaluated"
	// a sock, tls or ssh entry, whose own rules no plan writes here
	ListenersRuleUnplannedKind = "kind"
	// the network has no document, and a first one would end DESIGN's allow-all for every untagged device
	ListenersRuleUnplannedNoDocument = "no_document"
	// the document with the rule does not validate or compile
	ListenersRuleUnplannedRefused = "refused"
	// a test of the document fails with the rule (D-ACL-9)
	ListenersRuleUnplannedTestsFail = "tests_fail"
	// the planned rules still do not open the entry to this device
	ListenersRuleUnplannedDoesNotOpen = "does_not_open"
	// the network has more devices than RulePlanDeviceMaxCount, so who else the rule opens it to is not counted
	ListenersRuleUnplannedTooManyDevices = "too_many_devices"
)

// What AddRule came to (ListenersRuleResult.Result).
const (
	// the writer signed the document with the rule
	ListenersRuleAdded = "added"
	// this device is no config writer: nothing was saved, and its person asks for access instead
	ListenersRuleMayNotEdit = "may_not_edit"
	// the plan lapsed, was used, or its head moved: nothing was saved, and a new plan answers
	ListenersRuleStale = "stale"
)

// Whose a device is beside the viewer, in opens_also: ListenersGroupOwn, ListenersGroupMember or ListenersGroupTagged's
// words.
var listenersRuleWhoseOrder = []ListenersDeviceGroup{ListenersGroupOwn, ListenersGroupMember, ListenersGroupTagged}

var (
	// The component has no rules backend, so it plans and adds nothing.
	ErrListenersRulesUnavailable = errors.New("listeners: no rule can be planned or added on this device")
	// The entry PlanRule names is in no list this viewer holds. The text names no value.
	ErrListenersEntryNotFound = errors.New("listeners: no such entry in this network's lists")
	// A save's writer head is not the one the plan stood on.
	ErrListenersRuleStale = errors.New("listeners: the network's policy moved since the rule was planned")
	// The document does not take the rule in place.
	errListenersRuleDocument = errors.New("listeners: the network's document does not take a rule in place")
)

// The entry PlanRule names, as List's answer gives it: the device's sidecar id and the entry's kind, protocol and port.
type ListenersRuleEntry struct {
	Sidecar string `json:"sidecar"`
	Kind    string `json:"kind"`
	Proto   string `json:"proto"`
	Port    int64  `json:"port"`
}

// One kind of device the rule opens the entry to besides this one.
type ListenersOpensAlso struct {
	// own, member or tagged, as List's whose
	Whose string `json:"whose"`
	Count int    `json:"count"`
}

// PlanRule's answer (the file's plan and opens rows).
type ListenersRulePlan struct {
	V int `json:"v"`
	// the fix List's rule names for the entry, where it is blocked
	Fix string `json:"fix,omitempty"`
	// why no rule is planned; empty where one is
	Unplanned string `json:"unplanned,omitempty"`
	// what AddRule names; empty where no rule is planned
	PlanId string `json:"plan_id,omitempty"`
	// the grant the document gains, as HuJSON
	Rule string `json:"rule,omitempty"`
	// who else the rule opens the entry to, own, member and tagged in that order, none of a count 0
	OpensAlso []*ListenersOpensAlso `json:"opens_also"`
	// this device is a config writer at the newest verified state, so AddRule may save the rule
	MayEdit bool `json:"may_edit"`
	// when the plan lapses, UTC to the minute
	Until string `json:"until,omitempty"`
}

// AddRule's answer.
type ListenersRuleResult struct {
	V int `json:"v"`
	// added, may_not_edit or stale
	Result string `json:"result"`
}

// What a plan reads (ListenersRules.Source): the newest verified state, its base's head, the rows' state and local
// policy at that base, the repo keys that open activated grants' details, and the network's acknowledgment of
// listeners:publish, which the implicit rule admits under.
type ListenersRuleSource struct {
	State      *ConfigState
	Head       *ConfigHead
	Acl        *AclState
	AclLocal   *AclLocalPolicy
	RepoKeyAt  func(generation uint64) *EvsRepoKey
	NetworkAck *BridgeListenersNetworkAck
}

// The base a plan stood on: its config_version and head chain.
type ListenersRuleBase struct {
	Version uint64
	Chain   [sha256.Size]byte
}

// What a rule's plan reads and its add writes (the file's comment): on a Sidecar, its config follower and its config
// writer (listenersSidecarRules).
type ListenersRules interface {
	// The newest verified state this device holds; ErrListenersNoState where it holds none, or not its base's head and
	// local policy.
	Source(ctx context.Context) (*ListenersRuleSource, error)
	// The plan of document over source's state and head as a save plans it, reading only.
	Plan(ctx context.Context, source *ListenersRuleSource, document []byte) (*AclSavePlan, error)
	// Whether this device may save the policy at the newest verified state (CheckAclPolicyWriter).
	MayEdit() bool
	// Saves document on this device's writer as the person confirmed it, only while the writer's head is base's:
	// ErrListenersRuleStale otherwise, and an error wrapping ErrConfigWriterNotWriter where this device writes none.
	Save(ctx context.Context, document []byte, base *ListenersRuleBase) error
}

// A plan the component holds for AddRule.
type listenersRulePlanHeld struct {
	document []byte
	base     ListenersRuleBase
	until    time.Time
}

// The one rule that would open entry to viewerId and who else it would open it to (the file's plan and opens rows).
// An entry blocked but by a fix no rule answers, or a document the rule does not open, answers no plan and why, which
// is no error; an entry no list holds is ErrListenersEntryNotFound. Reading only, so any origin may ask.
func (self *ListenersComponent) PlanRule(ctx context.Context, request *ListenersRuleEntry) (*ListenersRulePlan, error) {
	if self.args.Rules == nil {
		return nil, ErrListenersRulesUnavailable
	}
	hostId, kind, proto, port, err := listenersRuleEntryOf(request)
	if err != nil {
		return nil, err
	}
	viewerId, ok := self.args.SidecarId()
	if !ok {
		return nil, ErrListenersNoState
	}
	if hostId == viewerId {
		return nil, fmt.Errorf("%w: this device's own entries take no rule", ErrListenersAppParams)
	}
	viewer, err := self.Viewer()
	if err != nil {
		return nil, err
	}
	view, err := viewer.List(ctx)
	if err != nil {
		return nil, err
	}
	device, entryView := listenersRuleFind(view, hostId, kind, proto, port)
	if entryView == nil {
		return nil, ErrListenersEntryNotFound
	}
	var reach ListenersReachFunction
	if viewer.args.Reach != nil {
		reach = viewer.args.Reach()
	}
	return self.planAndHold(ctx, &listenersRuleQuestion{
		viewerId: viewerId,
		hostId:   hostId,
		entry:    entryView.Entry,
		listed:   listenersRuleListedOf(device),
		reach:    reach,
		now:      self.clock.Now(),
	})
}

// The plan of question over the newest verified state, held for AddRule where it plans a rule.
func (self *ListenersComponent) planAndHold(ctx context.Context, question *listenersRuleQuestion) (*ListenersRulePlan, error) {
	source, err := self.args.Rules.Source(ctx)
	if err != nil {
		return nil, err
	}
	plan, document, err := self.planRule(ctx, source, question)
	if err != nil {
		return nil, err
	}
	plan.MayEdit = self.args.Rules.MayEdit()
	if plan.Unplanned != "" {
		return plan, nil
	}
	base := source.State.Base()
	held := &listenersRulePlanHeld{document: document, until: self.clock.Now().Add(self.settings.RulePlanTimeout)}
	held.base.Version = base.GetConfigVersion()
	copy(held.base.Chain[:], base.GetConfigHeadSha256())
	plan.PlanId = self.holdRulePlan(held)
	plan.Until = listenersFileTimeText(held.until.UnixMilli())
	return plan, nil
}

// Saves the plan planId names as the person confirmed it (the file's add row): ErrListenersActRefused for any other
// origin or a caller under a harness, before anything is read. A plan is taken at the call, whatever it comes to.
func (self *ListenersComponent) AddRule(ctx context.Context, origin SidecarActOrigin, harnessAncestor bool, planId string) (*ListenersRuleResult, error) {
	if err := listenersCheckPersonAct(origin, harnessAncestor); err != nil {
		return nil, err
	}
	if self.args.Rules == nil {
		return nil, ErrListenersRulesUnavailable
	}
	result := &ListenersRuleResult{V: ListenersRulePlanVersion, Result: ListenersRuleStale}
	held := self.takeRulePlan(planId)
	if held == nil || !self.clock.Now().Before(held.until) {
		return result, nil
	}
	if !self.args.Rules.MayEdit() {
		result.Result = ListenersRuleMayNotEdit
		return result, nil
	}
	err := self.args.Rules.Save(ctx, held.document, &held.base)
	switch {
	case errors.Is(err, ErrListenersRuleStale), errors.Is(err, ErrConfigHeadMismatch), errors.Is(err, ErrAclSaveStale),
		errors.Is(err, ErrConfigHeadConflict):
		return result, nil
	case errors.Is(err, ErrConfigWriterNotWriter):
		result.Result = ListenersRuleMayNotEdit
		return result, nil
	case err != nil:
		return nil, err
	}
	result.Result = ListenersRuleAdded
	return result, nil
}

// Holds a plan under a new id, the oldest dropped past RulePlanMaxCount and every lapsed one dropped.
func (self *ListenersComponent) holdRulePlan(held *listenersRulePlanHeld) string {
	planId := NewId().String()
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.rulePlans == nil {
		self.rulePlans = map[string]*listenersRulePlanHeld{}
	}
	for id, other := range self.rulePlans {
		if !now.Before(other.until) {
			delete(self.rulePlans, id)
		}
	}
	for 0 < len(self.rulePlans) && self.settings.RulePlanMaxCount <= len(self.rulePlans) {
		oldestId := ""
		for id, other := range self.rulePlans {
			if oldestId == "" || other.until.Before(self.rulePlans[oldestId].until) ||
				(other.until.Equal(self.rulePlans[oldestId].until) && id < oldestId) {
				oldestId = id
			}
		}
		delete(self.rulePlans, oldestId)
	}
	self.rulePlans[planId] = held
	return planId
}

// The plan planId names, taken; nil for none.
func (self *ListenersComponent) takeRulePlan(planId string) *listenersRulePlanHeld {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := self.rulePlans[planId]
	delete(self.rulePlans, planId)
	return held
}

// What one plan judges: the viewer, the host and its entry, the host's listed set, the hook's evaluation and the time.
type listenersRuleQuestion struct {
	viewerId Id
	hostId   Id
	entry    *protocol.ListenersEntry
	listed   *ListenersListedSet
	reach    ListenersReachFunction
	now      time.Time
}

// The plan of question over source (the file's plan and opens rows), and the document it saves; a plan whose
// Unplanned says why none is, with a nil document, where no rule opens the entry.
func (self *ListenersComponent) planRule(ctx context.Context, source *ListenersRuleSource, question *listenersRuleQuestion) (*ListenersRulePlan, []byte, error) {
	plan := &ListenersRulePlan{V: ListenersRulePlanVersion, OpensAlso: []*ListenersOpensAlso{}}
	if source == nil || source.State == nil || source.State.Base() == nil || source.Acl == nil {
		return nil, nil, ErrListenersNoState
	}
	if question.reach == nil {
		plan.Unplanned = ListenersRuleUnplannedUnevaluated
		return plan, nil, nil
	}
	sources, whose, err := listenersRuleSources(source, question.viewerId, question.hostId)
	if err != nil {
		return nil, nil, err
	}
	if self.settings.RulePlanDeviceMaxCount < len(sources) {
		plan.Unplanned = ListenersRuleUnplannedTooManyDevices
		return plan, nil, nil
	}
	current, err := listenersRuleConfigView(source, source.Head, source.Acl, source.AclLocal)
	if err != nil {
		return nil, nil, err
	}
	before, ok := listenersRuleBadges(current, source, question, sources)
	if !ok {
		plan.Unplanned = ListenersRuleUnplannedUnevaluated
		return plan, nil, nil
	}
	badge := before[question.viewerId]
	plan.Fix = listenersAppFixWords[badge.Fix]
	switch {
	case badge.Kind != ListenersBadgeBlocked:
		plan.Unplanned = ListenersRuleUnplannedNotBlocked
		return plan, nil, nil
	case badge.Fix == ListenersFixNetworkAck:
		plan.Unplanned = ListenersRuleUnplannedNetworkAck
		return plan, nil, nil
	case badge.Fix == ListenersFixUnevaluated:
		plan.Unplanned = ListenersRuleUnplannedUnevaluated
		return plan, nil, nil
	}
	grant, ok := listenersRuleGrant(badge.Fix, question)
	if !ok {
		plan.Unplanned = ListenersRuleUnplannedKind
		return plan, nil, nil
	}
	if !source.Acl.HasDocument() || source.Head == nil {
		plan.Unplanned = ListenersRuleUnplannedNoDocument
		return plan, nil, nil
	}
	existing, err := source.Head.ReadFile(ConfigHeadPolicyPath)
	if err != nil {
		return nil, nil, err
	}
	if existing == nil {
		plan.Unplanned = ListenersRuleUnplannedNoDocument
		return plan, nil, nil
	}
	document, err := listenersRuleDocument(existing, grant)
	if err != nil {
		plan.Unplanned = ListenersRuleUnplannedRefused
		return plan, nil, nil
	}
	saved, err := self.args.Rules.Plan(ctx, source, document)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		plan.Unplanned = ListenersRuleUnplannedRefused
		return plan, nil, nil
	}
	if !saved.Tests.Passed() {
		plan.Unplanned = ListenersRuleUnplannedTestsFail
		return plan, nil, nil
	}
	acl, err := NewAclState(saved.Rows, source.State)
	if err != nil {
		plan.Unplanned = ListenersRuleUnplannedRefused
		return plan, nil, nil
	}
	candidate, err := listenersRuleConfigView(source, saved.Head, acl, saved.Local)
	if err != nil {
		plan.Unplanned = ListenersRuleUnplannedRefused
		return plan, nil, nil
	}
	after, ok := listenersRuleBadges(candidate, source, question, sources)
	if !ok || after[question.viewerId].Kind != ListenersBadgeReachable {
		plan.Unplanned = ListenersRuleUnplannedDoesNotOpen
		return plan, nil, nil
	}
	counts := map[ListenersDeviceGroup]int{}
	for _, sourceId := range sources {
		if sourceId == question.viewerId {
			continue
		}
		if before[sourceId].Kind != ListenersBadgeReachable && after[sourceId].Kind == ListenersBadgeReachable {
			counts[whose[sourceId]] += 1
		}
	}
	for _, group := range listenersRuleWhoseOrder {
		if count := counts[group]; 0 < count {
			plan.OpensAlso = append(plan.OpensAlso, &ListenersOpensAlso{Whose: string(group), Count: count})
		}
	}
	plan.Rule = string(grant)
	return plan, document, nil
}

// The request's host, kind, protocol and port; ErrListenersAppParams for one that names none of a kind List gives.
func listenersRuleEntryOf(request *ListenersRuleEntry) (Id, protocol.ListenersEntryKind, protocol.ListenersProtocol, uint16, error) {
	if request == nil {
		return Id{}, 0, 0, 0, ErrListenersAppParams
	}
	hostId, err := ParseId(request.Sidecar)
	if err != nil {
		return Id{}, 0, 0, 0, ErrListenersAppParams
	}
	proto, port, err := ListenersAppPort(request.Port, request.Proto)
	if err != nil {
		return Id{}, 0, 0, 0, err
	}
	for kind, word := range listenersKindWords {
		if word == request.Kind {
			return hostId, kind, proto, port, nil
		}
	}
	return Id{}, 0, 0, 0, ErrListenersAppParams
}

// The device hostId and its entry of kind, protocol and port in view, none an own-view entry; nil for none.
func listenersRuleFind(view *ListenersView, hostId Id, kind protocol.ListenersEntryKind, proto protocol.ListenersProtocol, port uint16) (*ListenersDeviceView, *ListenersEntryView) {
	if view == nil {
		return nil, nil
	}
	for _, device := range view.Devices {
		if device.SidecarId != hostId {
			continue
		}
		for _, entryView := range device.Entries {
			entry := entryView.Entry
			if entry.GetOwnView() == protocol.ListenersOwnView_LISTENERS_OWN_VIEW_UNSPECIFIED && entry.GetKind() == kind &&
				entry.GetProto() == proto && entry.GetPort() == uint32(port) {
				return device, entryView
			}
		}
		return device, nil
	}
	return nil, nil
}

// The host's listed set from the entries its list gives, as the viewer takes it from the host's file.
func listenersRuleListedOf(device *ListenersDeviceView) *ListenersListedSet {
	file := &protocol.ListenersFile{V: ListenersFileVersion}
	for _, entryView := range device.Entries {
		if entryView.Entry.GetOwnView() == protocol.ListenersOwnView_LISTENERS_OWN_VIEW_UNSPECIFIED {
			file.Entries = append(file.Entries, entryView.Entry)
		}
	}
	return ListenersListedSetOf(file, nil)
}

// Every standing device of source's state a rule could open the host's entry to, the viewer first and the host left
// out, with whose each is beside the viewer: none suspended, and none paired on a Community island, which no rule of
// this network's reaches (D-ACL-29).
func listenersRuleSources(source *ListenersRuleSource, viewerId Id, hostId Id) ([]Id, map[Id]ListenersDeviceGroup, error) {
	state := source.State
	viewerRow, standing := state.standingSidecar(viewerId, state.TimeMs())
	if !standing {
		return nil, nil, ErrListenersNoState
	}
	viewerMember := []byte(nil)
	if len(viewerRow.GetTagIds()) == 0 {
		viewerMember = viewerRow.GetMemberId()
	}
	sources := []Id{viewerId}
	whose := map[Id]ListenersDeviceGroup{viewerId: ListenersGroupThisDevice}
	for _, sidecarId := range state.SidecarIds() {
		if sidecarId == viewerId || sidecarId == hostId {
			continue
		}
		row, standing := state.standingSidecar(sidecarId, state.TimeMs())
		if !standing || state.Suspended(sidecarId) || source.Acl.Paired(sidecarId) {
			continue
		}
		switch {
		case 0 < len(row.GetTagIds()):
			whose[sidecarId] = ListenersGroupTagged
		case 0 < len(viewerMember) && bytes.Equal(row.GetMemberId(), viewerMember):
			whose[sidecarId] = ListenersGroupOwn
		default:
			whose[sidecarId] = ListenersGroupMember
		}
		sources = append(sources, sidecarId)
	}
	return sources, whose, nil
}

// A bridge view over source's state and head with acl and local as its policy, the head's or a plan's.
func listenersRuleConfigView(source *ListenersRuleSource, head *ConfigHead, acl *AclState, local *AclLocalPolicy) (BridgeConfigView, error) {
	view, err := NewBridgeConfigView(source.State, head, local, source.RepoKeyAt, nil)
	if err != nil {
		return nil, err
	}
	held, ok := view.(*bridgeHeldConfigView)
	if !ok {
		return nil, ErrListenersNoState
	}
	held.acl = acl
	return held, nil
}

// Each source's badge for the host's entry under view, the host's state compiled once for every source; false where
// the compile refuses or names no address.
func listenersRuleBadges(view BridgeConfigView, source *ListenersRuleSource, question *listenersRuleQuestion, sources []Id) (map[Id]ListenersBadge, bool) {
	local := &BridgeCompileLocal{SidecarId: question.hostId, Sources: sources, ListenersNetworkAck: source.NetworkAck}
	compiled, err := CompileBridgeState(view, local, nil)
	if err != nil || compiled == nil || compiled.State == nil {
		return nil, false
	}
	rules := &bridge.BridgeRules{}
	if err := proto.Unmarshal(compiled.State.GetRules(), rules); err != nil {
		return nil, false
	}
	address := netip.Addr{}
	if addresses := rules.GetAddresses(); 0 < len(addresses) {
		address = bridgePairedAddr(addresses[0])
	}
	if !address.IsValid() {
		return nil, false
	}
	badges := map[Id]ListenersBadge{}
	for _, sourceId := range sources {
		badges[sourceId] = ListenersBadgeOf(&ListenersBadgeQuestion{
			Entry:   question.entry,
			HostId:  question.hostId,
			Address: address,
			// the plan judges the policy, not whether this device's VPN carries the network now
			Overlay: true,
			State:   compiled.State,
			Listed:  question.listed,
			Viewer:  sourceId,
			Now:     question.now,
			Reach:   question.reach,
			Policy:  &listenersAclBadgePolicy{acl: view.Acl(), state: source.State, viewer: sourceId, networkAck: source.NetworkAck},
		})
	}
	return badges, true
}

// The grant that would open question's entry to its viewer past fix, as HuJSON (the file's plan row); false for an
// entry of a kind no plan here writes a rule for.
func listenersRuleGrant(fix ListenersBlockedFix, question *listenersRuleQuestion) ([]byte, bool) {
	entry := question.entry
	kind := entry.GetKind()
	listener := kind == protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET || kind == protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_MAP
	if !listener && kind != protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_FORWARD {
		return nil, false
	}
	allow := [][]byte{aclHujsonEditString("dial")}
	if listener && fix == ListenersFixNoListenersRule {
		// Team's starting document's listeners rule, and the template of every new document (§26.7)
		return listenersRuleGrantText(
			[][]byte{
				aclHujsonEditString(AclSelector{Kind: AclSelectorAutogroup, Autogroup: protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER}.String()),
				aclHujsonEditString(AclSelector{Kind: AclSelectorAutogroup, Autogroup: protocol.AclAutogroup_ACL_AUTOGROUP_UNTAGGED}.String()),
				aclHujsonEditString(AclSelector{Kind: AclSelectorAutogroup, Autogroup: protocol.AclAutogroup_ACL_AUTOGROUP_TAGGED}.String()),
			},
			[][]byte{aclHujsonEditString(listenersRuleListenerPrefix + listenersRuleAll)}, nil, allow), true
	}
	host := AclSelector{Kind: AclSelectorSidecar, Id: question.hostId}.String()
	if listener {
		host = listenersRuleListenerPrefix + host
	}
	ports := listenersProtocolWords[entry.GetProto()] + ":" + fmt.Sprint(entry.GetPort())
	return listenersRuleGrantText(
		[][]byte{aclHujsonEditString(AclSelector{Kind: AclSelectorSidecar, Id: question.viewerId}.String())},
		[][]byte{aclHujsonEditString(host)}, [][]byte{aclHujsonEditString(ports)}, allow), true
}

// The listener: resource's prefix and its every-subject selector (§26.7).
const (
	listenersRuleListenerPrefix = "listener:"
	listenersRuleAll            = "*"
)

// A grant as an edit writes one, on one line: src, dst, ip where it names ports, and allow.
func listenersRuleGrantText(src [][]byte, dst [][]byte, ip [][]byte, allow [][]byte) []byte {
	list := func(values [][]byte) []byte {
		return append(append([]byte("["), bytes.Join(values, []byte(", "))...), ']')
	}
	members := [][]byte{aclHujsonEditMemberText("src", list(src)), aclHujsonEditMemberText("dst", list(dst))}
	if 0 < len(ip) {
		members = append(members, aclHujsonEditMemberText("ip", list(ip)))
	}
	members = append(members, aclHujsonEditMemberText("allow", list(allow)))
	return append(append([]byte("{ "), bytes.Join(members, []byte(", "))...), []byte(" }")...)
}

// source with grant appended to its grants, a grants member added where it has none, every other byte as written.
func listenersRuleDocument(source []byte, grant []byte) ([]byte, error) {
	scanner, top, err := newAclHujsonEditScanner(source, errListenersRuleDocument)
	if err != nil {
		return nil, err
	}
	var edited []byte
	if member := top.member("grants"); member == nil {
		edited = aclHujsonEditAdd(source, top, aclHujsonEditMemberText("grants", append(append([]byte("["), grant...), ']')))
	} else {
		array, err := scanner.array(member.valueStart)
		if err != nil {
			return nil, err
		}
		edited = aclHujsonEditAppend(source, array, grant)
	}
	if _, err := ParseAclPolicy(edited); err != nil {
		return nil, errors.Join(errListenersRuleDocument, err)
	}
	return edited, nil
}

// ListenersRules over a Sidecar: its config follower's newest verified state for a plan, and its config writer for an
// add (the file's comment).
type listenersSidecarRules struct {
	sidecar *Sidecar
}

// See ListenersRules: the follower's state, the head its base names and the local policy compiled from it.
func (self *listenersSidecarRules) Source(ctx context.Context) (*ListenersRuleSource, error) {
	follower := self.sidecar.ConfigFollower()
	if follower == nil {
		return nil, ErrListenersNoState
	}
	client, aclFollower, heads := follower.Client(), follower.AclFollower(), follower.Heads()
	if client == nil || aclFollower == nil || heads == nil {
		return nil, ErrListenersNoState
	}
	state := client.State()
	if state == nil || state.Base() == nil {
		return nil, ErrListenersNoState
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrListenersNoState, err)
	}
	local, _ := aclFollower.localForState(state)
	if local == nil {
		return nil, ErrListenersNoState
	}
	base := state.Base()
	head, err := heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
	if err != nil {
		return nil, err
	}
	return &ListenersRuleSource{State: state, Head: head, Acl: acl, AclLocal: local, RepoKeyAt: follower.RepoKeyAt,
		NetworkAck: self.sidecar.ListenersNetworkAck(ctx)}, nil
}

// See ListenersRules: PlanAclSave over the base's head, as TestAclPolicy plans on a writer, which any device holding the
// head may run.
func (self *listenersSidecarRules) Plan(ctx context.Context, source *ListenersRuleSource, document []byte) (*AclSavePlan, error) {
	resolve := &protocol.ConfigResolution{}
	if err := aclSaveDecode(source.Head, ConfigHeadResolvePath, resolve); err != nil {
		return nil, err
	}
	networks := map[string]Id{}
	for _, row := range resolve.GetNetworks() {
		if id, err := IdFromBytes(row.GetNetworkId()); err == nil {
			networks[row.GetText()] = id
		}
	}
	return PlanAclSave(ctx, &AclSaveInput{
		Policy:       document,
		Head:         source.Head,
		State:        source.State,
		Now:          self.sidecar.clock.Now(),
		ResolveScope: source.State.TeamScope,
		ResolveNetworkLabel: func(text string) (Id, bool) {
			id, ok := networks[text]
			return id, ok
		},
		RepoKeyAt: self.sidecar.aclRepoKeyAt(),
	})
}

// See ListenersRules: a confirmed writer runs for the network and this device may save the policy at the newest verified
// state (CheckAclPolicyWriter), what a save checks before it plans.
func (self *listenersSidecarRules) MayEdit() bool {
	authority, ok := self.sidecar.authority().(*ConfigAuthority)
	if !ok {
		return false
	}
	writer := authority.client.aclPolicyWriter()
	state := authority.client.State()
	if writer == nil || state == nil {
		return false
	}
	return CheckAclPolicyWriter(state, writer.args.SidecarId) == nil
}

// See ListenersRules: the writer's own plan of document at its exact head, which must be base's, then AclSave.
func (self *listenersSidecarRules) Save(ctx context.Context, document []byte, base *ListenersRuleBase) error {
	writer, plan, err := self.planAt(ctx, document, base)
	if err != nil {
		return err
	}
	asked, err := self.sidecar.confirmListenersRule(ctx, document, base)
	if err != nil {
		return err
	}
	if asked {
		// the network can have gone on while the person was asked
		if writer, plan, err = self.planAt(ctx, document, base); err != nil {
			return err
		}
	}
	_, err = AclSave(ctx, writer, plan)
	return err
}

// The writer, and its plan of document while its head is base's; ErrListenersRuleStale once it is another.
func (self *listenersSidecarRules) planAt(ctx context.Context, document []byte, base *ListenersRuleBase) (*ConfigWriter, *AclSavePlan, error) {
	writer, plan, err := self.sidecar.aclPlanAtRef(ctx, document, aclHeadSubjects(), false)
	if err != nil {
		return nil, nil, err
	}
	if plan.ref == nil || plan.ref.Version != base.Version || plan.ref.Chain != base.Chain {
		return nil, nil, ErrListenersRuleStale
	}
	return writer, plan, nil
}

// Has the person's presence key confirm, in a browser, that document takes base's place, and answers whether it was
// asked: an app's own confirmation stands before the add. ErrSidecarActPresence for every answer but the person's yes.
func (self *Sidecar) confirmListenersRule(ctx context.Context, document []byte, base *ListenersRuleBase) (asked bool, err error) {
	content := binary.BigEndian.AppendUint64(nil, base.Version)
	content = append(content, base.Chain[:]...)
	gate, err := self.openHarnessSave(&harnessSaving{save: HarnessSaveAccessRule, content: append(content, document...)})
	if err != nil || !gate.waits(nil) {
		return false, err
	}
	// the policy is the network's, which every question names, and in no vault
	return true, gate.confirm(ctx, Id{})
}
