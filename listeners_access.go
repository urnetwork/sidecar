//go:build !ios_extension && !sidecar_http

// Bridge's blocked endpoint for a person who may not edit the access rules (DESIGN-UI BR4, Q-UI-30; DESIGN §8.5's
// requests, §8.6): who decides, for how long the access can be asked for, asking for it, and where the request stands.
// A person who may edit the rules adds the rule in place (listeners_rule_plan.go).
//
//	plan    PlanAccess judges the entry over the newest verified state this device holds: the requests rule that takes a
//	        dial grant to its device, the approvers that rule names, how many of them have to say yes, and whether an
//	        admin has to be among them (§8.6's admin clause, acl_grant.go). Nothing is filed
//	ask     AskAccess files one requested grant, dial on the entry's device at its protocol and port alone, through
//	        BridgeFiler.Forward, which seals the port and passes the approval gate: the approvers see an ordinary approval
//	        with the device, the port, the end and the person's reason. A person's own confirmed act only, never MCP's, a
//	        hook's or a harness's, and refused where the deciders are no longer those the person was shown
//	decide  nothing here answers a request: its approvers do, on their own devices, and the network's log judges the
//	        grant again (AclState.grantQuorum)
//	yes     the keeper of approved requests (team_agents_keeper.go) presents the request's own bytes again, so the grant
//	        is filed with nobody asking and with the app closed since
//	no      a refusal stands for AccessRefusalDuration from the asking, so nobody is asked until they give in
//	end     the grant ends by itself. CancelAccess takes back a request that waits
//
// One request waits for one entry. Nothing here logs an address or an identity (I-7, I-13). Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/urnetwork/sidecar/protocol"
)

// The version of PlanAccess's, AskAccess's and CancelAccess's answers.
const ListenersAccessVersion = 1

// Where the request for an entry stands (ListenersAccess.State).
const (
	// nothing is asked, or what was asked or granted is over
	ListenersAccessNone = "none"
	// asked, and not everybody who has to has answered
	ListenersAccessWaiting = "waiting"
	// approved, and the network has not taken the grant in yet
	ListenersAccessApproved = "approved"
	// the grant stands
	ListenersAccessGranted = "granted"
	// refused, which stands until AgainMs
	ListenersAccessRefused = "refused"
	// the network's rules let nobody ask for the entry from this device
	ListenersAccessNoRule = "no_rule"
)

// Why a member decides (ListenersAccessDecider.For).
const (
	// the entry's device is theirs
	ListenersAccessForOwner = "owner"
	// the entry's device is tagged, and they are its sponsor
	ListenersAccessForSponsor = "sponsor"
)

// The roles whose members decide (ListenersAccess.Roles).
const (
	ListenersAccessRoleOwner   = "owner"
	ListenersAccessRoleAdmin   = "admin"
	ListenersAccessRoleAuditor = "auditor"
	ListenersAccessRoleMember  = "member"
)

var (
	// The component has no backend to ask through, or the network's policy or approvals are not here yet.
	ErrListenersAccessUnavailable = errors.New("listeners: no access can be asked for on this device")
	// No requests rule takes the ask, or not for so long.
	ErrListenersAccessNoRule = errors.New("listeners: the network's rules let this device ask for no such access")
	// Others decide now than the person was shown.
	ErrListenersAccessStale = errors.New("listeners: who decides about this access has changed")
	// Nothing of this device's waits for the entry.
	ErrListenersAccessNotWaiting = errors.New("listeners: no request waits for this entry")
	// This device waits for AccessWaitingMaxCount other answers.
	ErrListenersAccessTooMany = errors.New("listeners: too many requests for access wait already")
)

// A member who decides by name.
type ListenersAccessDecider struct {
	MemberId Id `json:"member"`
	// Their address, empty where this device doesn't hold it.
	Name string `json:"name,omitempty"`
	// They are the person who asks.
	You bool `json:"you,omitempty"`
	// ListenersAccessForOwner or ListenersAccessForSponsor, empty for a member the rule names otherwise.
	For string `json:"for,omitempty"`
}

// Who decides about access to one entry, for how long it can be asked for, and where this device's request stands.
type ListenersAccess struct {
	V     int    `json:"v"`
	State string `json:"state"`
	// The entry is blocked, a rule takes the ask, and no request of this device's stands for it.
	MayAsk bool `json:"may_ask,omitempty"`

	// The members the rule names, by themselves or by a group, the device's owner or sponsor first; at most
	// AccessDeciderMaxCount of DeciderCount.
	Deciders     []*ListenersAccessDecider `json:"deciders"`
	DeciderCount int                       `json:"decider_count,omitempty"`
	// The roles any of whose members decide, in the order of the constants.
	Roles []string `json:"roles"`
	// How many of all of those have to say yes.
	Count int `json:"count,omitempty"`
	// An Owner or Admin has to say yes too, since the entry is on another member's device and not every one of those
	// above may open it alone (owner decision 180).
	AdminToo bool `json:"admin_too,omitempty"`
	// What AskAccess names, so that the people asked are the people shown.
	Key string `json:"key,omitempty"`

	// How long the access lasts where the person names no time, and at most.
	DefaultMs int64 `json:"default_ms,omitempty"`
	MaxMs     int64 `json:"max_ms,omitempty"`

	// The request or grant that stands: when it was asked for, and when the access ends.
	RequestId *Id   `json:"request,omitempty"`
	AskedMs   int64 `json:"asked_ms,omitempty"`
	UntilMs   int64 `json:"until_ms,omitempty"`
	// Of a refusal, when the person can ask again.
	AgainMs int64 `json:"again_ms,omitempty"`
}

// What AskAccess asks for.
type ListenersAccessAsk struct {
	ListenersRuleEntry
	// How long from now, 0 for the rule's default.
	ForMs int64 `json:"for_ms,omitempty"`
	// The person's words for whoever decides, who sees them as text of the requester's.
	Reason string `json:"reason,omitempty"`
	// ListenersAccess.Key as the person was shown it.
	Key string `json:"key"`
}

// One protocol and port of one device.
type ListenersAccessEndpoint struct {
	HostId Id
	// aclIpProtocolTcp or aclIpProtocolUdp
	Protocol uint32
	Port     uint16
}

// What a request for access is judged over: the policy at the newest verified state, whose device asks, and the members'
// addresses.
type ListenersAccessSource struct {
	Acl         *AclState
	MemberId    Id
	MemberNames map[Id]string
}

// A request this device filed for one endpoint.
type ListenersAccessFiled struct {
	RequestId Id
	State     ApprovalStatusState
	// The id of the grant it becomes.
	GrantId []byte
	AskedMs int64
	UntilMs int64
}

// What requests for access read and file: on a Sidecar its config follower, its approval gate and its grant filer
// (listenersSidecarAccess).
type ListenersAccessRequests interface {
	// ErrListenersNoState where this device holds no verified state.
	Source(ctx context.Context) (*ListenersAccessSource, error)
	// This device's own requests for the endpoint, a person's and no agent's, newest first.
	Filed(ctx context.Context, endpoint ListenersAccessEndpoint) ([]*ListenersAccessFiled, error)
	// How many of this device's requests for any endpoint wait.
	WaitingCount() (int, error)
	// Files the request, or finds the grant that stands: an error wrapping ErrListenersAccessNoRule where no rule takes it.
	Ask(ctx context.Context, endpoint ListenersAccessEndpoint, until time.Time, reason string) error
	// Takes back a request that waits.
	Cancel(ctx context.Context, requestId Id) error
}

// The ask a requested grant for the endpoint is judged by. It names no port: the grant's stands in its sealed detail, and
// no requests rule reads one (acl_request.go).
func (self ListenersAccessEndpoint) ask(subject Id, untilMs int64) *AclGrantAsk {
	return &AclGrantAsk{
		Subject:   subject,
		Dst:       []*protocol.AclTarget{{SidecarId: self.HostId.Bytes()}},
		Allow:     []protocol.AclAction{protocol.AclAction_ACL_ACTION_DIAL},
		ExpiresMs: untilMs,
	}
}

// Who decides about access to entry for that long, 0 for the rule's default, and where this device's request stands.
// ErrListenersEntryNotFound for an entry no list holds. Reading only.
func (self *ListenersComponent) PlanAccess(ctx context.Context, request *ListenersRuleEntry, forMs int64) (*ListenersAccess, error) {
	question, err := self.accessQuestion(ctx, request, forMs)
	if err != nil {
		return nil, err
	}
	return self.planAccess(ctx, question)
}

// What one plan of access judges.
type listenersAccessQuestion struct {
	viewerId Id
	endpoint ListenersAccessEndpoint
	// the entry's badge as this device lists it now
	badge ListenersBadge
	forMs int64
}

// The question request asks, its entry found in this device's lists.
func (self *ListenersComponent) accessQuestion(ctx context.Context, request *ListenersRuleEntry, forMs int64) (*listenersAccessQuestion, error) {
	if self.args.Access == nil {
		return nil, ErrListenersAccessUnavailable
	}
	hostId, kind, proto, port, err := listenersRuleEntryOf(request)
	if err != nil {
		return nil, err
	}
	if forMs < 0 || math.MaxInt64/2 < forMs {
		return nil, ErrListenersAppParams
	}
	viewerId, ok := self.args.SidecarId()
	if !ok {
		return nil, ErrListenersNoState
	}
	if hostId == viewerId {
		return nil, fmt.Errorf("%w: this device's own entries need no access", ErrListenersAppParams)
	}
	viewer, err := self.Viewer()
	if err != nil {
		return nil, err
	}
	view, err := viewer.List(ctx)
	if err != nil {
		return nil, err
	}
	_, entryView := listenersRuleFind(view, hostId, kind, proto, port)
	if entryView == nil {
		return nil, ErrListenersEntryNotFound
	}
	endpoint := ListenersAccessEndpoint{HostId: hostId, Protocol: aclIpProtocolTcp, Port: port}
	if proto == protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP {
		endpoint.Protocol = aclIpProtocolUdp
	}
	return &listenersAccessQuestion{viewerId: viewerId, endpoint: endpoint, badge: entryView.Badge, forMs: forMs}, nil
}

// The answer to question: its deciders and where the request stands.
func (self *ListenersComponent) planAccess(ctx context.Context, question *listenersAccessQuestion) (*ListenersAccess, error) {
	source, err := self.args.Access.Source(ctx)
	if err != nil {
		return nil, err
	}
	if source == nil || source.Acl == nil {
		return nil, ErrListenersNoState
	}
	filed, err := self.args.Access.Filed(ctx, question.endpoint)
	if err != nil {
		return nil, err
	}
	now := self.clock.Now()
	access := listenersAccessWho(source, question, now, self.settings.AccessDeciderMaxCount)
	if stands := listenersAccessStand(filed, source.Acl, now, self.settings.AccessRefusalDuration); stands != nil {
		access.State, access.RequestId = stands.State, stands.RequestId
		access.AskedMs, access.UntilMs, access.AgainMs = stands.AskedMs, stands.UntilMs, stands.AgainMs
	}
	access.MayAsk = access.State == ListenersAccessNone && question.badge.Kind == ListenersBadgeBlocked && question.badge.Ask
	return access, nil
}

// The requests rule that takes question's ask at now and who it names, state no_rule for none.
func listenersAccessWho(source *ListenersAccessSource, question *listenersAccessQuestion, now time.Time, deciderMaxCount int) *ListenersAccess {
	access := &ListenersAccess{V: ListenersAccessVersion, State: ListenersAccessNoRule, Deciders: []*ListenersAccessDecider{}, Roles: []string{}}
	acl, nowMs := source.Acl, now.UnixMilli()
	_, longest, err := longestAclRequest(acl, question.endpoint.ask(question.viewerId, 0), now)
	if err != nil {
		return access
	}
	access.MaxMs = longest.Milliseconds()
	untilMs := int64(0)
	if 0 < question.forMs {
		untilMs = nowMs + question.forMs
	}
	ask := question.endpoint.ask(question.viewerId, untilMs)
	match, err := MatchAclRequest(acl, ask, now)
	if err != nil {
		return access
	}
	endMs, _ := aclRequestGrantEnd(match.Rule, 0, nowMs)
	access.State, access.DefaultMs = ListenersAccessNone, endMs-nowMs
	access.Count = max(1, int(match.Rule.GetApprovers()))

	approvers := acl.grantApprovers(match.Rule, ask, now)
	owner, owned := acl.destinationOwner(ask.Dst, now)
	host := acl.sidecarState(question.endpoint.HostId)
	for _, memberId := range approvers.MemberIds {
		if acl.view.Member(memberId) == nil {
			continue
		}
		decider := &ListenersAccessDecider{MemberId: memberId, Name: source.MemberNames[memberId], You: memberId == source.MemberId}
		switch {
		case !owned || memberId != owner:
		case host != nil && host.tagged:
			decider.For = ListenersAccessForSponsor
		default:
			decider.For = ListenersAccessForOwner
		}
		access.Deciders = append(access.Deciders, decider)
	}
	slices.SortStableFunc(access.Deciders, func(a *ListenersAccessDecider, b *ListenersAccessDecider) int {
		first := func(decider *ListenersAccessDecider) int {
			if decider.For != "" {
				return 0
			}
			return 1
		}
		return first(a) - first(b)
	})
	for _, role := range listenersAccessRoles {
		if approvers.HasAutogroup(role.autogroup) {
			access.Roles = append(access.Roles, role.word)
		}
	}
	access.AdminToo = listenersAccessAdminToo(acl, match.Rule, ask, access, now)
	// over all of them, before the list is cut
	access.DeciderCount, access.Key = len(access.Deciders), access.decidersKey(match.Rule.GetRuleId())
	access.Deciders = access.Deciders[:min(len(access.Deciders), deciderMaxCount)]
	return access
}

// The roles a rule can let decide, in the order an app names them.
var listenersAccessRoles = []struct {
	autogroup protocol.AclAutogroup
	word      string
}{
	{autogroup: protocol.AclAutogroup_ACL_AUTOGROUP_OWNER, word: ListenersAccessRoleOwner},
	{autogroup: protocol.AclAutogroup_ACL_AUTOGROUP_ADMIN, word: ListenersAccessRoleAdmin},
	{autogroup: protocol.AclAutogroup_ACL_AUTOGROUP_AUDITOR, word: ListenersAccessRoleAuditor},
	{autogroup: protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER, word: ListenersAccessRoleMember},
}

// Whether §8.6's admin clause applies to the ask and some of access's deciders don't meet it by themselves, as
// AclState.grantQuorum judges their decisions.
func listenersAccessAdminToo(acl *AclState, rule *protocol.AclRequestRule, ask *AclGrantAsk, access *ListenersAccess, now time.Time) bool {
	adminOnly, touchedMemberIds := acl.grantTouches(ask, &protocol.CanonicalAction{}, now.UnixMilli())
	if !adminOnly && len(touchedMemberIds) == 0 {
		return false
	}
	return slices.ContainsFunc(access.Deciders, func(decider *ListenersAccessDecider) bool {
		return !acl.memberAdmin(decider.MemberId) && (adminOnly || !acl.dstOwnerApproved(rule, ask, touchedMemberIds, []Id{decider.MemberId}, now))
	}) || slices.ContainsFunc(access.Roles, func(role string) bool {
		return role != ListenersAccessRoleOwner && role != ListenersAccessRoleAdmin
	})
}

// A digest of who decides, under the rule they decide by.
func (self *ListenersAccess) decidersKey(ruleId []byte) string {
	memberIds := []Id{}
	for _, decider := range self.Deciders {
		memberIds = append(memberIds, decider.MemberId)
	}
	encoded, err := json.Marshal([]any{hex.EncodeToString(ruleId), memberIds, self.Roles, self.Count, self.AdminToo})
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:])
}

// Where the newest of filed that still stands is, nil for none: a grant that stands counts whatever was asked since.
func listenersAccessStand(filed []*ListenersAccessFiled, acl *AclState, now time.Time, refusal time.Duration) *ListenersAccess {
	nowMs := now.UnixMilli()
	at := func(state string, request *ListenersAccessFiled) *ListenersAccess {
		return &ListenersAccess{State: state, RequestId: &request.RequestId, AskedMs: request.AskedMs, UntilMs: request.UntilMs}
	}
	for _, request := range filed {
		if rule := acl.grantRule(request.GrantId); rule != nil && (rule.expiresMs == 0 || nowMs < rule.expiresMs) {
			granted := at(ListenersAccessGranted, request)
			granted.UntilMs = rule.expiresMs
			return granted
		}
	}
	for _, request := range filed {
		over := request.UntilMs != 0 && request.UntilMs <= nowMs
		switch {
		case request.State == ApprovalStatusDenied:
			if againMs := time.UnixMilli(request.AskedMs).Add(refusal).UnixMilli(); nowMs < againMs {
				refused := at(ListenersAccessRefused, request)
				refused.UntilMs, refused.AgainMs = 0, againMs
				return refused
			}
		case over:
		case request.State == ApprovalStatusPending:
			return at(ListenersAccessWaiting, request)
		case request.State == ApprovalStatusApproved, request.State == ApprovalStatusUncertain,
			request.State == ApprovalStatusSpent && acl.spentGrant(request.GrantId) == nil:
			return at(ListenersAccessApproved, request)
		}
	}
	return nil
}

// Asks for access to the entry (the file's ask row), and answers where the request stands. One that stands already is
// answered and none filed. ErrListenersActRefused for any other origin or a caller under a harness, before anything is
// read.
func (self *ListenersComponent) AskAccess(ctx context.Context, origin SidecarActOrigin, harnessAncestor bool, request *ListenersAccessAsk) (*ListenersAccess, error) {
	if err := listenersCheckPersonAct(origin, harnessAncestor); err != nil {
		return nil, err
	}
	if request == nil {
		return nil, ErrListenersAppParams
	}
	release, err := self.takeAccessTurn(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	question, err := self.accessQuestion(ctx, &request.ListenersRuleEntry, request.ForMs)
	if err != nil {
		return nil, err
	}
	return self.askAccess(ctx, question, request)
}

// AskAccess for its question, in its turn.
func (self *ListenersComponent) askAccess(ctx context.Context, question *listenersAccessQuestion, request *ListenersAccessAsk) (*ListenersAccess, error) {
	access, err := self.planAccess(ctx, question)
	switch {
	case err != nil:
		return nil, err
	case access.State != ListenersAccessNone && access.State != ListenersAccessNoRule:
		return access, nil
	case !access.MayAsk:
		return nil, ErrListenersAccessNoRule
	case access.Key != request.Key:
		return nil, ErrListenersAccessStale
	}
	if waiting, err := self.args.Access.WaitingCount(); err != nil {
		return nil, err
	} else if self.settings.AccessWaitingMaxCount <= waiting {
		return nil, ErrListenersAccessTooMany
	}
	forMs := request.ForMs
	if forMs == 0 {
		forMs = access.DefaultMs
	}
	until := self.clock.Now().Add(time.Duration(forMs) * time.Millisecond)
	if err := self.args.Access.Ask(ctx, question.endpoint, until, listenersAccessReason(request.Reason)); err != nil {
		return nil, err
	}
	return self.planAccess(ctx, question)
}

// Takes back this device's request for the entry, and answers where it stands then. ErrListenersAccessNotWaiting where
// none waits; ErrListenersActRefused as AskAccess's.
func (self *ListenersComponent) CancelAccess(ctx context.Context, origin SidecarActOrigin, harnessAncestor bool, request *ListenersRuleEntry) (*ListenersAccess, error) {
	if err := listenersCheckPersonAct(origin, harnessAncestor); err != nil {
		return nil, err
	}
	release, err := self.takeAccessTurn(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	question, err := self.accessQuestion(ctx, request, 0)
	if err != nil {
		return nil, err
	}
	return self.cancelAccess(ctx, question)
}

// CancelAccess for its question, in its turn.
func (self *ListenersComponent) cancelAccess(ctx context.Context, question *listenersAccessQuestion) (*ListenersAccess, error) {
	access, err := self.planAccess(ctx, question)
	if err != nil {
		return nil, err
	}
	if access.State != ListenersAccessWaiting || access.RequestId == nil {
		return nil, ErrListenersAccessNotWaiting
	}
	if err := self.args.Access.Cancel(ctx, *access.RequestId); err != nil {
		return nil, err
	}
	return self.planAccess(ctx, question)
}

// Holds one ask or cancel at a time: two at once would each find no request, and ask everybody twice.
func (self *ListenersComponent) takeAccessTurn(ctx context.Context) (func(), error) {
	select {
	case self.accessTurn <- struct{}{}:
		return func() { <-self.accessTurn }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// A person's reason as a request carries it: one line, cut to a directory request's length.
func listenersAccessReason(reason string) string {
	return directoryCutText(norm.NFC.String(strings.Join(strings.Fields(harnessShownText(reason)), " ")), DirectoryReasonByteCount)
}

// ListenersAccessRequests over a Sidecar.
type listenersSidecarAccess struct {
	sidecar *Sidecar
}

// See ListenersAccessRequests.
func (self *listenersSidecarAccess) Source(ctx context.Context) (*ListenersAccessSource, error) {
	identity, follower := self.sidecar.Identity(), self.sidecar.ConfigFollower()
	if identity == nil || follower == nil || follower.Client() == nil {
		return nil, ErrListenersNoState
	}
	state := follower.Client().State()
	if state == nil || state.Base() == nil {
		return nil, ErrListenersNoState
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrListenersNoState, err)
	}
	return &ListenersAccessSource{Acl: acl, MemberId: state.memberIdOf(identity.SidecarId), MemberNames: self.sidecar.computeConfigMemberEmails()}, nil
}

// The approval gate's own requests for a port of a device, a person's with no local listener: what BridgeFiler.Forward
// files for AskAccess, and what the keeper of approved requests presents again. ErrListenersAccessUnavailable while no
// gate stands.
func (self *Sidecar) filedPortRequests() (*ApprovalInbox, []*StoredApprovalRequest, error) {
	identity := self.Identity()
	if identity == nil {
		return nil, nil, ErrListenersAccessUnavailable
	}
	gate, err := self.ApprovalGate()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrListenersAccessUnavailable, err)
	}
	requests, err := gate.Inbox().Filed(func(request *StoredApprovalRequest) bool {
		_, ok := portRequestHost(request, identity.SidecarId)
		return ok
	})
	return gate.Inbox(), requests, err
}

// The one device a filed request asks dial on for deviceId, false for any other request: an agent's, a share's, or one for a
// forward that listens here, whose caller goes on with it itself.
func portRequestHost(request *StoredApprovalRequest, deviceId Id) (Id, bool) {
	if request.Action == nil || SidecarActionKind(request.Action.Action.GetKind()) != SidecarActionForward ||
		len(request.Request.GetRunId()) != 0 || len(request.Request.GetAgentId()) != 0 || request.Request.GetLocalPort() != 0 {
		return Id{}, false
	}
	ask, err := ParseAclGrantAction(request.Action.Action)
	if err != nil || ask.Subject != deviceId || ask.share() || len(ask.Dst) != 1 ||
		!slices.Equal(ask.Allow, []protocol.AclAction{protocol.AclAction_ACL_ACTION_DIAL}) {
		return Id{}, false
	}
	return aclTargetId(ask.Dst[0].GetSidecarId())
}

// The protocol and port of a filed request, which its sealed detail alone names. False where the detail doesn't open here.
func (self *Sidecar) portRequestEndpoint(request *StoredApprovalRequest, hostId Id) (ListenersAccessEndpoint, bool) {
	detail, err := self.OpenActionDetail(request.Action)
	if err != nil || len(detail.GetGrantDst()) != 1 || detail.GetTargetPort() == 0 || math.MaxUint16 < detail.GetTargetPort() {
		return ListenersAccessEndpoint{}, false
	}
	endpoint := ListenersAccessEndpoint{HostId: hostId, Port: uint16(detail.GetTargetPort())}
	target, ports, err := ParseAclGrantDst(detail.GetGrantDst()[0])
	if err != nil || ports == nil || ports.GetFirst() != detail.GetTargetPort() || ports.GetLast() != ports.GetFirst() {
		return ListenersAccessEndpoint{}, false
	}
	if named, ok := aclTargetId(target.GetSidecarId()); !ok || named != hostId {
		return ListenersAccessEndpoint{}, false
	}
	endpoint.Protocol = ports.GetProtocol()
	return endpoint, true
}

// See ListenersAccessRequests. Those whose access and refusal are both over are left out.
func (self *listenersSidecarAccess) Filed(ctx context.Context, endpoint ListenersAccessEndpoint) ([]*ListenersAccessFiled, error) {
	inbox, requests, err := self.sidecar.filedPortRequests()
	if err != nil {
		return nil, err
	}
	nowMs := clockOrReal(self.sidecar.clock).Now().UnixMilli()
	refusalMs := listenersSettingsOrDefault(self.sidecar.settings.Listeners).AccessRefusalDuration.Milliseconds()
	filed := []*ListenersAccessFiled{}
	for _, request := range slices.Backward(requests) {
		hostId, _ := portRequestHost(request, Id(request.Action.Action.GetSubject()))
		requestId := request.ApprovalId()
		grantId := AclGrantId(requestId, request.Action.PayloadSha256())
		each := &ListenersAccessFiled{RequestId: requestId, GrantId: grantId[:], AskedMs: idMillis(requestId),
			UntilMs: request.Action.Action.GetExpiresMillis()}
		if hostId != endpoint.HostId || each.UntilMs != 0 && each.UntilMs <= nowMs && each.AskedMs+refusalMs <= nowMs {
			continue
		}
		if at, ok := self.sidecar.portRequestEndpoint(request, hostId); !ok || at != endpoint {
			continue
		}
		status, err := inbox.freshStatus(ctx, requestId)
		if err != nil {
			return nil, err
		}
		each.State = status.State
		filed = append(filed, each)
	}
	return filed, nil
}

// See ListenersAccessRequests.
func (self *listenersSidecarAccess) WaitingCount() (int, error) {
	inbox, requests, err := self.sidecar.filedPortRequests()
	if err != nil {
		return 0, err
	}
	count := 0
	for _, request := range requests {
		if status, err := inbox.Status(request.ApprovalId()); err == nil && status.State == ApprovalStatusPending {
			count += 1
		}
	}
	return count, nil
}

// See ListenersAccessRequests.
func (self *listenersSidecarAccess) Ask(ctx context.Context, endpoint ListenersAccessEndpoint, until time.Time, reason string) error {
	filer, err := self.sidecar.NetworkShares()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrListenersAccessUnavailable, err)
	}
	_, err = filer.Forward(ctx, &BridgeFileOrigin{Act: SidecarActConfirmed, Summary: reason},
		&BridgeForwardRequest{Target: endpoint.HostId, Protocol: endpoint.Protocol, Port: uint32(endpoint.Port), ExpiresAt: until})
	pending := (*ApprovalPendingError)(nil)
	switch {
	case errors.As(err, &pending):
		return nil
	case errors.Is(err, ErrAclRequestNoMatch):
		return fmt.Errorf("%w: %w", ErrListenersAccessNoRule, err)
	}
	return err
}

// See ListenersAccessRequests.
func (self *listenersSidecarAccess) Cancel(ctx context.Context, requestId Id) error {
	inbox, requests, err := self.sidecar.filedPortRequests()
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(requests, func(request *StoredApprovalRequest) bool { return request.ApprovalId() == requestId }) {
		return ErrListenersAccessNotWaiting
	}
	if status, err := inbox.Status(requestId); err != nil || status.State != ApprovalStatusPending {
		return errors.Join(ErrListenersAccessNotWaiting, err)
	}
	return inbox.Withdraw(Id{}, Id{}, requestId, true)
}

// When an id was minted here, which its first 6 bytes hold (id.go).
func idMillis(id Id) int64 {
	return int64(binary.BigEndian.Uint64(append([]byte{0, 0}, id[:6]...)))
}

// A filed port request as the forward it asks for, with the filer that takes it.
type portRequestForward struct {
	filer   *BridgeFiler
	origin  *BridgeFileOrigin
	request *BridgeForwardRequest
}

// The forward of a request that a person's confirmed act asked for on this device, nil for a program's, whose own next
// call goes on with it.
func (self *Sidecar) personPortRequest(request *StoredApprovalRequest) (*portRequestForward, error) {
	identity := self.Identity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	hostId, ok := portRequestHost(request, identity.SidecarId)
	if !ok {
		return nil, nil
	}
	endpoint, ok := self.portRequestEndpoint(request, hostId)
	if !ok {
		return nil, fmt.Errorf("%w: its port doesn't open here", ErrListenersAccessUnavailable)
	}
	filer, err := self.NetworkShares()
	if err != nil {
		return nil, err
	}
	forward := &portRequestForward{filer: filer,
		origin: &BridgeFileOrigin{Act: SidecarActConfirmed, Summary: request.Request.GetSummary()},
		request: &BridgeForwardRequest{Target: hostId, Protocol: endpoint.Protocol, Port: uint32(endpoint.Port),
			ExpiresAt: time.UnixMilli(request.Action.Action.GetExpiresMillis())}}
	if asked, err := filer.askedForward(forward.origin, forward.request, request.Action); err != nil || !asked {
		return nil, err
	}
	return forward, nil
}

// Presents an approved port request's own bytes again, which files its grant.
func (self *Sidecar) presentPortRequest(ctx context.Context, request *StoredApprovalRequest) error {
	forward, err := self.personPortRequest(request)
	if err != nil {
		return err
	}
	if forward == nil {
		return ErrListenersActRefused
	}
	_, err = forward.filer.presentForward(ctx, forward.origin, forward.request, request.Action)
	return err
}
