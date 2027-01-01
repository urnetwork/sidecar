//go:build !ios_extension && !sidecar_http

// The one list of what a person approved that lasts, with the end of each (§16.6; owner decision 1277). Every device of
// the person's shows the same list, whichever computer an approval was given for and whichever device it was given on.
//
//	program_share     a program's shared link, while it is shared             ends as the program's page ends it
//	program_schedule  a program's schedule, while it isn't off                ends as the program's page ends it
//	repository        a git repository on the list for the person's agents    is removed from that list
//	template          one yes for several uses, while uses and time are left  by the cancel alone
//	always_finish     "Always finish work in this repository"                 by the cancel, which the computer that
//	                  finishes there asks for before each finish (thread_finish_policy.go)
//	listen, publish, forward, route, device_access, network_share, access
//	                  a grant in force that a request asked for: of a device of the person's, or one whose request this
//	                  device reads                                            by its GrantRevoke
//	expose, egress, group_address, spending_limit, mail_server
//	                  what the person starts at one computer: standing_approvals_start.go
//
// What stands is read from what enforces it, never from the log of approvals alone, so a yes whose effect ended by itself
// or elsewhere isn't listed. The log adds who asked, on which device the yes was given and when.
//
// Every end also files the approval's cancel, signed by this device, so that the history says which device took it back
// and when, on all of them. The end counts from what enforces it, and the cancel that couldn't be filed is reported as
// untold, not as a failure.
//
// Only the person reads the list or ends anything in it: a program that acts as itself is refused here, and an agent's
// process by the daemon's rows (standing_approvals_daemon.go).
//
// Not in the list, and ended elsewhere: an invite, which no approval gives today (the team's page, ur admin members); an
// enclave's direct egress (the enclave's page); a gateway grant's higher limit (its own page); and a write to an agent's
// settings, which is over once it ran.
//
// Safe for concurrent use.

package sidecar

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// One yes for several uses.
	StandingApprovalTemplate StandingApprovalKind = "template"
	// An explicit choice for future mail in a single connected session.
	StandingApprovalMailSession StandingApprovalKind = "mail_session"
	// "Always finish work in this repository".
	StandingApprovalFinish StandingApprovalKind = "always_finish"
	// A device's listener on a name.
	StandingApprovalListen StandingApprovalKind = "listen"
	// A name that a device publishes to the internet.
	StandingApprovalPublish StandingApprovalKind = "publish"
	// A device's way to a port of another device.
	StandingApprovalForward StandingApprovalKind = "forward"
	// A device's way to a subnet through another device.
	StandingApprovalRoute StandingApprovalKind = "route"
	// A device's shell access to another device.
	StandingApprovalDevice StandingApprovalKind = "device_access"
	// Another network's way to something of this one, or this one's to something of theirs.
	StandingApprovalNetwork StandingApprovalKind = "network_share"
	// Any other right of a device that a request asked for.
	StandingApprovalAccess StandingApprovalKind = "access"
)

// The kinds that a grant enforces.
var standingApprovalGrantKinds = []StandingApprovalKind{StandingApprovalListen, StandingApprovalPublish, StandingApprovalForward, StandingApprovalRoute,
	StandingApprovalDevice, StandingApprovalNetwork, StandingApprovalAccess}

var (
	// Nothing stands under that id any more: it ended, or was taken back elsewhere.
	ErrStandingApprovalGone = errors.New("nothing that lasts stands under this id")
	// This device can't take it back; the row says which one can.
	ErrStandingApprovalElsewhere = errors.New("this approval is taken back on another device or by another person")
	// What enforces an approval's kind can't be read now.
	ErrStandingApprovalUnread = errors.New("the approvals of this kind can't be read now")
)

// Why nothing was taken back, for an app's own words.
const (
	StandingApprovalRefusedGone      = "gone"
	StandingApprovalRefusedElsewhere = "elsewhere"
	StandingApprovalRefusedDevice    = "device"
	StandingApprovalRefusedUnread    = "unread"
)

// The refusal an error is, empty for one that says nothing a person could act on.
func StandingApprovalRefusalOf(err error) string {
	switch {
	case errors.Is(err, ErrStandingApprovalGone), errors.Is(err, ErrThreadReviewChanged):
		return StandingApprovalRefusedGone
	case errors.Is(err, ErrStandingApprovalElsewhere):
		return StandingApprovalRefusedElsewhere
	case errors.Is(err, ErrSidecarApprovalNotEligible):
		return StandingApprovalRefusedDevice
	case errors.Is(err, ErrStandingApprovalUnread):
		return StandingApprovalRefusedUnread
	}
	return ""
}

// The daemon's methods for the list, private to the network's person.
const (
	DaemonMethodApprovalsStanding = "approvals.standing"
	DaemonMethodApprovalsTakeBack = "approvals.take_back"
)

// Both methods' params: the network, and the id of what is taken back.
type DaemonStandingApprovalsParams struct {
	Network string `json:"network,omitempty"`
	Id      string `json:"id,omitempty"`
}

// Both methods' answer: the refusal, or what was asked for.
type DaemonStandingApprovalsReply struct {
	Refused   string                     `json:"refused,omitempty"`
	Reading   *StandingApprovalsReading  `json:"reading,omitempty"`
	TakenBack *StandingApprovalTakenBack `json:"taken_back,omitempty"`
}

// The list's tunables.
type StandingApprovalsSettings struct {
	// The most approvals one reading answers, the newest.
	MaxCount int
	// The most of those taken back that it answers, the newest.
	TakenBackMaxCount int
}

// The limits used when none are set.
func DefaultStandingApprovalsSettings() *StandingApprovalsSettings {
	return &StandingApprovalsSettings{
		MaxCount:          2000,
		TakenBackMaxCount: 200,
	}
}

// One approval that lasts.
type StandingApproval struct {
	// Names it for TakeBack, the same on every device: its kind and what it ends by.
	Id   string               `json:"id"`
	Kind StandingApprovalKind `json:"kind"`
	// What it is for: a program's, a repository's, a socket's or a host's name. Empty where this device can't tell.
	Name string `json:"name,omitempty"`
	// The kind of action that a template covers, as record.proto names it.
	Action string `json:"action,omitempty"`
	// The host of a shared link.
	Host      string `json:"host,omitempty"`
	ProgramId *Id    `json:"program_id,omitempty"`
	// The device it was given for, and that device's name.
	SidecarId   Id     `json:"sidecar_id"`
	SidecarName string `json:"sidecar_name,omitempty"`
	// The agent whose spending limit it raised, and the limit's period (StandingApprovalPeriod*).
	ForAgentId *Id    `json:"for_agent_id,omitempty"`
	Period     string `json:"period,omitempty"`
	// The way out that a device was given: none, or exits, through devices of the network.
	EgressMode string `json:"egress_mode,omitempty"`
	// The device that access goes to.
	TargetId   *Id    `json:"target_id,omitempty"`
	TargetName string `json:"target_name,omitempty"`
	// The other network of a share.
	NetworkId *Id `json:"network_id,omitempty"`
	// The run and the agent that asked; nil for one the person began, and for one set up without a request.
	RunId   *Id `json:"run_id,omitempty"`
	AgentId *Id `json:"agent_id,omitempty"`
	// Asked for in a run that had read content from outside.
	Tainted bool `json:"tainted,omitempty"`
	// The device the yes was given on and when, nil and 0 where no approval on record says so.
	ApprovedOn     *Id    `json:"approved_on,omitempty"`
	ApprovedOnName string `json:"approved_on_name,omitempty"`
	ApprovedMs     int64  `json:"approved_ms,omitempty"`
	// How the yes was given: device, presence, unlock or harness.
	Channel string `json:"channel,omitempty"`
	// When it ends by itself; 0 for one that doesn't.
	ExpiresMs int64 `json:"expires_ms,omitempty"`
	// A template's uses, and those left; 0 for every other kind.
	Uses     uint32 `json:"uses,omitempty"`
	UsesLeft uint32 `json:"uses_left,omitempty"`
	// What an assistant outside URnetwork may do; nil for every other kind.
	Assistant *AssistantUse `json:"assistant,omitempty"`
	// Whether agents on the person's cloud computers may use a repository too.
	CloudComputers bool `json:"cloud_computers,omitempty"`
	// The device of the person's that can take it back, nil where this one can.
	EndsOn     *Id    `json:"ends_on,omitempty"`
	EndsOnName string `json:"ends_on_name,omitempty"`
	// Only an admin of the network can take it back, and this device isn't one's.
	AdminEnds bool `json:"admin_ends,omitempty"`
	// Only the person who approved it can take it back, on a device of theirs, and this one isn't.
	ApproverEnds bool `json:"approver_ends,omitempty"`
	// The approvals on record that it stands on, which its end cancels.
	ApprovalIds []Id `json:"approval_ids,omitempty"`
}

// One approval that was taken back, by which device and when.
type StandingApprovalEnded struct {
	Approval    *StandingApproval `json:"approval"`
	EndedOn     Id                `json:"ended_on"`
	EndedOnName string            `json:"ended_on_name,omitempty"`
	EndedMs     int64             `json:"ended_ms"`
}

// The list as one reading found it.
type StandingApprovalsReading struct {
	// The newest yes first.
	Approvals []*StandingApproval `json:"approvals"`
	// Those taken back, the newest first.
	Ended []*StandingApprovalEnded `json:"ended"`
	// The kinds that couldn't be read, so the list is no answer about them.
	Unread []StandingApprovalKind `json:"unread,omitempty"`
	// Older approvals than those listed stand too.
	More bool `json:"more,omitempty"`
	// Whether this device may take anything back: one that may approve for its member.
	CanTakeBack bool `json:"can_take_back"`
}

// What taking an approval back came to.
type StandingApprovalTakenBack struct {
	Approval *StandingApproval `json:"approval"`
	// It ended, and the history doesn't say so yet: the cancel couldn't be filed.
	Untold bool `json:"untold,omitempty"`
	// It stands until the person says yes to this request, which its end asks for (standing_approvals_start.go).
	AsksId *Id `json:"asks_id,omitempty"`
}

// The kinds of one enforcing store: how what stands is read there, and how one of its rows ends.
type standingApprovalSource struct {
	kinds []StandingApprovalKind
	read  func(ctx context.Context, facts []*standingApprovalFact) ([]*StandingApproval, error)
	// nil where the cancel of its approval is the end
	end func(ctx context.Context, approval *StandingApproval, check SidecarPresenceCheck) (standingApprovalEnd, error)
}

// What is left to do once a source's end returned.
type standingApprovalEnd int

const (
	// It ended, and the cancels that tell so are still to be filed.
	standingApprovalEnded standingApprovalEnd = iota
	// It ended, and its cancel is filed.
	standingApprovalEndedTold
	// Its cancel is what ends it.
	standingApprovalEndsByCancel
)

// The list over what enforces each kind. Every field but settings and clock may stand in for a Sidecar's in a test.
type StandingApprovals struct {
	settings *StandingApprovalsSettings
	clock    Clock
	facts    func(ctx context.Context) ([]*standingApprovalFact, error)
	sources  []*standingApprovalSource
	// files an approval's cancel by this device
	cancel func(ctx context.Context, approvalId Id) error
	// runs again once the person said yes to approvalId, nil where nothing waits here
	whenApproved func(approvalId Id, again func(ctx context.Context) error)
	// the member this device may take back for, or why it may take nothing back
	standing func() (Id, error)
	names    func() map[Id]string
}

// The kind a yes to action is listed under, false for every action that is over once it ran, or that ends with its
// session or run. StandingApprovalKindOf answers for those of them that a key on the asking computer may approve.
func standingApprovalListedKind(action *protocol.CanonicalAction) (StandingApprovalKind, bool) {
	if action == nil {
		return "", false
	}
	if agentMailSessionOffered(action) {
		return StandingApprovalMailSession, true
	}
	if action.GetScope() {
		return StandingApprovalTemplate, true
	}
	if kind, ok := StandingApprovalKindOf(action); ok {
		return kind, true
	}
	if kind, ok := standingApprovalStartKind(action); ok {
		return kind, true
	}
	kind := SidecarActionKind(action.GetKind())
	if kind == SidecarActionThreadsFinish {
		plan, err := readThreadFinishAction(action.GetDeviceAction())
		return StandingApprovalFinish, err == nil && plan.Always
	}
	ask, err := ParseAclGrantAction(action)
	if err != nil {
		return "", false
	}
	return standingApprovalGrantKind(ask.share(), ask.Allow), true
}

// The kind of a grant by what it allows, the widest first: a publish carries its listen too.
func standingApprovalGrantKind(share bool, allow []protocol.AclAction) StandingApprovalKind {
	switch {
	case share:
		return StandingApprovalNetwork
	case slices.Contains(allow, protocol.AclAction_ACL_ACTION_PUBLISH):
		return StandingApprovalPublish
	case slices.Contains(allow, protocol.AclAction_ACL_ACTION_LISTEN):
		return StandingApprovalListen
	case slices.Contains(allow, protocol.AclAction_ACL_ACTION_SSH):
		return StandingApprovalDevice
	case slices.Contains(allow, protocol.AclAction_ACL_ACTION_ROUTE):
		return StandingApprovalRoute
	case slices.Contains(allow, protocol.AclAction_ACL_ACTION_DIAL):
		return StandingApprovalForward
	}
	return StandingApprovalAccess
}

// The id of a row: its kind and what names it there.
func standingApprovalId(kind StandingApprovalKind, name string) string {
	return string(kind) + ":" + name
}

// Reads the list. A kind that can't be read is named in Unread, and the others are listed all the same; without the log
// of approvals there is no list.
func (self *StandingApprovals) Read(ctx context.Context) (*StandingApprovalsReading, error) {
	if SidecarProgramCalls(ctx) {
		return nil, ErrSidecarActMode
	}
	facts, err := self.facts(ctx)
	if err != nil {
		return nil, err
	}
	reading := &StandingApprovalsReading{Approvals: []*StandingApproval{}, Ended: []*StandingApprovalEnded{}}
	_, standingErr := self.standing()
	reading.CanTakeBack = standingErr == nil
	for _, source := range self.sources {
		approvals, err := source.read(ctx, facts)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			reading.Unread = append(reading.Unread, source.kinds...)
			continue
		}
		reading.Approvals = append(reading.Approvals, approvals...)
	}
	slices.SortStableFunc(reading.Approvals, func(a *StandingApproval, b *StandingApproval) int {
		return cmp.Or(cmp.Compare(b.ApprovedMs, a.ApprovedMs), cmp.Compare(a.Id, b.Id))
	})
	if self.settings.MaxCount < len(reading.Approvals) {
		reading.Approvals, reading.More = reading.Approvals[:self.settings.MaxCount], true
	}
	for _, fact := range facts {
		if fact.approved() && fact.closed {
			approval := fact.approval(standingApprovalId(fact.kind, fact.key))
			reading.Ended = append(reading.Ended, &StandingApprovalEnded{Approval: approval, EndedOn: fact.closedOn, EndedMs: fact.closedMs})
		}
	}
	slices.SortStableFunc(reading.Ended, func(a *StandingApprovalEnded, b *StandingApprovalEnded) int { return cmp.Compare(b.EndedMs, a.EndedMs) })
	reading.Ended = reading.Ended[:min(len(reading.Ended), self.settings.TakenBackMaxCount)]
	self.name(reading)
	return reading, nil
}

// Fills in the names of the devices a reading speaks of.
func (self *StandingApprovals) name(reading *StandingApprovalsReading) {
	names := self.names()
	nameOf := func(id *Id) string {
		if id == nil {
			return ""
		}
		return names[*id]
	}
	approvals := slices.Clone(reading.Approvals)
	for _, ended := range reading.Ended {
		ended.EndedOnName = names[ended.EndedOn]
		approvals = append(approvals, ended.Approval)
	}
	for _, approval := range approvals {
		approval.SidecarName, approval.TargetName = names[approval.SidecarId], nameOf(approval.TargetId)
		approval.ApprovedOnName, approval.EndsOnName = nameOf(approval.ApprovedOn), nameOf(approval.EndsOn)
	}
}

// Takes back what stands under id, by an act the person confirmed on this device. It is read again first, so what ends is
// what stands now. ErrStandingApprovalGone where nothing does, and ErrStandingApprovalElsewhere where another device or
// person alone can end it. A use that began before still completes.
func (self *StandingApprovals) TakeBack(ctx context.Context, id string, origin SidecarActOrigin, check SidecarPresenceCheck) (*StandingApprovalTakenBack, error) {
	if origin != SidecarActConfirmed || SidecarProgramCalls(ctx) {
		return nil, ErrSidecarActMode
	}
	if _, err := self.standing(); err != nil {
		return nil, err
	}
	kind, _, _ := strings.Cut(id, ":")
	index := slices.IndexFunc(self.sources, func(source *standingApprovalSource) bool {
		return slices.Contains(source.kinds, StandingApprovalKind(kind))
	})
	if index < 0 {
		return nil, ErrStandingApprovalGone
	}
	source := self.sources[index]
	facts, err := self.facts(ctx)
	if err != nil {
		return nil, err
	}
	approvals, err := source.read(ctx, facts)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStandingApprovalUnread, err)
	}
	at := slices.IndexFunc(approvals, func(approval *StandingApproval) bool { return ToolKindIdSame(approval.Id, id) })
	if at < 0 {
		return nil, ErrStandingApprovalGone
	}
	approval := approvals[at]
	self.name(&StandingApprovalsReading{Approvals: approvals[at : at+1]})
	taken := &StandingApprovalTakenBack{Approval: approval}
	if approval.EndsOn != nil || approval.AdminEnds || approval.ApproverEnds {
		return nil, ErrStandingApprovalElsewhere
	}
	end := standingApprovalEndsByCancel
	if source.end != nil {
		if end, err = source.end(ctx, approval, check); err != nil {
			asksId := standingApprovalAsks(err)
			if asksId == nil {
				return nil, err
			}
			if self.whenApproved != nil {
				self.whenApproved(*asksId, func(laterCtx context.Context) error {
					// as the person's own act, which it was
					_, err := self.TakeBack(carryPersonStart(ctx, laterCtx), id, origin, check)
					return err
				})
			}
			taken.AsksId = asksId
			return taken, nil
		}
	}
	if end == standingApprovalEndedTold {
		return taken, nil
	}
	for _, approvalId := range approval.ApprovalIds {
		if err := self.cancel(ctx, approvalId); err != nil {
			if end == standingApprovalEndsByCancel {
				return nil, err
			}
			taken.Untold = true
		}
	}
	return taken, nil
}

// Fills in what a request says it is for.
func standingApprovalDescribe(approval *StandingApproval, fact *standingApprovalFact) {
	action := fact.request.Action.Action
	device := action.GetDeviceAction()
	switch fact.kind {
	case StandingApprovalProgramShare:
		if share, err := ParseProgramShareAction(fact.request.Action.Bytes, nil); err == nil {
			approval.Name, approval.ProgramId = share.Name, &share.ProgramId
		}
	case StandingApprovalProgramSchedule:
		if terms, err := ParseProgramScheduleAction(fact.request.Action.Bytes, nil); err == nil {
			// the computer that runs it, which needn't be the one that asked
			approval.Name, approval.ProgramId, approval.SidecarId = terms.Schedule.Name, &terms.Schedule.ProgramId, terms.Schedule.RunnerSidecarId
		}
	case StandingApprovalRepository:
		if use, err := parseGitRepositoryUse(device); err == nil {
			approval.Name = use.Repository
		}
	case StandingApprovalAssistant:
		if use, err := parseAssistantUse(device); err == nil {
			approval.Name, approval.SidecarId, approval.Assistant = use.Name, use.SidecarId, use
			if fact.usedMs != 0 {
				approval.ExpiresMs = assistantUseEnd(use, fact.usedMs)
			}
		}
	case StandingApprovalFinish:
		if plan, err := readThreadFinishAction(device); err == nil {
			approval.Name = plan.Items[0].Repository
		}
	case StandingApprovalTemplate, StandingApprovalMailSession:
		approval.Action = approvalKindName(SidecarActionKind(action.GetKind()))
		approval.Name = cmp.Or(action.GetHost(), action.GetDnsName(), action.GetPath(), action.GetAlias())
	case StandingApprovalExpose, StandingApprovalEgress, StandingApprovalGroupAddress, StandingApprovalSpendingLimit, StandingApprovalMailServer:
		standingApprovalDescribeStart(approval, fact)
	default:
		standingApprovalDescribeGrant(approval, action)
	}
}

// A grant's destination, in the words its request had.
func standingApprovalDescribeGrant(approval *StandingApproval, action *protocol.CanonicalAction) {
	ask, err := ParseAclGrantAction(action)
	if err != nil {
		return
	}
	approval.SidecarId = ask.Subject
	if ask.share() {
		approval.NetworkId = &ask.ShareNetworkId
	}
	for index, dst := range action.GetGrantDst() {
		if targetId, err := IdFromBytes(ask.Dst[index].GetSidecarId()); err == nil && approval.TargetId == nil {
			approval.TargetId = &targetId
		} else if name, ok := strings.CutPrefix(dst, "sock:"); ok && action.GetHost() == "" && approval.Name == "" {
			approval.Name = name
		}
	}
	approval.Name = cmp.Or(action.GetHost(), approval.Name)
}

// What a grant that no readable request asked for says of itself.
func standingApprovalDescribeRule(approval *StandingApproval, rule *aclRule) {
	if 0 < len(rule.sidecarTargets) {
		targetId := rule.sidecarTargets[0]
		approval.TargetId = &targetId
	}
	if 0 < len(rule.publicNames) {
		approval.Name = rule.publicNames[0]
	}
}

// The templates that have uses and time left. The log is the last word on them, and the cancel of the person who said yes
// their only end. Unread while a yes can't be judged.
func (self *StandingApprovals) templates(ctx context.Context, facts []*standingApprovalFact) ([]*StandingApproval, error) {
	nowMs := self.clock.Now().UnixMilli()
	memberId, standingErr := self.standing()
	approvals := []*StandingApproval{}
	for _, fact := range facts {
		if fact.kind != StandingApprovalTemplate && fact.kind != StandingApprovalMailSession {
			continue
		}
		if fact.unjudged {
			return nil, ErrStandingApprovalUnread
		}
		if fact.kind == StandingApprovalMailSession {
			if fact.stands() && (fact.usedMs != 0 || fact.decision.Decision.GetNotAfterMillis() > nowMs) {
				approval := fact.approval(standingApprovalId(fact.kind, fact.key))
				approval.ApproverEnds = standingErr == nil && recordIdOf(fact.decision.Decision.GetApproverMemberId()) != memberId
				approvals = append(approvals, approval)
			}
			continue
		}
		if !fact.stands() || fact.usesLeft() == 0 || fact.decision.Decision.GetNotAfterMillis() <= nowMs {
			continue
		}
		approval := fact.approval(standingApprovalId(fact.kind, fact.key))
		approval.Uses, approval.UsesLeft = fact.decision.Decision.GetUses(), fact.usesLeft()
		approval.ExpiresMs = fact.decision.Decision.GetNotAfterMillis()
		approval.ApproverEnds = standingErr == nil && recordIdOf(fact.decision.Decision.GetApproverMemberId()) != memberId
		approvals = append(approvals, approval)
	}
	return approvals, nil
}

// The repositories whose work finishes without asking. harness is this computer's, nil on a device that finishes nothing.
// Its own rows are the last word on this computer: one that a later choice replaced is over there at once, and one ends
// there also while the network can't be reached. Of every other computer the log says what stands, and its cancel is the
// end.
func standingFinishes(selfId Id, harness *Harness) *standingApprovalSource {
	return &standingApprovalSource{
		kinds: []StandingApprovalKind{StandingApprovalFinish},
		read: func(ctx context.Context, facts []*standingApprovalFact) ([]*StandingApproval, error) {
			heldIds := map[Id]bool{}
			if harness != nil {
				var err error
				if heldIds, err = harness.standingFinishApprovals(); err != nil {
					return nil, err
				}
			}
			approvals := []*StandingApproval{}
			for _, fact := range facts {
				if fact.kind != StandingApprovalFinish || !fact.stands() {
					continue
				}
				approval := fact.approval(standingApprovalId(fact.kind, fact.key))
				if harness != nil && approval.SidecarId == selfId && !heldIds[fact.approvalId()] {
					continue
				}
				approvals = append(approvals, approval)
			}
			return approvals, nil
		},
		end: func(ctx context.Context, approval *StandingApproval, check SidecarPresenceCheck) (standingApprovalEnd, error) {
			if harness == nil || approval.SidecarId != selfId {
				return standingApprovalEndsByCancel, nil
			}
			return standingApprovalEndedTold, harness.releaseStandingFinish(approval.ApprovalIds[0], SidecarActConfirmed)
		},
	}
}

// The programs' links that are shared now.
func standingShares(shares *ProgramShares) *standingApprovalSource {
	return &standingApprovalSource{
		kinds: []StandingApprovalKind{StandingApprovalProgramShare},
		read: func(ctx context.Context, facts []*standingApprovalFact) ([]*StandingApproval, error) {
			views, err := shares.Shares(ctx, Id{})
			if err != nil {
				return nil, err
			}
			keyFacts := standingFactsByKey(facts, StandingApprovalProgramShare)
			approvals := []*StandingApproval{}
			for _, view := range views {
				approval := standingFactsApproval(StandingApprovalProgramShare, keyFacts[view.ShareId])
				approval.Id = standingApprovalId(StandingApprovalProgramShare, view.ShareId)
				approval.ProgramId, approval.Host = &view.ProgramId, view.Host
				approval.ApprovedMs = cmp.Or(approval.ApprovedMs, view.Created.UnixMilli())
				approvals = append(approvals, approval)
			}
			return approvals, nil
		},
		end: func(ctx context.Context, approval *StandingApproval, check SidecarPresenceCheck) (standingApprovalEnd, error) {
			_, shareId, _ := strings.Cut(approval.Id, ":")
			_, err := shares.Unshare(ctx, shareId, true)
			return standingApprovalEnded, err
		},
	}
}

// The programs' schedules that aren't off.
func standingSchedules(schedules *ProgramSchedules) *standingApprovalSource {
	return &standingApprovalSource{
		kinds: []StandingApprovalKind{StandingApprovalProgramSchedule},
		read: func(ctx context.Context, facts []*standingApprovalFact) ([]*StandingApproval, error) {
			rows, err := schedules.List(ctx)
			if err != nil {
				return nil, err
			}
			keyFacts := standingFactsByKey(facts, StandingApprovalProgramSchedule)
			approvals := []*StandingApproval{}
			for _, row := range rows {
				if row.ScheduleId == nil || row.State == ProgramStateOff {
					continue
				}
				approval := standingFactsApproval(StandingApprovalProgramSchedule, keyFacts[row.ScheduleId.String()])
				approval.Id = standingApprovalId(StandingApprovalProgramSchedule, row.ScheduleId.String())
				approval.ProgramId = &row.ProgramId
				if runnerId, err := ParseId(row.Runner); err == nil {
					approval.SidecarId = runnerId
				}
				approvals = append(approvals, approval)
			}
			return approvals, nil
		},
		end: func(ctx context.Context, approval *StandingApproval, check SidecarPresenceCheck) (standingApprovalEnd, error) {
			_, err := schedules.Unschedule(ctx, *approval.ProgramId)
			return standingApprovalEnded, err
		},
	}
}

// The git repositories on the person's list. One the person added themselves has no request, and no computer.
func standingRepositories(setup *GitHostSetup) *standingApprovalSource {
	return &standingApprovalSource{
		kinds: []StandingApprovalKind{StandingApprovalRepository},
		read: func(ctx context.Context, facts []*standingApprovalFact) ([]*StandingApproval, error) {
			list, err := setup.List(ctx)
			if err != nil {
				return nil, err
			}
			keyFacts := standingFactsByKey(facts, StandingApprovalRepository)
			approvals := []*StandingApproval{}
			for _, repository := range list.Repositories {
				name := repository.Address.Name()
				// a yes that was used before the row was written let it onto the list another time, and that time is over
				named := slices.DeleteFunc(keyFacts[name], func(fact *standingApprovalFact) bool {
					return fact.usedMs != 0 && fact.usedMs < repository.AllowedMs
				})
				approval := standingFactsApproval(StandingApprovalRepository, named)
				approval.Id = standingApprovalId(StandingApprovalRepository, name)
				approval.Name, approval.CloudComputers = name, repository.CloudComputers
				approval.ApprovedMs = cmp.Or(approval.ApprovedMs, repository.AllowedMs)
				approvals = append(approvals, approval)
			}
			return approvals, nil
		},
		end: func(ctx context.Context, approval *StandingApproval, check SidecarPresenceCheck) (standingApprovalEnd, error) {
			return standingApprovalEnded, setup.RemoveRepository(ctx, true, approval.Name)
		},
	}
}

// The grants in force that a request asked for, of the member's own devices or whose request this device reads.
// revoke files a GrantRevoke, once it lands.
func (self *StandingApprovals) grants(selfId Id, engine func() (*AclEngine, error), revoke func(ctx context.Context, grantId []byte, check SidecarPresenceCheck) error) *standingApprovalSource {
	return &standingApprovalSource{
		kinds: standingApprovalGrantKinds,
		read: func(ctx context.Context, facts []*standingApprovalFact) ([]*StandingApproval, error) {
			installed, err := engine()
			if err != nil {
				return nil, err
			}
			state := installed.State()
			if state == nil {
				return nil, ErrStandingApprovalUnread
			}
			own := state.sidecarState(selfId)
			if own == nil || !own.valid {
				return nil, ErrStandingApprovalUnread
			}
			keyFacts := standingFactsByKey(facts, standingApprovalGrantKinds...)
			now := self.clock.Now()
			nowMs := installed.checkMs(now)
			approvals := []*StandingApproval{}
			for i := range state.rules {
				rule := &state.rules[i]
				if len(rule.row.GetSourceRuleId()) == 0 || !rule.standsAt(nowMs) {
					continue
				}
				subjectId, single := state.grantSubject(rule)
				subject := state.sidecarState(subjectId)
				grantId := hex.EncodeToString(rule.row.GetRuleId())
				named := keyFacts[grantId]
				// another network's way in is its asker's, who may be no admin now, and every admin's to see (§17.9)
				lets := rule.makerId != (Id{})
				if lets {
					subjectId = rule.makerId
					subject, single = state.sidecarState(subjectId), true
				}
				mine := single && subject != nil && subject.hasOwner && own.hasOwner && subject.owner == own.owner || lets && aclSignerAdmin(own)
				if len(named) == 0 && !mine {
					continue
				}
				// a request says what it asked for, a rule only what it allows
				approval := standingFactsApproval(standingApprovalGrantKind(lets || 0 < len(rule.networkTargets), standingApprovalRuleActions(rule)), named)
				if len(named) == 0 {
					approval.SidecarId = subjectId
					standingApprovalDescribeRule(approval, rule)
					approval.NetworkId = state.shareRuleNetwork(rule)
				}
				approval.Id = standingApprovalId(approval.Kind, grantId)
				if !AclGrantHasNoEnd(rule.expiresMs) {
					approval.ExpiresMs = rule.expiresMs
				}
				// §8.8: the grant's subject, one who may approve it, or an admin
				if !aclSignerAdmin(own) && !state.grantSubjectIs(rule, selfId) && !state.grantApprover(rule, own, now.UnixMilli()) {
					if approval.AdminEnds = lets || !single; !approval.AdminEnds {
						approval.EndsOn = &subjectId
					}
				}
				approvals = append(approvals, approval)
			}
			return approvals, nil
		},
		end: func(ctx context.Context, approval *StandingApproval, check SidecarPresenceCheck) (standingApprovalEnd, error) {
			_, grantId, _ := strings.Cut(approval.Id, ":")
			grantIdBytes, err := hex.DecodeString(grantId)
			if err != nil {
				return standingApprovalEnded, ErrStandingApprovalGone
			}
			return standingApprovalEnded, revoke(ctx, grantIdBytes, check)
		},
	}
}

// The other network of a share's grant: the one an inbound half lets in, or an outbound half reaches. Nil for any other
// rule.
func (self *AclState) shareRuleNetwork(rule *aclRule) *Id {
	if len(rule.networkTargets) == 1 {
		networkId := rule.networkTargets[0]
		return &networkId
	}
	if rule.makerId == (Id{}) {
		return nil
	}
	for _, atomIndex := range rule.srcAtoms {
		if atomRow := self.atomRow(atomIndex); atomRow != nil && len(atomRow.GetNetworkIds()) == 1 {
			if networkId, err := IdFromBytes(atomRow.GetNetworkIds()[0]); err == nil {
				return &networkId
			}
		}
	}
	return nil
}

// What a rule allows, in the actions' order.
func standingApprovalRuleActions(rule *aclRule) []protocol.AclAction {
	actions := []protocol.AclAction{}
	for action := protocol.AclAction_ACL_ACTION_DIAL; action <= aclActionMax; action += 1 {
		if rule.allows(action) {
			actions = append(actions, action)
		}
	}
	return actions
}

// A source whose store can't be reached: its kinds are unread, and none of them ends here now.
func standingApprovalUnread(kinds []StandingApprovalKind, err error) *standingApprovalSource {
	return &standingApprovalSource{kinds: kinds, read: func(ctx context.Context, facts []*standingApprovalFact) ([]*StandingApproval, error) {
		return nil, err
	}}
}
