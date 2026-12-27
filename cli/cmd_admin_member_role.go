// ur admin members role <member_id> <role>, and the other admins' yes to a change of the Team's people (§7.5, §7.9):
//
//	role     the change's plan from the verified log on the terminal: the role as it is and as it will be, whether it
//	         changes the admin set, and how many admins sign. On a yes the daemon signs the AdminSet or MemberAdmit
//	         under its presence prompt, or proposes it where k of n sign. It asks api for nothing: api mirrors the role
//	         from the log and signs none itself. A role that would lose the admin inbox's or the Team record's keys, or
//	         what was moved into a repo, is held, unless --lose-inboxes says to lose them
//	approve  ur approve <proposal_id>, for a proposal that is no device's revocation (cmd_approve.go): what it does to
//	         whose role at the newest state, who signed and until when, then this device's cosign of exactly that

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Their control methods.
const (
	urMethodAdminMemberRolePlan  = "admin.members.role_plan"
	urMethodAdminMemberRole      = "admin.members.role"
	urMethodAdminMemberProposals = "admin.members.proposals"
	urMethodAdminMemberCosign    = "admin.members.cosign"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urAdminMemberRoleMethods)
}

// What a role change and its cosign ask of a target hosting a Sidecar, of the network a call names (namedSidecar).
type urAdminMemberRolesTarget interface {
	planMemberRole(ctx context.Context, network string, memberId sidecar.Id, role bridge.MemberRole) (*sidecar.MemberRolePlan, error)
	changeMemberRole(ctx context.Context, network string, memberId sidecar.Id, role bridge.MemberRole, loseInboxes bool) (*sidecar.MemberRoleChange, error)
	memberProposals(ctx context.Context, network string) ([]*sidecar.MemberProposal, error)
	cosignMemberProposal(ctx context.Context, network string, proposalId []byte, effect string) (*sidecar.MemberCosign, error)
}

func (self *urDaemonNetwork) planMemberRole(ctx context.Context, network string, memberId sidecar.Id, role bridge.MemberRole) (*sidecar.MemberRolePlan, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	return running.PlanMemberRole(ctx, memberId, role)
}

// A confirmed control call, the person having answered on /dev/tty, under the daemon's presence prompt.
func (self *urDaemonNetwork) changeMemberRole(ctx context.Context, network string, memberId sidecar.Id, role bridge.MemberRole, loseInboxes bool) (*sidecar.MemberRoleChange, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	return running.ChangeMemberRole(ctx, &sidecar.MemberRoleArgs{
		MemberId: memberId, Role: role, Origin: sidecar.SidecarActConfirmed, Check: self.presenceCheck(running), LoseInboxes: loseInboxes,
	})
}

func (self *urDaemonNetwork) memberProposals(ctx context.Context, network string) ([]*sidecar.MemberProposal, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	return running.ReadMemberProposals(ctx)
}

// A confirmed control call, as changeMemberRole is.
func (self *urDaemonNetwork) cosignMemberProposal(ctx context.Context, network string, proposalId []byte, effect string) (*sidecar.MemberCosign, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	return running.CosignMemberProposal(ctx, &sidecar.MemberCosignArgs{
		ProposalId: proposalId, Effect: effect, Origin: sidecar.SidecarActConfirmed, Check: self.presenceCheck(running),
	})
}

// admin.members.role_plan's and admin.members.role's params. The role is a word, one of the seven.
type urMemberRoleParams struct {
	// The daemon's network, where it hosts several, or another one than the app's: an app names its own. Empty for the
	// only one hosted.
	Network  string     `json:"network,omitempty"`
	MemberId sidecar.Id `json:"member_id"`
	Role     string     `json:"role"`
	// admin.members.role: the person read that the admin inbox may lose its keys, or a repo what was moved into it.
	LoseInboxes bool `json:"lose_inboxes,omitempty"`
}

// The role change's plan as the method answers it.
type urMemberRolePlanReply struct {
	MemberId sidecar.Id `json:"member_id"`
	Role     string     `json:"role"`
	NewRole  string     `json:"new_role"`
	// It changes the admin set, which Signatures of the admins sign.
	AdminSet   bool `json:"admin_set,omitempty"`
	Signatures int  `json:"signatures"`
	// The Owners and Admins it leaves, and how many sign an authority statement from then on.
	AdminCount     int `json:"admin_count"`
	AdminThreshold int `json:"admin_threshold"`
	// The admin inbox where its keys may go with the role, and the repos that may lose what was moved into them, none in
	// most changes.
	Inboxes []*urMemberRevokeInbox `json:"inboxes,omitempty"`
	// What refuses a role that takes a paid seat where the Team has none free (§20.9), left out of every other plan.
	Seats *urMemberSeats `json:"seats,omitempty"`
}

// The Team's paid seats where a change of roles needs more of them than are free.
type urMemberSeats struct {
	LimitKey string `json:"limit_key"`
	Limit    int64  `json:"limit"`
	Used     int64  `json:"used"`
	// The limit's sentence, for the person.
	Notice string `json:"notice"`
}

func urMemberSeatsOf(refusal *sidecar.QuotaRefusal) *urMemberSeats {
	if refusal == nil {
		return nil
	}
	return &urMemberSeats{LimitKey: refusal.LimitKey, Limit: refusal.Limit, Used: refusal.Used, Notice: sidecar.LimitSentence(refusal)}
}

// One member's role as a proposal changes it; an empty new_role removes the member.
type urMemberRoleMove struct {
	MemberId sidecar.Id `json:"member_id"`
	Role     string     `json:"role"`
	NewRole  string     `json:"new_role,omitempty"`
}

// An open change to the Team's people as the methods answer it: ids, roles and counts.
type urMemberProposalReply struct {
	// 64 lowercase hex.
	ProposalId     string              `json:"proposal_id"`
	Moves          []*urMemberRoleMove `json:"moves"`
	AdminCount     int                 `json:"admin_count"`
	AdminThreshold int                 `json:"admin_threshold"`
	SignedBy       []sidecar.Id        `json:"signed_by"`
	Signatures     int                 `json:"signatures"`
	Windowed       bool                `json:"windowed,omitempty"`
	ProposedAt     uint64              `json:"proposed_at"`
	NotAfterMs     int64               `json:"not_after_ms"`
	MaySign        bool                `json:"may_sign,omitempty"`
	Presence       bool                `json:"presence,omitempty"`
	// The shared inboxes that may lose their keys once it lands, and the repos what was moved into them, as the reading
	// device sees them.
	Inboxes []*urMemberRevokeInbox `json:"inboxes,omitempty"`
	// What refuses a change that takes a paid seat where the Team has none free, as urMemberRolePlanReply's.
	Seats *urMemberSeats `json:"seats,omitempty"`
	// What admin.members.cosign takes back.
	Effect string `json:"effect"`
}

// admin.members.proposals' params.
type urMemberProposalsParams struct {
	// The daemon's network, where it hosts several, or another one than the app's: an app names its own. Empty for the
	// only one hosted.
	Network string `json:"network,omitempty"`
}

// admin.members.proposals' reply.
type urMemberProposalsReply struct {
	Proposals []*urMemberProposalReply `json:"proposals"`
}

// admin.members.cosign's params: the proposal, and what the person was shown that it does.
type urMemberCosignParams struct {
	// The daemon's network, where it hosts several, or another one than the app's: an app names its own. Empty for the
	// only one hosted.
	Network    string `json:"network,omitempty"`
	ProposalId string `json:"proposal_id"`
	Effect     string `json:"effect"`
}

// Its reply: whether one more signature completed it, and the cosign's entry, 0 while the post's answer is lost.
type urMemberCosignReply struct {
	EntryVersion uint64 `json:"entry_version,omitempty"`
	Pending      bool   `json:"pending,omitempty"`
	Completes    bool   `json:"completes,omitempty"`
}

// A role's word, "" for none.
func urMemberRoleWord(role bridge.MemberRole) string {
	if role == bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED {
		return ""
	}
	return strings.ToLower(strings.TrimPrefix(role.String(), "MEMBER_ROLE_"))
}

func urMemberProposalReplyOf(proposal *sidecar.MemberProposal) *urMemberProposalReply {
	reply := &urMemberProposalReply{
		ProposalId: hex.EncodeToString(proposal.ProposalId), Moves: []*urMemberRoleMove{},
		AdminCount: proposal.AdminCount, AdminThreshold: proposal.AdminThreshold,
		SignedBy: append([]sidecar.Id{}, proposal.SignedBy...), Signatures: proposal.Signatures, Windowed: proposal.Windowed,
		ProposedAt: proposal.ProposedAt, NotAfterMs: proposal.NotAfter.UnixMilli(),
		MaySign: proposal.MaySign, Presence: proposal.Presence, Effect: proposal.Effect, Inboxes: urMemberRevokeInboxesOf(proposal.Inboxes), Seats: urMemberSeatsOf(proposal.Seats),
	}
	for _, move := range proposal.Moves {
		reply.Moves = append(reply.Moves, &urMemberRoleMove{
			MemberId: move.MemberId, Role: urMemberRoleWord(move.Role), NewRole: urMemberRoleWord(move.NewRole),
		})
	}
	return reply
}

// The role methods over target, when it hosts a Sidecar.
func urAdminMemberRoleMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	members, ok := target.(urAdminMemberRolesTarget)
	if !ok {
		return nil
	}
	roleParams := func(call *sidecar.DaemonCall) (*urMemberRoleParams, bridge.MemberRole, error) {
		params := &urMemberRoleParams{}
		if err := decodeUrParams(call, params); err != nil {
			return nil, 0, err
		}
		role, ok := sidecar.ParseMemberRole(params.Role)
		if !ok {
			return nil, 0, sidecar.ErrMemberRoleUnknown
		}
		return params, role, nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodAdminMemberRolePlan,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, role, err := roleParams(call)
				if err != nil {
					return nil, err
				}
				plan, err := members.planMemberRole(ctx, params.Network, params.MemberId, role)
				if err != nil {
					return nil, err
				}
				return &urMemberRolePlanReply{
					MemberId: plan.MemberId, Role: urMemberRoleWord(plan.Role), NewRole: urMemberRoleWord(plan.NewRole),
					AdminSet: plan.AdminSet, Signatures: plan.Signatures, AdminCount: plan.AdminCount, AdminThreshold: plan.AdminThreshold,
					Inboxes: urMemberRevokeInboxesOf(plan.Inboxes), Seats: urMemberSeatsOf(plan.Seats),
				}, nil
			},
		},
		{
			Name:    urMethodAdminMemberRole,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, role, err := roleParams(call)
				if err != nil {
					return nil, err
				}
				change, err := members.changeMemberRole(ctx, params.Network, params.MemberId, role, params.LoseInboxes)
				// signed and kept, its post going again, is no failure: the decision is made
				if change == nil || err != nil && !errors.Is(err, sidecar.ErrSidecarActPending) {
					return nil, err
				}
				return &urMemberRevokeActReply{
					EntryVersion: change.Entry.GetVersion(), ProposalId: hex.EncodeToString(change.ProposalId), Pending: change.Pending,
				}, nil
			},
		},
		{
			Name: urMethodAdminMemberProposals,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMemberProposalsParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				proposals, err := members.memberProposals(ctx, params.Network)
				if err != nil {
					return nil, err
				}
				reply := &urMemberProposalsReply{Proposals: []*urMemberProposalReply{}}
				for _, proposal := range proposals {
					reply.Proposals = append(reply.Proposals, urMemberProposalReplyOf(proposal))
				}
				return reply, nil
			},
		},
		{
			Name:    urMethodAdminMemberCosign,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMemberCosignParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				proposalId, err := hex.DecodeString(params.ProposalId)
				if err != nil {
					return nil, sidecar.ErrMemberProposalUnknown
				}
				cosign, err := members.cosignMemberProposal(ctx, params.Network, proposalId, params.Effect)
				if cosign == nil || err != nil && !errors.Is(err, sidecar.ErrSidecarActPending) {
					return nil, err
				}
				return &urMemberCosignReply{
					EntryVersion: cosign.Entry.GetVersion(), Pending: cosign.Pending, Completes: cosign.Proposal.Completes(),
				}, nil
			},
		},
	}
}

// How many admins sign what comes after, as a plan and a proposal say it.
func urMemberAdminsLine(adminCount int, adminThreshold int) string {
	return fmt.Sprintf("  the team then has %d Owner(s) and Admin(s), and %d of them sign a change to them", adminCount, adminThreshold)
}

// A role change nothing was done for: the plan's line says what to do first.
var errUrMemberRoleInboxHeld = errors.New("nothing changed: the admin inbox or the Team's record would lose its keys with the role, or a repo what was moved into it, as a line above says; do what it says and run this again, or change the role all the same with --lose-inboxes")

// A change of roles that needs a paid seat where the Team has none free: nobody is asked, and nothing is signed.
func urMemberSeatsRefused(seats *urMemberSeats) error {
	return fmt.Errorf("nothing changed: %s", seats.Notice)
}

// The role change's plan, as the terminal shows it before the person answers.
func urMemberRolePlanLines(plan *urMemberRolePlanReply) []string {
	lines := []string{fmt.Sprintf("change member %s from %s to %s", plan.MemberId, plan.Role, plan.NewRole)}
	if plan.AdminSet {
		lines = append(lines, urMemberAdminsLine(plan.AdminCount, plan.AdminThreshold))
	}
	if 1 < plan.Signatures {
		lines = append(lines, fmt.Sprintf("  it takes %d of the admins' signatures, this device's the first; the rest approve it", plan.Signatures))
	}
	for _, inbox := range plan.Inboxes {
		lines = append(lines, "  "+inbox.Notice)
	}
	return lines
}

// ur admin members role: the plan on the terminal, and on a yes the signature.
func runUrAdminMemberRole(ctx context.Context, cli *urCli, options docopt.Opts) error {
	text, _ := options.String("<member_id>")
	memberId, err := sidecar.ParseId(text)
	if err != nil {
		return fmt.Errorf("a member is its member_id: %q", text)
	}
	word, _ := options.String("<role>")
	network := urOptionString(options, "--network")
	params := &urMemberRoleParams{Network: network, MemberId: memberId, Role: word}
	plan := &urMemberRolePlanReply{}
	if err := cli.callDaemon(ctx, urMethodAdminMemberRolePlan, params, false, plan); err != nil {
		return err
	}
	if plan.Seats != nil {
		return urMemberSeatsRefused(plan.Seats)
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	for _, line := range urMemberRolePlanLines(plan) {
		fmt.Fprintln(tty, line)
	}
	tty.Close()
	question := "change the role?"
	if slices.ContainsFunc(plan.Inboxes, func(inbox *urMemberRevokeInbox) bool { return inbox.Holds }) {
		if !urOptionBool(options, "--lose-inboxes") {
			return errUrMemberRoleInboxHeld
		}
		params.LoseInboxes = true
		question = "change the role and lose what the admin inbox holds?"
		if urHeldForMore(plan.Inboxes) {
			question = "change the role and lose what the lines above name?"
		}
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	act := &urMemberRevokeActReply{}
	if err := cli.callDaemon(ctx, urMethodAdminMemberRole, params, true, act); err != nil {
		return err
	}
	switch {
	case act.ProposalId != "":
		cli.printf("the change is proposed: another Owner or Admin runs ur approve %s\n", act.ProposalId)
		urPrintProposalWaits(ctx, cli, network, act.ProposalId)
	case act.Pending:
		cli.printf("signed: the network's answer was lost, so the same statement is sent again until it lands\n")
	default:
		cli.printf("member %s is %s, at entry %d\n", memberId, plan.NewRole, act.EntryVersion)
	}
	return nil
}

// What a proposal does, in one line.
func urMemberMovesText(proposal *urMemberProposalReply) string {
	texts := []string{}
	for _, move := range proposal.Moves {
		if move.NewRole == "" {
			texts = append(texts, fmt.Sprintf("remove member %s (%s)", move.MemberId, move.Role))
		} else {
			texts = append(texts, fmt.Sprintf("member %s from %s to %s", move.MemberId, move.Role, move.NewRole))
		}
	}
	return strings.Join(texts, ", ")
}

// The changes to the Team's people this device may sign, for ur approve's list.
func urPendingMemberProposals(ctx context.Context, cli *urCli, network string) ([]*urMemberProposalReply, error) {
	reply := &urMemberProposalsReply{}
	if err := cli.callDaemon(ctx, urMethodAdminMemberProposals, &urMemberProposalsParams{Network: network}, false, reply); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(reply.Proposals, func(proposal *urMemberProposalReply) bool { return !proposal.MaySign }), nil
}

// A proposal's lines, as the terminal shows them before the person answers.
func urMemberProposalLines(proposal *urMemberProposalReply) []string {
	lines := []string{"A proposal to change the team's people: " + urMemberMovesText(proposal)}
	if slices.ContainsFunc(proposal.Moves, func(move *urMemberRoleMove) bool { return move.NewRole == "" }) {
		lines = append(lines, "  a removed member's devices are revoked with them")
	}
	for _, inbox := range proposal.Inboxes {
		lines = append(lines, "  "+inbox.Notice)
	}
	lines = append(lines, urMemberAdminsLine(proposal.AdminCount, proposal.AdminThreshold))
	signers := []string{}
	for _, signer := range proposal.SignedBy {
		signers = append(signers, signer.String())
	}
	lines = append(lines, fmt.Sprintf("  proposed at entry %d, signed so far by %s: %d of the %d it takes",
		proposal.ProposedAt, strings.Join(signers, ", "), len(signers), proposal.Signatures))
	if proposal.Windowed {
		lines = append(lines, "  a recovery key signed it, so it lands no sooner than 72 hours after that")
	}
	lines = append(lines, fmt.Sprintf("  it expires unsigned at %s", time.UnixMilli(proposal.NotAfterMs).UTC().Format(time.RFC3339)))
	if proposal.Presence {
		lines = append(lines, "  the authenticator then asks for biometry, a passcode or a touch")
	}
	return lines
}

// ur approve <proposal_id> for a change to the Team's people; found false for an id none of them has, nothing done.
func runUrApproveMemberProposal(ctx context.Context, cli *urCli, network string, proposalIdText string) (found bool, err error) {
	reply := &urMemberProposalsReply{}
	if err := cli.callDaemon(ctx, urMethodAdminMemberProposals, &urMemberProposalsParams{Network: network}, false, reply); err != nil {
		return false, err
	}
	var proposal *urMemberProposalReply
	for _, open := range reply.Proposals {
		if open.ProposalId == proposalIdText {
			proposal = open
		}
	}
	if proposal == nil {
		return false, nil
	}
	if !proposal.MaySign {
		return true, sidecar.ErrMemberProposalSigner
	}
	if proposal.Seats != nil {
		return true, urMemberSeatsRefused(proposal.Seats)
	}
	tty, err := cli.openTty()
	if err != nil {
		return true, fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	for _, line := range urMemberProposalLines(proposal) {
		fmt.Fprintln(tty, line)
	}
	tty.Close()
	confirmed, err := confirmOnTty(cli, "Approve the change?")
	if err != nil {
		return true, err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return true, nil
	}
	cosigned := &urMemberCosignReply{}
	params := &urMemberCosignParams{Network: network, ProposalId: proposalIdText, Effect: proposal.Effect}
	if err := cli.callDaemon(ctx, urMethodAdminMemberCosign, params, true, cosigned); err != nil {
		return true, err
	}
	switch {
	case cosigned.Pending:
		cli.printf("signed: the network's answer was lost, so the same statement is sent again until it lands\n")
	case cosigned.Completes:
		cli.printf("proposal %s: approved at entry %d\n", proposalIdText, cosigned.EntryVersion)
	default:
		cli.printf("proposal %s: signed at entry %d; it still waits for another Owner or Admin\n", proposalIdText, cosigned.EntryVersion)
		urPrintProposalWaits(ctx, cli, network, proposalIdText)
	}
	return true, nil
}
