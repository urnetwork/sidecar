// ur approve (§16.16, D-CORE-13, CORE-M2-04): lists what waits for this device's decision, or decides one after the
// person confirms on /dev/tty, never through MCP. An admission or an admission alarm prints its safety number first,
// for the person to compare with the one the other device shows (§5.6's genesis row). On a computer in several networks
// each of them is asked, and a decision goes to the item's (approve_networks.go). The daemon serves three control
// methods: approvals.list, approvals.revoke_plan, and approvals.decide, a Confirm method, so it runs only from a
// confirmed control call. §16's request kind (MCP-M3-07, cmd_approve_request.go) rides the same command, dispatched
// by kind: an id that is no authority item is a request's, and ur approve cancel <id> cancels an approval.
// --network names one of them to ask alone. A call of a method that names none, where the daemon hosts several, is refused
// with the networks to choose from (namedSidecar).
//
// CORE-M3-04 (D-CORE-20; FS-98, FS-124's CLI cases) adds:
//
//	ur approve <proposal_id>   a revocation proposal's 64 hex digits, as `ur devices revoke` printed them on the
//	                           proposing device: prints the proposal's plan on the terminal, and after the person's yes
//	                           signs this device's AuthorityCosign (the root's devices.proposal and devices.cosign).
//	                           A proposal is approved or left to expire, so --deny and --revoke take none. The id of a
//	                           change of the Team, as `ur admin members role` or remove printed it, is signed the same
//	                           way as by ur admin changes sign (cmd_admin_role.go), and the list names each such change
//	                           this device may sign
//	--revoke                   an alarm's revoke answer prints the plan it signs first (PreviewApprovalRevoke): a
//	                           compromise revocation of the alarm's device from the alarm's entry
//
// CORE-M6-04 (§7.10's cleanup row) adds the cleanup kind's revoke: the list it signs printed first, each page Worker
// with its admission time from the rows and its leaf's last change where this device shows one (the root's
// PreviewCleanup, behind approvals.cleanup_list), the daemon keeping that list as the one the revoke may sign.
//
// An admission an Owner, Admin or IT admin's device may answer is a colleague's as well (owner decisions 110, 112). One
// that takes several admins prints how many have signed, and waits for the others once this device's member has. An app
// on this daemon opens the item of a device that waits with approvals.open, a Confirm method that signs nothing, and so
// does
//
//	ur approve device <sidecar_id>   a phone, or another computer, of this member that was set up and waits to be let
//	                                 in: opens its item, then asks as ur approve <approval_id> does, which names a
//	                                 browser that says it is one. One that doesn't can't be told from a computer, so
//	                                 it always says what a yes gives, and that a browser takes ur approve browser,
//	                                 which names the page's access
//
// Every decision here runs under the daemon's presence prompt where the log covers what it signs (§5.6's presence
// countersignature): a host with no authenticator, or a refused check, signs nothing.

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The control methods ur approve calls.
const (
	urMethodApprovalsList          = sidecar.DaemonMethodApprovalsList
	urMethodApprovalsOpen          = "approvals.open"
	urMethodApprovalsDecide        = "approvals.decide"
	urMethodApprovalsRevokePlan    = "approvals.revoke_plan"
	urMethodApprovalsCleanupList   = "approvals.cleanup_list"
	urMethodApprovalsCleanupRevoke = "approvals.cleanup_revoke"
)

func init() {
	registerUrCommand(&urCommand{
		name:    "approve",
		usage:   "  ur approve [<approval_id>] [--deny | --revoke] [--uses=<n>] [--events=<n,...>] [--network=<network>]\n  ur approve cancel <approval_id> [--network=<network>]\n  ur approve device <sidecar_id> [--network=<network>]\n  ur approve login <code> [--network=<name>]\n  ur approve browser <sidecar_id> [--member-device] [--network=<network>]\n  ur approve burner <sidecar_id> <mailbox_repo_id> --for=<duration> [--network=<network>]",
		summary: "list what waits for this device's decision, or decide one on the terminal",
		run:     runUrApprove,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urApproveMethods)
}

// What the approve methods act on: a daemon target that runs a Sidecar. network is the one a call names (namedSidecar).
type urApprovalsTarget interface {
	pendingApprovals(ctx context.Context, network string) ([]*sidecar.SidecarApprovalItem, error)
	decideApproval(ctx context.Context, network string, approvalId sidecar.Id, decision string) error
	// The plan an item's revoke answer signs.
	approvalRevokePlan(ctx context.Context, network string, approvalId sidecar.Id) (*sidecar.DeviceRevokePlan, error)
}

func (self *urDaemonNetwork) pendingApprovals(ctx context.Context, network string) ([]*sidecar.SidecarApprovalItem, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	return running.PendingApprovals()
}

// A confirmed control call, the person having answered on /dev/tty. Where the log covers what the decision signs, an
// admission, an OwnerConfirm, a veto or a revocation, the act runs the daemon's presence prompt (presenceCheck): with
// no authenticator on this host it signs nothing.
func (self *urDaemonNetwork) decideApproval(ctx context.Context, network string, approvalId sidecar.Id, decision string) error {
	running, err := self.namedSidecar(network)
	if err != nil {
		return err
	}
	return running.DecideApproval(ctx, approvalId, decision, sidecar.SidecarActConfirmed, self.presenceCheck(ctx, running))
}

func (self *urDaemonNetwork) approvalRevokePlan(ctx context.Context, network string, approvalId sidecar.Id) (*sidecar.DeviceRevokePlan, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	return running.PreviewApprovalRevoke(ctx, approvalId)
}

// What a target answers of §7.10's cleanup, beside the approvals: the list a cleanup item's revoke signs, which the
// Sidecar keeps as the one shown. Optional: a target without it serves no approvals.cleanup_list.
type urCleanupTarget interface {
	approvalCleanupList(ctx context.Context, network string, approvalId sidecar.Id) (*sidecar.SidecarCleanupList, error)
	// A confirmed control call: the revoke of the list shown, with what it signed.
	approvalCleanupRevoke(ctx context.Context, network string, approvalId sidecar.Id) (*sidecar.SidecarCleanupRevocation, error)
}

func (self *urDaemonNetwork) approvalCleanupList(ctx context.Context, network string, approvalId sidecar.Id) (*sidecar.SidecarCleanupList, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	return running.PreviewCleanup(ctx, approvalId)
}

// A confirmed control call, the person having answered on /dev/tty: the revoke runs the daemon's presence prompt where
// the log covers it, as decideApproval does.
func (self *urDaemonNetwork) approvalCleanupRevoke(ctx context.Context, network string, approvalId sidecar.Id) (*sidecar.SidecarCleanupRevocation, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	return running.RevokeCleanup(ctx, approvalId, sidecar.SidecarActConfirmed, self.presenceCheck(ctx, running))
}

// approvals.cleanup_revoke's reply: the Workers whose revocation the act signed, and the proposal_id, in hex, of each
// that awaits other AdminSet devices' cosigns.
type urCleanupRevokeReply struct {
	Revoked   []sidecar.Id `json:"revoked"`
	Proposals []string     `json:"proposals,omitempty"`
	Pending   bool         `json:"pending,omitempty"`
}

// One page Worker as approvals.cleanup_list answers it: ids, positions and times, never a secret.
type urCleanupWorker struct {
	SidecarId  sidecar.Id `json:"sidecar_id"`
	AdmittedAt uint64     `json:"admitted_at"`
	// ms since the epoch; 0 for none
	AdmittedTimeMs int64 `json:"admitted_time_ms,omitempty"`
	LastChangeMs   int64 `json:"last_change_ms,omitempty"`
	Signatures     int   `json:"signatures"`
}

// One member's part.
type urCleanupMember struct {
	MemberId sidecar.Id         `json:"member_id"`
	Workers  []*urCleanupWorker `json:"workers"`
}

// approvals.cleanup_list's reply.
type urCleanupListReply struct {
	AdmissionCount int                `json:"admission_count"`
	AdmissionCap   int                `json:"admission_cap"`
	Members        []*urCleanupMember `json:"members"`
	Presence       bool               `json:"presence,omitempty"`
}

// A list as the reply carries it.
func newUrCleanupListReply(list *sidecar.SidecarCleanupList) *urCleanupListReply {
	reply := &urCleanupListReply{AdmissionCount: list.AdmissionCount, AdmissionCap: list.AdmissionCap, Members: []*urCleanupMember{}, Presence: list.Presence}
	milliseconds := func(at time.Time) int64 {
		if at.IsZero() {
			return 0
		}
		return at.UnixMilli()
	}
	for _, member := range list.Members {
		listed := &urCleanupMember{MemberId: member.MemberId, Workers: []*urCleanupWorker{}}
		for _, worker := range member.Workers {
			listed.Workers = append(listed.Workers, &urCleanupWorker{
				SidecarId:      worker.SidecarId,
				AdmittedAt:     worker.AdmittedAt,
				AdmittedTimeMs: milliseconds(worker.AdmittedTime),
				LastChangeMs:   milliseconds(worker.LastChange),
				Signatures:     worker.Signatures,
			})
		}
		reply.Members = append(reply.Members, listed)
	}
	return reply
}

// approvals.list's items and reply (daemon_approval_requests.go).
type (
	urApprovalItem   = sidecar.DaemonApprovalItem
	urApprovalsReply = sidecar.DaemonApprovalsReply
)

// approvals.open's params: a device the network lists that no admission names, and whose it is said to be.
type urOpenAdmissionParams struct {
	Network   string     `json:"network,omitempty"`
	SidecarId sidecar.Id `json:"sidecar_id"`
	// the zero id for this device's own member
	MemberId sidecar.Id `json:"member_id"`
}

// approvals.open's reply: the item approvals.list then lists, with its safety number.
type urOpenAdmissionReply struct {
	ApprovalId sidecar.Id `json:"approval_id"`
}

// What a target answers of a waiting device beside the approvals. Optional: a target without it serves no
// approvals.open.
type urAdmissionTarget interface {
	openDeviceAdmission(ctx context.Context, sidecarId sidecar.Id, memberId sidecar.Id) (sidecar.Id, error)
}

func (self *urDaemonNetwork) openDeviceAdmission(ctx context.Context, sidecarId sidecar.Id, memberId sidecar.Id) (sidecar.Id, error) {
	running, err := self.approveSidecar(ctx)
	if err != nil {
		return sidecar.Id{}, err
	}
	if memberId == (sidecar.Id{}) {
		own, ok := running.OwnMemberId()
		if !ok {
			return sidecar.Id{}, sidecar.ErrSidecarActNoAuthority
		}
		memberId = own
	}
	return running.OpenDeviceAdmission(ctx, sidecarId, memberId)
}

// What a target answers of the devices that wait: Sidecar.AdmissionClaims. Optional: a target without it lists items that
// say nothing of theirs.
type urAdmissionClaimsTarget interface {
	admissionClaims(ctx context.Context, items []*sidecar.SidecarApprovalItem) map[sidecar.Id]sidecar.SidecarAdmissionClaims
}

func (self *urDaemonNetwork) admissionClaims(ctx context.Context, items []*sidecar.SidecarApprovalItem) map[sidecar.Id]sidecar.SidecarAdmissionClaims {
	running, err := self.approveSidecar(ctx)
	if err != nil {
		return nil
	}
	return running.AdmissionClaims(ctx, items)
}

// What a target answers of the browsers that letting one in signs out: Sidecar.AdmissionSignsOut. Optional: with a target
// without it nothing is said of them, and none is signed out.
type urAdmissionSignsOutTarget interface {
	admissionSignsOut(ctx context.Context, items []*sidecar.SidecarApprovalItem) map[sidecar.Id]*sidecar.SidecarSignsOut
}

func (self *urDaemonNetwork) admissionSignsOut(ctx context.Context, items []*sidecar.SidecarApprovalItem) map[sidecar.Id]*sidecar.SidecarSignsOut {
	running, err := self.approveSidecar(ctx)
	if err != nil {
		return nil
	}
	return running.AdmissionSignsOut(ctx, items)
}

// What a target answers of the sign-ins that a revoke answer ends: Sidecar.ApprovalSignOuts. Optional, as
// urAdmissionClaimsTarget is.
type urApprovalSignOutsTarget interface {
	approvalSignOuts(ctx context.Context, items []*sidecar.SidecarApprovalItem) map[sidecar.Id]string
}

func (self *urDaemonNetwork) approvalSignOuts(ctx context.Context, items []*sidecar.SidecarApprovalItem) map[sidecar.Id]string {
	running, err := self.approveSidecar(ctx)
	if err != nil {
		return nil
	}
	return running.ApprovalSignOuts(ctx, items)
}

// approvals.decide's params.
type urDecideParams struct {
	Network    string     `json:"network,omitempty"`
	ApprovalId sidecar.Id `json:"approval_id"`
	Decision   string     `json:"decision"`
	// the browsers that the person was shown as signed out by it, empty for none; absent, it signs out nobody
	SignsOut *[]sidecar.Id `json:"signs_out,omitempty"`
}

// approvals.revoke_plan's params, and those of the cleanup's two methods.
type urApprovalRevokePlanParams struct {
	Network    string     `json:"network,omitempty"`
	ApprovalId sidecar.Id `json:"approval_id"`
}

// approvals.revoke_plan's reply: the plan, or §5.6's refusal.
type urApprovalRevokePlanReply struct {
	Plan    *sidecar.DaemonDeviceRevokePlan `json:"plan,omitempty"`
	Refusal *sidecar.DaemonDeviceRefusal    `json:"refusal,omitempty"`
}

// The approve methods over target, when it runs a Sidecar.
func urApproveMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	approvals, ok := target.(urApprovalsTarget)
	if !ok {
		return nil
	}
	methods := []*sidecar.DaemonMethod{
		sidecar.DaemonApprovalListMethod(approvals.pendingApprovals,
			// ctx names the call's network (urApproveNetworkMethods)
			func(ctx context.Context, network string, items []*sidecar.SidecarApprovalItem) map[sidecar.Id]sidecar.SidecarAdmissionClaims {
				if claimed, ok := target.(urAdmissionClaimsTarget); ok {
					return claimed.admissionClaims(ctx, items)
				}
				return nil
			},
			func(ctx context.Context, network string, items []*sidecar.SidecarApprovalItem) map[sidecar.Id]*sidecar.SidecarSignsOut {
				if signing, ok := target.(urAdmissionSignsOutTarget); ok {
					return signing.admissionSignsOut(ctx, items)
				}
				return nil
			},
			func(ctx context.Context, network string, items []*sidecar.SidecarApprovalItem) map[sidecar.Id]string {
				if asked, ok := target.(urApprovalSignOutsTarget); ok {
					return asked.approvalSignOuts(ctx, items)
				}
				return nil
			}),
		{
			Name: urMethodApprovalsRevokePlan,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urApprovalRevokePlanParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, errors.New("a revoke plan takes an approval id")
				}
				plan, err := approvals.approvalRevokePlan(ctx, params.Network, params.ApprovalId)
				var revokeError *sidecar.DeviceRevokeError
				if errors.As(err, &revokeError) {
					return &urApprovalRevokePlanReply{Refusal: &sidecar.DaemonDeviceRefusal{Code: revokeError.Code, Position: revokeError.Position}}, nil
				}
				if err != nil {
					return nil, err
				}
				return &urApprovalRevokePlanReply{Plan: sidecar.NewDaemonDeviceRevokePlan(plan)}, nil
			},
		},
		{
			Name:    urMethodApprovalsDecide,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urDecideParams{}
				if err := decodeUrParams(call, params); err != nil || params.Decision == "" {
					return nil, errors.New("a decision takes an approval id and a decision")
				}
				if params.SignsOut != nil {
					ctx = sidecar.WithSignsOutShown(ctx, *params.SignsOut)
				}
				return urDecideAnswer(approvals.decideApproval(call.WithDeviceUnlock(ctx, ctx), params.Network, params.ApprovalId, params.Decision))
			},
		},
	}
	if admissions, ok := target.(urAdmissionTarget); ok {
		methods = append(methods, &sidecar.DaemonMethod{
			// it signs nothing, but a person asks for it, so no agent puts a device before them
			Name:    urMethodApprovalsOpen,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urOpenAdmissionParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, errors.New("an admission takes a sidecar id and a member id")
				}
				approvalId, err := admissions.openDeviceAdmission(ctx, params.SidecarId, params.MemberId)
				if err != nil {
					return nil, err
				}
				return &urOpenAdmissionReply{ApprovalId: approvalId}, nil
			},
		})
	}
	if cleanups, ok := target.(urCleanupTarget); ok {
		methods = append(methods, &sidecar.DaemonMethod{
			Name: urMethodApprovalsCleanupList,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urApprovalRevokePlanParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, errors.New("a cleanup list takes an approval id")
				}
				list, err := cleanups.approvalCleanupList(ctx, params.Network, params.ApprovalId)
				if err != nil {
					return nil, err
				}
				return newUrCleanupListReply(list), nil
			},
		}, &sidecar.DaemonMethod{
			Name:    urMethodApprovalsCleanupRevoke,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urApprovalRevokePlanParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, errors.New("a cleanup revoke takes an approval id")
				}
				revocation, err := cleanups.approvalCleanupRevoke(ctx, params.Network, params.ApprovalId)
				if revocation == nil {
					return nil, err
				}
				reply := &urCleanupRevokeReply{Revoked: revocation.Revoked, Pending: revocation.Pending}
				for _, workerId := range revocation.Revoked {
					if proposalId, ok := revocation.Proposals[workerId]; ok {
						reply.Proposals = append(reply.Proposals, hex.EncodeToString(proposalId))
					}
				}
				return reply, err
			},
		})
	}
	return urApproveNetworkMethods(methods)
}

// Lists the items, or decides the one named.
func runUrApprove(ctx context.Context, cli *urCli, options docopt.Opts) error {
	if urOptionBool(options, "device") {
		return runUrApproveDevice(ctx, cli, options)
	}
	if urOptionBool(options, "browser") || urOptionBool(options, "burner") {
		return runUrApproveBrowser(ctx, cli, options)
	}
	if urOptionBool(options, "cancel") {
		return runUrApproveCancel(ctx, cli, options)
	}
	if urOptionBool(options, "login") {
		return runUrApproveLogin(ctx, cli, options)
	}
	approvalIdText, _ := options.String("<approval_id>")
	if proposalId, err := hex.DecodeString(approvalIdText); err == nil && len(proposalId) == sha256.Size {
		// §7.9's proposal_id, never an approval id's form
		return runUrApproveProposal(ctx, cli, approvalIdText, options)
	}
	networks := urApproveNetworksOf(ctx, cli, options)
	if approvalIdText == "" {
		return listUrApprovals(ctx, cli, networks)
	}
	approvalId, err := sidecar.ParseId(approvalIdText)
	if err != nil {
		return fmt.Errorf("%q is not an approval id", approvalIdText)
	}
	items, err := urPendingApprovals(ctx, cli, networks)
	if err != nil && len(networks) == 1 {
		return err
	}
	index := slices.IndexFunc(items, func(item *urApprovalItem) bool { return item.ApprovalId == approvalId })
	if index < 0 {
		if err != nil {
			fmt.Fprintf(cli.stderr, "ur approve: not every network's approvals can be listed now: %s\n", urErrorText(err))
		}
		// no authority item: a request's, dispatched by kind
		return runUrApproveRequest(ctx, cli, approvalId, options)
	}
	item := items[index]
	if item.Kind == sidecar.SidecarApprovalProposal {
		return runUrApproveOwnProposal(ctx, cli, item.Network, item)
	}
	decision := sidecar.SidecarDecisionApprove
	if deny, _ := options.Bool("--deny"); deny {
		decision = sidecar.SidecarDecisionDeny
	}
	if revoke, _ := options.Bool("--revoke"); revoke {
		decision = sidecar.SidecarDecisionRevoke
	}
	return decideUrApproval(ctx, cli, item, decision)
}

// Lists what waits, by network where there are several. One that can't be asked is told on stderr, and the others list.
func listUrApprovals(ctx context.Context, cli *urCli, networks []string) error {
	if len(networks) == 1 {
		return listUrNetworkApprovals(ctx, cli, networks[0])
	}
	errs := []error{}
	for _, network := range networks {
		cli.printf("network %s\n", network)
		err := listUrNetworkApprovals(ctx, cli, network)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			errs = append(errs, urApproveNetworkError(network, err))
			fmt.Fprintf(cli.stderr, "ur approve: what waits in network %s can't be listed now: %s\n", network, urErrorText(err))
		}
	}
	if len(errs) == len(networks) {
		return errors.Join(errs...)
	}
	return nil
}

func listUrNetworkApprovals(ctx context.Context, cli *urCli, network string) error {
	// the invited people's devices, which api alone knows of until this device has read them
	joinsErr := cli.callDaemon(ctx, sidecar.DaemonMethodMembersJoinsRead, &sidecar.DaemonMembersParams{Network: network}, false, &sidecar.DaemonMembersJoinsTakeReply{})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	items, err := urPendingApprovals(ctx, cli, []string{network})
	if err != nil {
		return err
	}
	if joinsErr != nil {
		fmt.Fprintf(cli.stderr, "ur approve: devices of people you invited can't be listed now: %s\n", joinsErr)
	}
	requests, requestsErr := urPendingRequests(ctx, cli, []string{network})
	waiting, err := urWaitingDevices(ctx, cli, network)
	if err != nil {
		return err
	}
	// one whose item is open is listed by it
	waiting = slices.DeleteFunc(waiting, func(device *sidecar.SidecarWaitingDevice) bool {
		return slices.ContainsFunc(items, func(item *urApprovalItem) bool {
			return item.SidecarId != nil && *item.SidecarId == device.SidecarId
		})
	})
	changes, changesErr := urTeamChangesToSign(ctx, cli, network)
	if len(items) == 0 && len(requests) == 0 && len(waiting) == 0 && len(changes) == 0 {
		cli.printf("nothing waits for this device's decision\n")
	}
	for _, item := range items {
		if item.Kind == sidecar.SidecarApprovalProposal {
			// it asks nothing: the act this device's person signed waits for others, or ended
			cli.printf("%s  %s\n", item.ApprovalId, sidecar.HarnessSanitizeLine(item.Text))
			continue
		}
		cli.printf("%s  %s%s  %s\n", item.ApprovalId, item.Kind, urApprovalSubject(item), urApprovalDecisions(item))
		if item.Refused {
			until := "the recovered device is revoked"
			if item.SidecarId == nil {
				until = "what it changed is undone"
			}
			cli.printf("  this device refuses that recovery, which a veto was signed against, and follows the network no further until %s\n", until)
		}
	}
	printUrWaitingDevices(cli, waiting)
	urPrintRequests(cli, requests)
	for _, change := range changes {
		cli.printf("%s  a change of the team  approve\n", change.proposalId)
		for _, line := range change.does {
			cli.printf("  %s\n", sidecar.ApprovalPrintable(line))
		}
	}
	if requestsErr != nil {
		fmt.Fprintf(cli.stderr, "ur approve: the requests did not list: %s\n", sidecar.HarnessSanitizeLine(requestsErr.Error()))
	}
	if changesErr != nil {
		fmt.Fprintf(cli.stderr, "ur approve: the changes of the team did not list: %s\n", sidecar.HarnessSanitizeLine(changesErr.Error()))
	}
	return nil
}

// The networks ur approve asks: the one --network names, and else each of this computer (urApproveNetworks).
func urApproveNetworksOf(ctx context.Context, cli *urCli, options docopt.Opts) []string {
	if network := urOptionString(options, "--network"); network != "" {
		return []string{network}
	}
	return urApproveNetworks(ctx, cli)
}

// A change of the Team that waits for this computer's signature: its proposal's id, and what it does.
type urTeamChangeToSign struct {
	proposalId string
	does       []string
}

// The changes of network's Team that this computer may sign and has not (cmd_admin_role.go), for ur approve's list.
func urTeamChangesToSign(ctx context.Context, cli *urCli, network string) ([]*urTeamChangeToSign, error) {
	access, err := cli.teamAccess(ctx, network)
	if err != nil {
		return nil, err
	}
	names, changes := newUrTeamNames(access, nil), []*urTeamChangeToSign{}
	for _, proposal := range access.Proposals {
		if proposal == nil || proposal.Signed || !proposal.MaySign || !slices.Contains(urTeamSignedHere, proposal.Change) {
			continue
		}
		if does, said := names.proposalLines(proposal, nil, false); said {
			changes = append(changes, &urTeamChangeToSign{proposalId: proposal.ProposalId, does: does})
		}
	}
	return changes, nil
}

// ur approve <proposal_id> for a change of the Team, as ur admin changes sign takes it, in the network it waits in. errs
// is what the networks answered instead of a device's proposal of that id.
func runUrApproveTeamChange(ctx context.Context, cli *urCli, options docopt.Opts, proposalId string, errs []error) error {
	revocationsRead := len(errs) == 0
	for _, network := range urApproveNetworksOf(ctx, cli, options) {
		access, err := cli.teamAccess(ctx, network)
		if err != nil {
			errs = append(errs, urApproveNetworkError(network, err))
			continue
		}
		waits := func(proposal *sidecar.TeamAccessProposal) bool {
			return proposal != nil && proposal.ProposalId == proposalId
		}
		if slices.ContainsFunc(access.Proposals, waits) {
			return runUrAdminChangeSign(ctx, cli, docopt.Opts{"<change>": proposalId}, network)
		}
	}
	switch err := errors.Join(errs...); {
	case err != nil && revocationsRead:
		return fmt.Errorf("no open revocation proposal has that id, and the changes to the team's people did not list: %w", err)
	case err != nil:
		return err
	}
	return errors.New("no open proposal has that id: it was approved, it expired, or this device has not read it yet")
}

// ur approve device <sidecar_id>: opens the item of a device of this member that waits to be let in, and asks for it. A
// no leaves the item in ur approve's list. The first device of somebody this device invited has an item of its own, which
// lets it in under that person's name: it is asked for instead, and says whose it is.
func runUrApproveDevice(ctx context.Context, cli *urCli, options docopt.Opts) error {
	sidecarId, err := sidecar.ParseId(urOptionString(options, "<sidecar_id>"))
	if err != nil || sidecarId == (sidecar.Id{}) {
		return errors.New("supply the sidecar ID of the device that waits")
	}
	// nothing opens for a command that can't ask
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	network, err := urWaitingDeviceNetwork(ctx, cli, urApproveNetworksOf(ctx, cli, options), sidecarId)
	if err != nil {
		return err
	}
	if invited := urInvitedDevice(ctx, cli, network, sidecarId); invited != nil {
		return decideUrApproval(ctx, cli, invited, sidecar.SidecarDecisionApprove)
	}
	opened := &urOpenAdmissionReply{}
	if err := cli.callDaemon(ctx, urMethodApprovalsOpen, &urOpenAdmissionParams{Network: network, SidecarId: sidecarId}, true, opened); err != nil {
		return err
	}
	items, err := urPendingApprovals(ctx, cli, []string{network})
	if err != nil {
		return err
	}
	index := slices.IndexFunc(items, func(item *urApprovalItem) bool { return item.ApprovalId == opened.ApprovalId })
	if index < 0 {
		// another device was faster
		return errors.New("the device waits no more: ur devices lists it once it is let in")
	}
	fmt.Fprintf(tty, "Once approved, it is a device of yours like this one: it reads what you read, and can let in others.\n"+
		"Approve only a phone or a computer. For a browser, answer no and run ur approve browser %s.\n", sidecarId)
	return decideUrApproval(ctx, cli, items[index], sidecar.SidecarDecisionApprove)
}

// The item of sidecarId where it is the first device of somebody this device invited, nil for any other. What can't be read
// now is none: the daemon then opens nothing for a device that it knows to be somebody else's (Sidecar.OpenDeviceAdmission).
func urInvitedDevice(ctx context.Context, cli *urCli, network string, sidecarId sidecar.Id) *urApprovalItem {
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodMembersJoinsRead, &sidecar.DaemonMembersParams{Network: network}, false, &sidecar.DaemonMembersJoinsTakeReply{}); err != nil {
		return nil
	}
	items, err := urPendingApprovals(ctx, cli, []string{network})
	if err != nil {
		return nil
	}
	index := slices.IndexFunc(items, func(item *urApprovalItem) bool {
		return item.Invite != nil && item.SidecarId != nil && *item.SidecarId == sidecarId
	})
	if index < 0 {
		return nil
	}
	return items[index]
}

// Shows item on the terminal, asks, and sends decision for a yes.
func decideUrApproval(ctx context.Context, cli *urCli, item *urApprovalItem, decision string) error {
	if text := urApprovalRefusalTexts[item.RefusalId]; text != "" && decision == sidecar.SidecarDecisionApprove {
		return errors.New(text)
	}
	if len(item.Decisions) == 0 {
		return fmt.Errorf("%s of %s waits for other admins: %s", item.Kind, item.ApprovalId, urApprovalDecisions(item))
	}
	if !slices.Contains(item.Decisions, decision) {
		return fmt.Errorf("this device may answer %s only with %s", item.Kind, strings.Join(item.Decisions, " or "))
	}

	// a cleanup's revoke signs the list shown: it is read before the person confirms, and the daemon keeps it
	var cleanupList *urCleanupListReply
	if decision == sidecar.SidecarDecisionRevoke && item.Kind == sidecar.SidecarApprovalCleanup {
		cleanupList = &urCleanupListReply{}
		if err := cli.callDaemon(ctx, urMethodApprovalsCleanupList, &urApprovalRevokePlanParams{Network: item.Network, ApprovalId: item.ApprovalId}, false, cleanupList); err != nil {
			return err
		}
	}
	// a revoke answer signs a compromise revocation: its plan is read before the person confirms
	var revokePlan *sidecar.DaemonDeviceRevokePlan
	if decision == sidecar.SidecarDecisionRevoke && cleanupList == nil {
		planReply := &urApprovalRevokePlanReply{}
		if err := cli.callDaemon(ctx, urMethodApprovalsRevokePlan, &urApprovalRevokePlanParams{Network: item.Network, ApprovalId: item.ApprovalId}, false, planReply); err != nil {
			return err
		}
		if planReply.Refusal != nil {
			return urDeviceRefusalError(planReply.Refusal)
		}
		revokePlan = planReply.Plan
	}

	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	printUrApproveNetwork(tty, item.Network)
	fmt.Fprintf(tty, "%s%s\n", item.Kind, urApprovalSubject(item))
	if cleanupList != nil {
		urPrintCleanupList(tty, cleanupList)
	}
	if revokePlan != nil {
		fmt.Fprintf(tty, "Revoking it signs a compromise revocation of device %s from entry %d:\n", revokePlan.SidecarId, revokePlan.SinceN)
		for _, planItem := range revokePlan.Items {
			fmt.Fprintln(tty, urDeviceRevokeItemLine(planItem))
		}
		urPrintVoidedBindingNote(tty, revokePlan.Items)
		urPrintRevokeLoses(tty, revokePlan.Loses, urRevokeLosesAlarm)
		urPrintRevokeSignOut(tty, revokePlan)
		urPrintInboxNote(tty, revokePlan.Items)
		urPrintMovedRepoNote(tty, revokePlan.Items)
		if 1 < revokePlan.Signatures {
			fmt.Fprintf(tty, "  it takes %d admins: this signs the proposal and suspends the device at once\n", revokePlan.Signatures)
		}
	}
	if item.Invite != nil {
		fmt.Fprintln(tty, urApprovalInviteLine(item.Invite, decision))
	}
	for _, line := range urApprovalRecoveryLines(item) {
		fmt.Fprintln(tty, line)
	}
	if item.ClaimedDeviceName != "" && item.Kind == sidecar.SidecarApprovalRecoveryWindow {
		fmt.Fprintf(tty, "The device says its name is %s.\n", sidecar.ApprovalPrintable(item.ClaimedDeviceName))
	} else if item.ClaimedDeviceName != "" {
		fmt.Fprintf(tty, "It says its name is %s. Only the safety number shows which device it is.\n", sidecar.ApprovalPrintable(item.ClaimedDeviceName))
	}
	if item.Browser && decision == sidecar.SidecarDecisionApprove {
		fmt.Fprintln(tty, sidecar.ApprovalBrowserMeaning().Text)
	}
	if decision == sidecar.SidecarDecisionApprove {
		urPrintSignsOut(tty, item.SignsOut)
	}
	if item.SafetyNumber != "" && decision == sidecar.SidecarDecisionApprove {
		fmt.Fprintf(tty, "Compare this safety number with the one the device shows. Approve only if every digit matches:\n%s\n", sidecar.FormatSafetyNumber(item.SafetyNumber))
	}
	if 1 < item.SignaturesNeeded && decision == sidecar.SidecarDecisionApprove {
		fmt.Fprintf(tty, "  it takes %d admins, %d signed so far\n", item.SignaturesNeeded, item.SignatureCount)
	}
	tty.Close()
	question := decision + " it?"
	if revokePlan != nil && revokePlan.Loses != nil {
		question = "revoke it, and never open these files again?"
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	if cleanupList != nil {
		reply := &urCleanupRevokeReply{}
		if err := cli.callDaemonPresence(ctx, urMethodApprovalsCleanupRevoke, &urApprovalRevokePlanParams{Network: item.Network, ApprovalId: item.ApprovalId}, reply); err != nil {
			return err
		}
		if revoked := len(reply.Revoked) - len(reply.Proposals); 0 < revoked || len(reply.Proposals) == 0 {
			cli.printf("%s: revoked %d page Workers\n", item.ApprovalId, revoked)
		}
		if 0 < len(reply.Proposals) {
			cli.printf("%s: %d page Workers wait for another Owner or Admin, and stay admitted until then\n", item.ApprovalId, len(reply.Proposals))
		}
		for _, proposalId := range reply.Proposals {
			cli.printf("authority_pending: revoked once another admin's device runs\n  ur approve %s\n", proposalId)
		}
		if reply.Pending {
			cli.printf("signed, but the network hasn't confirmed it yet: this computer sends it again by itself until it has\n")
		}
		return nil
	}
	if revokePlan != nil && revokePlan.Loses != nil {
		// the alarm's own answer signs no plan that loses files: this is the one that was shown, and it decides the alarm
		reply := &sidecar.DaemonDevicesRevokeReply{}
		params := &sidecar.DaemonDevicesRevokeParams{Network: item.Network, PlanId: revokePlan.PlanId, Loses: revokePlan.Loses.Digest}
		if err := cli.callDaemonPresence(ctx, sidecar.DaemonMethodDevicesRevoke, params, reply); err != nil {
			return cli.unansweredError(ctx, err, "ur devices shows whether the device is revoked")
		}
		return urPrintDeviceRevoked(ctx, cli, item.Network, revokePlan, reply)
	}
	params := &urDecideParams{Network: item.Network, ApprovalId: item.ApprovalId, Decision: decision}
	if decision == sidecar.SidecarDecisionApprove {
		shown := item.SignsOut.Ids()
		params.SignsOut = &shown
	}
	pending, err := decideUrOnDaemon(ctx, cli, 0, urMethodApprovalsDecide, params)
	if err != nil {
		return err
	}
	if pending {
		cli.printf("%s: signed, but the network hasn't confirmed it yet: this computer sends it again by itself until it has\n", item.ApprovalId)
		return nil
	}
	if revokePlan != nil && 1 < revokePlan.Signatures {
		// signed here, and no revocation until the others sign
		waits := urOwnProposal(ctx, cli, item.Network, func(listed *urApprovalItem) bool {
			return listed.Outcome == sidecar.SidecarProposalWaiting && listed.SidecarId != nil && *listed.SidecarId == revokePlan.SidecarId
		})
		cli.printf("%s: signed, and device %s is suspended until another Owner or Admin signs too\n", item.ApprovalId, revokePlan.SidecarId)
		urPrintOwnProposal(cli, waits)
		return nil
	}
	cli.printf("%s: %s\n", item.ApprovalId, decision)
	return nil
}

// Says which browsers letting one in signs out, and each by name where there are several.
func urPrintSignsOut(tty io.Writer, signsOut *sidecar.SidecarSignsOut) {
	if note := signsOut.Note(); note != nil {
		fmt.Fprintln(tty, note.Text)
	}
	for _, line := range signsOut.Lines() {
		fmt.Fprintf(tty, "  %s\n", line)
	}
}

// What a decision that ended with err answers: a refusal where this computer wasn't unlocked for it.
func urDecideAnswer(err error) (any, error) {
	var refusal *sidecar.PersonUnlockRefusal
	if errors.As(err, &refusal) {
		return &sidecar.DaemonApprovalsDecideReply{Refusal: &sidecar.DaemonDeviceRefusal{Code: sidecar.DaemonRecoveryUnlockPrefix + string(refusal.Reason)}}, nil
	}
	return nil, err
}

// Sends the person's yes or no, which the daemon may have them unlock this computer for, and waits more for what else it
// asks them. An *urDeviceUnlockError where they weren't asked or didn't unlock. pending is a decision that is signed and
// whose post goes again, the network's answer to it lost: it is no refusal.
func decideUrOnDaemon(ctx context.Context, cli *urCli, more time.Duration, method string, params any) (pending bool, err error) {
	reply := &urAdmissionConfirmReply{}
	if err := cli.callDaemonUnlockingFor(ctx, more, method, params, reply); err != nil {
		if strings.Contains(err.Error(), sidecar.ErrSidecarActPending.Error()) {
			return true, nil
		}
		return false, err
	}
	if reply.Refusal == nil {
		return reply.Pending, nil
	}
	if reason, ok := strings.CutPrefix(reply.Refusal.Code, sidecar.DaemonRecoveryUnlockPrefix); ok {
		return false, &urExitError{code: urExitFailed, err: &urDeviceUnlockError{reason: sidecar.PersonUnlockReason(reason)}}
	}
	return false, urDeviceRefusalError(reply.Refusal)
}

// Why a device was not let in: this computer wasn't unlocked for it. A reason that this computer has nothing to ask with
// comes from one alone that asked before (the root's person_unlock_device.go), so the words say how it can again.
type urDeviceUnlockError struct {
	reason sidecar.PersonUnlockReason
}

func (self *urDeviceUnlockError) Error() string {
	text := "the device was not let in: " + urKeyUnlockRefusalWords(self.reason)
	const askedBefore = ". This computer asked you before, so it doesn't go on without it. "
	const orElsewhere = ", or let the device in on another device of yours"
	switch {
	case self.reason == sidecar.PersonUnlockNotInstalled:
		text += askedBefore + "Install it again" + orElsewhere
	case self.reason == sidecar.PersonUnlockNotSetUp:
		text += askedBefore + "Set one" + orElsewhere
	case self.reason == sidecar.PersonUnlockNoAgent:
		text += askedBefore + "Install polkit with its pkttyagent, and run this in a terminal" + orElsewhere
	case self.reason == sidecar.PersonUnlockFailed:
		text += ". Try again" + orElsewhere
	case self.reason == sidecar.PersonUnlockDeclined && runtime.GOOS == "linux":
		text += ". If your account on this computer has no password, as on a server that you enter with an SSH key, give it one with sudo passwd and its name" + orElsewhere
	case self.reason.Unavailable():
		text += askedBefore + "Let the device in on another device of yours"
	}
	return text
}

// The first listed act of this device's person that waits for others and match takes, nil for none and where the daemon
// lists none.
func urOwnProposal(ctx context.Context, cli *urCli, network string, match func(item *urApprovalItem) bool) *urApprovalItem {
	reply := &urApprovalsReply{}
	if cli.callDaemon(ctx, urMethodApprovalsList, &sidecar.DaemonApprovalsParams{Network: network}, false, reply) != nil {
		return nil
	}
	index := slices.IndexFunc(reply.Items, func(item *urApprovalItem) bool {
		return item.Kind == sidecar.SidecarApprovalProposal && item.ProposalId != "" && match(item)
	})
	if index < 0 {
		return nil
	}
	return reply.Items[index]
}

// Says for whom the act proposalId names waits and until when, after the command that signed it said that it waits.
func urPrintProposalWaits(ctx context.Context, cli *urCli, network string, proposalId string) {
	urPrintOwnProposal(cli, urOwnProposal(ctx, cli, network, func(item *urApprovalItem) bool { return item.ProposalId == proposalId }))
}

func urPrintOwnProposal(cli *urCli, item *urApprovalItem) {
	if item != nil {
		cli.printf("%s\n`ur approve` shows how it stands.\n", sidecar.HarnessSanitizeLine(item.Text))
	}
}

// ur approve <id> of an act this device's person signed: how it stands, and, once it ended, the notice taken away.
func runUrApproveOwnProposal(ctx context.Context, cli *urCli, network string, item *urApprovalItem) error {
	cli.printf("%s\n", sidecar.HarnessSanitizeLine(item.Text))
	if len(item.Decisions) == 0 {
		return nil
	}
	confirmed, err := confirmOnTty(cli, "Take this notice away?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	return cli.callDaemon(ctx, urMethodApprovalsDecide, &urDecideParams{Network: network, ApprovalId: item.ApprovalId, Decision: item.Decisions[0]}, true, nil)
}

// ur approve <proposal_id>: an open revocation proposal's plan on the terminal, the person's yes, then this device's
// cosign under the daemon's presence prompt. An id that is no revocation's is a change to the Team's people
// (runUrApproveTeamChange), or nothing's.
func runUrApproveProposal(ctx context.Context, cli *urCli, proposalIdText string, options docopt.Opts) error {
	if urOptionBool(options, "--deny") || urOptionBool(options, "--revoke") {
		return errors.New("a proposal is approved or left to expire: it takes no --deny or --revoke")
	}
	proposalIdText = strings.ToLower(proposalIdText)
	params := &sidecar.DaemonDevicesProposalParams{ProposalId: proposalIdText}
	shown := &sidecar.DaemonDevicesProposalReply{}
	errs := []error{}
	for _, network := range urApproveNetworksOf(ctx, cli, options) {
		params.Network = network
		shown = &sidecar.DaemonDevicesProposalReply{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodDevicesProposal, params, false, shown); err != nil {
			errs = append(errs, urApproveNetworkError(network, err))
			shown = &sidecar.DaemonDevicesProposalReply{}
			continue
		}
		if !shown.Unknown && shown.Proposal != nil {
			break
		}
	}
	if shown.Unknown || shown.Proposal == nil {
		return runUrApproveTeamChange(ctx, cli, options, proposalIdText, errs)
	}
	proposal := shown.Proposal
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	printUrApproveNetwork(tty, params.Network)
	fmt.Fprintf(tty, "A proposal to revoke device %s %s of member %s as %s", urDeviceName(proposal.Name), proposal.SidecarId, proposal.MemberId, urDeviceRevokeReasonText(proposal.Reason))
	if proposal.SinceN != 0 {
		fmt.Fprintf(tty, ", from entry %d", proposal.SinceN)
		if proposal.SinceTimeMs != 0 {
			fmt.Fprintf(tty, " (%s)", time.UnixMilli(proposal.SinceTimeMs).UTC().Format(time.RFC3339))
		} else {
			fmt.Fprint(tty, " (older than the entries this device keeps, so its time is not known)")
		}
	}
	fmt.Fprintln(tty)
	for _, item := range proposal.Items {
		fmt.Fprintln(tty, urDeviceRevokeItemLine(item))
	}
	urPrintVoidedBindingNote(tty, proposal.Items)
	urPrintRevokeLoses(tty, proposal.Loses, urRevokeLosesProposed)
	urPrintInboxNote(tty, proposal.Items)
	urPrintMovedRepoNote(tty, proposal.Items)
	signers := []string{}
	for _, signer := range proposal.Signers {
		signers = append(signers, sidecar.ToolIdTextOf(signer))
	}
	fmt.Fprintf(tty, "  proposed at entry %d, signed so far by %s\n", proposal.ProposedAt, strings.Join(signers, ", "))
	if proposal.Suspended {
		fmt.Fprintln(tty, "  the device is suspended while the proposal waits")
	}
	fmt.Fprintf(tty, "  it expires unsigned at %s, the device staying suspended\n", time.UnixMilli(proposal.NotAfterMs).UTC().Format(time.RFC3339))
	if proposal.Presence {
		fmt.Fprintln(tty, "  the authenticator then asks for biometry, a passcode or a touch")
	}
	tty.Close()
	question := "Approve the revocation?"
	if proposal.Loses != nil {
		question, params.Loses = "Approve the revocation, and never open these files again?", proposal.Loses.Digest
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &sidecar.DaemonDevicesCosignReply{}
	if err := cli.callDaemonPresence(ctx, sidecar.DaemonMethodDevicesCosign, params, reply); err != nil {
		return cli.unansweredError(ctx, err, "ur devices shows whether the device is revoked")
	}
	switch {
	case reply.Refusal != nil:
		return urDeviceRefusalError(reply.Refusal)
	case reply.Unknown:
		return errors.New("the proposal closed or expired before this device signed")
	case reply.Pending:
		cli.printf("signed, but the network hasn't confirmed it yet: this computer sends it again by itself until it has\n")
	case len(proposal.Signers)+1 < proposal.Signatures:
		cli.printf("proposal %s: signed at entry %d; it still waits for another Owner or Admin\n", proposalIdText, reply.Position)
		urPrintProposalWaits(ctx, cli, params.Network, proposalIdText)
	default:
		cli.printf("proposal %s: approved at entry %d\n", proposalIdText, reply.Position)
	}
	return nil
}

// A cleanup list on the terminal, as the revoke signs it: per member, each page Worker but its newest, oldest first,
// with its admission time from the rows and its leaf's last change where this device shows one.
func urPrintCleanupList(tty urTty, list *urCleanupListReply) {
	fmt.Fprintf(tty, "%d of the network's %d admissions stand. Revoking signs SidecarRevoke{removed} of each page Worker listed:\n", list.AdmissionCount, list.AdmissionCap)
	if len(list.Members) == 0 {
		fmt.Fprintln(tty, "  none: the count is below 90% of the cap")
	}
	for _, member := range list.Members {
		fmt.Fprintf(tty, "  member %s\n", member.MemberId)
		for _, worker := range member.Workers {
			admitted := fmt.Sprintf("admitted at entry %d", worker.AdmittedAt)
			if worker.AdmittedTimeMs != 0 {
				admitted += " (" + time.UnixMilli(worker.AdmittedTimeMs).UTC().Format(time.RFC3339) + ")"
			}
			lastChange := ""
			if worker.LastChangeMs != 0 {
				lastChange = ", its leaf last changed " + time.UnixMilli(worker.LastChangeMs).UTC().Format(time.RFC3339)
			}
			proposal := ""
			if 1 < worker.Signatures {
				proposal = fmt.Sprintf(", a proposal %d admins sign", worker.Signatures)
			}
			fmt.Fprintf(tty, "    page Worker %s, %s%s%s\n", worker.SidecarId, admitted, lastChange, proposal)
		}
	}
	fmt.Fprintln(tty, "  a Worker still in use signs out and is enrolled again")
	if list.Presence {
		fmt.Fprintln(tty, "  the authenticator then asks for biometry, a passcode or a touch")
	}
}

// Why ur approve signs no admission, and what to do about it, by the SidecarRefusal values.
var urApprovalRefusalTexts = map[string]string{
	sidecar.SidecarRefusalProof:         "nothing here proves that the person was invited with this device: only the device that made the invite can let them in",
	sidecar.SidecarRefusalNoDevice:      "the person has no device or recovery key left that could confirm this one: remove them and invite them again. Their old vault and mailbox can't be opened again",
	sidecar.SidecarRefusalNotKnown:      "it isn't known yet whether one of the person's devices can confirm this one: try again once this device is up to date",
	sidecar.SidecarRefusalLater:         "an invite lets in a person's first device alone",
	sidecar.SidecarRefusalInviteUnknown: "this device holds no such invite: it was used, refused or ended",
	sidecar.SidecarRefusalInviteEnded:   "the invite has ended: remove the person and invite them again",
	sidecar.SidecarRefusalInviteUsed:    "the invite was used for another device",
	sidecar.SidecarRefusalRemoved:       "the person was removed",
	sidecar.SidecarRefusalAdminRole:     "the person holds an admin role: make them a member until their first device is let in",
	sidecar.SidecarRefusalChanged:       "the network changed since this was shown: look at it again",
}

// What a decision does to the invited person, beside their device.
func urApprovalInviteLine(invite *sidecar.DaemonMemberInvite, decision string) string {
	email := sidecar.ApprovalPrintable(invite.Email)
	if decision != sidecar.SidecarDecisionApprove {
		return "It is the first device of " + email + ", whom you invited. Refusing ends the invite."
	}
	if invite.MemberStands {
		return "It is the first device of " + email + ", who is in the network already. Approving lets the device in."
	}
	role := func(number int32) string {
		return strings.ReplaceAll(strings.ToLower(strings.TrimPrefix(bridge.MemberRole(number).String(), "MEMBER_ROLE_")), "_", " ")
	}
	line := "It is the first device of " + email + ", whom you invited. Approving also lets them into the network as " + role(invite.AdmitRole) + "."
	if invite.Role != invite.AdmitRole {
		line += " You invited them as " + role(invite.Role) + ": that role is given afterwards."
	}
	return line
}

// Whose recovery an item is, and the sentences an app says of it; none for an item of no recovery.
func urApprovalRecoveryLines(item *urApprovalItem) []string {
	lines := []string{}
	if item.ActivatesAfterMs != 0 && item.ClaimedMemberEmail != "" && !item.ClaimedMemberMine {
		lines = append(lines, "It is said to be a device of "+sidecar.ApprovalPrintable(item.ClaimedMemberEmail)+".")
	}
	recovery := &sidecar.ApprovalRecovery{
		Kind: item.Kind, StopBy: item.StopBy, Alone: item.Alone,
		DenyAsksSignature: item.DenyAsksSignature && slices.Contains(item.Decisions, sidecar.SidecarDecisionDeny),
		ActivatesAfterMs:  item.ActivatesAfterMs, Mine: item.ClaimedMemberMine,
	}
	for _, note := range recovery.Meanings() {
		lines = append(lines, note.Text)
	}
	return lines
}

// What this device may answer an item, and for an admission that needs several admins how many have signed.
func urApprovalDecisions(item *urApprovalItem) string {
	decisions := strings.Join(item.Decisions, "|")
	if item.SignaturesNeeded <= 1 {
		return decisions
	}
	signed := fmt.Sprintf("%d of %d admins signed", item.SignatureCount, item.SignaturesNeeded)
	if decisions == "" {
		return signed
	}
	return decisions + ", " + signed
}

// The device an item is about, for a line ur prints.
func urApprovalSubject(item *urApprovalItem) string {
	if item.SidecarId == nil {
		return ""
	}
	return " of sidecar " + item.SidecarId.String()
}
