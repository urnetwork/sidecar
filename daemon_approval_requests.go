//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's half of ur approve for §16's requests (MCP-M3-07; §16.6, D-CORE-13, D-MCP-14, D-MCP-17), beside the
// authority kinds' list it reads first: any daemon that hosts a Sidecar answers the terminal's approvals the same way.
//
//	approvals.list       the authority items waiting, ids and kinds alone
//	approvals.requests   the requests and what this device may answer each, with the uses each request names
//	approvals.request    Confirm: a decision, approve or deny, with the person's uses for a template, none for the
//	                     count the request names, and each file of a message to support the person was shown
//	approvals.file       one file of a waiting message to support, whole, where this device holds it: for the person
//	                     alone, refused to a caller with a harness process among its ancestors (DESIGN-COMPUTE §28.8)
//	approvals.cancel     Confirm: a cancel
//
// Each takes the daemon's network, where it hosts several: an app names its own, and ur approve its --network's. Empty
// for the only one hosted.

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"

	"github.com/urnetwork/sidecar/protocol"
)

// The control methods ur approve calls for the list and for requests.
const (
	DaemonMethodApprovalsList     = "approvals.list"
	DaemonMethodApprovalsRequests = "approvals.requests"
	DaemonMethodApprovalsRequest  = "approvals.request"
	DaemonMethodApprovalsFile     = "approvals.file"
	DaemonMethodApprovalsCancel   = "approvals.cancel"
)

// One item as approvals.list answers it: ids and kinds, never a secret.
type DaemonApprovalItem struct {
	ApprovalId   Id     `json:"approval_id"`
	Kind         string `json:"kind"`
	SidecarId    *Id    `json:"sidecar_id,omitempty"`
	MemberId     *Id    `json:"member_id,omitempty"`
	Position     uint64 `json:"position,omitempty"`
	Refused      bool   `json:"refused,omitempty"` // SidecarApprovalItem's
	SafetyNumber string `json:"safety_number,omitempty"`
	// SidecarApprovalItem's JoinsAs.
	JoinsAs string `json:"joins_as,omitempty"`
	// A window's or a proposal's 32-byte id, in hex.
	ProposalId string `json:"proposal_id,omitempty"`
	// proposal: how the act stands with the others who sign it, SidecarProposalStanding's Outcome, NotAfter in unix
	// milliseconds and Text.
	Outcome    string   `json:"outcome,omitempty"`
	NotAfterMs int64    `json:"not_after_ms,omitempty"`
	Text       string   `json:"text,omitempty"`
	Decisions  []string `json:"decisions"`
}

// approvals.list's and approvals.requests' params.
type DaemonApprovalsParams struct {
	Network string `json:"network,omitempty"`
}

// approvals.list's reply.
type DaemonApprovalsReply struct {
	Items []*DaemonApprovalItem `json:"items"`
}

// One request as approvals.requests answers it: ids, the render's printable text and what this device may answer.
type DaemonRequestItem struct {
	// nil for a request shown refused
	ApprovalId *Id    `json:"approval_id,omitempty"`
	EntryId    Id     `json:"entry_id"`
	Kind       string `json:"kind,omitempty"`
	Template   bool   `json:"template,omitempty"`
	// The uses the request names, which an approval with no --uses signs (QD-1010): 1 for any action but a template;
	// 0, left out, for a version-1 template, whose request names none, and a request shown refused.
	Uses    uint32 `json:"uses,omitempty"`
	Text    string `json:"text,omitempty"`
	Refused string `json:"refused,omitempty"`
	// device or presence, empty where this device signs none
	Channel   string   `json:"channel,omitempty"`
	Decisions []string `json:"decisions"`
	// The person answered it here, and the answer has not gone out yet (SidecarRequestItem.AnswerUnsent)
	AnswerUnsent bool `json:"answer_unsent,omitempty"`
	// The network's rules count no approval from this device, which signs a denial alone
	Uncounted bool `json:"uncounted,omitempty"`
	// The member's other devices whose approval counts, by name
	Elsewhere []string `json:"elsewhere,omitempty"`
	// A calendar write's event count, the indexes its cards number from 0; 0 for every other kind.
	EventCount int `json:"event_count,omitempty"`
	// The files a message to support names, as this device can show them; nil for none.
	Files *SupportFileCards `json:"files,omitempty"`
}

// approvals.requests' reply.
type DaemonRequestsReply struct {
	Items []*DaemonRequestItem `json:"items"`
}

// approvals.request's params.
type DaemonRequestDecideParams struct {
	Network    string `json:"network,omitempty"`
	ApprovalId Id     `json:"approval_id"`
	Decision   string `json:"decision"`
	Uses       uint32 `json:"uses,omitempty"`
	// A calendar write's events left on, by index; absent approves every event as shown, and a list naming none is
	// refused (cmd_approve_request.go's events paragraph).
	Events *[]uint32 `json:"events,omitempty"`
	// Each file of a message to support its person was shown whole, by its hex SHA-256, in order: an approval of such
	// a message names every one.
	FilesShown []string `json:"files_shown,omitempty"`
}

// approvals.file's params: one file of the message a waiting request names, by its index.
type DaemonApprovalFileParams struct {
	Network    string `json:"network,omitempty"`
	ApprovalId Id     `json:"approval_id"`
	Index      int    `json:"index"`
}

// approvals.file's reply: a text file's lines, each escaped, or an image's bytes.
type DaemonApprovalFileReply struct {
	*SupportFileCard
	Lines []string `json:"lines,omitempty"`
	Image []byte   `json:"image,omitempty"`
}

// approvals.cancel's params.
type DaemonApprovalCancelParams struct {
	Network    string `json:"network,omitempty"`
	ApprovalId Id     `json:"approval_id"`
}

// What the request methods act on: the approver of the Sidecar the daemon hosts for the network named. Decide and
// Cancel are confirmed control calls, the person having answered on /dev/tty.
type DaemonApprovalRequests struct {
	Pending func(ctx context.Context, network string) ([]*SidecarRequestItem, error)
	Decide  func(ctx context.Context, network string, approvalId Id, decision *SidecarRequestDecision) error
	Cancel  func(ctx context.Context, network string, approvalId Id) error
	// One file of a waiting message to support, whole, for the person alone (ApprovalApprover.File).
	File func(ctx context.Context, network string, approvalId Id, index int) (*SupportFileShown, error)
	// Whether a call's process has a harness process among its ancestors; nil reads as every caller has.
	UnderHarness func(ctx context.Context, call *DaemonCall) bool
}

// A file's content is a run's, unread by any scan where it is an image, so it goes to no process an agent started.
var ErrDaemonApprovalFilePersonOnly = errors.New("a waiting message's file is shown to its person alone, at a terminal with no harness process among its ancestors")

// A channel's name as ur prints it.
func daemonApprovalChannelName(channel protocol.ApprovalChannel) string {
	switch channel {
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE:
		return "device"
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE:
		return "presence"
	}
	return ""
}

// The method that lists the authority items pending answers for the network a call names.
func DaemonApprovalListMethod(pending func(network string) ([]*SidecarApprovalItem, error)) *DaemonMethod {
	return &DaemonMethod{
		Name: DaemonMethodApprovalsList,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			items, err := pending(daemonCallNetwork(call.Params))
			if err != nil {
				return nil, err
			}
			reply := &DaemonApprovalsReply{Items: []*DaemonApprovalItem{}}
			for _, item := range items {
				listed := &DaemonApprovalItem{
					ApprovalId:   item.ApprovalId,
					Kind:         item.Kind,
					SidecarId:    item.SidecarId,
					MemberId:     item.MemberId,
					Position:     item.Position,
					Refused:      item.Refused,
					SafetyNumber: item.SafetyNumber,
					JoinsAs:      item.JoinsAs,
					ProposalId:   hex.EncodeToString(item.ProposalId),
					Decisions:    item.Decisions,
				}
				if item.Proposal != nil {
					listed.Outcome, listed.NotAfterMs, listed.Text = item.Proposal.Outcome, item.Proposal.NotAfter.UnixMilli(), item.Proposal.Text
				}
				reply.Items = append(reply.Items, listed)
			}
			return reply, nil
		},
	}
}

// The request methods over requests.
func DaemonApprovalRequestMethods(requests *DaemonApprovalRequests) []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name: DaemonMethodApprovalsRequests,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				items, err := requests.Pending(ctx, daemonCallNetwork(call.Params))
				if err != nil {
					return nil, err
				}
				reply := &DaemonRequestsReply{Items: []*DaemonRequestItem{}}
				for _, item := range items {
					replyItem := &DaemonRequestItem{
						EntryId:   item.EntryId,
						Refused:   item.Refused,
						Channel:   daemonApprovalChannelName(item.Channel),
						Decisions: item.Decisions,
						Uncounted: item.Uncounted,
						Elsewhere: item.Elsewhere,

						AnswerUnsent: item.AnswerUnsent,
					}
					if item.Render != nil {
						approvalId := item.ApprovalId
						replyItem.ApprovalId = &approvalId
						replyItem.Kind = item.Render.KindName
						replyItem.Template = item.Render.Template
						replyItem.Uses = item.Render.Uses
						replyItem.Text = item.Render.Text()
					}
					if item.Calendar != nil {
						replyItem.EventCount = len(item.Calendar.Events)
					}
					replyItem.Files = item.Files
					reply.Items = append(reply.Items, replyItem)
				}
				return reply, nil
			},
		},
		{
			Name:    DaemonMethodApprovalsRequest,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonRequestDecideParams{}
				if err := decodeDaemonSocketParams(call, params); err != nil || params.Decision == "" {
					return nil, errors.New("a decision takes an approval id and a decision")
				}
				decision := &SidecarRequestDecision{Decision: params.Decision, Uses: params.Uses, FilesShown: params.FilesShown}
				if params.Events != nil {
					// an empty list stays a list, which the core refuses: it never reads as every event
					decision.Selected = append([]uint32{}, *params.Events...)
				}
				return nil, requests.Decide(ctx, params.Network, params.ApprovalId, decision)
			},
		},
		{
			Name: DaemonMethodApprovalsFile,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				// a harness that no run binds yet has no process to find, so its mcp or hook session is refused as one
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl || requests.UnderHarness == nil || requests.UnderHarness(ctx, call) {
					return nil, ErrDaemonApprovalFilePersonOnly
				}
				params := &DaemonApprovalFileParams{}
				if err := decodeDaemonSocketParams(call, params); err != nil || params.ApprovalId == (Id{}) {
					return nil, errors.New("a file takes an approval id and the file's index")
				}
				if requests.File == nil {
					return nil, ErrApprovalFileUnknown
				}
				shown, err := requests.File(ctx, params.Network, params.ApprovalId, params.Index)
				if err != nil {
					return nil, err
				}
				return &DaemonApprovalFileReply{SupportFileCard: &shown.SupportFileCard, Lines: shown.Lines, Image: shown.Image}, nil
			},
		},
		{
			Name:    DaemonMethodApprovalsCancel,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonApprovalCancelParams{}
				if err := decodeDaemonSocketParams(call, params); err != nil || params.ApprovalId == (Id{}) {
					return nil, errors.New("a cancel takes an approval id")
				}
				return nil, requests.Cancel(ctx, params.Network, params.ApprovalId)
			},
		},
	}
}
