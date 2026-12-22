//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's half of ur approve for §16's requests (MCP-M3-07; §16.6, D-CORE-13, D-MCP-14, D-MCP-17), beside the
// authority kinds' list it reads first: any daemon that hosts a Sidecar answers the terminal's approvals the same way.
//
//	approvals.list       the authority items waiting, ids and kinds alone
//	approvals.requests   the requests and what this device may answer each, with the uses each request names
//	approvals.request    Confirm: a decision, approve or deny, with the person's uses for a template, none for the
//	                     count the request names
//	approvals.cancel     Confirm: a cancel

package sidecar

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar/protocol"
)

// The control methods ur approve calls for the list and for requests.
const (
	DaemonMethodApprovalsList     = "approvals.list"
	DaemonMethodApprovalsRequests = "approvals.requests"
	DaemonMethodApprovalsRequest  = "approvals.request"
	DaemonMethodApprovalsCancel   = "approvals.cancel"
)

// One item as approvals.list answers it: ids and kinds, never a secret.
type DaemonApprovalItem struct {
	ApprovalId   Id       `json:"approval_id"`
	Kind         string   `json:"kind"`
	SidecarId    *Id      `json:"sidecar_id,omitempty"`
	MemberId     *Id      `json:"member_id,omitempty"`
	Position     uint64   `json:"position,omitempty"`
	SafetyNumber string   `json:"safety_number,omitempty"`
	Decisions    []string `json:"decisions"`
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
	// The network's rules count no approval from this device, which signs a denial alone
	Uncounted bool `json:"uncounted,omitempty"`
	// The member's other devices whose approval counts, by name
	Elsewhere []string `json:"elsewhere,omitempty"`
	// A calendar write's event count, the indexes its cards number from 0; 0 for every other kind.
	EventCount int `json:"event_count,omitempty"`
}

// approvals.requests' reply.
type DaemonRequestsReply struct {
	Items []*DaemonRequestItem `json:"items"`
}

// approvals.request's params.
type DaemonRequestDecideParams struct {
	ApprovalId Id     `json:"approval_id"`
	Decision   string `json:"decision"`
	Uses       uint32 `json:"uses,omitempty"`
	// A calendar write's events left on, by index; absent approves every event as shown, and a list naming none is
	// refused (cmd_approve_request.go's events paragraph).
	Events *[]uint32 `json:"events,omitempty"`
}

// approvals.cancel's params.
type DaemonApprovalCancelParams struct {
	ApprovalId Id `json:"approval_id"`
}

// What the request methods act on: the approver of the Sidecar the daemon hosts. Decide and Cancel are confirmed
// control calls, the person having answered on /dev/tty.
type DaemonApprovalRequests struct {
	Pending func(ctx context.Context) ([]*SidecarRequestItem, error)
	Decide  func(ctx context.Context, approvalId Id, decision *SidecarRequestDecision) error
	Cancel  func(ctx context.Context, approvalId Id) error
}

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

// The method that lists the authority items pending answers.
func DaemonApprovalListMethod(pending func() ([]*SidecarApprovalItem, error)) *DaemonMethod {
	return &DaemonMethod{
		Name: DaemonMethodApprovalsList,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			items, err := pending()
			if err != nil {
				return nil, err
			}
			reply := &DaemonApprovalsReply{Items: []*DaemonApprovalItem{}}
			for _, item := range items {
				reply.Items = append(reply.Items, &DaemonApprovalItem{
					ApprovalId:   item.ApprovalId,
					Kind:         item.Kind,
					SidecarId:    item.SidecarId,
					MemberId:     item.MemberId,
					Position:     item.Position,
					SafetyNumber: item.SafetyNumber,
					Decisions:    item.Decisions,
				})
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
				items, err := requests.Pending(ctx)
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
				decision := &SidecarRequestDecision{Decision: params.Decision, Uses: params.Uses}
				if params.Events != nil {
					// an empty list stays a list, which the core refuses: it never reads as every event
					decision.Selected = append([]uint32{}, *params.Events...)
				}
				return nil, requests.Decide(ctx, params.ApprovalId, decision)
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
				return nil, requests.Cancel(ctx, params.ApprovalId)
			},
		},
	}
}
