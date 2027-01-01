//go:build !js && !ios && !android && !sdk_mobile_bind

// A remote-mode desktop app's request methods (MCP-M8-01; §16.6's host table, D-SDK-9, D-CORE-13, D-MCP-14, I-8): the
// app's SidecarApprovals lists and decides §16.8's requests on its daemon through these, never through ur approve's
// methods, so the daemon decides as the table's remote-mode row (record_approval_app.go): other sidecars' requests
// by device, after the app's confirmation, and never this sidecar's own on the app's word: the list shows one that the
// computer's own unlock approves with the review and the code that approvals.unlock takes (approvals_unlock_daemon.go),
// and any may be withdrawn.
//
//	approvals.app.requests   the requests waiting for this device, each rendered with what the app may answer, or
//	                         shown refused; nothing on a device that is no approval-capable device of its member
//	approvals.app.request    Confirm: one decision, approve or deny, signed by the identity key and filed in the
//	                         request's log; a calendar write's approval names the events the person left on, every
//	                         event where it names none (DESIGN-COMPUTE §23.9; MAILCAL-M13-06). A denial of this sidecar's own
//	                         request withdraws it
//
// Each takes the network the app's pairing bound, else §5.8's rule picks it. ur native-host relays neither: its
// allow-list holds no request method. Replies carry ids, the render's printable text and answers, never a key or a
// token (I-7). A calendar write's cards carry the words of the messages it cites, outside mail's, so a list that holds
// any first taints, fsynced, each run of the network whose harness process is among the caller's ancestors
// (Sidecar.TaintAncestorRuns; I-9), and goes without them where the caller's process cannot be read or the taint fails.

package sidecar

import (
	"context"
	"errors"
)

// The methods.
const (
	// The requests a remote-mode app lists.
	DaemonMethodApprovalsAppRequests = "approvals.app.requests"
	// A remote-mode app's decision on one of them.
	DaemonMethodApprovalsAppRequest = "approvals.app.request"
)

// A decision's params that name no approval or no decision.
var errDaemonApprovalsAppParams = errors.New("a decision takes an approval id and approve or deny")

// approvals.app.requests' params.
type DaemonApprovalsAppParams struct {
	Network string `json:"network,omitempty"`
}

// One request as approvals.app.requests lists it.
type DaemonApprovalsAppItem struct {
	// A verified kind 31 navigation target, and the private equality check for this card.
	ReviewRunId   *Id    `json:"review_run_id,omitempty"`
	ReviewBinding string `json:"review_binding,omitempty"`
	// What the card shows as fields, beside ReviewBinding; left out where Text alone shows it whole.
	Delivery *DeliveryReviewCard `json:"delivery,omitempty"`
	// Nil for a request shown refused, which takes no decision.
	ApprovalId *Id `json:"approval_id,omitempty"`
	// The hash of the stored request this item shows, in hex, which the decision on it names; empty for one refused.
	RequestSha256 string `json:"request_sha256,omitempty"`
	EntryId       Id     `json:"entry_id"`
	// When its requester filed it, in unix milliseconds by that device's clock; left out for none known.
	RaisedMillis int64 `json:"raised_ms,omitempty"`
	// The requesting sidecar; nil for a request shown refused.
	SidecarId *Id `json:"sidecar_id,omitempty"`
	// The run and the agent that ask; nil for one no agent asked.
	RunId   *Id `json:"run_id,omitempty"`
	AgentId *Id `json:"agent_id,omitempty"`
	// Filed in a run that read content from outside (TS1).
	Tainted bool `json:"tainted,omitempty"`
	// The device that asked no longer waits for it: approving it does nothing, and is refused (ErrApprovalRetired).
	Retired bool `json:"retired,omitempty"`
	// The action's kind as record.proto names it.
	Kind string `json:"kind,omitempty"`
	// A multi-use template.
	Template    bool `json:"template,omitempty"`
	MailSession bool `json:"mail_session,omitempty"`
	// How many distinct actions the request asks the approval to cover, which an approval signs as shown (QD-1010): 1
	// for any action but a template; 0, left out, for a request shown refused or a template whose request names none.
	Uses uint32 `json:"uses,omitempty"`
	// The render's printable text: the daemon-built fields, the agent's words under their untrusted heading.
	Text string `json:"text,omitempty"`
	// What the render says in words of its own, each sentence by its id; nil for a request shown refused.
	Page *ApprovalPage `json:"page,omitempty"`
	// Why this device shows it refused; empty for none.
	Refused string `json:"refused,omitempty"`
	// device where the app may sign it, unlock where approvals.unlock approves it, presence where approvals.unlock does with
	// a key held here after the unlock; empty where the app signs none.
	Channel string `json:"channel,omitempty"`
	// On channels unlock and presence, what approvals.unlock takes back, and the code that its prompt shows too, for the
	// person to compare.
	Review string `json:"review,omitempty"`
	Code   string `json:"code,omitempty"`
	// For this computer's own request that its unlock doesn't approve: why not, for the page to say before anybody tries.
	// On channel presence the page says with it that the person's key approves this one, not the unlock. On no channel
	// instead says what does: device (another device of the person's) and presence (a key of theirs).
	UnlockRefused PersonUnlockReason `json:"unlock_refused,omitempty"`
	Instead       []string           `json:"instead,omitempty"`
	// What the app may answer: approve and deny, deny alone, or none.
	Decisions []string `json:"decisions"`
	// The person answered it, and the answer has not gone out yet (SidecarRequestItem.AnswerUnsent).
	AnswerUnsent bool `json:"answer_unsent,omitempty"`
	// A calendar write's cards, one per event with its switch, every string escaped (§23.9); nil for every other kind.
	Calendar *CalendarActionCards `json:"calendar,omitempty"`
	// A message to support's files, each by its name, type, size and hash, and why another device or a file that changed
	// takes no approval; nil for a request that names none. The app reads each through approvals.file, which no agent's
	// process may, and names it to approvals.unlock once it was shown.
	Files *SupportFileCards `json:"files,omitempty"`
	// A teammate's request for one of this person's sessions; nil for every other.
	TeamAgent *TeamAgentRequestFacts `json:"team_agent,omitempty"`
}

// approvals.app.requests' reply.
type DaemonApprovalsAppReply struct {
	Items []*DaemonApprovalsAppItem `json:"items"`
	// The requests could not be read now, so Items is empty and tells nothing: more may wait.
	Unread bool `json:"unread,omitempty"`
}

// approvals.app.request's params.
type DaemonApprovalsAppDecideParams struct {
	// Required only on a delivery review.
	ReviewBinding string `json:"review_binding,omitempty"`
	Network       string `json:"network,omitempty"`
	ApprovalId    Id     `json:"approval_id"`
	// The item's request_sha256. Required: a decision that names no request, or another than the one that waits, is
	// refused (ErrApprovalNotShown), and the app lists again.
	RequestSha256 string `json:"request_sha256"`
	// approve or deny.
	Decision string `json:"decision"`
	// A calendar write's events the person left on, by index: absent approves every event as shown; a list naming
	// none is refused, never read as every event.
	Selected *[]uint32 `json:"selected,omitempty"`
}

// Whether the caller may read the cited messages' words items' cards show: true where none does, or once its ancestor
// runs are tainted (the file header's last paragraph).
func daemonApprovalsAppSources(ctx context.Context, call *DaemonCall, items []*SidecarRequestItem) bool {
	shows := false
	for _, item := range items {
		shows = shows || item.Calendar.showsSources()
	}
	if !shows {
		return true
	}
	if call.Hello == nil || call.Hello.PeerPid <= 0 {
		return false
	}
	return call.Sidecar.TaintAncestorRuns(ctx, int(call.Hello.PeerPid)) == nil
}

// The channel's name as the app shows it, empty where the app signs none.
func daemonApprovalsAppChannel(item *SidecarRequestItem) string {
	if item.Render == nil || len(item.Decisions) == 0 {
		return ""
	}
	return approvalChannelName(item.Channel)
}

// id for the app, nil where the item names none.
func daemonApprovalsAppId(id Id) *Id {
	if id == (Id{}) {
		return nil
	}
	return &id
}

// The request methods of a computer that holds no presence key (DaemonApprovalsAppMethodsWith).
func DaemonApprovalsAppMethods() []*DaemonMethod {
	return DaemonApprovalsAppMethodsWith(nil)
}

// The request methods a remote-mode app calls, each on its call's network's Sidecar as the remote-mode row decides. The
// daemon's composition registers them with RegisterMethod. presence answers the computer's key at each call, for the list
// to say what it approves after the unlock (approvals.unlock); nil, and nil from it, for none.
func DaemonApprovalsAppMethodsWith(presence func() PresenceProvider) []*DaemonMethod {
	if presence == nil {
		presence = func() PresenceProvider { return nil }
	}
	return []*DaemonMethod{
		{
			Name:    DaemonMethodApprovalsAppRequests,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonApprovalsAppParams{}
				if err := decodeDaemonDevicesParams(call, params); err != nil {
					return nil, err
				}
				approver, err := call.Sidecar.ApprovalApprover()
				if err != nil {
					return nil, err
				}
				reply := &DaemonApprovalsAppReply{Items: []*DaemonApprovalsAppItem{}}
				items, err := approver.ForHost(ApprovalHostAppRemote).WithPresence(presence()).Pending(ctx)
				if errors.Is(err, ErrRecordNotReader) {
					// a device that does not read the record has no requests in it
					return reply, nil
				}
				if err != nil {
					// said apart from a daemon with no record, which the app takes to hold none
					reply.Unread = true
					return reply, nil
				}
				withSources := daemonApprovalsAppSources(ctx, call, items)
				for _, item := range items {
					replyItem := &DaemonApprovalsAppItem{
						EntryId:   item.EntryId,
						Refused:   item.Refused,
						Channel:   daemonApprovalsAppChannel(item),
						Decisions: item.Decisions,
						Review:    item.Review,
						Code:      item.Code,

						UnlockRefused: item.UnlockRefused,
						Instead:       item.Instead,
						Retired:       item.Retired,
						AnswerUnsent:  item.AnswerUnsent,
						Files:         item.Files,
					}
					if !item.RaisedAt.IsZero() {
						replyItem.RaisedMillis = item.RaisedAt.UnixMilli()
					}
					if item.Render != nil {
						approvalId := item.ApprovalId
						requesterId := item.Render.RequesterSidecarId
						replyItem.ApprovalId = &approvalId
						replyItem.RequestSha256 = item.RequestSha256
						replyItem.SidecarId = &requesterId
						replyItem.RunId = daemonApprovalsAppId(item.Render.RunId)
						replyItem.AgentId = daemonApprovalsAppId(item.Render.AgentId)
						replyItem.Tainted = item.Render.Tainted
						replyItem.Kind = item.Render.KindName
						if item.ReviewBinding != "" && item.Render.Kind == SidecarActionDeliveryReview && (replyItem.Channel == "device" || replyItem.Channel == "unlock") {
							run := item.Render.RunId
							replyItem.ReviewRunId = &run
							replyItem.ReviewBinding = item.ReviewBinding
							replyItem.Delivery = item.Delivery
						}
						replyItem.Template = item.Render.Template
						replyItem.MailSession = item.Render.MailSession
						replyItem.Uses = item.Render.Uses
						replyItem.Text = item.Render.Text()
						replyItem.Page = item.Render.Page()
						replyItem.TeamAgent = item.TeamAgent
						replyItem.Calendar = item.Calendar
						if !withSources {
							replyItem.Calendar = item.Calendar.withoutSources()
						}
					}
					reply.Items = append(reply.Items, replyItem)
				}
				return reply, nil
			},
		},
		{
			Name:    DaemonMethodApprovalsAppRequest,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonApprovalsAppDecideParams{}
				if err := decodeDaemonDevicesParams(call, params); err != nil {
					return nil, err
				}
				if params.ApprovalId == (Id{}) || (params.Decision != SidecarDecisionApprove && params.Decision != SidecarDecisionDeny) {
					return nil, errDaemonApprovalsAppParams
				}
				approver, err := call.Sidecar.ApprovalApprover()
				if err != nil {
					return nil, err
				}
				decision := &SidecarRequestDecision{Decision: params.Decision, RequestSha256: params.RequestSha256, ReviewBinding: params.ReviewBinding}
				if params.Selected != nil {
					decision.Selected = append([]uint32{}, *params.Selected...)
				}
				// Confirm let only a confirmed control call here; no presence check: this method signs no request on
				// presence, and approvals.unlock alone asks a key
				err = approver.ForHost(ApprovalHostAppRemote).WithPresence(presence()).Decide(ctx, params.ApprovalId, decision, SidecarActConfirmed, nil)
				if err != nil {
					return nil, err
				}
				return map[string]any{}, nil
			},
		},
	}
}
