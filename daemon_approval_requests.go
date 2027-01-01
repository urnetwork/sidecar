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
	ApprovalId Id     `json:"approval_id"`
	Kind       string `json:"kind"`
	SidecarId  *Id    `json:"sidecar_id,omitempty"`
	MemberId   *Id    `json:"member_id,omitempty"`
	Position   uint64 `json:"position,omitempty"`
	// when it was raised, unix milliseconds; 0 for not known
	RaisedMs     int64  `json:"raised_ms,omitempty"`
	Refused      bool   `json:"refused,omitempty"` // SidecarApprovalItem's
	SafetyNumber string `json:"safety_number,omitempty"`
	// an admission's: the signatures that count so far, and how many it needs
	SignatureCount   int `json:"signature_count,omitempty"`
	SignaturesNeeded int `json:"signatures_needed,omitempty"`
	// an admission's and its alarm's: the device is a browser (SidecarApprovalItem)
	Browser bool `json:"browser,omitempty"`
	// a recovery_window's: who may stop it, owner or admin, and whether nobody else has to sign it
	StopBy string `json:"stop_by,omitempty"`
	Alone  bool   `json:"alone,omitempty"`
	// when a recovery's 72 hours are over, unix milliseconds: a recovery_window's, and an admission's that a recovery key
	// began
	ActivatesAfterMs int64 `json:"activates_after_ms,omitempty"`
	// a recovery_window's: denying here doesn't stop it, it then takes the admins' signatures
	DenyAsksSignature bool `json:"deny_asks_signature,omitempty"`
	// an admission's, its alarm's and a recovery_window's: what the request says of the device, which an app shows as the
	// request's own words beside the safety number (SidecarAdmissionClaims): its own name, and whose device it is said to be
	ClaimedDeviceName  string `json:"claimed_device_name,omitempty"`
	ClaimedMemberEmail string `json:"claimed_member_email,omitempty"`
	ClaimedMemberMine  bool   `json:"claimed_member_mine,omitempty"`
	// why this device offers no approval of it, a SidecarRefusal value
	RefusalId string `json:"refusal_id,omitempty"`
	// what its revoke answer does to the device's app: DeviceSignOutEnds, DeviceSignOutUnless, or empty
	SignOut string `json:"sign_out,omitempty"`
	// which browsers approving it signs out, which is said before the yes (identity_signs_out.go)
	SignsOut *SidecarSignsOut `json:"signs_out,omitempty"`
	// An invited person's first device: the invite this device made, whom approving also lets in. For a terminal or an app
	// on the control socket alone, since it names the person.
	Invite *DaemonMemberInvite `json:"invite,omitempty"`
	// A window's or a proposal's 32-byte id, in hex.
	ProposalId string `json:"proposal_id,omitempty"`
	// proposal: how the act stands with the others who sign it, SidecarProposalStanding's Outcome, NotAfter in unix
	// milliseconds and Text.
	Outcome    string   `json:"outcome,omitempty"`
	NotAfterMs int64    `json:"not_after_ms,omitempty"`
	Text       string   `json:"text,omitempty"`
	Decisions  []string `json:"decisions"`
	// ur approve's own, never on the wire: the network it was read from, "" where the call named none
	Network string `json:"-"`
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
	ApprovalId *Id `json:"approval_id,omitempty"`
	// the hash of the stored request, in hex, which the decision names
	RequestSha256 string `json:"request_sha256,omitempty"`
	EntryId       Id     `json:"entry_id"`
	Kind          string `json:"kind,omitempty"`
	Template      bool   `json:"template,omitempty"`
	MailSession   bool   `json:"mail_session,omitempty"`
	// The uses the request names, which an approval with no --uses signs (QD-1010): 1 for any action but a template;
	// 0, left out, for a version-1 template, whose request names none, and a request shown refused.
	Uses    uint32 `json:"uses,omitempty"`
	Text    string `json:"text,omitempty"`
	Refused string `json:"refused,omitempty"`
	// what the person can do themselves in place of a yes (ApprovalPage.Instead); empty for most
	Instead string `json:"instead,omitempty"`
	// device, presence or unlock, empty where this device signs none
	Channel string `json:"channel,omitempty"`
	// On channel unlock, what approvals.unlock takes back, and the code that its prompt shows too
	Review    string   `json:"review,omitempty"`
	Code      string   `json:"code,omitempty"`
	Decisions []string `json:"decisions"`
	// The device that asked no longer waits for it: approving it does nothing, and is refused.
	Retired bool `json:"retired,omitempty"`
	// The person answered it here, and the answer has not gone out yet (SidecarRequestItem.AnswerUnsent)
	AnswerUnsent bool `json:"answer_unsent,omitempty"`
	// The line of a disclosure is all that keeps an approval away, and this device asked for the policy that has it: the
	// requests read again a moment later offer one (ApprovalRender.AwaitsDisclosure)
	AwaitsDisclosure bool `json:"awaits_disclosure,omitempty"`
	// The network's rules count no approval from this device, which signs a denial alone
	Uncounted bool `json:"uncounted,omitempty"`
	// Channel is presence, and the person has no presence key on this device to approve it with
	KeyMissing bool `json:"key_missing,omitempty"`
	// The member's other devices whose approval counts, by name
	Elsewhere []string `json:"elsewhere,omitempty"`
	// A calendar write's event count, the indexes its cards number from 0; 0 for every other kind.
	EventCount int `json:"event_count,omitempty"`
	// The files a message to support names, as this device can show them; nil for none.
	Files *SupportFileCards `json:"files,omitempty"`
	// A teammate's request for one of this person's sessions; nil for every other.
	TeamAgent *TeamAgentRequestFacts `json:"team_agent,omitempty"`
	// ur approve's own, never on the wire: the network it was read from, "" where the call named none
	Network string `json:"-"`
}

// approvals.requests' reply.
type DaemonRequestsReply struct {
	Items []*DaemonRequestItem `json:"items"`
}

// approvals.request's params.
type DaemonRequestDecideParams struct {
	Network    string `json:"network,omitempty"`
	ApprovalId Id     `json:"approval_id"`
	// the item's, for the request that was printed
	RequestSha256 string `json:"request_sha256"`
	Decision      string `json:"decision"`
	Uses          uint32 `json:"uses,omitempty"`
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
	case ApprovalChannelUnlock:
		return "unlock"
	}
	return ""
}

// The method that lists the authority items pending answers for the network a call names. claims says what the waiting
// devices say of themselves, by approval id (Sidecar.AdmissionClaims), and signsOut which browsers letting one in signs out
// (Sidecar.AdmissionSignsOut), and signOuts what a revoke answer does to the device's app (Sidecar.ApprovalSignOuts); nil
// lists items that say nothing of theirs.
func DaemonApprovalListMethod(pending func(ctx context.Context, network string) ([]*SidecarApprovalItem, error),
	claims func(ctx context.Context, network string, items []*SidecarApprovalItem) map[Id]SidecarAdmissionClaims,
	signsOut func(ctx context.Context, network string, items []*SidecarApprovalItem) map[Id]*SidecarSignsOut,
	signOuts func(ctx context.Context, network string, items []*SidecarApprovalItem) map[Id]string) *DaemonMethod {
	return &DaemonMethod{
		Name: DaemonMethodApprovalsList,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			network := daemonCallNetwork(call.Params)
			items, err := pending(ctx, network)
			if err != nil {
				return nil, err
			}
			claimed := map[Id]SidecarAdmissionClaims{}
			if claims != nil {
				claimed = claims(ctx, network, items)
			}
			signedOut := map[Id]*SidecarSignsOut{}
			if signsOut != nil {
				signedOut = signsOut(ctx, network, items)
			}
			revoked := map[Id]string{}
			if signOuts != nil {
				revoked = signOuts(ctx, network, items)
			}
			reply := &DaemonApprovalsReply{Items: []*DaemonApprovalItem{}}
			for _, item := range items {
				listed := &DaemonApprovalItem{
					ApprovalId:   item.ApprovalId,
					Kind:         item.Kind,
					SidecarId:    item.SidecarId,
					MemberId:     item.MemberId,
					Position:     item.Position,
					RaisedMs:     max(item.RaisedAt.UnixMilli(), 0),
					Refused:      item.Refused,
					SafetyNumber: item.SafetyNumber,
					ProposalId:   hex.EncodeToString(item.ProposalId),
					Decisions:    item.Decisions,

					SignatureCount:   item.SignatureCount,
					SignaturesNeeded: item.SignaturesNeeded,
					Browser:          item.Browser,

					StopBy:            item.StopBy,
					Alone:             item.Alone,
					DenyAsksSignature: item.DenyAsksSignature,

					ClaimedDeviceName:  claimed[item.ApprovalId].DeviceName,
					ClaimedMemberEmail: claimed[item.ApprovalId].MemberEmail,
					ClaimedMemberMine:  claimed[item.ApprovalId].MemberMine,
					RefusalId:          SidecarAdmissionRefusalId(item.Refusal),
					SignsOut:           signedOut[item.ApprovalId],
					SignOut:            revoked[item.ApprovalId],
				}
				if !item.ActivatesAfter.IsZero() {
					listed.ActivatesAfterMs = item.ActivatesAfter.UnixMilli()
				}
				// a person's address, for the person at the app or the terminal alone
				if item.Invite != nil && call.Hello != nil && call.Hello.Mode == DaemonModeControl {
					listed.Invite = NewDaemonMemberInvite(&item.Invite.SidecarMemberInvite)
					listed.Invite.MemberStands = item.Invite.MemberStands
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
						Uncounted: item.Uncounted, KeyMissing: item.KeyMissing,
						Elsewhere: item.Elsewhere,
						Review:    item.Review,
						Code:      item.Code,
						Retired:   item.Retired,

						AnswerUnsent: item.AnswerUnsent,
					}
					if item.Render != nil {
						approvalId := item.ApprovalId
						replyItem.ApprovalId = &approvalId
						replyItem.RequestSha256 = item.RequestSha256
						replyItem.Kind = item.Render.KindName
						replyItem.Template = item.Render.Template
						replyItem.MailSession = item.Render.MailSession
						replyItem.Uses = item.Render.Uses
						replyItem.Text = item.Render.Text()
						if instead := item.Render.instead(); instead != nil {
							replyItem.Instead = instead.Text
						}
						replyItem.TeamAgent = item.TeamAgent
						replyItem.AwaitsDisclosure = 0 < len(item.Decisions) && !item.Uncounted && item.Render.AwaitsDisclosure()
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
				decision := &SidecarRequestDecision{Decision: params.Decision, RequestSha256: params.RequestSha256, Uses: params.Uses, FilesShown: params.FilesShown}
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
