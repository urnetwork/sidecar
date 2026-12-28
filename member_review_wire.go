//go:build !ios_extension && !sidecar_http && !js

// The wire of a member's reviews over ur daemon (member_review_daemon.go): what an app sends to open one and to act on
// it, and what comes back. An app's own core opens the same reviews in process, so both answer the same views.

package sidecar

import (
	"errors"
)

// The methods (member_review_daemon.go).
const (
	DaemonMethodMemberReviewPending                = "member.review.pending"
	DaemonMethodMemberReviewNetworkDisclosures     = "member.review.network_disclosures"
	DaemonMethodMemberReviewNetworkDisclosuresAck  = "member.review.network_disclosures.ack"
	DaemonMethodMemberReviewPersonalDisclosures    = "member.review.personal_disclosures"
	DaemonMethodMemberReviewPersonalDisclosureOpen = "member.review.personal_disclosures.open"
	DaemonMethodMemberReviewPersonalDisclosureAck  = "member.review.personal_disclosures.ack"
	DaemonMethodMemberReviewAutoApprovals          = "member.review.auto_approvals"
	DaemonMethodMemberReviewAutoApprovalsSet       = "member.review.auto_approvals.set"
	DaemonMethodMemberReviewDevices                = "member.review.devices"
	DaemonMethodMemberReviewDevicesList            = "member.review.devices.list"
	DaemonMethodMemberReviewDevicesPreview         = "member.review.devices.preview"
	DaemonMethodMemberReviewCurrent                = "member.review.current"
)

var (
	// A review is a person's own: control mode, no agent's session, no harness process among its ancestors.
	ErrMemberReviewPersonOnly = errors.New("a member's review is opened by the person in their app")
	// The session holds no such review: it ended, or gave way to newer ones.
	ErrMemberReviewChanged = errors.New("the member's review ended")
	// The confirmed act of a review came without the person's confirmation.
	ErrMemberReviewUnconfirmed = errors.New("the review's act needs the person's confirmation")
)

// The enrollment and member an app opened a review for: the daemon answers only where all four are its own.
type MemberReviewScope struct {
	Network    string `json:"network"`
	SidecarId  Id     `json:"sidecar_id"`
	Generation int64  `json:"generation"`
	MemberId   Id     `json:"member_id"`
}

// An opening's params. Locale is the disclosures' and automatic approvals', Mode the latter's.
type MemberReviewOpenParams struct {
	MemberReviewScope
	Locale string `json:"locale,omitempty"`
	Mode   string `json:"mode,omitempty"`
}

// The params of a call on an open review.
type MemberReviewParams struct {
	Network string `json:"network"`
	Review  Id     `json:"review"`
}

// The params of an act on one disclosure: exactly the text the person was shown. The revision is sent even at zero.
type MemberReviewShownParams struct {
	Network  string  `json:"network"`
	Review   Id      `json:"review"`
	Id       string  `json:"id"`
	Version  uint32  `json:"version"`
	Revision *uint32 `json:"revision"`
	Locale   string  `json:"locale"`
}

// member.review.pending's reply.
type MemberReviewPendingReply struct {
	Review          Id                          `json:"review"`
	Authority       []*SidecarApprovalItem      `json:"authority"`
	AuthorityStatus MemberPendingApprovalStatus `json:"authority_status"`
	RecordStatus    MemberPendingApprovalStatus `json:"record_status"`
	DirectoryStatus MemberPendingApprovalStatus `json:"directory_status"`
}

// member.review.network_disclosures' and member.review.personal_disclosures' reply.
type MemberReviewDisclosuresReply struct {
	Review Id                     `json:"review"`
	List   *ComputeDisclosureList `json:"list"`
}

// member.review.auto_approvals' reply.
type MemberReviewAutoApprovalsReply struct {
	Review Id                               `json:"review"`
	View   SafetyApprovalSettingsReviewView `json:"view"`
}

// member.review.auto_approvals.set's reply: whether the switch moved.
type MemberReviewAutoApprovalsSetReply struct {
	Committed bool `json:"committed"`
}

// member.review.devices' reply: the opening, and the device its verified admission names.
type MemberReviewDevicesReply struct {
	Review          Id `json:"review"`
	ActingSidecarId Id `json:"acting_sidecar_id"`
}

// member.review.devices.preview's params. Review is the list the target was offered on.
type MemberReviewDevicesPreviewParams struct {
	Network   string `json:"network"`
	Review    Id     `json:"review"`
	SidecarId Id     `json:"sidecar_id"`
	// "lost" or "compromise".
	Reason string `json:"reason"`
	// compromise: the loss time the person gave, in milliseconds since the epoch; 0 for none.
	LostAtMs int64 `json:"lost_at_ms,omitempty"`
	// compromise: a position the person moved since_n to; 0 for the proposed one.
	SinceN uint64 `json:"since_n,omitempty"`
}
