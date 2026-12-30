//go:build !ios_extension && !sidecar_http && !js

// The wire of a send or a personal address that finishes once a person approves it, over ur daemon
// (mail_on_approval_daemon.go): what an app sends to start one, to wait for it and to take it back, and what comes back.

package sidecar

import (
	"errors"
)

// The methods (mail_on_approval_daemon.go).
const (
	// Starts one exact send. A Confirm method: the person's choice in their app.
	DaemonMethodMailOnApprovalSend = "mail.on_approval.send"
	// Starts one personal address. A Confirm method.
	DaemonMethodMailOnApprovalAddress = "mail.on_approval.address"
	// Waits for a started one to end.
	DaemonMethodMailOnApprovalWait = "mail.on_approval.wait"
	// Takes a started one back.
	DaemonMethodMailOnApprovalWithdraw = "mail.on_approval.withdraw"
)

var (
	// A person starts one in their own app: control mode, no agent's session, no harness process among its ancestors.
	ErrMailOnApprovalPersonOnly = errors.New("only the person's own app finishes mail on their approval")
	// The request does not say that the person chose this for it. Nothing is filed.
	ErrMailOnApprovalNotChosen = errors.New("the person did not choose to finish this once it is approved")
	// The daemon holds no such action: it never did, it restarted, or it let go of an old one's result.
	ErrMailOnApprovalUnknown = errors.New("no such action waits for approval here")
)

// What both starts say: whose app asks, and that the person chose, for this one action, to have it finish on approval.
// The daemon remembers no choice, so each request carries it.
type DaemonMailOnApprovalParams struct {
	// The daemon answers only where the enrollment and the member are its own.
	MemberReviewScope
	WhenApproved bool `json:"when_approved"`
}

// mail.on_approval.send's params.
type DaemonMailOnApprovalSendParams struct {
	DaemonMailOnApprovalParams
	From string `json:"from"`
	// From is one of the member's categories' addresses (MailSendArgs.Category).
	Category bool     `json:"category,omitempty"`
	To       []string `json:"to,omitempty"`
	Cc       []string `json:"cc,omitempty"`
	Bcc      []string `json:"bcc,omitempty"`
	Subject  string   `json:"subject,omitempty"`
	Text     string   `json:"text,omitempty"`
	// A reply's thread, and the files attached to the draft draft_id, as mail.send's (DaemonMailDraftParams).
	InReplyTo    string           `json:"in_reply_to,omitempty"`
	References   []string         `json:"references,omitempty"`
	ReplySubject string           `json:"reply_subject,omitempty"`
	DraftId      *Id              `json:"draft_id,omitempty"`
	Files        []*MailDraftFile `json:"files,omitempty"`
	AgainMillis  int64            `json:"again_ms,omitempty"`
}

// mail.on_approval.address's params.
type DaemonMailOnApprovalAddressParams struct {
	DaemonMailOnApprovalParams
	LocalPart string `json:"local_part"`
}

// The params of a wait and of a withdrawal. Action is the handle the start answered, which nothing else shows.
type DaemonMailOnApprovalActionParams struct {
	Network string `json:"network"`
	Action  Id     `json:"action"`
	// A wait's bound in milliseconds, at most 30 seconds. 0 asks how it stands.
	WaitMs int64 `json:"wait_ms,omitempty"`
}

// Where a started action stands. A refusal is the call's error, the one the same act answers in process.
type DaemonMailOnApprovalReply struct {
	// Set while the daemon holds the action: the handle, and the approval that finishes it.
	Action     *Id `json:"action,omitempty"`
	ApprovalId *Id `json:"approval_id,omitempty"`
	// It ended: Send or Address says how. With neither, ApprovalId names an ordinary approval, which finishes nothing by
	// itself, as where the mailbox is on another device.
	Done    bool                          `json:"done,omitempty"`
	Send    *DaemonMailOnApprovalSendMade `json:"send,omitempty"`
	Address string                        `json:"address,omitempty"`
}

// A send that was made.
type DaemonMailOnApprovalSendMade struct {
	SendId Id `json:"send_id"`
	// Each distinct recipient, with MailSendOutcome's word.
	Recipients []*DaemonMailOnApprovalRecipient `json:"recipients,omitempty"`
	// When this same mail was sent, in unix milliseconds, where the gate answered from its record: nothing was sent now.
	SentBeforeMillis int64 `json:"sent_before_ms,omitempty"`
}

// One recipient of a send that was made.
type DaemonMailOnApprovalRecipient struct {
	Address string `json:"address"`
	Outcome string `json:"outcome"`
	// See MailSendRecipient.Limit; absent where nothing says it.
	Limit *QuotaRefusal `json:"limit,omitempty"`
}

// mail.on_approval.withdraw's reply. False means its use was already claimed, or it ended: its wait answers what
// happened.
type DaemonMailOnApprovalWithdrawReply struct {
	Withdrawn bool `json:"withdrawn"`
}
