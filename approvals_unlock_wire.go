//go:build !ios_extension && !sidecar_http && !js

// The wire of an approval by the computer's own unlock over ur daemon (approvals_unlock_daemon.go; owner decision 1151):
// what a desktop app or ur approve sends for one request of this computer's own, and what comes back.

package sidecar

import "errors"

// Asks the person for the computer's unlock and approves one request with it, a Confirm method. The request's lists,
// approvals.app.requests and approvals.requests, answer channel "unlock" with the review to send back and the code that
// the prompt shows, where an unlock approves it.
const DaemonMethodApprovalsUnlock = "approvals.unlock"

var (
	// The person's own app or terminal alone.
	ErrApprovalsUnlockPersonOnly = errors.New("only the person's own app or terminal approves with the computer's unlock")
	// Params that name no request or carry no review.
	ErrApprovalsUnlockInvalid = errors.New("an approval by the computer's unlock takes one request and the review of what was shown")
)

// Why a request was not approved, beside a PersonUnlock's own reasons (PersonUnlockChanged among them, for a request
// that is not what was shown). The first four end before a prompt appears, or once more after it.
const (
	// The request waits no more: decided, withdrawn or expired.
	ApprovalsUnlockGone PersonUnlockReason = "gone"
	// Not a request of this computer's own, or one that asks another person.
	ApprovalsUnlockNotOwn PersonUnlockReason = "not_own"
	// Its action lasts, or covers more than one act: another device approves it, or a presence key.
	ApprovalsUnlockNotSingle PersonUnlockReason = "not_single"
	// The network's policy takes no approval by the computer's unlock for it.
	ApprovalsUnlockPolicy PersonUnlockReason = "policy"
	// This computer can't show the request whole, so nobody approves it here.
	ApprovalsUnlockUnshown PersonUnlockReason = "unshown"
)

// approvals.unlock's params.
type DaemonApprovalsUnlockParams struct {
	Network    string `json:"network,omitempty"`
	ApprovalId Id     `json:"approval_id"`
	// The review of the request as it was shown.
	Review string `json:"review"`
	// A calendar write's events the person left on, by index: absent approves every event as shown.
	Selected *[]uint32 `json:"selected,omitempty"`
}

// approvals.unlock's reply.
type DaemonApprovalsUnlockReply struct {
	Approved bool `json:"approved,omitempty"`
	// Why nothing was approved, empty once it was.
	Refused PersonUnlockReason `json:"refused,omitempty"`
	// PersonUnlockKeysLost's network.
	LostNetworkId *Id `json:"lost_network_id,omitempty"`
}
