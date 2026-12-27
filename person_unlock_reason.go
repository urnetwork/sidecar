//go:build !ios_extension

// Why a person was not asked for the computer's own unlock, or did not give it, and why it approves no request (§15.8,
// §16.6; owner decisions 1102, 1151): the words of every list and reply that says so, on every build that shows one.

package sidecar

import "errors"

// A PersonUnlock's refusal.
type PersonUnlockRefusal struct {
	Reason PersonUnlockReason
	// The system's own words for what failed, for the daemon's log, nil for none. They hold nothing of the prompt.
	Err error
}

// The reason alone.
func (self *PersonUnlockRefusal) Error() string {
	return "person unlock: " + string(self.Reason)
}

// The system's failure.
func (self *PersonUnlockRefusal) Unwrap() error {
	return self.Err
}

// Why the person was not asked, or did not unlock. A caller shows words for it.
type PersonUnlockReason string

const (
	// The person turned the prompt down, or their unlock failed.
	PersonUnlockDeclined PersonUnlockReason = "declined"
	// Nobody answered in time.
	PersonUnlockTimedOut PersonUnlockReason = "timed_out"
	// Another program asked while this prompt was open, so both ended.
	PersonUnlockOtherAsked PersonUnlockReason = "other_asked"
	// An earlier prompt, which nobody waits for any more, is still on the screen.
	PersonUnlockStillOpen PersonUnlockReason = "still_open"
	// Too many prompts, or too many turned down, in a short time.
	PersonUnlockTooMany PersonUnlockReason = "too_many"
	// The caller left, or the app, the account or the daemon was locked, signed out or closed.
	PersonUnlockEnded PersonUnlockReason = "ended"
	// The login's site or account changed while the prompt was open, so the person allowed another.
	PersonUnlockChanged PersonUnlockReason = "changed"
	// Nobody is at a screen the system could ask on.
	PersonUnlockNoDisplay PersonUnlockReason = "no_display"
	// Linux: the session has no polkit agent to ask the person.
	PersonUnlockNoAgent PersonUnlockReason = "no_agent"
	// The account has no password, passcode or device to unlock with.
	PersonUnlockNotSetUp PersonUnlockReason = "not_set_up"
	// Linux: the system's part of ur that asks is not installed.
	PersonUnlockNotInstalled PersonUnlockReason = "not_installed"
	// The system would say yes without asking the person.
	PersonUnlockNeverAsks PersonUnlockReason = "never_asks"
	// ur asks for no unlock on this system.
	PersonUnlockUnsupported PersonUnlockReason = "unsupported"
	// The system's prompt failed.
	PersonUnlockFailed PersonUnlockReason = "failed"
	// A network the daemon hosts lost its keys on this computer, so the daemon cannot tell that network's sessions from
	// the person's own programs and asks for no unlock. The reply names the network, which the person recovers or starts
	// over first.
	PersonUnlockKeysLost PersonUnlockReason = "keys_lost"
	// Where a key of the person's was to sign after the unlock: none that this device registered answered, as a security key
	// that isn't plugged in, or none here checks who the person is.
	PersonUnlockNoKey PersonUnlockReason = "no_key"
	// That key takes no more tries. Waiting doesn't open it, unlike PersonUnlockTooMany's pause.
	PersonUnlockKeyLocked PersonUnlockReason = "key_locked"
)

// Whether this computer could not ask the person at all, or its prompt failed. Every other reason is of an asking that
// went on the screen, or that another asking or the limit on them kept off it, and may come out otherwise next time, or
// of a network whose keys are lost, which the person can mend.
func (self PersonUnlockReason) Unavailable() bool {
	switch self {
	case PersonUnlockNoDisplay, PersonUnlockNoAgent, PersonUnlockNotSetUp, PersonUnlockNotInstalled, PersonUnlockNeverAsks, PersonUnlockUnsupported,
		PersonUnlockFailed:
		return true
	}
	return false
}

// Why a request was not approved, beside a PersonUnlock's own reasons (PersonUnlockChanged among them, for a request
// that is not what was shown). The first four end before a prompt appears, or once more after it.
const (
	// The request waits no more: decided, withdrawn or expired.
	ApprovalsUnlockGone PersonUnlockReason = "gone"
	// Not a request of this computer's own, or one that asks another person.
	ApprovalsUnlockNotOwn PersonUnlockReason = "not_own"
	// Its action lasts or covers more than one act, and the person didn't start it at this computer, or nobody can tell
	// (owner decision 1472): another device approves it, or a presence key, or the person does it themselves.
	ApprovalsUnlockNotSingle PersonUnlockReason = "not_single"
	// The network's policy takes no approval by the computer's unlock for it.
	ApprovalsUnlockPolicy PersonUnlockReason = "policy"
	// This computer can't show the request whole, so nobody approves it here.
	ApprovalsUnlockUnshown PersonUnlockReason = "unshown"
	// This computer has not read the network's policy yet, so nobody can say whether the unlock approves it. In a list
	// alone: approvals.unlock fails with the error itself.
	ApprovalsUnlockPolicyUnread PersonUnlockReason = "policy_unread"
)

// The reason a refusal carries for err, false for a failure that is none.
func approvalsUnlockReason(err error) (PersonUnlockReason, bool) {
	var refusal *PersonUnlockRefusal
	switch {
	case errors.As(err, &refusal):
		return refusal.Reason, true
	case errors.Is(err, ErrApprovalUnlockChanged):
		return PersonUnlockChanged, true
	case errors.Is(err, ErrSidecarApprovalUnknown), errors.Is(err, ErrRecordApprovalUnknown), errors.Is(err, ErrRecordApprovalCancelled):
		return ApprovalsUnlockGone, true
	case errors.Is(err, ErrApprovalUnlockNotOwn), errors.Is(err, ErrSidecarApprovalNotEligible):
		return ApprovalsUnlockNotOwn, true
	case errors.Is(err, ErrApprovalUnlockLasting):
		return ApprovalsUnlockNotSingle, true
	case errors.Is(err, ErrApprovalUnlockPolicy):
		return ApprovalsUnlockPolicy, true
	case errors.Is(err, ErrApprovalUnshown), errors.Is(err, ErrApprovalDetailSealed), errors.Is(err, ErrApprovalListenName),
		errors.Is(err, ErrApprovalCalendarLinkChanged):
		return ApprovalsUnlockUnshown, true
	}
	return "", false
}
