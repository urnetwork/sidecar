//go:build !ios_extension

// Why an outward action was refused, in one word: what the log says of it beside its kind (Sidecar.Authorize), and what
// an app tells its person instead of "not available". Never the action, its parties or the error's own text.

package sidecar

import (
	"errors"
)

// The reasons. Format values: apps read them.
const (
	// The person, or another approver, said no.
	SidecarRefusalDenied = "denied"
	// The approval's time was over, its uses were spent, or it was taken back.
	SidecarRefusalExpired   = "expired"
	SidecarRefusalSpent     = "spent"
	SidecarRefusalCancelled = "cancelled"
	// The network's policy refuses the kind on this device.
	SidecarRefusalPolicy = "policy"
	// This device can't ask yet: its network's rules aren't verified, or the part that does the act isn't open.
	SidecarRefusalNotReady = "not_ready"
	// Anything else a gate refuses: a changed request, a decision that doesn't count, a malformed action.
	SidecarRefusalRefused = "refused"
)

// The gate names a refusal by the reasons above on every build that has them.
func init() {
	sidecarRefusalIdOf = SidecarRefusalIdOf
}

// The reason of an error that Authorize answered, "" for one that is no gate's: a pending approval among them, and an
// effect's own failure.
func SidecarRefusalIdOf(err error) string {
	var pending *ApprovalPendingError
	switch {
	case err == nil, errors.As(err, &pending):
		return ""
	case errors.Is(err, ErrApprovalDenied):
		return SidecarRefusalDenied
	case errors.Is(err, ErrApprovalExpired):
		return SidecarRefusalExpired
	case errors.Is(err, ErrApprovalSpent):
		return SidecarRefusalSpent
	case errors.Is(err, ErrApprovalCancelled):
		return SidecarRefusalCancelled
	case errors.Is(err, ErrSidecarActionPolicy):
		return SidecarRefusalPolicy
	case errors.Is(err, errSidecarGateAbsent), errors.Is(err, ErrApprovalNoState), errors.Is(err, ErrApprovalNoLookup):
		return SidecarRefusalNotReady
	case errors.Is(err, ErrSidecarGateDenied), errors.Is(err, ErrApprovalRefused), errors.Is(err, ErrSpendRefused),
		errors.Is(err, ErrSidecarActionInvalid), errors.Is(err, ErrApprovalTemplateUse):
		return SidecarRefusalRefused
	}
	return ""
}
