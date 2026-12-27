// What a failure says of the act that met it, where it says more than that the act failed: that it may have been done,
// its answer lost, or that it was refused. Neither is ever told as a vault that isn't ready or a storage that is moving
// (RecordVaultWaitingReason, Sidecar.StorageFailure): that reads as if nothing had happened, and as if it passes by
// itself. On every leg.

package sidecar

import (
	"context"
	"errors"
)

var (
	// It went out and no answer came: whether it was done isn't known. Wrapped beside the area's own error.
	errAnswerLost = errors.New("got no answer")
	// The caller's rights don't cover it. Wrapped beside the area's own error.
	errInsufficientRights = errors.New("insufficient rights")
)

// The errors that say that an act may have been done. A leg that has more of them adds them as it starts
// (act_outcome_compute.go, act_outcome_native.go).
var actOutcomeUnknownErrs = []error{
	errAnswerLost, context.DeadlineExceeded, context.Canceled, ErrSidecarStoreUncertain, ErrSidecarActPending,
}

// Whether err says that what it failed may have been done, whatever else it says.
func actOutcomeUnknown(err error) bool {
	return errorsIsAny(err, actOutcomeUnknownErrs)
}

// The errors that say that an act was refused, by its verifier, its presence check or this device's own state.
var actRefusedErrs = []error{
	errInsufficientRights, ErrSidecarActMode, ErrSidecarActPresence, ErrSidecarActRefused, ErrSidecarActState, ErrSidecarDevicesPrecondition,
}

// Whether err says that what it failed was refused, whatever else it says.
func actRefused(err error) bool {
	return errorsIsAny(err, actRefusedErrs)
}

// Whether err is any of targets.
func errorsIsAny(err error, targets []error) bool {
	for _, target := range targets {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}
