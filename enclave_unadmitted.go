//go:build !ios_extension && !sidecar_http

// Incarnations that were asked for and never admitted (DESIGN-COMPUTE §11.7's Resuming): a machine that failed before
// step 7, or a start this device saved and never finished. Such an entry has no sidecar, so there is nothing to revoke
// and nothing of the person's in it. What stands of the enclave is the last incarnation that was admitted, if any. Its
// removal takes the same signed decision as any other (EnclaveLifecycle.changeUnran).

package sidecar

import (
	"context"
	"errors"
)

// The broker answered that it holds no such incarnation: the start that saved it never reached it.
var errEnclaveUnplaced = errors.New("the broker holds no such incarnation")

// Shows a start that this member saved and the broker never took as failed, once it is too old to be under way still.
func (self *EnclaveSummary) giveUp(nowMs int64, settings *EnclaveSettings) {
	if self.unplacedMs != 0 && self.unplacedMs+settings.AttestingTimeout.Milliseconds() <= nowMs {
		self.State = "failed"
	}
}

// Whether state's incarnation never held an admission.
func enclaveUnadmitted(state *EnclaveProvisionState) bool {
	return state != nil && state.Step < EnclaveStepAdmitted && state.SidecarId == nil
}

// The newest admitted incarnation of file with nothing but unadmitted ones after it, nil for none.
func enclaveLastAdmitted(file *EnclaveSettingsFile) *EnclaveProvisionState {
	for i := len(file.Incarnations) - 1; 0 <= i; i -= 1 {
		state := file.Incarnations[i]
		if enclaveUnadmitted(state) {
			continue
		}
		if state == nil || state.SidecarId == nil || *state.SidecarId == (Id{}) {
			return nil
		}
		return state
	}
	return nil
}

// Whether file's newest entry was never admitted.
func enclaveUnfinished(file *EnclaveSettingsFile) bool {
	return file != nil && 0 < len(file.Incarnations) && enclaveUnadmitted(file.Incarnations[len(file.Incarnations)-1])
}

// The number of the incarnation a start of file's enclave makes. A start this device saved and the broker never took is
// made again under its number; one the broker holds, or a later one whose number was never saved, is followed by the next.
func (self *EnclaveLauncher) nextIncarnation(ctx context.Context, file *EnclaveSettingsFile) (uint64, error) {
	last := file.Incarnations[len(file.Incarnations)-1]
	if last.Incarnation == ^uint64(0) {
		return 0, ErrEnclaveSettingsInvalid
	}
	provisioner, ok := self.host.(*EnclaveProvisioner)
	if !enclaveUnadmitted(last) || !ok {
		return last.Incarnation + 1, nil
	}
	host, ok := enclaveProvisionSourceAs[enclaveIncarnationHost](provisioner.EnclaveProvisionSource)
	if !ok {
		return last.Incarnation + 1, nil
	}
	latest, err := host.latestIncarnation(ctx, file.EnclaveId)
	if err != nil {
		return 0, err
	}
	switch {
	case latest == last.Incarnation-1:
		return last.Incarnation, nil
	case last.Incarnation <= latest && latest != ^uint64(0):
		return latest + 1, nil
	}
	return 0, ErrEnclaveSettingsConflict
}

// Whether the broker said that it holds no such enclave.
func enclaveRoomUnknown(err error) bool {
	var refusal *ComputeServiceError
	return errors.As(err, &refusal) && refusal.Code == "not_found"
}
