//go:build !ios_extension && !sidecar_http

// Incarnations that were asked for and never admitted (DESIGN-COMPUTE §11.7's Resuming): a machine that failed before
// step 7, or a start this device saved and never finished. Such an entry has no sidecar, so there is nothing to revoke
// and nothing of the person's in it. What stands of the enclave is the last incarnation that was admitted, if any. Its
// removal takes the same signed decision as any other (EnclaveLifecycle.changeUnran).

package sidecar

import (
	"bytes"
	"context"
	"errors"

	"github.com/urnetwork/sidecar/protocol"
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

// The incarnation that stands of file's enclave: its newest, or where the newest start was never admitted the last one that
// was. The enclave is that one's until a start is admitted: it can be started again and removed by it. Whether the start
// after it has come to nothing is the broker's to say (enclaveStandingView).
func enclaveStandingTarget(file *EnclaveSettingsFile, settings *EnclaveSettings) (EnclaveLifecycleTarget, *protocol.EnclaveBootstrap, error) {
	if !enclaveUnfinished(file) {
		return enclaveAdmittedTarget(file, settings)
	}
	last := enclaveLastAdmitted(file)
	if last == nil || settings == nil {
		return EnclaveLifecycleTarget{}, nil, ErrEnclaveSettingsUnavailable
	}
	return enclaveSavedTarget(file, last, *last.SidecarId, settings)
}

// The incarnation that stands of file's enclave where it is one that ran, which alone is started again without a review
// of its own.
func enclaveRanTarget(file *EnclaveSettingsFile, settings *EnclaveSettings) (EnclaveLifecycleTarget, *protocol.EnclaveBootstrap, error) {
	target, bootstrap, err := enclaveStandingTarget(file, settings)
	if err != nil {
		return EnclaveLifecycleTarget{}, nil, err
	}
	if file.Incarnation(target.Incarnation).Step != EnclaveStepRunning {
		return EnclaveLifecycleTarget{}, nil, ErrEnclaveSettingsUnavailable
	}
	return target, bootstrap, nil
}

// Whether file's newest start, in a room of the broker's, named a guest and never ran, after one that did run. Once its room has ended and the guest
// is revoked it came to nothing, and the settings are to say so (EnclaveProvisioner.settleFailed).
func enclaveUnsettled(file *EnclaveSettingsFile) bool {
	if file == nil || len(file.Incarnations) < 2 || file.Provider != EnclaveProviderCathedral || file.Label != "" {
		return false
	}
	last := file.Incarnations[len(file.Incarnations)-1]
	if last == nil || last.SidecarId == nil || *last.SidecarId == (Id{}) || EnclaveStepRunning <= last.Step {
		return false
	}
	earlier := *file
	earlier.Incarnations = file.Incarnations[:len(file.Incarnations)-1]
	ran := enclaveLastAdmitted(&earlier)
	return ran != nil && ran.Step == EnclaveStepRunning
}

// The number of file's newest start after the incarnation standing, 0 for none, and whether a keeper made every one of
// them by itself.
func enclaveKeeperTried(file *EnclaveSettingsFile, standing uint64) (uint64, bool) {
	newest := uint64(0)
	for _, state := range file.Incarnations {
		if state.Incarnation <= standing {
			continue
		}
		if !enclaveKeeperStarted(state) {
			return 0, false
		}
		newest = state.Incarnation
	}
	return newest, true
}

// What the broker's view says of target. A later start that this member saved, and that the broker holds as failed or
// ended, was never admitted and has no machine: the enclave is as it was before it, stopped, at the price that start was
// asked for. When target ended is not told, and its cause is the record's to say; a hold is of the whole network. Any
// other view stays as it is.
func enclaveStandingView(file *EnclaveSettingsFile, target EnclaveLifecycleTarget, view *protocol.EnclaveView) *protocol.EnclaveView {
	ended := view.GetState() == protocol.EnclaveState_ENCLAVE_STATE_FAILED || view.GetState() == protocol.EnclaveState_ENCLAVE_STATE_STOPPED
	if !enclaveUnfinished(file) || !ended || !bytes.Equal(view.GetEnclaveId(), file.EnclaveId.Bytes()) {
		return view
	}
	started, standing := file.Incarnations[len(file.Incarnations)-1], enclaveLastAdmitted(file)
	startedHash := EnclaveBootstrapSha256(started.Bootstrap)
	if standing == nil || standing.Incarnation != target.Incarnation || *standing.SidecarId != target.SidecarId ||
		view.GetIncarnation() != started.Incarnation || !bytes.Equal(view.GetBootstrapSha256(), startedHash[:]) {
		return view
	}
	hash, failure := EnclaveBootstrapSha256(standing.Bootstrap), ""
	if view.GetFailure() == EnclaveFailureHold {
		failure = EnclaveFailureHold
	}
	return &protocol.EnclaveView{Failure: failure, EnclaveId: view.GetEnclaveId(), Incarnation: standing.Incarnation, Role: view.GetRole(),
		State: protocol.EnclaveState_ENCLAVE_STATE_STOPPED, Provider: view.GetProvider(), Shape: view.GetShape(), Label: view.GetLabel(),
		PricePerHour: view.GetPricePerHour(), BootstrapSha256: hash[:]}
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
	latest, err := host.LatestIncarnation(ctx, file.EnclaveId)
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
