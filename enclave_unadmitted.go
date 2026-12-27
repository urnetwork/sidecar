//go:build !ios_extension && !sidecar_http

// Incarnations that were asked for and never admitted (DESIGN-COMPUTE §11.7's Resuming): a machine that failed before
// step 7, or a start this device saved and never finished. Such an entry has no sidecar, so there is nothing to revoke
// and nothing of the person's in it. What stands of the enclave is the last incarnation that was admitted, if any.

package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"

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

// What a removal names: the newest incarnation, or where that one was never admitted the one before it that was.
func enclaveRemovalSubject(file *EnclaveSettingsFile, settings *EnclaveSettings) (EnclaveLifecycleTarget, *protocol.EnclaveBootstrap, error) {
	if !enclaveUnfinished(file) {
		return enclaveAdmittedTarget(file, settings)
	}
	last := enclaveLastAdmitted(file)
	if last == nil {
		return EnclaveLifecycleTarget{}, nil, ErrEnclaveSettingsUnavailable
	}
	admitted := *file
	admitted.Incarnations = []*EnclaveProvisionState{last}
	return enclaveAdmittedTarget(&admitted, settings)
}

// The number of the incarnation a start of file's enclave makes. A start this device saved and the broker never took is
// made again under its number; one the broker holds is followed by the next.
func (self *EnclaveLauncher) nextIncarnation(ctx context.Context, file *EnclaveSettingsFile) (uint64, error) {
	last := file.Incarnations[len(file.Incarnations)-1]
	if last.Incarnation == ^uint64(0) {
		return 0, ErrEnclaveSettingsInvalid
	}
	provisioner, ok := self.host.(*EnclaveProvisioner)
	if !enclaveUnadmitted(last) || !ok {
		return last.Incarnation + 1, nil
	}
	host, ok := provisioner.EnclaveProvisionSource.(enclaveIncarnationHost)
	if !ok {
		return last.Incarnation + 1, nil
	}
	latest, err := host.latestIncarnation(ctx, file.EnclaveId)
	if err != nil {
		return 0, err
	}
	switch latest {
	case last.Incarnation:
		return last.Incarnation + 1, nil
	case last.Incarnation - 1:
		return last.Incarnation, nil
	}
	return 0, ErrEnclaveSettingsConflict
}

// The review of removing an enclave whose newest incarnation was never admitted, and its kind 22 bytes; none where no
// incarnation ever was, since then only this member's own settings and the broker's row of a failed machine are left,
// which the person's confirmation alone removes, with their key in a browser (dropUnplaced).
func (self *EnclaveLifecycle) changeUnfinished(ctx context.Context, read *EnclaveSettingsRead) (*EnclaveLifecycleReview, *StoredCanonicalAction, error) {
	file := read.File
	place, err := self.Store.place()
	if err != nil {
		return nil, nil, err
	}
	if !place.authority.ConfigWriter(place.sidecarId, place.memberId) || !place.authority.ApprovalCapable(place.sidecarId) ||
		!self.removalAvailable() || self.DecideRemoval == nil || self.unplacedEnd == nil {
		return nil, nil, ErrSidecarGateDenied
	}
	last := file.Incarnations[len(file.Incarnations)-1]
	review := &EnclaveLifecycleReview{
		Target: EnclaveLifecycleTarget{EnclaveId: file.EnclaveId, Incarnation: last.Incarnation}, Name: file.Name, Role: file.Role,
		Shape: file.Shape, Provider: file.Provider, Label: file.Label, Remove: true,
	}
	if enclaveLastAdmitted(file) == nil {
		return review, nil, nil
	}
	if review.Target, _, err = enclaveRemovalSubject(file, self.Store.settings); err != nil {
		return nil, nil, err
	}
	action, err := enclaveRemovalPlan(file, self.Store.settings)
	if err != nil {
		return nil, nil, err
	}
	return review, action, nil
}

// Removes an enclave no incarnation of which was ever admitted: the broker's machine first, if it still holds one, then
// the member's settings, on the version the person reviewed. No request is filed for it, so in a browser, where the page
// may say anything, the person's key confirms it by the enclave's own name. For every answer but their yes the error is
// ErrSidecarGateDenied, as where they deny a request, with ErrSidecarActPresence, and nothing is removed.
func (self *EnclaveLifecycle) dropUnplaced(ctx context.Context, review EnclaveLifecycleReview) error {
	read, err := self.unplaced(ctx, review)
	if err != nil {
		return err
	}
	content := binary.BigEndian.AppendUint64(review.Target.EnclaveId.Bytes(), review.Target.Incarnation)
	gate, err := self.Sidecar.openHarnessSave(&harnessSaving{save: HarnessSaveEnclaveDelete, content: append(content, read.File.Name...),
		facts: harnessSaveFact(func(facts *harnessSaveFacts) {
			facts.kind(SidecarActionEnclaveDelete).name(ApprovalLineEnclave, read.File.Name)
		})})
	if err != nil {
		return err
	}
	if gate.waits(nil) {
		if err := gate.confirm(ctx, Id{}); err != nil {
			return fmt.Errorf("%w: %w", ErrSidecarGateDenied, err)
		}
		// its machine can be let in while they are asked, and is then another one's to remove
		if read, err = self.unplaced(ctx, review); err != nil {
			return err
		}
	}
	if err := self.unplacedEnd(ctx, review.Target.EnclaveId, read.File.Incarnations[len(read.File.Incarnations)-1]); err != nil {
		return err
	}
	_, err = self.Store.Remove(ctx, read)
	return err
}

// The settings of review's enclave, while no incarnation of it was ever admitted and its name and newest one are still
// review's.
func (self *EnclaveLifecycle) unplaced(ctx context.Context, review EnclaveLifecycleReview) (*EnclaveSettingsRead, error) {
	read, err := self.Store.Read(ctx, review.Target.EnclaveId)
	if err != nil {
		return nil, err
	}
	if !enclaveUnfinished(read.File) || enclaveLastAdmitted(read.File) != nil || read.File.Name != review.Name ||
		read.File.Incarnations[len(read.File.Incarnations)-1].Incarnation != review.Target.Incarnation || self.unplacedEnd == nil {
		return nil, ErrEnclaveSettingsConflict
	}
	return read, nil
}

// Ends what the broker holds of an incarnation this device never admitted: nothing where the broker has no such row. A
// row of another start than the saved one is not this device's to end.
func (self *EnclaveProvisioner) endUnplaced(ctx context.Context, enclaveId Id, state *EnclaveProvisionState) error {
	view, err := self.client.Get(ctx, enclaveId)
	if err != nil {
		if enclaveRoomUnknown(err) {
			return nil
		}
		return err
	}
	hash := EnclaveBootstrapSha256(state.Bootstrap)
	if view.GetIncarnation() != state.Incarnation || !bytes.Equal(view.GetBootstrapSha256(), hash[:]) {
		return ErrEnclaveSettingsConflict
	}
	if view.GetState() == protocol.EnclaveState_ENCLAVE_STATE_DELETED {
		return nil
	}
	ended, err := self.client.endRoom(ctx, enclaveId, state.Incarnation, true)
	if err != nil {
		return err
	}
	if ended.GetState() != protocol.EnclaveState_ENCLAVE_STATE_DELETED {
		return ErrEnclaveRemovalPending
	}
	return nil
}

// Whether the broker said that it holds no such enclave.
func enclaveRoomUnknown(err error) bool {
	var refusal *ComputeServiceError
	return errors.As(err, &refusal) && refusal.Code == "not_found"
}
