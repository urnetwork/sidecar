//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// An own-cloud enclave's settings (DESIGN-COMPUTE §11.4, §11.7's steps 7 to 9 there). An agents' enclave's are
// enclaves/<id>.json in its member's vault, as a broker's enclave's are: the enclave reads that file before it serves an
// agent, and the member's devices find it, its name and the incarnation they may attach to there. The wizard writes it
// once the network admitted the incarnation, seals the same bytes to it, marks it running at the create's last step and
// removes it with the stack. An indexer enclave reads no vault, so its sealed bundle holds the only copy of its own.

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"
)

// The hex digits of the stack's id in the name of an agents' enclave the person did not name: its last, which are drawn.
// Its first are the time it was made, the same for every stack of one minute.
const cloudEnclaveNameDigitCount = 8

// The name of a new stack's enclave: the person's, else its cloud's with the end of the stack's id. Refused before
// anything is made where it is no single word, another enclave of the member has it, or the plan is no agents' enclave's.
func (self *CloudWizard) enclaveName(ctx context.Context, plan *CloudPlan, stackId Id, name string) (string, error) {
	if plan.Kind != CloudKindAgentsEnclave {
		if name != "" {
			return "", cloudRefusal(CloudCodeInvalid, "only an agents' enclave takes a name")
		}
		return "", nil
	}
	if self.args.EnclaveFiles == nil {
		return "", cloudRefusal(CloudCodeNotOffered, "this device keeps no enclave's settings")
	}
	if name == "" {
		digits := hex.EncodeToString(stackId[:])
		name = plan.Cloud + "-" + digits[len(digits)-cloudEnclaveNameDigitCount:]
	}
	if !enclaveLaunchWord(name) {
		return "", cloudRefusal(CloudCodeInvalid, "an enclave's name is one word")
	}
	_, err := self.args.EnclaveFiles.ResolveName(ctx, name)
	switch {
	case errors.Is(err, ErrEnclaveNameMissing):
		return name, nil
	case err == nil, errors.Is(err, ErrEnclaveNameAmbiguous):
		return "", cloudRefusal(CloudCodeConflict, "another enclave has that name")
	}
	return "", err
}

// The settings sealed to the admitted incarnation: for an agents' enclave the bytes of its file, written to the member's
// vault first, so an enclave that took its settings always finds them there.
func (self *cloudCreateRun) enclaveSettings(ctx context.Context, record *CloudStackRecord, verified *CloudEnclaveVerified) ([]byte, error) {
	wizard := self.wizard
	admitter := wizard.args.Enclaves.args.Admitter
	file := &EnclaveSettingsFile{
		Version: enclaveSettingsVersion, EnclaveId: *record.EnclaveId, Name: record.Name, Shape: record.Shape,
		Role: cloudEnclaveSettingsRole(record.Kind), Provider: record.Cloud,
	}
	if record.Kind != CloudKindAgentsEnclave {
		return MarshalEnclaveSettingsFile(file, admitter.settings)
	}
	store := wizard.args.EnclaveFiles
	if store == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	read, err := store.Read(ctx, *record.EnclaveId)
	if err != nil {
		return nil, err
	}
	if read.File != nil {
		// written by a pass whose sealing or sending failed: the incarnation takes that very file
		if last := cloudEnclaveIncarnation(read.File, record); last != nil && *last.SidecarId == verified.SidecarId {
			return MarshalEnclaveSettingsFile(read.File, store.settings)
		}
		// a restart's incarnation joins the ones before it, and everything else the member set there stays
		if record.Prior == nil || (0 < len(read.File.Incarnations) &&
			record.incarnation() <= read.File.Incarnations[len(read.File.Incarnations)-1].Incarnation) {
			return nil, ErrEnclaveSettingsConflict
		}
		file = read.File
	}
	incarnation := &EnclaveProvisionState{
		Incarnation: verified.Enclave.Bootstrap.GetIncarnation(), Step: EnclaveStepAdmitted, Tries: 1, EffectKey: self.effectKey,
		Bootstrap: verified.Bootstrap, Nonce: record.Nonce, SidecarId: &verified.SidecarId, StepMs: wizard.args.Now().UnixMilli(),
	}
	marshal := proto.MarshalOptions{Deterministic: true}
	if incarnation.Keys, err = marshal.Marshal(verified.Enclave.Keys); err != nil {
		return nil, err
	}
	if incarnation.Attestation, err = marshal.Marshal(verified.Enclave.Result); err != nil {
		return nil, err
	}
	chipId, err := hex.DecodeString(verified.Enclave.ChipId)
	if err != nil {
		return nil, fmt.Errorf("%w: the verified chip", ErrCloudEnclaveInvalid)
	}
	// a resize since the last incarnation shows here
	file.Shape, file.Label = record.Shape, verified.Enclave.Result.GetLabel()
	// a direct's approval named the incarnation before this one (§11.8)
	file.endDirect()
	if file.Egress == "" {
		file.Egress = string(EnclaveEgressAuto)
	}
	file.addIncarnation(incarnation, store.settings)
	file.AddChipId(chipId, store.settings)
	data, err := MarshalEnclaveSettingsFile(file, store.settings)
	if err != nil {
		return nil, err
	}
	if _, err := store.Write(ctx, read, file); err != nil {
		return nil, err
	}
	return data, nil
}

// Marks the stack's incarnation running in the member's file, whatever else a device of the member's changed there since
// the enclave took it, and records that it runs (cloud_enclave_record.go).
func (self *cloudCreateRun) enclaveRunning(ctx context.Context, record *CloudStackRecord) error {
	store := self.wizard.args.EnclaveFiles
	if store == nil {
		return ErrEnclaveSettingsUnavailable
	}
	read, err := store.Read(ctx, *record.EnclaveId)
	if err != nil {
		return err
	}
	last := cloudEnclaveIncarnation(read.File, record)
	if last == nil {
		return ErrEnclaveSettingsUnavailable
	}
	marked := last.Step == EnclaveStepRunning
	if !marked {
		last.Step, last.StepMs = EnclaveStepRunning, self.wizard.args.Now().UnixMilli()
		if _, err = store.Write(ctx, read, read.File); err != nil {
			return err
		}
	}
	return self.wizard.recordEnclaveRuns(ctx, record.StackId, read.File, marked)
}

// The file's newest incarnation where it is the stack's admitted one, nil otherwise.
func cloudEnclaveIncarnation(file *EnclaveSettingsFile, record *CloudStackRecord) *EnclaveProvisionState {
	if file == nil || len(file.Incarnations) == 0 || record.SidecarId == nil {
		return nil
	}
	last := file.Incarnations[len(file.Incarnations)-1]
	if last.Step < EnclaveStepAdmitted || last.SidecarId == nil || *last.SidecarId != *record.SidecarId {
		return nil
	}
	return last
}

// Removes a deleted stack's enclave from the member's settings, so no device offers it any more.
func (self *CloudWizard) removeEnclaveSettings(ctx context.Context, record *CloudStackRecord) error {
	if record.Kind != CloudKindAgentsEnclave || record.EnclaveId == nil || self.args.EnclaveFiles == nil {
		return nil
	}
	read, err := self.args.EnclaveFiles.Read(ctx, *record.EnclaveId)
	if err != nil {
		return err
	}
	if read.File == nil {
		if read.Version == 0 && record.SidecarId != nil {
			// deleted while its first guest's admission waits: another person's cosign may still admit it, and once the
			// stack's record is gone nothing else names it
			target := EnclaveLifecycleTarget{EnclaveId: *record.EnclaveId, SidecarId: *record.SidecarId, Incarnation: record.incarnation()}
			self.recordEnclaveRemoval(ctx, *record.EnclaveId, func(recorder *EnclaveRecorder) error {
				return recorder.RemovedUnadmitted(ctx, target, cloudEnclaveRole(record.Kind), record.Cloud)
			})
		}
		return nil
	}
	self.recordEnclaveRemoval(ctx, *record.EnclaveId, func(recorder *EnclaveRecorder) error {
		target, _, err := enclaveRemovalSubject(read.File, self.args.EnclaveFiles.settings)
		if err != nil {
			return err
		}
		return recorder.Removed(ctx, target, Id{})
	})
	_, err = self.args.EnclaveFiles.Remove(ctx, read)
	return err
}
