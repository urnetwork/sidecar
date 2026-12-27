//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// An own-cloud agents' enclave in its member's record (DESIGN-COMPUTE §11.6, §11.12), as a broker's enclave is there
// (enclave_record.go). No broker takes part, so the device whose wizard runs the steps writes the entries:
//
//	runs   each incarnation once its settings say that it runs, with the attestation its device verified. A create that
//	       ended, or whose append failed, between the two makes the entry when it is gone on with
//	stops  the person's stop of the incarnation that runs, before it is revoked: by Stop, by Delete, or by a restart. A
//	       stop goes on where its entry cannot be made, since the VM is charged until then
//	goes   the person's Delete, once its machine is gone and before its settings are erased, also where it has none yet,
//	       its first guest's admission waiting. It goes on as a stop does
//
// An indexer enclave has no file in a vault, and no record of its own here.

package sidecar

import (
	"context"
	"slices"
	"time"
)

// The member's record as a wizard writes an agents' enclave's entries to it and reads them back.
type CloudEnclaveRecord struct {
	Recorder *EnclaveRecorder
	// Every enclave entry of the member's vault.
	Entries func(ctx context.Context) ([]*RecordReadEntry, error)
}

// CloudWizardArgs.EnclaveRecord, else the Sidecar's own record.
func (self *CloudWizard) enclaveRecord() (*CloudEnclaveRecord, error) {
	if self.args.EnclaveRecord != nil {
		return self.args.EnclaveRecord, nil
	}
	device, store := self.args.Sidecar, self.args.EnclaveFiles
	if device == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	recorder, err := device.EnclaveRecorder(store)
	if err != nil {
		return nil, err
	}
	return &CloudEnclaveRecord{Recorder: recorder, Entries: func(ctx context.Context) ([]*RecordReadEntry, error) {
		entries, _, err := device.enclaveEntries(ctx, store)
		return entries, err
	}}, nil
}

// Records that the newest incarnation of file runs. marked says that an earlier pass had its settings say so, whose entry
// may stand: it is then looked for, and one that does not read here may be it.
func (self *CloudWizard) recordEnclaveRuns(ctx context.Context, stackId Id, file *EnclaveSettingsFile, marked bool) error {
	run := self.enclaveRun(stackId)
	if run != nil && run.recorded {
		// a read of the record may not show this process's own entry yet
		return nil
	}
	record, err := self.enclaveRecord()
	if err != nil {
		return err
	}
	target, bootstrap, err := enclaveKeeperTarget(file, self.args.EnclaveFiles.settings)
	if err != nil {
		return err
	}
	if marked {
		entries, err := record.Entries(ctx)
		if err != nil {
			return err
		}
		since := time.UnixMilli(file.Incarnations[len(file.Incarnations)-1].StepMs)
		if recorded, unread := enclaveRecorded(entries, enclaveRecordRunning, target.EnclaveId, target.Incarnation, since); recorded || unread {
			return nil
		}
	}
	if err := record.Recorder.Running(ctx, target, enclaveReadinessOf(bootstrap)); err != nil {
		return err
	}
	if run != nil {
		run.recorded = true
	}
	return nil
}

// Records the person's stop of the stack's incarnation where it runs and the network still admits it, once however often
// the stop is asked.
func (self *CloudWizard) recordEnclaveStop(ctx context.Context, stack *CloudStackRecord) {
	if stack.Kind != CloudKindAgentsEnclave || stack.EnclaveId == nil || self.args.EnclaveFiles == nil || self.args.Enclaves == nil {
		return
	}
	err := func() error {
		read, err := self.args.EnclaveFiles.Read(ctx, *stack.EnclaveId)
		if err != nil || read.File == nil {
			return err
		}
		target, _, err := enclaveKeeperTarget(read.File, self.args.EnclaveFiles.settings)
		if err != nil {
			// it never ran
			return nil
		}
		standing, err := self.args.Enclaves.standing(*stack.EnclaveId)
		if err != nil || !slices.Contains(standing, target.SidecarId) {
			// ended before
			return err
		}
		record, err := self.enclaveRecord()
		if err != nil {
			return err
		}
		if entries, err := record.Entries(ctx); err == nil {
			if recorded, _ := enclaveRecorded(entries, enclaveRecordStop, target.EnclaveId, target.Incarnation, time.Time{}); recorded {
				return nil
			}
		}
		return record.Recorder.Stop(ctx, target, EnclaveStopRecord{Cause: EnclaveStopPerson})
	}()
	if err != nil && self.args.Sidecar != nil {
		self.args.Sidecar.log.Warningf("[enclave]a person's stop of an own-cloud enclave was not recorded: %v", err)
	}
}

// Records the person's removal of an enclave, which nothing but its entry is about to name, as removed writes it, once
// however often a delete that failed later on is run again.
func (self *CloudWizard) recordEnclaveRemoval(ctx context.Context, enclaveId Id, removed func(recorder *EnclaveRecorder) error) {
	err := func() error {
		record, err := self.enclaveRecord()
		if err != nil {
			return err
		}
		selfId, err := self.network.cloudWizardSidecarId()
		if err != nil {
			return err
		}
		// this device's own entry alone: one an enclave's agent wrote ends no enclave. A record that does not read here
		// takes a second entry rather than none
		if entries, err := record.Entries(ctx); err == nil &&
			slices.Contains(enclaveRecordedRemovals(entries, func(writer Id) bool { return writer == selfId }), enclaveId) {
			return nil
		}
		return removed(record.Recorder)
	}()
	if err != nil && self.args.Sidecar != nil {
		self.args.Sidecar.log.Warningf("[enclave]the removal of an own-cloud enclave was not recorded: %v", err)
	}
}
