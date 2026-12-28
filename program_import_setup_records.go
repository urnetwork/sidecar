//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The setups of this person's imports that this device made (§43.9): the ones under way in memory, and one sealed file
// by name for the last that ended, with its log. A failed one has its review and the price it was shown at, which its
// Retry asks for again. No file here grants or proves anything, and no other device reads it.
package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"
)

const programImportSetupsDirectory = "program-import-setups"

// One setup that ended, or one that began: a device that goes away in the middle of it finds it here.
type programImportSetupRecord struct {
	Revision  Id                      `json:"revision"`
	NetworkId Id                      `json:"network_id"`
	DeviceId  Id                      `json:"device_id"`
	VaultId   Id                      `json:"vault_id"`
	Reference *ProgramImportReference `json:"reference"`
	Offer     ProgramImportOffer      `json:"offer"`
	// Empty for an installed one, whose reference then names its enclave and snapshot.
	Failure string `json:"failure,omitempty"`
	Reason  string `json:"reason,omitempty"`
	// The step it was in, empty once it ended.
	Step      string                 `json:"step,omitempty"`
	Log       []ProgramImportLogLine `json:"log,omitempty"`
	Usage     []ProgramImportUsage   `json:"usage,omitempty"`
	EndMillis int64                  `json:"end_millis"`
}

// A setup under way.
type programImportSetupRun struct {
	id        Id
	reference *ProgramImportReference
	offer     ProgramImportOffer
	track     *programImportSetupTrack
}

var _ programImportSetupHost = (*programImportOwner)(nil)

// The setups' settings, the defaults where the host gave none.
func (self *programImportOwner) setupSettings() *ProgramImportSetupSettings {
	if self.settings != nil && self.settings.ImportSetups != nil {
		return self.settings.ImportSetups
	}
	return DefaultProgramImportSetupSettings()
}

// Where this device keeps a record of each setup.
func (self *programImportOwner) setupRecords() (SidecarStore, error) {
	if self.member == nil || self.member.LocalStore() == nil {
		return nil, ErrProgramImportUnavailable
	}
	return self.member.LocalStore().Directory(programImportSetupsDirectory, programImportSetupsDirectory)
}

// The file of a name in this person's vault. The name itself is not in it, since a local listing shows it.
func (self *programImportOwner) setupRecordName(name string) string {
	digest := sha256.New()
	digest.Write(self.scope.vaultId[:])
	digest.Write([]byte(name))
	return fmt.Sprintf("%x", digest.Sum(nil))
}

// One kept setup, nil where the file is not this person's on this device, or does not read.
func (self *programImportOwner) setupRecord(store SidecarStore, file string) (*programImportSetupRecord, error) {
	in, err := store.Open(file)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer in.Close()
	limit := self.setupSettings().RecordMaxByteCount
	raw, err := io.ReadAll(io.LimitReader(in, limit+1))
	if err != nil {
		return nil, err
	}
	record := &programImportSetupRecord{}
	if limit < int64(len(raw)) || json.Unmarshal(raw, record) != nil || record.Reference == nil || record.Reference.Fields == nil ||
		record.NetworkId != self.networkId || record.DeviceId != self.deviceId || record.VaultId != self.scope.vaultId ||
		file != self.setupRecordName(record.Reference.Name) {
		return nil, nil
	}
	return record, nil
}

// Every kept setup of this person's, oldest first, without those past their time, which go.
func (self *programImportOwner) keptSetups() ([]*programImportSetupRecord, error) {
	store, err := self.setupRecords()
	if err != nil {
		return nil, err
	}
	entries, err := store.List("")
	if err != nil {
		return nil, err
	}
	settings, now := self.setupSettings(), self.importClock().Now()
	records := []*programImportSetupRecord{}
	for _, entry := range entries {
		record, err := self.setupRecord(store, entry.Name)
		if err != nil {
			return nil, err
		}
		if record != nil {
			records = append(records, record)
		}
	}
	slices.SortStableFunc(records, func(a, b *programImportSetupRecord) int { return cmp.Compare(a.EndMillis, b.EndMillis) })
	return slices.DeleteFunc(records, func(record *programImportSetupRecord) bool {
		old := !now.Before(time.UnixMilli(record.EndMillis).Add(settings.RecordTimeout))
		if old {
			store.Remove(self.setupRecordName(record.Reference.Name))
		}
		return old
	}), nil
}

// Keeps one ended setup in the place of its name's last, and drops the oldest past the bound.
func (self *programImportOwner) keepSetup(record *programImportSetupRecord) error {
	store, err := self.setupRecords()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	file, err := store.Create(self.setupRecordName(record.Reference.Name))
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := file.Write(raw); err != nil {
		return err
	}
	if err := file.Commit(); err != nil {
		return err
	}
	records, err := self.keptSetups()
	if err != nil {
		return err
	}
	for len(records) > self.setupSettings().RecordMaxCount {
		if err := store.Remove(self.setupRecordName(records[0].Reference.Name)); err != nil {
			return err
		}
		records = records[1:]
	}
	return nil
}

// See programImportSetupHost.
func (self *programImportOwner) followImportSetup(reference *ProgramImportReference, offer ProgramImportOffer, track *programImportSetupTrack, replaces bool) func(ctx context.Context, state *ProgramImportProgress, err error) {
	run := &programImportSetupRun{id: NewId(), reference: reference.clone(), offer: offer, track: track}
	if self.live != nil {
		self.live.followSetup(run)
	}
	keep := func(record *programImportSetupRecord) {
		if err := self.keepSetup(record); err != nil && self.member.log != nil {
			self.member.log.Infof("[import] a setup's log was not kept: %v", err)
		}
	}
	record := func() *programImportSetupRecord {
		step, log, usage := track.read()
		return &programImportSetupRecord{
			Revision: run.id, NetworkId: self.networkId, DeviceId: self.deviceId, VaultId: self.scope.vaultId,
			Reference: run.reference, Offer: run.offer, Step: step, Log: log, Usage: usage, EndMillis: self.importClock().Now().UnixMilli(),
		}
	}
	if !replaces {
		track.entered = func() { keep(record()) }
	}
	return func(ctx context.Context, state *ProgramImportProgress, err error) {
		if self.live != nil {
			defer self.live.endSetup(run)
		}
		record := record()
		step := record.Step
		if step == "" || replaces && err != nil {
			// refused before anything was approved, so nothing of it is left to look for; or the installed import runs on
			// as before, its own log with it
			return
		}
		record.Step = ""
		if err == nil && state != nil && state.Reference != nil {
			record.Reference = state.Reference.clone()
		} else {
			record.Failure, record.Reason = importSetupFailure(record.Reference, step, err)
			if state != nil && state.rollback != nil {
				record.Log = append(record.Log, ProgramImportLogLine{Phase: step, Text: "Its enclave could not be ended yet and may still run. This device keeps trying, and you can stop it under Enclaves."})
			}
		}
		keep(record)
	}
}

// The kept setups that began on this device and never ended, since it went away in the middle of them.
func (self *programImportOwner) openSetups() ([]*programImportSetupRecord, error) {
	records, err := self.keptSetups()
	if err != nil {
		return nil, err
	}
	running := map[Id]bool{}
	for _, run := range self.live.runningSetups() {
		running[run.id] = true
	}
	return slices.DeleteFunc(records, func(record *programImportSetupRecord) bool { return record.Step == "" || running[record.Revision] }), nil
}

// Ends the open setups as they ended: one of items holds what was installed, and every other failed. Call it with the
// turn held, so none of them can still become one of items.
func (self *programImportOwner) settleSetups(items []*ProgramImportProgress) error {
	records, err := self.openSetups()
	if err != nil {
		return err
	}
	for _, record := range records {
		i := slices.IndexFunc(items, func(item *ProgramImportProgress) bool {
			return item.Reference.Name == record.Reference.Name && proto.Equal(item.Reference.detail(), record.Reference.detail())
		})
		if 0 <= i {
			record.Reference = items[i].Reference.clone()
		} else {
			record.Failure, record.Reason = record.ended()
		}
		record.Step = ""
		if err := self.keepSetup(record); err != nil {
			return err
		}
	}
	return nil
}

// Why it failed: as it says itself, or, of one that never ended, that this device went away in its step.
func (self *programImportSetupRecord) ended() (string, string) {
	if self.Step == "" {
		return self.Failure, self.Reason
	}
	return importSetupFailure(self.Reference, self.Step, context.Canceled)
}

// Lists a setup as under way on this device.
func (self *programImportLiveRegistry) followSetup(run *programImportSetupRun) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.setups = append(self.setups, run)
}

// Takes a setup off the list.
func (self *programImportLiveRegistry) endSetup(run *programImportSetupRun) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.setups = slices.DeleteFunc(self.setups, func(held *programImportSetupRun) bool { return held == run })
}

// The setups under way, in the order they were asked for.
func (self *programImportLiveRegistry) runningSetups() []*programImportSetupRun {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.setups)
}

// The importFailure code of the step a setup of reference ended in, and why, in the product's own words. An error with no word of
// its own here adds none: it may hold what a program of the pack, or a host, said.
func importSetupFailure(reference *ProgramImportReference, step string, err error) (string, string) {
	code := step
	switch step {
	case "fetch":
		code = "source"
	case programImportStepStart, "setup", "install", "snapshot":
	default:
		// the four phases passed, and its signed record was not written
		code = "install"
	}
	switch {
	case code == "source" && errors.Is(err, ErrProgramImportChanged):
		return code, ErrProgramImportChanged.Error()
	case errors.Is(err, ErrProgramImportSnapshotSize):
		return code, "The installed import is too large to keep."
	case errors.Is(err, ErrProgramImportLink):
		return code, "One of its settings links to a folder that a start empties or a turn changes, so nothing could check it later."
	case errors.Is(err, ErrProgramImportPackage):
		return code, cmp.Or(programImportHarnessNames[reference.Fields.GetHarness()], "The harness") + " could not be downloaded, or was not the version this release names."
	case errors.Is(err, ErrProgramImportNoDriver):
		return code, "This enclave's release cannot run an import's harness."
	case errors.Is(err, ErrProgramImportBudgetHeld):
		return code, "A call that is still under way holds what is left of the import's monthly budget."
	case errors.Is(err, ErrProgramImportBudgetOther):
		return code, "Another budget that the import's calls count against has no room left."
	case errors.Is(err, ErrProgramImportBudget):
		return code, "The import has reached its monthly budget."
	case harnessWaitUnanswered(err):
		// the wait around the four phases ended the one it was in, whose own error says only that it was stopped
		return code, fmt.Sprintf("It ran past its %d minutes.", reference.SetupMinutes())
	case errors.Is(err, context.Canceled):
		return code, "This device ended it."
	}
	return code, ""
}

// See programImportSetupHost.
func (self *programImportOwner) importSetups(ctx context.Context, name string) ([]*programImportSetupView, error) {
	if err := self.readable(ctx); err != nil {
		return nil, err
	}
	views, err := self.setupViews(name)
	if err != nil {
		return nil, err
	}
	return views, self.readable(ctx)
}

// The setups under way and the failed ones as this device holds them, of that name where one is given, newest last.
func (self *programImportOwner) setupViews(name string) ([]*programImportSetupView, error) {
	views := []*programImportSetupView{}
	running := map[string]bool{}
	if self.live != nil {
		for _, run := range self.live.runningSetups() {
			step, log, usage := run.track.read()
			if name != "" && run.reference.Name != name || step == "" {
				continue
			}
			if step == "ready" {
				// the import is ready once its signed record is written, which can still fail
				step = "snapshot"
			}
			running[run.reference.Name] = true
			views = append(views, &programImportSetupView{revision: run.id, reference: run.reference, offer: run.offer, phase: step, log: log, usage: usage})
		}
	}
	records, err := self.keptSetups()
	if err != nil {
		return nil, err
	}
	failed := []*programImportSetupView{}
	for _, record := range records {
		failure, reason := record.ended()
		if failure == "" || name != "" && record.Reference.Name != name || running[record.Reference.Name] {
			continue
		}
		failed = append(failed, &programImportSetupView{
			revision: record.Revision, reference: record.Reference, offer: record.Offer, phase: "failed", failure: failure, reason: reason,
			log: record.Log, usage: record.Usage,
		})
	}
	return append(failed, views...), nil
}

// See programImportSetupHost. A log that does not read is left out: the import is what its signed record says.
func (self *programImportOwner) installedSetup(ctx context.Context, reference *ProgramImportReference) ([]ProgramImportLogLine, []ProgramImportUsage) {
	store, err := self.setupRecords()
	if err != nil || ctx.Err() != nil {
		return nil, nil
	}
	record, err := self.setupRecord(store, self.setupRecordName(reference.Name))
	if err != nil || record == nil || record.Failure != "" || record.Step != "" || record.Reference.Enclave != reference.Enclave || record.Reference.Snapshot != reference.Snapshot {
		return nil, nil
	}
	return record.Log, record.Usage
}
