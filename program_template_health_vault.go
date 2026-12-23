//go:build !ios_extension && !sidecar_http

// Private check history is a sequence of sealed edits to one installed
// template. Only the verified definition reader can recover these bytes.
package sidecar

import (
	"bytes"
	"crypto/sha256"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// These references identify a signed step in the same vault. They carry
// no credentials and grant no authority to act on behalf of a runner.
type templateHealthOrigin struct {
	Heads        []templateHealthHead `json:"heads"`
	ScheduleId   Id                   `json:"schedule_id"`
	ActivationId Id                   `json:"activation_id"`
	ApprovalId   Id                   `json:"approval_id"`
	ClaimId      Id                   `json:"claim_id"`
	RunId        Id                   `json:"run_id"`
}

// A reference to an absent entry cannot supply even part of the proof.
func (self *templateHealthOrigin) valid() bool {
	return self != nil && self.validHeads() && self.ScheduleId != (Id{}) && self.ActivationId != (Id{}) &&
		self.ApprovalId != (Id{}) && self.ClaimId != (Id{}) && self.RunId != (Id{})
}

// A failed decode of a health step cannot expose the last convenient
// version of the same program. The sealed predecessor still identifies
// the chain if a body has become unreadable.
func templateHealthPresent(entry *RecordReadEntry) bool {
	header := entry.Header.Header
	if header.GetSource() == uint32(RecordSourceObserved) && len(header.GetContent()) != 0 {
		return true
	}
	for raw := entry.Body; len(raw) != 0; {
		number, _, size := protowire.ConsumeField(raw)
		if number == programHealthField {
			return true
		}
		if size <= 0 {
			return false
		}
		raw = raw[size:]
	}
	return false
}

// Preserve every mark through an ordinary edit. Changing a rule requires
// a verified install update. Keep checks with unchanged rule digests. A
// write needs this release's own archive. A replay may meet an update that
// a later release has moved past, which its approved digest identifies.
func (self *ProgramVersion) carryHealth(program *Program, replay bool, limit int) ([]byte, error) {
	prior := self.Program
	if prior == nil || program == nil || prior.Id != program.Id || program.Kind != ProgramKindTemplate ||
		prior.Template == nil || program.Template == nil || program.Template.Selection == nil {
		return nil, ErrProgramInvalid
	}
	template := program.Template
	verified := template.Selection.Update && program.Source == "" && program.Trusted &&
		templateNewer(template.Version, prior.Template.Version) &&
		(program.matchesTemplateRelease(releaseTemplate(template.Id)) || replay && program.matchesTemplateInstall())
	next, err := self.health.carry(prior.Template, template, verified, limit)
	if err != nil {
		return nil, err
	}
	return next.encode(template, limit)
}

// An older edit cannot fork a template before its latest observation.
func (self programHistory) hasHealth(id Id) bool {
	for _, entry := range self.entries {
		if entry != nil && entry.version != nil && entry.version.Program.Id == id && entry.version.health != nil {
			return true
		}
	}
	return false
}

// A local write must still extend the reviewed version. Even two valid
// competing replacements require a fresh read before the next edit.
func (self programHistory) currentHealthVersion(previous *programHistoryEntry) bool {
	if previous == nil || previous.version == nil || previous.pending || self.journalPinned || self.unavailable[previous.version.Program.Id] {
		return false
	}
	// Even a different branch with the same manifest might already carry a
	// mark. Only an unambiguous tip is eligible for another health write.
	for _, entry := range self.entries {
		if entry != nil && entry.replaces != nil && *entry.replaces == previous.ref.EntryId {
			return false
		}
	}
	if self.entries[previous.ref.EntryId] != previous {
		return false
	}
	visible := programVersionLineage(self)
	if visible[previous.ref.EntryId] != previous {
		return false
	}
	ancestors := map[Id]bool{}
	for entry := previous; entry != nil; {
		if ancestors[entry.ref.EntryId] {
			return false
		}
		ancestors[entry.ref.EntryId] = true
		if entry.replaces == nil {
			break
		}
		entry = visible[*entry.replaces]
		if entry == nil {
			return false
		}
	}
	for id, entry := range visible {
		if entry.version.Program.Id == previous.version.Program.Id && !ancestors[id] {
			return false
		}
	}
	return true
}

// These edits may change only the predecessor link and field 21. Compare
// all other fields, including fields introduced by independent producers.
func (self *ProgramVersion) sameHealthDefinition(next *ProgramVersion, settings *ProgramSettings) bool {
	before, err := programBodyOf(self.Program, nil, settings)
	if err != nil {
		return false
	}
	after, err := programBodyOf(next.Program, nil, settings)
	return err == nil && proto.Equal(before, after)
}

// Require a sealed parent with the exact committed body. A runner cannot
// introduce a mark or resume a paused rule. An ordinary edit cannot drop
// history, and one personal mark cannot be combined with a definition edit.
func (self *programHistoryEntry) healthTransition(previous *programHistoryEntry, settings *ProgramSettings) error {
	if self == nil || previous == nil || self.version == nil || previous.version == nil ||
		self.replaces == nil || *self.replaces != previous.ref.EntryId ||
		self.ref.LogId != previous.ref.LogId || self.content == nil ||
		!bytes.Equal(self.content.GetRepoId(), previous.ref.LogId[:]) ||
		!bytes.Equal(self.content.GetObjectId(), previous.ref.EntryId[:]) ||
		len(self.content.GetCommitment()) != sha256.Size || !bytes.Equal(self.content.GetCommitment(), previous.ref.Commitment[:]) {
		return ErrProgramStandingHistoryUnproved
	}
	before, next := previous.version, self.version
	if before.Program == nil || next.Program == nil || before.Program.Kind != ProgramKindTemplate || next.Program.Kind != ProgramKindTemplate ||
		before.Program.Id != next.Program.Id || next.Replaces == nil || *next.Replaces != before.EntryId || before.EntryId != previous.ref.EntryId {
		return ErrProgramInvalid
	}
	limit := settings.TemplateMaxByteCount
	raw, err := next.health.encode(next.Program.Template, limit)
	if err != nil {
		return err
	}
	switch self.source {
	case RecordSourceApprover:
		carried, err := before.carryHealth(next.Program, true, limit)
		if err != nil {
			return err
		}
		if bytes.Equal(raw, carried) {
			return nil
		}
		if !before.sameHealthDefinition(next, settings) {
			return ErrProgramInvalid
		}
		return before.health.checkPersonalReplay(before, raw, limit)
	case RecordSourceObserved:
		if next.health == nil || !next.health.Observed.valid() || !before.sameHealthDefinition(next, settings) {
			return ErrProgramInvalid
		}
		return before.health.checkObservedReplay(before.Program.Template, raw, limit)
	default:
		return ErrProgramInvalid
	}
}

// Record the program affected by a missing proof. Do not hide independent
// programs in this vault or substitute an earlier version for this one.
func (self *programHistory) blockHealth(programId Id) {
	if self.unavailable == nil {
		self.unavailable = map[Id]bool{}
	}
	self.unavailable[programId] = true
}

// What a replay of the log's check histories would stand on now. A later read
// of the same log can rely on one that held, where each run reads its program
// about a thousand times and every step costs signatures and digests. False
// where none may be kept: a log read in part, or one with a pinned head past
// what was read, which its revision alone does not show.
func programHealthProofOf(log *recordReadLog, pins *recordPins, auth RecordAuthView, limit int) (programHealthProof, bool) {
	if log == nil || auth == nil || !log.complete || log.pinIndex != nil && log.pinIndex.retainedGap || !programDefinitionChainsComplete(log, pins) {
		return programHealthProof{}, false
	}
	pin := auth.Pin()
	if pin == nil {
		return programHealthProof{}, false
	}
	return programHealthProof{searchRevision: log.searchRevision, authVersion: pin.GetVersion(), authChain: string(pin.GetChain()), byteLimit: limit}, true
}

// Validate each step against the sealed entry, including old observations.
// A later closure affects new execution only. Missing proof at an earlier
// step leaves that program unavailable, even after a subsequent edit.
func (self *programHistory) verifyHealth(log *recordReadLog, pins *recordPins, auth RecordAuthView, settings *ProgramSettings) {
	if log == nil {
		return
	}
	var lineage map[Id]*programHistoryEntry
	var records map[Id]*RecordReadEntry
	protected := map[Id]bool{}
	for id, entry := range self.entries {
		if entry == nil || entry.replaces == nil {
			continue
		}
		previous := self.entries[*entry.replaces]
		hasHealth := entry.version != nil && entry.version.health != nil
		priorHealth := previous != nil && previous.version != nil && previous.version.health != nil
		if !hasHealth && !priorHealth {
			continue
		}
		if hasHealth {
			protected[entry.version.Program.Id] = true
		}
		if lineage == nil {
			lineage = programVersionLineage(*self)
			records = map[Id]*RecordReadEntry{}
			for _, record := range log.ordered {
				records[record.EntryId] = record
			}
		}
		if !log.complete || lineage[id] != entry || previous == nil || previous.version == nil ||
			lineage[*entry.replaces] != previous || entry.healthTransition(previous, settings) != nil ||
			entry.source == RecordSourceObserved && !self.verifiedObservation(log, pins, auth, records, entry, previous) {
			if entry.version != nil {
				self.blockHealth(entry.version.Program.Id)
			}
			if previous != nil && previous.version != nil {
				self.blockHealth(previous.version.Program.Id)
			}
		}
	}
	// One signed branch must not hide a competing health change even
	// where the old cross-writer selection would prefer the later push.
	children := map[Id]Id{}
	for id, entry := range lineage {
		if entry.replaces == nil || !protected[entry.version.Program.Id] {
			continue
		}
		if _, exists := children[*entry.replaces]; exists {
			self.blockHealth(entry.version.Program.Id)
		}
		children[*entry.replaces] = id
	}
}

// Recover only the affected identity from a failed body. The data never
// supplies a version, a grant or a past decision.
func (self *programHistory) blockUnknownHealth(entry *RecordReadEntry) {
	suspected := templateHealthPresent(entry)
	for _, ref := range entry.Header.Header.GetContent() {
		parent := self.entries[recordIdOf(ref.GetObjectId())]
		if parent != nil && parent.version != nil && (suspected || parent.version.health != nil) &&
			bytes.Equal(ref.GetRepoId(), parent.ref.LogId[:]) && bytes.Equal(ref.GetCommitment(), parent.ref.Commitment[:]) {
			self.blockHealth(parent.version.Program.Id)
		}
	}
	if !suspected {
		return
	}
	body := &protocol.ProgramBody{}
	if proto.Unmarshal(entry.Body, body) == nil && len(body.GetProgramId()) == len(Id{}) {
		self.blockHealth(recordIdOf(body.GetProgramId()))
	}
}
