//go:build !ios_extension && !sidecar_http

// Review labels come from the local authenticated journal, never from a user-entered
// program name or a model's chosen branch. These labels do not authorize any operation.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"

	"github.com/urnetwork/sidecar/protocol"
	"google.golang.org/protobuf/proto"
)

// Match the observed session root or its signed scheduled claim on a cold reader.
// Any unreadable, duplicate or inconsistent entry leaves the ordinary folder label.
type programThreadRoot struct {
	agent    Id
	holder   Id
	program  Id
	schedule Id
	deferred bool
	refused  bool
}

// Check the identifying fields under the record reader's lock. No borrowed bytes survive.
func (self *programThreadRoot) observe(entry *RecordReadEntry) {
	if self.refused {
		return
	}
	if !programScheduleHasHeader(entry) || entry.BodyInvalid {
		self.refused = true
		return
	}
	header := entry.Header.Header
	body := &protocol.SessionEntryBody{}
	if RecordSource(header.GetSource()) != RecordSourceObserved || !bytes.Equal(header.GetAgentId(), self.agent[:]) ||
		!bytes.Equal(header.GetWriterSidecarId(), self.holder[:]) {
		self.refused = true
		return
	}
	if _, merged := entry.SourceLogId(); merged {
		self.refused = true
		return
	}
	if entry.State == RecordEntryDeferred {
		self.deferred = true
		return
	}
	if entry.State != RecordEntryLive || proto.Unmarshal(entry.Body, body) != nil {
		self.refused = true
		return
	}
	if len(body.GetParentNodeId()) != 0 {
		self.refused = len(body.GetProgramId()) != 0 || len(body.GetScheduleId()) != 0
		return
	}
	if self.program != (Id{}) || len(body.GetProgramId()) != len(Id{}) || len(body.GetScheduleId()) != len(Id{}) || recordIdOf(body.GetProgramId()) == (Id{}) || recordIdOf(body.GetScheduleId()) == (Id{}) {
		self.refused = true
		return
	}
	self.program = recordIdOf(body.GetProgramId())
	self.schedule = recordIdOf(body.GetScheduleId())
}

// A second device can have just the verified header of this session. Its already
// synchronized, signed occurrence names the program independently. Never fetch
// a session to paint a badge. The label is not a substitute for an opened root.
func (self *programThreadRoot) displayClaim(history *programScheduleHistory, claim *programScheduleVersion) {
	if self.refused || !self.deferred {
		return
	}
	body := claim.body
	program, schedule := recordIdOf(body.GetProgramId()), recordIdOf(body.GetScheduleId())
	activation, err := history.activation(claim)
	if err != nil || activation == claim || len(activation.actionId) != sha256.Size || len(claim.actionId) != 0 ||
		claim.writer != self.holder || !programRunnerTransition(self.holder, history.entries[recordIdOf(body.GetReplaces())], body) ||
		(self.program != (Id{}) && (self.program != program || self.schedule != schedule)) {
		self.refused = true
		return
	}
	self.program, self.schedule = program, schedule
	self.deferred = false
}

// Use only committed versions from the same reader snapshot. Missing links,
// contradictory claims or erased metadata leave the ordinary folder label.
func programThreadLabels(roots map[Id]*programThreadRoot, catalog *programScheduleCatalog) {
	history, err := catalog.history()
	if err != nil {
		return
	}
	found := map[Id]bool{}
	for _, claim := range catalog.versions {
		body := claim.body
		if body.GetLastOutcome() != ProgramScheduleRunning || len(body.GetLastRunId()) != len(Id{}) {
			continue
		}
		id := recordIdOf(body.GetLastRunId())
		root := roots[id]
		if root == nil {
			continue
		}
		previous := history.entries[recordIdOf(body.GetReplaces())]
		if previous != nil && previous.body.GetLastOutcome() == ProgramScheduleRunning &&
			bytes.Equal(previous.body.GetLastRunId(), id[:]) && previous.body.GetLastTimeMillis() == body.GetLastTimeMillis() {
			continue
		}
		if found[id] {
			root.refused = true
			continue
		}
		found[id] = true
		root.displayClaim(history, claim)
	}
}

// The person signs the activation and the runner observes the occurrence.
// Keep them distinct, in the same vault, with authenticated entry metadata.
func programThreadScheduleEntry(entry *RecordReadEntry) *programScheduleVersion {
	if !programScheduleHasHeader(entry) || entry.Kind() != RecordKindProgramSchedule || entry.State != RecordEntryLive || entry.BodyInvalid {
		return nil
	}
	h := entry.Header.Header
	body := &protocol.ProgramScheduleBody{}
	if _, merged := entry.SourceLogId(); merged || len(h.GetWriterSidecarId()) != len(Id{}) || recordIdOf(h.GetWriterSidecarId()) == (Id{}) ||
		proto.Unmarshal(entry.Body, body) != nil {
		return nil
	}
	switch RecordSource(h.GetSource()) {
	case RecordSourceObserved:
		if len(h.GetActionId()) != 0 {
			return nil
		}
	case RecordSourceApprover:
		if len(h.GetActionId()) != sha256.Size {
			return nil
		}
	default:
		return nil
	}
	return &programScheduleVersion{entryId: entry.EntryId, writer: recordIdOf(h.GetWriterSidecarId()),
		writtenMillis: h.GetTimeMillis(), pushTimeMillis: entry.PushTimeMillis, actionId: h.GetActionId(), enclaveWriter: entry.Header.programRunner, body: body}
}

// Group a program's work once under its program and repository. Use the already
// synchronized vault, with no repository scan, external lookup or additional sync.
func (self *Harness) reviewPrograms(ctx context.Context, versions []*ThreadVersion) map[Id]Id {
	roots := map[Id]*programThreadRoot{}
	for _, v := range versions {
		if v == nil || v.Pending || v.Forked || v.Thread == nil || v.Thread.Kind != ThreadKindWork ||
			!v.Thread.State.Counted() || v.Thread.WaitsOn != ThreadWaitsOnPerson {
			continue
		}
		source := v.Thread.Source
		if source.Kind != ThreadSourceRun || source.RunId == nil || source.AgentId == nil ||
			*source.RunId == (Id{}) || *source.AgentId == (Id{}) || v.WriterSidecarId == (Id{}) {
			continue
		}
		id := *source.RunId
		if prior := roots[id]; prior != nil {
			if prior.holder != v.WriterSidecarId || prior.agent != *source.AgentId {
				prior.refused = true
			}
			continue
		}
		roots[id] = &programThreadRoot{agent: *source.AgentId, holder: v.WriterSidecarId}
	}
	if len(roots) == 0 {
		return nil
	}
	store, err := self.threadDecisionStore()
	if err != nil {
		return nil
	}
	source, ok := store.log.(*threadRecordLog)
	if !ok {
		return nil
	}
	vault, err := source.vault()
	if err != nil {
		return nil
	}
	err = source.record.Reader().viewSynced(ctx, vault, nil, func(log *recordReadLog) {
		if log == nil || !log.complete {
			return
		}
		var schedules []*RecordReadEntry
		deferred := false
		for _, entry := range log.ordered {
			if ctx.Err() != nil {
				return
			}
			if !programScheduleHasHeader(entry) {
				for _, root := range roots {
					root.refused = true
				}
				return
			}
			if entry.Kind() == RecordKindProgramSchedule {
				schedules = append(schedules, entry)
				continue
			}
			if entry.Kind() != RecordKindSessionEntry {
				continue
			}
			if len(entry.Header.Header.GetRunId()) != len(Id{}) {
				continue
			}
			id := recordIdOf(entry.Header.Header.GetRunId())
			if root := roots[id]; root != nil {
				root.observe(entry)
				deferred = deferred || root.deferred
			}
		}
		if deferred {
			catalog := &programScheduleCatalog{complete: true}
			for _, entry := range schedules {
				row := programThreadScheduleEntry(entry)
				if row == nil || ctx.Err() != nil {
					return
				}
				catalog.versions = append(catalog.versions, row)
			}
			programScheduleApprovals(source.record.writer.auth(), log, catalog.versions)
			programThreadLabels(roots, catalog)
		}
	})
	if err != nil || ctx.Err() != nil {
		return nil
	}
	if latest, err := source.vault(); err != nil || latest != vault {
		return nil
	}
	programs := map[Id]Id{}
	for id, root := range roots {
		if !root.refused && !root.deferred && root.program != (Id{}) {
			programs[id] = root.program
		}
	}
	return programs
}
