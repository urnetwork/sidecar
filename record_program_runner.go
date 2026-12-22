// The runner's separate proof of access to the sponsor's schedule.
// Ordinary program, share and schedule edits still use recordProgramVault.
package sidecar

import (
	"bytes"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Only a verified role-aware record view can supply a runner vault.
// A sponsor or a deposit alone never identifies a writable stream.
func recordProgramRunnerVault(auth RecordAuthView, runner Id) (Id, Id, bool) {
	view, ok := auth.(interface {
		programRunnerVault(Id) (Id, Id, bool)
	})
	if !ok {
		return Id{}, Id{}, false
	}
	member, vault, ok := view.programRunnerVault(runner)
	if !ok || member == (Id{}) || vault == (Id{}) || !auth.Reads(vault, runner) || !auth.Writes(vault, runner) {
		return Id{}, Id{}, false
	}
	return member, vault, true
}

// Only a daemon-observed result in the runner's own stream may use
// this route. The program reader checks the committed terms against
// its predecessor before using a signed result as schedule history.
func recordProgramRunnerHeader(header *StoredRecordHeader) bool {
	if header == nil || header.Header == nil {
		return false
	}
	body := header.Header
	if body.GetSource() != uint32(RecordSourceObserved) || len(body.GetActionId()) != 0 || len(body.GetAgentId()) != 0 ||
		len(body.GetRunId()) != 0 || len(body.GetGrantId()) != 0 || body.GetTainted() {
		return false
	}
	switch header.Kind() {
	case RecordKindProgramSchedule:
		return len(body.GetContent()) == 0
	case RecordKindProgram:
		// Only a single same-vault parent can be a check observation.
		// This header permits examination, never use of an unproved step.
		if len(body.GetContent()) != 1 {
			return false
		}
		ref := body.GetContent()[0]
		return len(body.GetLogId()) == len(Id{}) && bytes.Equal(ref.GetRepoId(), body.GetLogId()) &&
			len(ref.GetObjectId()) == len(Id{}) && recordIdOf(ref.GetObjectId()) != (Id{}) &&
			!bytes.Equal(ref.GetObjectId(), body.GetEntryId()) && len(ref.GetCommitment()) == recordHashByteCount
	default:
		return false
	}
}

// Restrict the separate runner route to the existing schedule body or
// a checked kind 4 health edit. The public draft route cannot set either
// authorization. No queued draft inherits this in-memory proof.
func (self *recordSpoolDraft) runnerBody(vault Id) bool {
	if RecordKind(self.Kind) == RecordKindProgramSchedule {
		return !self.templateHealth && len(self.Content) == 0
	}
	if !self.templateHealth || RecordKind(self.Kind) != RecordKindProgram || self.Tainted || self.TeamOnly || self.Rides || self.bodySource != nil ||
		len(self.Content) != 1 || self.Content[0] == nil || self.Content[0].LogId != vault || self.Content[0].EntryId == (Id{}) {
		return false
	}
	body := &protocol.ProgramBody{}
	return proto.Unmarshal(self.Body, body) == nil && body.GetKind() == 4 &&
		len(body.GetTemplateHealthJson()) > 0 && len(body.GetTemplateJson()) > 0 &&
		bytes.Equal(body.GetReplaces(), self.Content[0].EntryId[:])
}
