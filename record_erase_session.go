//go:build !ios_extension && !sidecar_http

// What a prune names beyond one run and what is left of it (record_erase_run.go's SessionPruneSpec): a session with the
// runs that it goes on from and its helpers' runs, as the apps show and erase one; the log by its name; the person's
// reason; and the entries whose erasure this device began and has not ended.
//
//	session   a run that goes on from another is one conversation with it, so a person who erases the conversation means
//	          both. Other runs that go on from one of these are never taken: they stay, cut, and the plan names them
//	helpers   they stay unless the person says otherwise, and the plan names them until then
//	pending   an erasure that waits, or that a failure stopped, stays in the eraser's journal, and the record's loop goes
//	          on with it. So after a call that failed or never answered, the plan of the same entries says what became
//	          of each: erased, begun, or neither

package sidecar

import (
	"context"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A person's reasons for an erasure, as a command and an app name them.
const (
	RecordErasureReasonNamePerson     = "person"
	RecordErasureReasonNameModeration = "moderation"
)

// The reason that name says: the person's own act, which an empty name is too, or a moderator's.
func ParseRecordErasureReason(name string) (RecordErasureReason, error) {
	switch name {
	case "", RecordErasureReasonNamePerson:
		return RecordErasureReasonPerson, nil
	case RecordErasureReasonNameModeration:
		return RecordErasureReasonModeration, nil
	}
	return RecordErasureReasonUnspecified, fmt.Errorf("%w: reason %q", ErrRecordEraseInvalid, name)
}

// The log that spec names, the author's own vault where it names none.
func (self *SidecarRecord) sessionPruneLog(spec *SessionPruneSpec) (Id, error) {
	switch {
	case spec.LogId != nil && spec.LogName != "":
		return Id{}, fmt.Errorf("%w: a prune names its log once", ErrRecordEraseInvalid)
	case spec.LogId != nil:
		return *spec.LogId, nil
	case spec.LogName == "" || spec.LogName == RecordLogNameVault:
		return self.SessionReader().VaultId()
	case spec.LogName == RecordLogNameTeam:
		return self.ResolveLog(RecordLogNameTeam)
	}
	return Id{}, fmt.Errorf("%w: log %q", ErrRecordEraseInvalid, spec.LogName)
}

// spec's reason, once this device may erase in its log, or can come to with its person's yes (joinsAdmins). Judged before
// anything is read: a member who only deposits in the Team's record can't read it either, and is told that they are no
// admin of it.
func (self *SidecarRecord) sessionPruneAllowed(spec *SessionPruneSpec, statements EvsFileStatementFunction) (RecordErasureReason, error) {
	if spec == nil {
		return RecordErasureReasonUnspecified, fmt.Errorf("%w: a prune names a run or entries", ErrRecordEraseInvalid)
	}
	reason, err := ParseRecordErasureReason(spec.Reason)
	if err != nil {
		return reason, err
	}
	logId, err := self.sessionPruneLog(spec)
	if err != nil {
		return reason, err
	}
	auth := self.writer.auth()
	if err := recordEraseAdmin(auth, self.writer.sidecarId, logId); err != nil &&
		!self.Eraser().joinsAdmins(auth, &RecordEraseArgs{LogId: logId, Reason: reason, Statements: statements}) {
		return reason, err
	}
	return reason, nil
}

// The runs that spec takes: its own first, with Session those that it goes on from, with Helpers those of the helpers
// that worked for any of them, and theirs. By the runs' context entries, as SessionImpact reads them.
func (self *RecordEraser) sessionPruneRuns(ctx context.Context, logId Id, spec *SessionPruneSpec) ([]Id, error) {
	runIds := []Id{*spec.RunId}
	if !spec.Session && !spec.Helpers {
		return runIds, nil
	}
	reader := self.record.reader
	if err := reader.Sync(ctx, logId); err != nil {
		return nil, err
	}
	// the runs each brings with it
	brings := map[Id][]Id{}
	for _, entry := range reader.shownEntriesOfKinds(logId, RecordKindContext) {
		body := &protocol.ContextBody{}
		if entry.Body == nil || proto.Unmarshal(entry.Body, body) != nil {
			continue
		}
		runId := recordIdOf(entry.Header.Header.GetRunId())
		if spec.Session && len(body.GetContinuesRunId()) == len(Id{}) {
			brings[runId] = append(brings[runId], recordIdOf(body.GetContinuesRunId()))
		}
		if spec.Helpers && len(body.GetHelperOfRunId()) == len(Id{}) {
			helpedId := recordIdOf(body.GetHelperOfRunId())
			brings[helpedId] = append(brings[helpedId], runId)
		}
	}
	for i := 0; i < len(runIds); i += 1 {
		for _, runId := range brings[runIds[i]] {
			if runId != (Id{}) && !slices.Contains(runIds, runId) {
				runIds = append(runIds, runId)
			}
		}
	}
	return runIds, nil
}

// The entries of logId whose erasure this device began and has not ended, by the eraser's journals.
func (self *RecordEraser) Unfinished(logId Id) (map[Id]bool, error) {
	journals, err := self.readJournals()
	if err != nil {
		return nil, err
	}
	unfinished := map[Id]bool{}
	for _, journal := range journals {
		if journal.LogId != logId {
			continue
		}
		for _, entryId := range journal.EntryIds {
			unfinished[entryId] = true
		}
	}
	return unfinished, nil
}

// Whether two devices write for one member, their own or the one an agents' enclave is sponsored by. One that nobody
// here can place writes for nobody known.
func recordSameAuthor(auth RecordAuthView, sidecarId Id, otherSidecarId Id) bool {
	authorOf := func(sidecarId Id) (Id, bool) {
		if memberId, ok := auth.Member(sidecarId); ok {
			return memberId, true
		}
		return auth.Sponsor(sidecarId)
	}
	authorId, ok := authorOf(sidecarId)
	otherAuthorId, otherOk := authorOf(otherSidecarId)
	return sidecarId == otherSidecarId || ok && otherOk && authorId == otherAuthorId
}
