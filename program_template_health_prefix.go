//go:build !ios_extension && !sidecar_http

// Reconstruct the signed vault prefix at a check observation. An expiry
// or closure after that point must not erase an authentic earlier step.
// Nothing in this historical proof substitutes for today's run admission.
package sidecar

import (
	"bytes"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A version number identifies a push within one writer stream. Neither
// version numbers nor wall time order two different streams in this vault.
type templateHealthPosition struct {
	writer   Id
	sequence uint64
}

// Use the earliest direct copy of the verified writer. A merged log has
// no authenticated runner stream at the destination's push pin.
func templateHealthPositionOf(entry *RecordReadEntry, vault Id) (templateHealthPosition, *RecordEntryCopy) {
	if entry == nil || entry.Header == nil || entry.Header.Header == nil || entry.LogId != vault ||
		entry.State != RecordEntryLive || entry.BodyInvalid || entry.BodyGeneric || len(entry.Body) == 0 {
		return templateHealthPosition{}, nil
	}
	if _, merged := entry.SourceLogId(); merged {
		return templateHealthPosition{}, nil
	}
	header := entry.Header.Header
	writer := recordIdOf(header.GetWriterSidecarId())
	if writer == (Id{}) || header.GetSeq() == 0 {
		return templateHealthPosition{}, nil
	}
	var first *RecordEntryCopy
	for _, part := range entry.Copies {
		if part == nil || part.StreamSidecarId != writer || part.Version == 0 || part.AuthPin == nil {
			return templateHealthPosition{}, nil
		}
		if first == nil || part.Version < first.Version {
			first = part
		}
	}
	if first == nil {
		return templateHealthPosition{}, nil
	}
	return templateHealthPosition{writer: writer, sequence: header.GetSeq()}, first
}

// Compare only positions on the same authenticated writer chain.
func (self templateHealthPosition) before(next templateHealthPosition) bool {
	return self.writer != (Id{}) && self.writer == next.writer && self.sequence != 0 && self.sequence < next.sequence
}

// All entries here have already passed the record reader's independent
// stream and header checks. Retain the actual request and decision bytes.
type templateHealthPrefix struct {
	schedule programScheduleCatalog
	// Every request the observation saw under the approval's id, and the one it rests on: the first, until
	// verifiedObservation settles it.
	requests []*RecordReadEntry
	request  *RecordReadEntry
	// Every decision and cancel of the request that the observation saw, whoever filed it, and the decision it rests on:
	// the first, until approved settles it.
	answers  []*RecordReadEntry
	decision *RecordReadEntry
}

// The versions of this schedule that others signed after the observation. A
// version names the one it replaces, so one that follows a version the runner
// signed later is later too: the update, pause or end of a schedule whose run
// was over. Nothing orders a version that replaces an earlier one.
func (self *templateHealthOrigin) following(log *recordReadLog, at templateHealthPosition) map[Id]bool {
	later, replaces, seen := map[Id]bool{}, map[Id]Id{}, map[Id]bool{}
	for _, entry := range log.ordered {
		if entry.Kind() != RecordKindProgramSchedule {
			continue
		}
		position, part := templateHealthPositionOf(entry, log.logId)
		body := &protocol.ProgramScheduleBody{}
		if part == nil || proto.Unmarshal(entry.Body, body) != nil || !bytes.Equal(body.GetScheduleId(), self.ScheduleId[:]) {
			continue
		}
		// two versions of one id say nothing about the version that names it
		if seen[entry.EntryId] {
			delete(later, entry.EntryId)
			delete(replaces, entry.EntryId)
			continue
		}
		seen[entry.EntryId] = true
		if at.before(position) {
			later[entry.EntryId] = true
		} else if !self.contains(position) {
			replaces[entry.EntryId] = recordIdOf(body.GetReplaces())
		}
	}
	for found := true; found; {
		found = false
		for id, replaced := range replaces {
			if later[replaced] {
				later[id], found = true, true
				delete(replaces, id)
			}
		}
	}
	return later
}

// Whether the entry stands and its body reads as its kind's.
func templateHealthReads(entry *RecordReadEntry) bool {
	return entry.State == RecordEntryLive && !entry.BodyInvalid && !entry.BodyGeneric && len(entry.Body) != 0
}

// Whether an entry that reads is about another schedule or another approval, whatever stream holds it: the request of a
// sidecar that deposits stands in the stream of the device that took it in. One that doesn't read may be about any.
func (self *templateHealthOrigin) others(entry *RecordReadEntry) bool {
	if !templateHealthReads(entry) {
		return false
	}
	switch entry.Kind() {
	case RecordKindProgramSchedule:
		body := &protocol.ProgramScheduleBody{}
		return proto.Unmarshal(entry.Body, body) == nil && !bytes.Equal(body.GetScheduleId(), self.ScheduleId[:])
	case RecordKindApproval:
		request := &protocol.ApprovalRequest{}
		return proto.Unmarshal(entry.Body, request) == nil && !bytes.Equal(request.GetApprovalId(), self.ApprovalId[:])
	}
	id, ok := recordAnswerApprovalId(entry)
	return ok && id != self.ApprovalId
}

// Reconstruct only this schedule at the observed position. An unreadable
// earlier cancellation, decision or schedule cannot be treated as absent.
func (self *templateHealthOrigin) prefix(log *recordReadLog, pins *recordPins, at templateHealthPosition) (*templateHealthPrefix, error) {
	if !self.valid() || log == nil || !log.complete || !programDefinitionChainsComplete(log, pins) {
		return nil, ErrProgramStandingHistoryUnproved
	}
	prefix := &templateHealthPrefix{schedule: programScheduleCatalog{complete: true}}
	var following map[Id]bool
	for _, entry := range log.ordered {
		switch entry.Kind() {
		case RecordKindProgramSchedule, RecordKindApproval, RecordKindApprovalCancel, RecordKindApprovalDecision:
		default:
			continue
		}
		if self.others(entry) {
			continue
		}
		position, part := templateHealthPositionOf(entry, log.logId)
		if part == nil && (entry.Kind() == RecordKindProgramSchedule || !templateHealthReads(entry)) {
			return nil, ErrProgramStandingHistoryUnproved
		}
		if at.before(position) {
			continue
		}
		included := self.contains(position)
		switch entry.Kind() {
		case RecordKindProgramSchedule:
			body := &protocol.ProgramScheduleBody{}
			if proto.Unmarshal(entry.Body, body) != nil || protoMessageHoldsUnknown(body.ProtoReflect()) {
				return nil, ErrProgramStandingHistoryUnproved
			}
			if !included {
				if following == nil {
					following = self.following(log, at)
				}
				if !following[entry.EntryId] {
					return nil, ErrProgramStandingHistoryUnproved
				}
				continue
			}
			prefix.schedule.versions = append(prefix.schedule.versions, &programScheduleVersion{
				writer: position.writer, enclaveWriter: entry.Header.programRunner, body: body,
				entryId: entry.EntryId, leaf: entry.Leaf, actionId: entry.Header.Header.GetActionId(), writtenMillis: entry.Header.Header.GetTimeMillis(),
				pushTimeMillis: entry.PushTimeMillis,
			})
		case RecordKindApproval:
			if proto.Unmarshal(entry.Body, &protocol.ApprovalRequest{}) != nil {
				return nil, ErrProgramStandingHistoryUnproved
			}
			if !included {
				// another's under the same id, deposited or filed later: the member's approval binds the bytes it answered
				continue
			}
			prefix.requests = append(prefix.requests, entry)
			if prefix.request == nil {
				prefix.request = entry
			}
		case RecordKindApprovalCancel, RecordKindApprovalDecision:
			if _, ok := recordAnswerApprovalId(entry); !ok {
				return nil, ErrProgramStandingHistoryUnproved
			}
			if part != nil && !included {
				// the runner signed what it had read, so this came after: it ends the runs that follow, not what this one saw
				continue
			}
			// one that a sidecar deposited has no place of its own here: it can take the approval away, and never give it
			prefix.answers = append(prefix.answers, entry)
			if included && prefix.decision == nil && entry.Kind() == RecordKindApprovalDecision {
				prefix.decision = entry
			}
		}
	}
	return prefix, nil
}

// The activation and exact running claim must agree with the authenticated
// writer. Later copies and skips can keep a claim, never reinstate it.
func (self *templateHealthOrigin) running(catalog *programScheduleCatalog, runner Id) (*programScheduleVersion, *programScheduleVersion, error) {
	if !self.valid() || catalog == nil {
		return nil, nil, ErrProgramStandingHistoryUnproved
	}
	history, err := catalog.history()
	if err != nil {
		return nil, nil, err
	}
	head := history.heads[self.ScheduleId]
	claim := history.entries[self.ClaimId]
	if claim == nil || !history.running(head, runner, self.RunId) || claim.writer != runner ||
		claim.body.GetLastOutcome() != ProgramScheduleRunning || !bytes.Equal(claim.body.GetLastRunId(), self.RunId[:]) ||
		!bytes.Equal(claim.body.GetApprovalId(), self.ApprovalId[:]) || !bytes.Equal(claim.body.GetScheduleId(), self.ScheduleId[:]) {
		return nil, nil, ErrProgramStandingHistoryUnproved
	}
	active, err := history.activation(head)
	if err != nil || active.entryId != self.ActivationId {
		return nil, nil, ErrProgramStandingHistoryUnproved
	}
	count := 0
	for row := head; row != active; row = history.entries[recordIdOf(row.body.GetReplaces())] {
		if row == nil {
			return nil, nil, ErrProgramStandingHistoryUnproved
		}
		previous := history.entries[recordIdOf(row.body.GetReplaces())]
		if previous == nil {
			return nil, nil, ErrProgramStandingHistoryUnproved
		}
		if row.body.GetLastOutcome() == ProgramScheduleRunning && !bytes.Equal(row.body.GetLastRunId(), previous.body.GetLastRunId()) {
			if !programRunnerTransition(row.writer, previous, row.body) {
				return nil, nil, ErrProgramStandingHistoryUnproved
			}
			if bytes.Equal(row.body.GetLastRunId(), self.RunId[:]) {
				if row != claim {
					return nil, nil, ErrProgramStandingHistoryUnproved
				}
				count++
			}
		}
	}
	if count != 1 {
		return nil, nil, ErrProgramStandingHistoryUnproved
	}
	return head, active, nil
}

// Whether a member's approval carries the observation, by the state at its pin. covers judges one approval. A member who
// may cancel the request, or who denied it before that approval, takes it away (recordAnswerCloses). What another sidecar
// filed in the vault in their name takes nothing, and neither does their second device's answer beside the first's.
func (self *templateHealthPrefix) approved(auth RecordAuthView, covers func(decision *RecordReadEntry) bool) bool {
	if self.request == nil {
		return false
	}
	request, err := ParseStoredApprovalRequest(self.request.Body)
	if err != nil {
		return false
	}
	for _, answer := range self.answers {
		if answer.Kind() == RecordKindApprovalCancel && recordAnswerCloses(auth, request, answer) {
			return false
		}
	}
	for _, answer := range self.answers {
		if answer.Kind() != RecordKindApprovalDecision {
			continue
		}
		decision, err := ParseStoredApprovalDecision(answer.Body)
		switch {
		case err != nil:
		case protocol.ApprovalVerdict(decision.Decision.GetDecision()) == protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE:
			self.decision = answer
			if covers(answer) {
				return true
			}
		case recordAnswerCloses(auth, request, answer):
			return false
		}
	}
	return false
}

// Verify the signed kind 29 at the authenticated observation pin. An
// unrelated request, signer, vault, wider scope or missing policy refuses.
func (self *templateHealthPrefix) approval(auth RecordAuthView, member Id, at time.Time, active, head *programScheduleVersion) (*ProgramStandingApproval, error) {
	config, ok := auth.(*configRecordAuth)
	if !ok || self.request == nil || self.decision == nil {
		return nil, ErrProgramStandingHistoryUnproved
	}
	states, err := NewConfigApprovalStates(config.state, false, nil)
	if err != nil {
		return nil, err
	}
	request, err := ParseStoredApprovalRequest(self.request.Body)
	if err != nil {
		return nil, err
	}
	requester := recordIdOf(request.Request.GetRequesterSidecarId())
	if owner, ok := auth.Member(requester); !ok || owner != member || !bytes.Equal(self.request.Header.Header.GetWriterSidecarId(), requester[:]) {
		return nil, ErrProgramStandingHistoryUnproved
	}
	id := recordIdOf(request.Request.GetApprovalId())
	action := ApprovalActionId(id, request.Action.Bytes)
	if !bytes.Equal(active.actionId, action[:]) || !bytes.Equal(self.request.Header.Header.GetActionId(), action[:]) {
		return nil, ErrProgramStandingHistoryUnproved
	}
	answer, err := ParseStoredApprovalDecision(self.decision.Body)
	if err != nil || !answer.Binds(request) || protocol.ApprovalVerdict(answer.Decision.GetDecision()) != protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE ||
		!bytes.Equal(answer.Decision.GetRequesterSidecarId(), requester[:]) || !bytes.Equal(answer.Decision.GetApproverMemberId(), member[:]) ||
		approvalVerifyDecision(answer, states, requester) != nil {
		return nil, ErrProgramStandingHistoryUnproved
	}
	switch protocol.ApprovalChannel(answer.Decision.GetChannel()) {
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE, protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS:
	default:
		return nil, ErrProgramStandingHistoryUnproved
	}
	rule, err := states.Govern(request.Action, requester, at)
	if err != nil || rule.ApproverCount() > 1 || !rule.Names(member) || !rule.AdminClauseMet([]Id{member}) || spendUnderRuleAt(answer, rule, request.Action, states) != nil {
		return nil, ErrProgramStandingHistoryUnproved
	}
	terms, err := ParseProgramScheduleAction(request.Action.Bytes, nil)
	if err != nil {
		return nil, err
	}
	if _, err := ProgramStandingEffective(id, terms, active.body, nil); err != nil {
		return nil, err
	}
	return ProgramStandingEffective(id, terms, head.body, nil)
}

// Match the actual installed definition all the way back to the approved
// version. A trust change followed by a reversal cannot restore standing.
func (self programHistory) coveredTemplate(previous *programHistoryEntry, approval *ProgramStandingApproval) bool {
	if approval == nil || approval.Template == nil || previous == nil {
		return false
	}

	for remaining := len(self.entries); remaining > 0; remaining-- {
		if previous == nil || previous.version == nil {
			return false
		}
		program := previous.version.Program
		if program == nil || !program.Trusted || program.Source != "" || program.Id != approval.Schedule.ProgramId ||
			program.Kind != ProgramKindTemplate || program.Template == nil || !program.matchesTemplateOrigin() {
			return false
		}
		digest, err := ProgramManifestSha256(program)
		if err != nil || !bytes.Equal(digest[:], approval.Schedule.ManifestSha256[:]) ||
			program.Template.Selection.ScheduleId != approval.Schedule.ScheduleId ||
			!program.matchesTemplateApproval(approval.Template) {
			return false
		}
		if previous.ref.EntryId == approval.Schedule.ProgramEntryId {
			return true
		}
		if previous.replaces == nil {
			return false
		}
		previous = self.entries[*previous.replaces]
	}
	return false
}

// Tie each authority to the observed writer and the exact historical
// parent. Neither the latest active schedule nor today's wall clock is
// used when replaying an older signed observation.
func (self programHistory) verifiedObservation(log *recordReadLog, pins *recordPins, auth RecordAuthView, records map[Id]*RecordReadEntry, entry, previous *programHistoryEntry) bool {
	if auth == nil || entry.pending || entry.version == nil || entry.version.health == nil {
		return false
	}
	proof := entry.version.health.Observed
	vault := entry.ref.LogId
	at, part := templateHealthPositionOf(records[entry.ref.EntryId], vault)
	if part == nil || at.writer != entry.writer || at.sequence != entry.seq || part.TimeMillis <= 0 {
		return false
	}
	state, err := auth.At(part.AuthPin)
	if err != nil {
		return false
	}
	member, ordinary := state.Member(entry.writer)
	if ordinary {
		if actual, ok := recordProgramVault(state, entry.writer); !ok || actual != vault {
			return false
		}
	} else {
		owner, actual, ok := recordProgramRunnerVault(state, entry.writer)
		if !ok || actual != vault || !records[entry.ref.EntryId].Header.programRunner {
			return false
		}
		member = owner
	}
	writers, err := templateHealthWriters(log, pins, state)
	if err != nil || !proof.provesHeads(log, writers, records[entry.ref.EntryId]) {
		return false
	}
	before, _ := templateHealthPositionOf(records[previous.ref.EntryId], vault)
	if !proof.contains(before) {
		return false
	}
	prefix, err := proof.prefix(log, pins, at)
	if err != nil {
		return false
	}
	programScheduleApprovals(state, log, prefix.schedule.versions)
	head, active, err := proof.running(&prefix.schedule, entry.writer)
	if err != nil {
		return false
	}
	activation, _ := templateHealthPositionOf(records[active.entryId], vault)
	claim, _ := templateHealthPositionOf(records[proof.ClaimId], vault)
	// Exact committed references, never version numbers, link an activation
	// to a different writer's decision or a claim to its activation.
	if !proof.contains(activation) || !proof.contains(claim) ||
		activation.writer == claim.writer && !activation.before(claim) || !claim.before(at) ||
		claim.writer != entry.writer || claim.sequence >= at.sequence {
		return false
	}
	stands := func(entry *RecordReadEntry) bool {
		position, _ := templateHealthPositionOf(entry, vault)
		return proof.contains(position) && (position.writer != activation.writer || position.before(activation))
	}
	return slices.ContainsFunc(prefix.requests, func(request *RecordReadEntry) bool {
		prefix.request = request
		return stands(request) && prefix.approved(state, func(decision *RecordReadEntry) bool {
			if !stands(decision) {
				return false
			}
			approval, err := prefix.approval(state, member, time.UnixMilli(part.TimeMillis), active, head)
			return err == nil && self.coveredTemplate(previous, approval)
		})
	})
}
