//go:build !ios_extension && !sidecar_http

// What the approval log says of the approvals that last (standing_approvals_list.go): each request a person said yes to,
// on which device and when, how many of its uses are taken, and whether and where it was taken back.
//
// The log is the member's own vault, which each of their devices reads, and for an admin the team record too. It says
// that a yes was given, never by itself that what it allowed still stands: a share, a schedule, a repository and a grant
// each have a state of their own, which the list asks. A template and a repository's standing Finish have none, so for
// them the log decides.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One lasting approval as the log holds it.
type standingApprovalFact struct {
	kind    StandingApprovalKind
	request *StoredApprovalRequest
	// what its kind's own store names what it stands for by: a share's or a schedule's id, a repository's name, a grant's
	// id in hex, and the approval's own id for a kind that has no such store
	key string
	// the yes that counts, nil while there is none
	decision  *StoredApprovalDecision
	decidedOn Id
	decidedMs int64
	// the uses taken, by index, and when the last was, 0 for none
	usedIndexes map[uint32]bool
	usedMs      int64
	// what the last use that was done came to, by its kind's own reference
	usedRef []byte
	// a cancel ended it
	closed   bool
	closedOn Id
	closedMs int64
	// it has a yes that this device can't judge now
	unjudged bool
}

// The ID of the request's approval.
func (self *standingApprovalFact) approvalId() Id {
	return self.request.ApprovalId()
}

// Whether a person said yes and nobody took it back.
func (self *standingApprovalFact) stands() bool {
	return self.approved() && !self.closed
}

// Whether a decision was made and it approved.
func (self *standingApprovalFact) approved() bool {
	return self.decision != nil
}

// The uses a template's yes has left.
func (self *standingApprovalFact) usesLeft() uint32 {
	uses := self.decision.Decision.GetUses()
	return uses - min(uses, uint32(len(self.usedIndexes)))
}

// The row a fact gives under id: who asked, and the device and the time of the yes.
func (self *standingApprovalFact) approval(id string) *StandingApproval {
	request := self.request.Request
	approval := &StandingApproval{Id: id, Kind: self.kind, SidecarId: recordIdOf(request.GetRequesterSidecarId()), Tainted: request.GetTainted()}
	if !self.closed {
		approval.ApprovalIds = []Id{self.approvalId()}
	}
	if runId := recordIdOf(request.GetRunId()); runId != (Id{}) {
		approval.RunId = &runId
	}
	if agentId := recordIdOf(request.GetAgentId()); agentId != (Id{}) {
		approval.AgentId = &agentId
	}
	if self.decision != nil {
		approval.ApprovedOn, approval.ApprovedMs = &self.decidedOn, self.decidedMs
		approval.Channel = approvalChannelName(protocol.ApprovalChannel(self.decision.Decision.GetChannel()))
	}
	standingApprovalDescribe(approval, self)
	return approval
}

// Reads the answers to the request, in read order. Every device that writes to the log can file one, and a reader may meet
// it before the person's own, so the yes that counts is the first that the computer that asked takes too
// (approvalVerifyDecision), one of a person it asked before anybody else's. No refusal hides it: at worst the list shows
// something that was refused. Without such a yes a template has none. Every other kind has a store of its own or asks the
// log for a cancel alone, so for them the first yes says what is known of it. states is nil while the network's policy
// can't be read.
func (self *standingApprovalFact) readDecisions(entries []*RecordReadEntry, states SpendState) {
	requesterId := recordIdOf(self.request.Request.GetRequesterSidecarId())
	counted := false
	for _, entry := range entries {
		decision, err := ParseStoredApprovalDecision(entry.Body)
		if err != nil || !decision.Binds(self.request) ||
			protocol.ApprovalVerdict(decision.Decision.GetDecision()) != protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE {
			continue
		}
		if self.kind == StandingApprovalMailSession && (!approvalPersonDecision(decision) ||
			!slices.Equal(decision.Decision.GetSelected(), []uint32{0}) || self.request.Request.GetTainted()) {
			continue
		}
		counts := states != nil && approvalVerifyDecision(decision, states, requesterId) == nil
		if !counts && (self.kind == StandingApprovalTemplate || self.kind == StandingApprovalMailSession) {
			self.unjudged = states == nil
			continue
		}
		asked := counts && slices.ContainsFunc(self.request.Request.GetApprovers(), func(approver []byte) bool {
			return bytes.Equal(approver, decision.Decision.GetApproverMemberId())
		})
		if asked || self.decision == nil || counts && !counted {
			self.decision, self.decidedMs = decision, entry.Header.Header.GetTimeMillis()
			self.decidedOn = recordIdOf(entry.Header.Header.GetWriterSidecarId())
		}
		if asked {
			return
		}
		counted = counted || counts
	}
}

// Reads the cancels of the request, in read order, after its yes. The computer that asked keeps a template's yes, and takes
// the cancel of one from a device of the person who said yes alone (CheckApprovalCancel): another's ends nothing there, so
// it doesn't here. Every other kind has a store of its own that says whether it stands, and a standing Finish asks for any
// cancel.
func (self *standingApprovalFact) readCancels(entries []*RecordReadEntry, states SpendState) {
	for _, entry := range entries {
		if self.closed {
			return
		}
		if self.kind == StandingApprovalMailSession || self.kind == StandingApprovalTemplate {
			if self.decision == nil {
				return
			}
			signed := &bridge.Signed{}
			if proto.Unmarshal(entry.Body, signed) != nil || CheckApprovalCancel(signed, self.decision, states) != nil {
				continue
			}
		}
		self.closed, self.closedOn, self.closedMs = true, recordIdOf(entry.Header.Header.GetWriterSidecarId()), entry.Header.Header.GetTimeMillis()
	}
}

// See key.
func standingFactKey(kind StandingApprovalKind, request *StoredApprovalRequest) string {
	switch kind {
	case StandingApprovalProgramShare:
		if share, err := ParseProgramShareAction(request.Action.Bytes, nil); err == nil {
			return share.ShareId
		}
	case StandingApprovalProgramSchedule:
		if terms, err := ParseProgramScheduleAction(request.Action.Bytes, nil); err == nil {
			return terms.Schedule.ScheduleId.String()
		}
	case StandingApprovalRepository:
		if use, err := parseGitRepositoryUse(request.Action.Action.GetDeviceAction()); err == nil {
			return use.Repository
		}
	case StandingApprovalTemplate, StandingApprovalFinish, StandingApprovalAssistant, StandingApprovalMailSession:
		return request.ApprovalId().String()
	case StandingApprovalExpose, StandingApprovalEgress, StandingApprovalGroupAddress, StandingApprovalSpendingLimit, StandingApprovalMailServer:
		return standingApprovalStartKey(kind, request)
	default:
		grantId := AclGrantId(request.ApprovalId(), request.Action.PayloadSha256())
		return hex.EncodeToString(grantId[:])
	}
	return ""
}

// Reads the facts of every lasting approval in the logs this device reads, oldest first. states: readDecisions.
func (self *RecordApprovals) standingFacts(ctx context.Context, states SpendState) ([]*standingApprovalFact, error) {
	logIds, err := self.approvalLogs()
	if err != nil {
		return nil, err
	}
	for _, logId := range logIds {
		if err := self.reader.Sync(ctx, logId); err != nil {
			return nil, err
		}
	}
	return self.standingFactsIn(logIds, states), ctx.Err()
}

// See standingFacts, in the logs as they were last read. An admin reads their own approvals twice, in the vault and as the
// team record's copy, and each is one fact. A request and its uses are the word of the computer that asked, so only what
// that computer wrote counts: another device's request under the same id hides none, and its uses use none up.
func (self *RecordApprovals) standingFactsIn(logIds []Id, states SpendState) []*standingApprovalFact {
	requests, answers, uses := []*RecordReadEntry{}, []*RecordReadEntry{}, []*RecordReadEntry{}
	for _, logId := range logIds {
		logRequests, _ := self.reader.EntriesOfKinds(logId, 0, RecordKindApproval)
		logUses, _ := self.reader.EntriesOfKinds(logId, 0, RecordKindApprovalUse)
		requests, answers, uses = append(requests, logRequests...), append(answers, self.answers(logId)...), append(uses, logUses...)
	}
	facts := []*standingApprovalFact{}
	approvalIdFacts := map[Id][]*standingApprovalFact{}
	for _, entry := range requests {
		if entry.Body == nil {
			continue
		}
		request, err := ParseStoredApprovalRequest(entry.Body)
		if err != nil || !bytes.Equal(entry.Header.Header.GetActionId(), request.Request.GetActionId()) ||
			!bytes.Equal(entry.Header.Header.GetWriterSidecarId(), request.Request.GetRequesterSidecarId()) {
			continue
		}
		kind, lasts := standingApprovalListedKind(request.Action.Action)
		seen := slices.ContainsFunc(approvalIdFacts[request.ApprovalId()], func(fact *standingApprovalFact) bool {
			return bytes.Equal(fact.request.Bytes, request.Bytes)
		})
		if !lasts || seen {
			continue
		}
		fact := &standingApprovalFact{kind: kind, request: request, key: standingFactKey(kind, request), usedIndexes: map[uint32]bool{}}
		facts = append(facts, fact)
		approvalIdFacts[request.ApprovalId()] = append(approvalIdFacts[request.ApprovalId()], fact)
	}
	// a reader may meet a cancel before the decision that it is of
	approvalIdDecisions, approvalIdCancels := map[Id][]*RecordReadEntry{}, map[Id][]*RecordReadEntry{}
	for _, entry := range answers {
		approvalId, ok := recordAnswerApprovalId(entry)
		if !ok {
			continue
		}
		if entry.Kind() == RecordKindApprovalCancel {
			approvalIdCancels[approvalId] = append(approvalIdCancels[approvalId], entry)
		} else {
			approvalIdDecisions[approvalId] = append(approvalIdDecisions[approvalId], entry)
		}
	}
	for _, fact := range facts {
		fact.readDecisions(approvalIdDecisions[fact.approvalId()], states)
		fact.readCancels(approvalIdCancels[fact.approvalId()], states)
	}
	for _, entry := range uses {
		use := &protocol.ApprovalUseBody{}
		if entry.Body == nil || proto.Unmarshal(entry.Body, use) != nil || !approvalUseTaken(use) {
			continue
		}
		for _, fact := range approvalIdFacts[recordIdOf(use.GetApprovalId())] {
			if !bytes.Equal(entry.Header.Header.GetWriterSidecarId(), fact.request.Request.GetRequesterSidecarId()) {
				continue
			}
			fact.usedIndexes[use.GetUseIndex()] = true
			fact.usedMs = max(fact.usedMs, entry.Header.Header.GetTimeMillis())
			if use.GetState() == approvalUseState(ApprovalOutcomeDone) {
				fact.usedRef = use.GetEffectRef()
			}
		}
	}
	return facts
}

// The facts of kind that a person said yes to, by key, each key's newest yes first.
func standingFactsByKey(facts []*standingApprovalFact, kinds ...StandingApprovalKind) map[string][]*standingApprovalFact {
	keyFacts := map[string][]*standingApprovalFact{}
	for _, fact := range facts {
		if slices.Contains(kinds, fact.kind) && fact.approved() {
			keyFacts[fact.key] = append(keyFacts[fact.key], fact)
		}
	}
	for _, named := range keyFacts {
		slices.SortStableFunc(named, func(a *standingApprovalFact, b *standingApprovalFact) int {
			return cmp.Compare(b.decidedMs, a.decidedMs)
		})
	}
	return keyFacts
}

// The row of what stands under a key, with the newest yes given for it, and the approvals its end cancels. Without one it
// was set up by the person themselves, or its request can't be read here.
func standingFactsApproval(kind StandingApprovalKind, named []*standingApprovalFact) *StandingApproval {
	if len(named) == 0 {
		return &StandingApproval{Kind: kind}
	}
	approval := named[0].approval("")
	approval.ApprovalIds = nil
	for _, fact := range named {
		if fact.stands() {
			approval.ApprovalIds = append(approval.ApprovalIds, fact.approvalId())
		}
	}
	return approval
}
