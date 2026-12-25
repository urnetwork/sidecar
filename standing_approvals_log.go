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
)

// One lasting approval as the log holds it.
type standingApprovalFact struct {
	kind    StandingApprovalKind
	request *StoredApprovalRequest
	// what its kind's own store names what it stands for by: a share's or a schedule's id, a repository's name, a grant's
	// id in hex, and the approval's own id for a kind that has no such store
	key string
	// the first decision that names the request, nil while it waits
	decision  *StoredApprovalDecision
	decidedOn Id
	decidedMs int64
	// the uses taken, by index, and when the last was, 0 for none
	usedIndexes map[uint32]bool
	usedMs      int64
	// a cancel, or a refusal whose writer's right wasn't judged, which closes a request as a cancel does
	closed   bool
	closedOn Id
	closedMs int64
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
	return self.decision != nil && protocol.ApprovalVerdict(self.decision.Decision.GetDecision()) == protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE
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
	case StandingApprovalTemplate, StandingApprovalFinish:
		return request.ApprovalId().String()
	default:
		grantId := AclGrantId(request.ApprovalId(), request.Action.PayloadSha256())
		return hex.EncodeToString(grantId[:])
	}
	return ""
}

// Reads the facts of every lasting approval in the logs this device reads, oldest first.
func (self *RecordApprovals) standingFacts(ctx context.Context) ([]*standingApprovalFact, error) {
	logIds, err := self.approvalLogs()
	if err != nil {
		return nil, err
	}
	facts := []*standingApprovalFact{}
	for _, logId := range logIds {
		if err := self.reader.Sync(ctx, logId); err != nil {
			return nil, err
		}
		facts = append(facts, self.standingFactsIn(logId)...)
	}
	return facts, ctx.Err()
}

// See standingFacts, in one log as it was last read.
func (self *RecordApprovals) standingFactsIn(logId Id) []*standingApprovalFact {
	facts := []*standingApprovalFact{}
	approvalIdFacts := map[Id]*standingApprovalFact{}
	requests, _ := self.reader.EntriesOfKinds(logId, 0, RecordKindApproval)
	for _, entry := range requests {
		if entry.Body == nil {
			continue
		}
		request, err := ParseStoredApprovalRequest(entry.Body)
		if err != nil || !bytes.Equal(entry.Header.Header.GetActionId(), request.Request.GetActionId()) {
			continue
		}
		kind, lasts := standingApprovalListedKind(request.Action.Action)
		if _, seen := approvalIdFacts[request.ApprovalId()]; !lasts || seen {
			continue
		}
		fact := &standingApprovalFact{kind: kind, request: request, key: standingFactKey(kind, request), usedIndexes: map[uint32]bool{}}
		facts = append(facts, fact)
		approvalIdFacts[request.ApprovalId()] = fact
	}
	for _, entry := range self.answers(logId) {
		approvalId, ok := recordAnswerApprovalId(entry)
		fact := approvalIdFacts[approvalId]
		if !ok || fact == nil {
			continue
		}
		writerId, millis := recordIdOf(entry.Header.Header.GetWriterSidecarId()), entry.Header.Header.GetTimeMillis()
		if entry.Kind() == RecordKindApprovalCancel || entry.Right != RecordEntryRightJudged {
			if !fact.closed {
				fact.closed, fact.closedOn, fact.closedMs = true, writerId, millis
			}
			continue
		}
		decision, err := ParseStoredApprovalDecision(entry.Body)
		if err == nil && fact.decision == nil && decision.Binds(fact.request) {
			fact.decision, fact.decidedOn, fact.decidedMs = decision, writerId, millis
		}
	}
	uses, _ := self.reader.EntriesOfKinds(logId, 0, RecordKindApprovalUse)
	for _, entry := range uses {
		use := &protocol.ApprovalUseBody{}
		if entry.Body == nil || proto.Unmarshal(entry.Body, use) != nil {
			continue
		}
		if fact := approvalIdFacts[recordIdOf(use.GetApprovalId())]; fact != nil {
			fact.usedIndexes[use.GetUseIndex()] = true
			fact.usedMs = max(fact.usedMs, entry.Header.Header.GetTimeMillis())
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
