// §16.8's Approvals bullet, on every leg: the log an approval request goes to and how a decision comes back.
// RecordApprovals picks the log and files and reads the approval family's entries; MCP-M3-05's ApprovalRouter and
// ApprovalInbox keep the requester's local state on top of it and hold no second route table, and MCP-M3-07's
// ApprovalRender shows what Pending hands it.
//
//	request    to a log each approver reads: the member's vault, copied to any team record with the same bytes; for
//	           a tagged sidecar its sponsor's, by deposit; for a tagged sidecar with no sponsor, or approvers the author
//	           is none of, admins, the team record alone (RECORD-M6-01), its copy in the requester's vault; so one that
//	           names the author and an admin waits for each where they read; in a network with no team record a request
//	           that names another than the author is refused and stays pending, failing closed
//	decision   back through that log, by the approver's device: a member's through the vault, copied to the team
//	           record; an admin's into the team record, where only a requester that reads it finds it: the admin's device
//	           seals it to any other requester (record_approval_deliver.go), which files a copy in its member's vault
//	           (record_approval_delivered.go); read by the requester by hint, and by Decision, the poll behind ur://approval/{id}; every one of them by
//	           Decisions where the governing rule asks more than one approver, whose devices are shown the request
//	           until it has them (record_approval_quorum.go)
//	use        approval_use, after §16.6's Outcome, never instead of it
//	auto       from M13, an automatic decision (DESIGN-COMPUTE §27.9, channel 4; SAFE-M13-09): the requester's own
//	           classifier's decision and the request it decides, filed together by FileAutoDecided into the
//	           requester's route of its author's vault, the decision first, beside the auto_verdict entry FileVerdict
//	           journaled before it was signed, so no approver's device ever lists the request pending
//	notice     from M11, a request filed in its author's vault by its own writer, and a decision or cancel filed
//	           there, owe the request's a/<approval_id> notice its write, rewrite or removal once the entry lands
//	           (record_approval_notice.go; CTXH-M11-07), so an approver's phone leases a/ and never the whole vault
//
// Bodies are stored bytes: an ApprovalRequest as the ledger keeps it, and a decision or a cancel as its Signed bytes,
// never re-marshaled, since request_sha256 and payload_sha256 bind them. ApprovalDecision holds no run or agent id, and
// nothing here adds one. Pending hands an approver's device each request's stored bytes through
// ParseStoredApprovalRequest, which recomputes payload_sha256 and action_id and refuses an action version
// CanonicalActionVersionKnown lacks, so a render shows only daemon-built fields, and summary as untrusted text.
//
// A deposit-only requester reads no vault: its grant approvals reach it as §8.8's GrantActivate deltas, which its
// approver's device files (acl_grant_deliver.go), and every other answer as the ApprovalDelivery that device seals to it
// (owner decision 447). Decision answers such a requester ErrRecordApprovalUndeliverable: its logs hold no answer.
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// No decision or cancel is in the request's log yet.
	ErrRecordApprovalPending = errors.New("record approval pending")
	// The request was cancelled.
	ErrRecordApprovalCancelled = errors.New("record approval cancelled")
	// The requester reads no vault, so no decision reaches it here: a grant's approvals arrive as GrantActivate deltas,
	// and the rest as ApprovalDelivery ones.
	ErrRecordApprovalUndeliverable = errors.New("record approval decision undeliverable to a deposit-only requester")
	// The approval's route is the team record, and this network has none, or the log named is neither this device's
	// vault nor the team record: a tagged sidecar with no sponsor, or an approver who is not the author.
	ErrRecordApprovalTeamRoute = errors.New("record approval routes to the team record")
	// No request with that approval_id is in the log.
	ErrRecordApprovalUnknown = errors.New("record approval unknown")
	// The request names neither this device's member nor was asked by a sidecar of theirs, so a cancel of theirs closes
	// nothing (recordAnswerCloses).
	ErrRecordApprovalNotAsked = errors.New("record approval asks another member")
)

// The approval family's log, on the record's writer and reader.
type RecordApprovals struct {
	writer *recordWriter
	reader *RecordReader
	// the record's notices part once SidecarRecord.ApprovalNotices made it, nil before and on the ios_extension legs,
	// which file no request
	notices atomic.Pointer[approvalNoticeHolder]
}

// What the approval family's filings tell the record's notices part (record_approval_notice.go), which the
// ios_extension legs do not link.
type approvalNoticeNoter interface {
	noteRequest(ref *RecordEntryRef, request *StoredApprovalRequest)
	noteAnswer(ref *RecordEntryRef, approvalId Id, kind RecordKind)
}

// The notices part as RecordApprovals holds it.
type approvalNoticeHolder struct {
	noter approvalNoticeNoter
}

// One request waiting for a decision, as an approver's device reads it.
type RecordPendingApproval struct {
	LogId   Id
	EntryId Id
	// Parsed from its stored bytes, payload_sha256 and action_id recomputed: nil when Refused is set.
	Request *StoredApprovalRequest
	// Why this device will not render the request: an action version it does not know, a payload_sha256 that is not
	// its action's, or a request that does not parse. Shown as refused, never approved unseen (D-MCP-17).
	Refused error
	// The entry's header is tainted.
	Flagged bool
	// The requesting writer.
	WriterSidecarId Id
	// When the writer filed it, by its own clock; zero for an entry that names no time.
	RaisedAt time.Time
	// The device that asked no longer waits for it (record_approval_retired.go): approving it does nothing.
	Retired bool
	// This device's person answered the request, and evs does not hold the answer yet: it is kept and goes again on its
	// own (RECORD.md section 5.3's retry row), and whoever asked hears of it then.
	AnswerUnsent bool
	// The log holds an approval of the request and neither a denial nor a cancel: Pending leaves it out, and
	// approved answers it, since the rule that governs it may ask for more approvers (§16.6's k approvers).
	Approved bool
	// The approvals the log holds on it, each its Signed as stored, in the log's order: whether one verifies and counts
	// is the caller's to check (record_approval_quorum.go).
	Approvals [][]byte

	// This device's own, listed from its ledger while the store gave no answer (record_approval_away.go).
	isAway bool
}

// See approvalPollNoter.
func (self *RecordApprovals) notePoll(ctx context.Context, err error) {
	self.writer.noteStep(ctx, RecordHoldAnswer, Id{}, err)
}

// The route of this device's approval-family entries: its author's vault, and whether it deposits there.
func (self *RecordApprovals) route() (*recordRoute, error) {
	auth := self.writer.auth()
	route, err := recordVaultRoute(auth, self.writer.sidecarId)
	if errors.Is(err, errRecordUnrouted) {
		if _, member := auth.Member(self.writer.sidecarId); !member {
			if _, sponsored := auth.Sponsor(self.writer.sidecarId); !sponsored {
				return nil, fmt.Errorf("%w: a tagged sidecar with no sponsor", ErrRecordApprovalTeamRoute)
			}
		}
	}
	return route, err
}

// The member whose vault a sidecar's approval-family entries go to: its own, or its sponsor, false for neither.
func recordApprovalAuthor(auth RecordAuthView, sidecarId Id) (Id, bool) {
	if memberId, ok := auth.Member(sidecarId); ok {
		return memberId, true
	}
	return auth.Sponsor(sidecarId)
}

// Whether request's approvers name memberId, and whether they name anybody else.
func recordApprovalNames(request *protocol.ApprovalRequest, memberId Id) (named bool, others bool) {
	for _, approver := range request.GetApprovers() {
		if bytes.Equal(approver, memberId[:]) {
			named = true
		} else {
			others = true
		}
	}
	return named, others
}

// Files request, as the ledger stores it, in the logs its approvers read, and answers where it went: the author's
// vault, copied to any team record, or the team record alone for a tagged sidecar with no sponsor or approvers the
// author is none of. With no team record a request that names another than the author is refused here, staying pending.
func (self *RecordApprovals) FileRequest(request *StoredApprovalRequest) (*RecordEntryRef, error) {
	if request == nil {
		return nil, fmt.Errorf("%w: no request", ErrRecordDraftInvalid)
	}
	return self.fileOwn(request, RecordKindApproval, request.Bytes)
}

// Files what this device says of its own request, the request itself, its withdrawal or that nobody waits for it, by the
// request's route.
func (self *RecordApprovals) fileOwn(request *StoredApprovalRequest, kind RecordKind, stored []byte) (*RecordEntryRef, error) {
	draft := &RecordDraft{Kind: kind, Source: RecordSourceObserved, StoredBody: stored}
	if runId := request.Request.GetRunId(); len(runId) != 0 {
		id := recordIdOf(runId)
		draft.RunId = &id
	} else {
		// no run: an app's or a person's command; a request the ledger marked tainted seals tainted
		draft.NoSession = !request.Request.GetTainted()
	}
	if agentId := request.Request.GetAgentId(); len(agentId) != 0 && kind != RecordKindApprovalUse {
		// a use names no agent, as FileUse's
		id := recordIdOf(agentId)
		draft.AgentId = &id
	}
	return self.appendOwn(request, draft)
}

// Files draft, which is about request, this device's own, by the request's route. Nothing is read, and nothing waits for the store.
func (self *RecordApprovals) appendOwn(request *StoredApprovalRequest, draft *RecordDraft) (*RecordEntryRef, error) {
	auth := self.writer.auth()
	teamRecordId, _ := recordTeamLogs(auth)
	authorId, ok := recordApprovalAuthor(auth, self.writer.sidecarId)
	if !ok && teamRecordId == nil {
		return nil, fmt.Errorf("%w: no author", ErrRecordApprovalTeamRoute)
	}
	teamOnly := false
	if ok {
		named, others := recordApprovalNames(request.Request, authorId)
		if others && teamRecordId == nil {
			return nil, fmt.Errorf("%w: an approver who is not the author", ErrRecordApprovalTeamRoute)
		}
		// the author reads the vault and not always the team record, so a request that asks them too goes by both
		teamOnly = others && !named
	}
	kind := draft.Kind
	draft.ActionId, draft.TeamOnly = bytes.Clone(request.Request.GetActionId()), teamOnly
	ref, err := self.appendOne(draft)
	if err != nil {
		return nil, err
	}
	// its notice, where this device writes its own stream of its author's vault: a deposit or a team record's request
	// has none here
	if holder := self.notices.Load(); holder != nil && !ref.Spooled && !teamOnly && kind != RecordKindApprovalUse {
		if route, err := self.route(); err == nil && !route.deposit && route.logId == ref.LogId {
			if kind == RecordKindApproval {
				holder.noter.noteRequest(ref, request)
			} else {
				holder.noter.noteAnswer(ref, request.ApprovalId(), kind)
			}
		}
	}
	return ref, nil
}

// Owes the notice, or its change, of an entry of the family that waited in the spool and was sealed at ref just now: a
// request filed while the vault was not finished, or while this device was locked. As at a filing, only where this device
// writes its own stream of its author's vault.
func (self *RecordApprovals) noteDrained(draft *recordSpoolDraft, ref *RecordEntryRef) {
	holder := self.notices.Load()
	if holder == nil || draft.TeamOnly {
		return
	}
	if route, err := self.route(); err != nil || route.deposit || route.logId != ref.LogId {
		return
	}
	switch kind := RecordKind(draft.Kind); kind {
	case RecordKindApproval:
		if request, err := ParseStoredApprovalRequest(draft.Body); err == nil {
			holder.noter.noteRequest(ref, request)
		}
	case RecordKindApprovalDecision:
		if decision, err := ParseStoredApprovalDecision(draft.Body); err == nil {
			holder.noter.noteAnswer(ref, recordIdOf(decision.Decision.GetApprovalId()), kind)
		}
	case RecordKindApprovalCancel:
		if approvalId, ok := recordCancelApprovalId(draft.Body); ok {
			holder.noter.noteAnswer(ref, approvalId, kind)
		}
	}
}

// Appends one approval-family draft through the writer, which routes it to this device's author's vault.
func (self *RecordApprovals) appendOne(draft *RecordDraft) (*RecordEntryRef, error) {
	refs, err := self.writer.Append(draft)
	if err != nil {
		return nil, err
	}
	return refs[0], nil
}

// Sends what this device filed and no log holds yet, as SidecarRecord.Land does before a write-ahead act.
func (self *RecordApprovals) sendFiled(ctx context.Context) error {
	return self.writer.Flush(ctx)
}

// The request entry of approvalId in logId, read by this device's reader.
func (self *RecordApprovals) requestEntry(logId Id, approvalId Id) (*RecordReadEntry, *protocol.ApprovalRequest, bool) {
	return self.requestEntryWhere(logId, approvalId, func(entry *RecordReadEntry, request *protocol.ApprovalRequest) bool { return true })
}

// The first request entry of approvalId in logId that takes takes. A log holds whatever its writers file, so another's
// request may stand under the same id.
func (self *RecordApprovals) requestEntryWhere(logId Id, approvalId Id, takes func(entry *RecordReadEntry, request *protocol.ApprovalRequest) bool) (*RecordReadEntry, *protocol.ApprovalRequest, bool) {
	for _, entry := range self.reader.Entries(logId) {
		if entry.Kind() != RecordKindApproval || entry.Body == nil {
			continue
		}
		request := &protocol.ApprovalRequest{}
		if proto.Unmarshal(entry.Body, request) != nil || !bytes.Equal(request.GetApprovalId(), approvalId[:]) || !takes(entry, request) {
			continue
		}
		return entry, request, true
	}
	return nil, nil, false
}

// This device's own request of approvalId in logId, whatever else stands under its id.
func (self *RecordApprovals) ownRequestEntry(logId Id, approvalId Id) (*RecordReadEntry, *protocol.ApprovalRequest, bool) {
	return self.requestEntryWhere(logId, approvalId, func(entry *RecordReadEntry, request *protocol.ApprovalRequest) bool {
		return entry.Header != nil && bytes.Equal(entry.Header.Header.GetWriterSidecarId(), self.writer.sidecarId[:])
	})
}

// The request in logId that storedSigned, an answer of this device's member on approvalId, answers, whatever else stands
// under its id: the one a decision binds by its stored bytes, or one the member's cancel closes. A cancel closes every
// one it may, so it takes one this device's vault holds first, whose requester waits for it there. False where none is
// here.
func (self *RecordApprovals) answeredRequestEntry(logId Id, approvalId Id, kind RecordKind, storedSigned []byte) (*RecordReadEntry, *protocol.ApprovalRequest, bool) {
	if kind == RecordKindApprovalDecision {
		decision, err := ParseStoredApprovalDecision(storedSigned)
		if err != nil {
			return nil, nil, false
		}
		return self.requestEntryWhere(logId, approvalId, func(entry *RecordReadEntry, request *protocol.ApprovalRequest) bool {
			stored, err := ParseStoredApprovalRequest(entry.Body)
			return err == nil && decision.Binds(stored)
		})
	}
	auth := self.writer.auth()
	memberId, member := auth.Member(self.writer.sidecarId)
	closes := func(entry *RecordReadEntry, request *protocol.ApprovalRequest) bool {
		return member && recordApprovalCancels(auth, request, memberId)
	}
	entry, request, ok := self.requestEntryWhere(logId, approvalId, func(entry *RecordReadEntry, request *protocol.ApprovalRequest) bool {
		if !closes(entry, request) {
			return false
		}
		_, held := self.requestVault(entry, request)
		return held
	})
	if ok {
		return entry, request, true
	}
	return self.requestEntryWhere(logId, approvalId, closes)
}

// Files an approver's decision, its Signed as stored, in logId beside its request. runId is the harness run whose
// prompt decided it, channel harness alone; nil for a decision a person made at a device.
func (self *RecordApprovals) FileDecision(ctx context.Context, logId Id, storedSigned []byte, runId *Id) (*RecordEntryRef, error) {
	decision, err := ParseStoredApprovalDecision(storedSigned)
	if err != nil {
		return nil, err
	}
	approvalId := recordIdOf(decision.Decision.GetApprovalId())
	source := RecordSourceApprover
	if protocol.ApprovalChannel(decision.Decision.GetChannel()) == protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS {
		// FS-28: a harness prompt's decision is only what a same-user process could say
		source = RecordSourceHook
	}
	return self.fileAnswer(ctx, logId, approvalId, RecordKindApprovalDecision, source, storedSigned, runId)
}

// Files an approver's cancel, its Signed as stored, in logId beside its request. ErrRecordApprovalNotAsked, nothing
// written, on a device whose member's cancel would close nothing.
func (self *RecordApprovals) FileCancel(ctx context.Context, logId Id, storedSigned []byte) (*RecordEntryRef, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(storedSigned, signed); err != nil || signed.GetType() != uint32(bridge.SignedType_SIGNED_APPROVAL_CANCEL) {
		return nil, fmt.Errorf("%w: no approval cancel", ErrRecordStoredInvalid)
	}
	cancel := &protocol.ApprovalCancel{}
	if err := proto.Unmarshal(signed.GetBody(), cancel); err != nil || len(cancel.GetApprovalId()) != recordIdByteCount {
		return nil, fmt.Errorf("%w: an approval cancel's body", ErrRecordStoredInvalid)
	}
	return self.fileAnswer(ctx, logId, recordIdOf(cancel.GetApprovalId()), RecordKindApprovalCancel, RecordSourceApprover, storedSigned, nil)
}

// A decision or cancel beside its request, which logId holds: into this device's own vault, copied to any team record, or
// into the team record alone for a request only that holds. A member's device that reads both can see the team record's
// copy of its member's own request before the vault's, since each log takes its push apart: its answer still goes by the
// vault, where the requester waits for it and where the request is listed until it stands (the file header's decision
// row).
func (self *RecordApprovals) fileAnswer(ctx context.Context, logId Id, approvalId Id, kind RecordKind, source RecordSource, storedSigned []byte, runId *Id) (*RecordEntryRef, error) {
	teamRecordId, _ := recordTeamLogs(self.writer.auth())
	inTeam := teamRecordId != nil && *teamRecordId == logId
	if !inTeam {
		route, err := self.route()
		if err != nil {
			return nil, err
		}
		if route.logId != logId {
			return nil, fmt.Errorf("%w: a log other than this device's vault or the team record", ErrRecordApprovalTeamRoute)
		}
	}
	if err := self.reader.Sync(ctx, logId); err != nil {
		return nil, err
	}
	entry, request, ok := self.answeredRequestEntry(logId, approvalId, kind, storedSigned)
	if !ok {
		// a decision that binds no request here goes beside the first, where its requester alarms on it
		if entry, request, ok = self.requestEntry(logId, approvalId); !ok {
			return nil, fmt.Errorf("%w: %s", ErrRecordApprovalUnknown, approvalId)
		}
		if kind == RecordKindApprovalCancel {
			return nil, fmt.Errorf("%w: %s", ErrRecordApprovalNotAsked, approvalId)
		}
	}
	vaultId, teamOnly := logId, false
	if inTeam {
		held := false
		vaultId, held = self.requestVault(entry, request)
		teamOnly = !held
	}
	draft := &RecordDraft{
		Kind:       kind,
		Source:     source,
		RunId:      runId,
		NoSession:  runId == nil,
		ActionId:   bytes.Clone(request.GetActionId()),
		StoredBody: storedSigned,
		TeamOnly:   teamOnly,
	}
	ref, err := self.appendOne(draft)
	if err != nil {
		return nil, err
	}
	// the request's notice in the vault: rewritten at a decision, removed at a cancel, once this entry lands
	if holder := self.notices.Load(); holder != nil && !teamOnly && !ref.Spooled && ref.LogId == vaultId {
		holder.noter.noteAnswer(ref, approvalId, kind)
	}
	return ref, nil
}

// This device's vault, and whether the request the team record's entry holds is that vault's too: its writer is of this
// device's own member and it asks that member, so FileRequest filed it by the vault and the team record repeats it,
// whether or not the vault's copy was read here yet.
func (self *RecordApprovals) requestVault(entry *RecordReadEntry, request *protocol.ApprovalRequest) (Id, bool) {
	auth := self.writer.auth()
	memberId, ok := auth.Member(self.writer.sidecarId)
	if !ok {
		return Id{}, false
	}
	authorId, ok := recordApprovalAuthor(auth, recordIdOf(entry.Header.Header.GetWriterSidecarId()))
	if !ok || authorId != memberId {
		return Id{}, false
	}
	if named, others := recordApprovalNames(request, memberId); others && !named {
		return Id{}, false
	}
	route, err := self.route()
	if err != nil {
		// this device writes nothing into the vault: the team record is where its answer can go
		return Id{}, false
	}
	return route.logId, true
}

// Files an automatic decision and the request it decides in the requester's route of its author's vault (the file
// header's auto row; DESIGN-COMPUTE §27.9, SAFE-M13-09): the decision, its Signed as stored, then the request, as the
// ledger stores it, each durable in the writer's journal when this returns, and answers where the request went. The
// auto_verdict entry the decision's evidence_sha256 names is FileVerdict's, journaled before the decision was signed,
// and its body as stored is held to the decision here: its SHA-256 is evidence_sha256, it allows, and it names the
// request's approval and action.
//
// The decision goes first, so whether the two leave in one push or the request in the next, an approver's device
// reading the log finds the request answered when it finds it, and Pending never lists it: the property §27.9's one
// push gives. Both are written by the classifying daemon with source observed, never approver (RECORD.md's kind 20 row
// for channel auto), bound to the request's run, and no a/ notice is owed, since the request is never pending. A
// request whose route is the team record alone, or whose decision is not this route's channel-4 approval of it, is
// refused, nothing written. A retry after a kill between the journal and the ledger's filed row files the same bytes
// again, which every reader takes as one request and one decision, the first of each.
func (self *RecordApprovals) FileAutoDecided(request *StoredApprovalRequest, verdict []byte, storedDecision []byte) (*RecordEntryRef, error) {
	if request == nil || request.Request == nil || request.Action == nil {
		return nil, fmt.Errorf("%w: no request", ErrRecordDraftInvalid)
	}
	decision, err := ParseStoredApprovalDecision(storedDecision)
	if err != nil {
		return nil, err
	}
	body := decision.Decision
	switch {
	case protocol.ApprovalChannel(body.GetChannel()) != protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO || !body.GetAuto():
		return nil, fmt.Errorf("%w: a decision on channel %d filed as automatic", ErrRecordDraftInvalid, body.GetChannel())
	case protocol.ApprovalVerdict(body.GetDecision()) != protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE:
		return nil, fmt.Errorf("%w: an automatic decision that does not approve", ErrRecordDraftInvalid)
	case !decision.Binds(request):
		return nil, fmt.Errorf("%w: a decision that does not name its request's stored bytes", ErrRecordDraftInvalid)
	}
	// the verdict entry it rests on, as FileVerdict journaled it
	verdictSha256 := sha256.Sum256(verdict)
	verdictBody := &protocol.AutoVerdictBody{}
	if err := proto.Unmarshal(verdict, verdictBody); err != nil || !bytes.Equal(verdictSha256[:], body.GetEvidenceSha256()) {
		return nil, fmt.Errorf("%w: a decision whose evidence is not its verdict entry", ErrRecordDraftInvalid)
	}
	if !bytes.Equal(verdictBody.GetApprovalId(), request.Request.GetApprovalId()) ||
		!bytes.Equal(verdictBody.GetActionId(), request.Request.GetActionId()) || verdictBody.GetVerdict() != approvalAutoVerdictAllow ||
		len(verdictBody.GetRules()) != 0 {
		return nil, fmt.Errorf("%w: a verdict entry that is not this request's allow", ErrRecordDraftInvalid)
	}
	return self.fileLocalDecision(request, storedDecision)
}

// The shared local route for a checked decision and its request. Keep
// both under the member's ordinary recorded approval path.
func (self *RecordApprovals) fileLocalDecision(request *StoredApprovalRequest, storedDecision []byte) (*RecordEntryRef, error) {
	auth := self.writer.auth()
	authorId, ok := auth.Member(self.writer.sidecarId)
	if !ok {
		authorId, ok = auth.Sponsor(self.writer.sidecarId)
	}
	if !ok {
		return nil, fmt.Errorf("%w: no author", ErrRecordApprovalTeamRoute)
	}
	for _, approver := range request.Request.GetApprovers() {
		if !bytes.Equal(approver, authorId[:]) {
			// the team record's alone, which no automatic decision answers
			return nil, fmt.Errorf("%w: an approver who is not the author", ErrRecordApprovalTeamRoute)
		}
	}
	var runId *Id
	if run := request.Request.GetRunId(); len(run) != 0 {
		id := recordIdOf(run)
		runId = &id
	}
	var agentId *Id
	if agent := request.Request.GetAgentId(); len(agent) != 0 {
		id := recordIdOf(agent)
		agentId = &id
	}
	draft := func(kind RecordKind, stored []byte) *RecordDraft {
		return &RecordDraft{
			Kind:       kind,
			Source:     RecordSourceObserved,
			RunId:      runId,
			NoSession:  runId == nil && !request.Request.GetTainted(),
			AgentId:    agentId,
			ActionId:   bytes.Clone(request.Request.GetActionId()),
			StoredBody: stored,
		}
	}
	approvalId := request.ApprovalId().String()
	if _, err := self.appendOne(draft(RecordKindApprovalDecision, storedDecision)); err != nil {
		return nil, err
	}
	testHookBarrier("safety.decision.journaled", approvalId)
	ref, err := self.appendOne(draft(RecordKindApproval, request.Bytes))
	if err != nil {
		return nil, err
	}
	testHookBarrier("safety.request.journaled", approvalId)
	return ref, nil
}

// Files an approval_use for one use of approvalId, after §16.6's Outcome is recorded, in the requester's route.
func (self *RecordApprovals) FileUse(use *protocol.ApprovalUseBody, runId *Id, actionId []byte) (*RecordEntryRef, error) {
	if use == nil {
		return nil, fmt.Errorf("%w: no use", ErrRecordDraftInvalid)
	}
	draft := &RecordDraft{
		Kind:      RecordKindApprovalUse,
		Source:    RecordSourceObserved,
		RunId:     runId,
		NoSession: runId == nil,
		ActionId:  bytes.Clone(actionId),
		Body:      use,
	}
	return self.appendOne(draft)
}

// The logs this device reads approvals in: its author's vault, and the team record where it reads it, an admin's or
// an auditor's device.
func (self *RecordApprovals) approvalLogs() ([]Id, error) {
	auth := self.writer.auth()
	logIds := []Id{}
	route, err := self.route()
	if err == nil && auth.Reads(route.logId, self.writer.sidecarId) {
		logIds = append(logIds, route.logId)
	}
	if teamRecordId, _ := recordTeamLogs(auth); teamRecordId != nil && auth.Reads(*teamRecordId, self.writer.sidecarId) {
		logIds = append(logIds, *teamRecordId)
	}
	if len(logIds) == 0 {
		if err == nil {
			err = fmt.Errorf("%w: this device reads no approval log", ErrRecordNotReader)
		}
		return nil, err
	}
	return logIds, nil
}

// The requests waiting in the logs this approver's device reads, each with no decision or cancel and not past its
// not_after, in read order, the vault's first. A request this device will not render is listed refused. A request its
// device filed again, the answer to its first filing lost, is one: the same bytes by the same writer in one log. So is
// one the vault holds and the team record repeats, for a member who reads both, an owner or admin: the vault's is
// listed, and once answered in either it waits no more. Nor does one that its requester filed a use of, whose approval
// may have reached it where this device does not read. None waits for a member with no vault yet, since a request has
// nowhere to go before.
func (self *RecordApprovals) Pending(ctx context.Context) ([]*RecordPendingApproval, error) {
	logIds, err := self.approvalLogs()
	if errors.Is(err, errRecordNoVault) {
		return []*RecordPendingApproval{}, nil
	}
	if err != nil {
		return nil, err
	}
	// read before the logs, so an answer that lands between is in one of the two
	unsent := self.writer.unsentAnswers()
	for _, logId := range logIds {
		if err := self.reader.Sync(ctx, logId); err != nil {
			return nil, err
		}
	}
	return self.pendingIn(logIds, unsent), nil
}

// Pending, of what this device's reader holds of logIds. unsent is undecidedIn's.
func (self *RecordApprovals) pendingIn(logIds []Id, unsent map[Id]bool) []*RecordPendingApproval {
	pending := []*RecordPendingApproval{}
	// the bytes of every request the logs before hold, waiting or not
	held := map[string]bool{}
	// an admin answers in the team record what the vault asks too
	answers := self.answersIn(logIds...)
	for _, logId := range logIds {
		pending = append(pending, self.undecidedIn(logId, held, unsent, answers)...)
	}
	return slices.DeleteFunc(pending, func(waiting *RecordPendingApproval) bool { return waiting.Approved })
}

// What logs hold of the answers to requests, by approval.
type recordApprovalAnswers struct {
	// each approval's denials and cancels: one closes its request where recordAnswerStops says so
	closings map[Id][]*RecordReadEntry
	// each approval that a sidecar filed a use of, with that sidecar: a used approval asks nobody again, whether or not
	// its decision is here. That nobody waits for one any more is no use (approvalUseTaken)
	used map[[2]Id]bool
	// each approval's Signed as stored, in the logs' order, the same bytes in two logs once
	approvals map[Id][][]byte
}

// The answers among the entries this device's reader holds of logIds.
func (self *RecordApprovals) answersIn(logIds ...Id) *recordApprovalAnswers {
	answers := &recordApprovalAnswers{closings: map[Id][]*RecordReadEntry{}, used: map[[2]Id]bool{}, approvals: map[Id][][]byte{}}
	for _, logId := range logIds {
		// also those whose writer's right was not judged, which stop a request and never allow one (record_unchecked.go)
		for _, entry := range self.reader.shownEntriesOfKinds(logId, RecordKindApprovalDecision, RecordKindApprovalCancel, RecordKindApprovalUse) {
			if entry.Kind() == RecordKindApprovalUse {
				use := &protocol.ApprovalUseBody{}
				if entry.Body != nil && proto.Unmarshal(entry.Body, use) == nil && approvalUseTaken(use) && len(use.GetApprovalId()) == recordIdByteCount {
					answers.used[[2]Id{recordIdOf(use.GetApprovalId()), recordIdOf(entry.Header.Header.GetWriterSidecarId())}] = true
				}
				continue
			}
			approvalId, ok := recordAnswerApprovalId(entry)
			if !ok {
				continue
			}
			if !recordEntryApproves(entry) {
				answers.closings[approvalId] = append(answers.closings[approvalId], entry)
			} else if !slices.ContainsFunc(answers.approvals[approvalId], func(approval []byte) bool { return bytes.Equal(approval, entry.Body) }) {
				answers.approvals[approvalId] = append(answers.approvals[approvalId], entry.Body)
			}
		}
	}
	return answers
}

// Pending's requests among the entries this device's reader holds of one log, and with them those an approval stands
// on, Approved set, which nobody denied, cancelled or used: more approvers may be asked for them. Those held has from the logs
// before it are left out, and the log's own are added to held. unsent names the approvals answered here whose answer
// waits: each stays listed until this log holds it. answers is what every log this device reads holds.
func (self *RecordApprovals) undecidedIn(logId Id, held map[string]bool, unsent map[Id]bool, answers *recordApprovalAnswers) []*RecordPendingApproval {
	auth := self.writer.auth()
	nowMillis := self.writer.clock.Now().UnixMilli()
	entries, _ := self.reader.EntriesOfKinds(logId, 0, recordApprovalAskKinds...)
	logAnswers := answers
	if 0 < len(unsent) {
		logAnswers = self.answersIn(logId)
	}
	retired := self.retiredIn(logId)
	pending := []*RecordPendingApproval{}
	approvalIdItems := map[Id]*RecordPendingApproval{}
	logHeld := []string{}
	for _, entry := range entries {
		if entry.Kind() != RecordKindApproval || entry.Body == nil {
			continue
		}
		item := &RecordPendingApproval{
			LogId:           logId,
			EntryId:         entry.EntryId,
			Flagged:         entry.Flagged,
			WriterSidecarId: recordIdOf(entry.Header.Header.GetWriterSidecarId()),
		}
		if millis := entry.Header.Header.GetTimeMillis(); 0 < millis {
			item.RaisedAt = time.UnixMilli(millis)
		}
		request, err := ParseStoredApprovalRequest(entry.Body)
		if err != nil {
			item.Refused = err
			pending = append(pending, item)
			continue
		}
		sameAction := bytes.Equal(entry.Header.Header.GetActionId(), request.Request.GetActionId())
		if sameAction {
			if held[string(request.Bytes)] {
				continue
			}
			logHeld = append(logHeld, string(request.Bytes))
		}
		requestAnswers := answers
		if unsent[request.ApprovalId()] {
			requestAnswers = logAnswers
		}
		if request.Request.GetNotAfterMillis() <= nowMillis ||
			requestAnswers.used[[2]Id{request.ApprovalId(), recordIdOf(request.Request.GetRequesterSidecarId())}] ||
			slices.ContainsFunc(requestAnswers.closings[request.ApprovalId()], func(answer *RecordReadEntry) bool { return recordAnswerStops(auth, request, answer) }) {
			continue
		}
		item.Approvals = requestAnswers.approvals[request.ApprovalId()]
		item.Approved = 0 < len(item.Approvals)
		if !sameAction {
			item.Refused = fmt.Errorf("%w: the entry's action_id is not its request's", ErrRecordStoredInvalid)
		} else if first := approvalIdItems[request.ApprovalId()]; first != nil && first.WriterSidecarId == item.WriterSidecarId &&
			bytes.Equal(first.Request.Bytes, request.Bytes) {
			first.Flagged = first.Flagged || item.Flagged
			continue
		} else {
			item.Request = request
			item.Retired = slices.ContainsFunc(retired[request.ApprovalId()], func(retired *approvalRetired) bool {
				return retired.of(request, item.WriterSidecarId)
			})
			item.AnswerUnsent = unsent[request.ApprovalId()]
			if first == nil {
				approvalIdItems[request.ApprovalId()] = item
			}
		}
		pending = append(pending, item)
	}
	for _, requestBytes := range logHeld {
		held[requestBytes] = true
	}
	return pending
}

// The kinds that say what an approver is asked and what was answered.
var recordApprovalAskKinds = []RecordKind{RecordKindApproval, RecordKindApprovalDecision, RecordKindApprovalCancel}

// Whether an answer's entry is a decision that approves.
func recordEntryApproves(entry *RecordReadEntry) bool {
	if entry.Kind() != RecordKindApprovalDecision {
		return false
	}
	decision, err := ParseStoredApprovalDecision(entry.Body)
	return err == nil && protocol.ApprovalVerdict(decision.Decision.GetDecision()) == protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE
}

// What a RecordAuthView may also answer: the member that a sidecar was admitted to answer approvals for, whether or not it
// was revoked or suspended since, or its member left. False for a tagged sidecar, an agents' enclave and a read_only or
// ephemeral device, whose answers no requester takes (approvalFormerDevices).
type recordApproverDevices interface {
	approverMember(sidecarId Id) (Id, bool)
}

// The member whose answers sidecarId gives, by auth; the member of any untagged sidecar where auth tells no more.
func recordApproverMember(auth RecordAuthView, sidecarId Id) (Id, bool) {
	if devices, ok := auth.(recordApproverDevices); ok {
		return devices.approverMember(sidecarId)
	}
	return auth.Member(sidecarId)
}

// Whether memberId may cancel request: a member it names, or the one whose sidecar asked, its sponsor for a tagged one.
func recordApprovalCancels(auth RecordAuthView, request *protocol.ApprovalRequest, memberId Id) bool {
	if named, _ := recordApprovalNames(request, memberId); named {
		return true
	}
	authorId, ok := recordApprovalAuthor(auth, recordIdOf(request.GetRequesterSidecarId()))
	return ok && memberId == authorId
}

// Whether answer, a denial or a cancel entry of request, ends it: one that recordAnswerCloses takes, and any whose
// writer's right was not judged, which may stop a request and never allows one (owner decision 1125).
func recordAnswerStops(auth RecordAuthView, request *StoredApprovalRequest, answer *RecordReadEntry) bool {
	return answer.Right != RecordEntryRightJudged || recordAnswerCloses(auth, request, answer)
}

// Whether answer, a denial or a cancel entry of request, is the word of a member the request asks: the identity key of an
// approving device of theirs signs it, also of one revoked since, and a denial names them and the request's bytes. A
// harness's denial is the requesting sidecar's own, for its member, asked or not, as its requester takes it
// (approvalVerifyDecision); a member may cancel what a sidecar of theirs asked; and the sidecar that asked, a tagged one
// also, takes its own request back (16.6's withdrawn row). A log holds whatever its writers file, a tagged sidecar that
// deposits in its sponsor's vault and a colleague's that deposits in the team record among them, and no other answer of
// theirs takes a request from its approvers' lists or from its requester.
func recordAnswerCloses(auth RecordAuthView, request *StoredApprovalRequest, answer *RecordReadEntry) bool {
	signed, signedType := &bridge.Signed{}, bridge.SignedType_SIGNED_APPROVAL_CANCEL
	may := func(signerId Id, memberId Id) bool { return recordApprovalCancels(auth, request.Request, memberId) }
	if answer.Kind() == RecordKindApprovalDecision {
		decision, err := ParseStoredApprovalDecision(answer.Body)
		if err != nil || !decision.Binds(request) {
			return false
		}
		signed, signedType = decision.Signed, bridge.SignedType_SIGNED_APPROVAL_DECISION
		harness := protocol.ApprovalChannel(decision.Decision.GetChannel()) == protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS
		may = func(signerId Id, memberId Id) bool {
			if !bytes.Equal(decision.Decision.GetApproverMemberId(), memberId[:]) {
				return false
			}
			if harness {
				return bytes.Equal(request.Request.GetRequesterSidecarId(), signerId[:])
			}
			named, _ := recordApprovalNames(request.Request, memberId)
			return named
		}
	} else if err := proto.Unmarshal(answer.Body, signed); err != nil {
		return false
	}
	signerId, err := IdFromBytes(signed.GetSignerId())
	if err != nil || len(signed.GetKeyId()) != 0 {
		// a presence key alone answers nothing (D-MCP-43)
		return false
	}
	withdraws := answer.Kind() == RecordKindApprovalCancel && bytes.Equal(request.Request.GetRequesterSidecarId(), signerId[:])
	if memberId, ok := recordApproverMember(auth, signerId); !withdraws && (!ok || !may(signerId, memberId)) {
		return false
	}
	identityKey := auth.IdentityKey(signerId)
	return identityKey != nil && bridge.VerifySigned(signed, ApprovalPurpose, signedType, bridge.SignedKeyAlgSigning, identityKey) == nil
}

// The entries of logId that can answer a request, in read order, those whose writer's right was not judged among them:
// recordAnswerApprovalId says what each answers.
func (self *RecordApprovals) answers(logId Id) []*RecordReadEntry {
	return self.reader.shownEntriesOfKinds(logId, RecordKindApprovalDecision, RecordKindApprovalCancel)
}

// The approval_id a decision or cancel entry answers, false for another entry. An approval whose writer's right was not
// judged answers nothing: such an entry stops a request and never allows one (record_unchecked.go).
func recordAnswerApprovalId(entry *RecordReadEntry) (Id, bool) {
	if entry.Body == nil || entry.Right != RecordEntryRightJudged && recordEntryApproves(entry) {
		return Id{}, false
	}
	return recordAnswerApprovalIdOf(entry.Kind(), entry.Body)
}

// recordAnswerApprovalId of an entry's kind and stored body.
func recordAnswerApprovalIdOf(kind RecordKind, body []byte) (Id, bool) {
	switch kind {
	case RecordKindApprovalDecision:
		decision, err := ParseStoredApprovalDecision(body)
		if err != nil {
			return Id{}, false
		}
		return recordIdOf(decision.Decision.GetApprovalId()), true
	case RecordKindApprovalCancel:
		return recordCancelApprovalId(body)
	}
	return Id{}, false
}

// The approval_id a stored cancel names, false for bytes that are none.
func recordCancelApprovalId(stored []byte) (Id, bool) {
	signed := &bridge.Signed{}
	cancel := &protocol.ApprovalCancel{}
	if proto.Unmarshal(stored, signed) != nil || proto.Unmarshal(signed.GetBody(), cancel) != nil || len(cancel.GetApprovalId()) != recordIdByteCount {
		return Id{}, false
	}
	return recordIdOf(cancel.GetApprovalId()), true
}

// The first of Decisions, with its errors.
func (self *RecordApprovals) Decision(ctx context.Context, approvalId Id) (*StoredApprovalDecision, error) {
	decisions, err := self.Decisions(ctx, approvalId)
	if err != nil {
		return nil, err
	}
	return decisions[0], nil
}

// The requester's poll: every decision on approvalId in its request's logs, up to a cancel, in each log's order, the
// vault's first and the same device's decision once. Each must name the request by its stored bytes
// (StoredApprovalDecision.Binds), and a denial or a cancel must be an asked member's (recordAnswerCloses). Several are
// one approval's where its rule asks several approvers (§16.6). ErrRecordApprovalPending while none is there,
// ErrRecordApprovalCancelled where a cancel is and no decision came before it, or a refusal whose writer's right was not
// judged, whatever was approved before it, and ErrRecordApprovalUndeliverable to a
// deposit-only requester. An approval's signature, signer and channel, and whether the approvals suffice, are the
// spender's to check (§16.6's spendable, MCP-M3-05's inbox).
func (self *RecordApprovals) Decisions(ctx context.Context, approvalId Id) ([]*StoredApprovalDecision, error) {
	places, err := self.requestPlaces(ctx, approvalId)
	if err != nil {
		return nil, err
	}
	decisions := []*StoredApprovalDecision{}
	cancelled := false
	for _, place := range places {
		logDecisions, logCancelled, err := self.decisionsIn(place, approvalId)
		if err != nil {
			return nil, err
		}
		cancelled = cancelled || logCancelled
		for _, decision := range logDecisions {
			if !slices.ContainsFunc(decisions, func(held *StoredApprovalDecision) bool { return approvalSameDecision(held, decision) }) {
				decisions = append(decisions, decision)
			}
		}
	}
	switch {
	case 0 < len(decisions):
		return decisions, nil
	case cancelled:
		return nil, fmt.Errorf("%w: %s", ErrRecordApprovalCancelled, approvalId)
	}
	return nil, fmt.Errorf("%w: %s", ErrRecordApprovalPending, approvalId)
}

// Whether two decisions are one that was kept or filed twice. A member's two devices sign the same bytes where both answer
// at one pin, and each answer counts for itself: the other stands when one of the devices is revoked.
func approvalSameDecision(a *StoredApprovalDecision, b *StoredApprovalDecision) bool {
	return bytes.Equal(a.Bytes, b.Bytes) && bytes.Equal(a.Signed.GetSignerId(), b.Signed.GetSignerId())
}

// The first of Cancels, with its errors.
func (self *RecordApprovals) Cancel(ctx context.Context, approvalId Id) ([]byte, error) {
	cancels, err := self.Cancels(ctx, approvalId)
	if err != nil {
		return nil, err
	}
	return cancels[0], nil
}

// The requester's poll for a cancel: every ApprovalCancel on approvalId in its request's logs that closes it
// (recordAnswerStops), each its Signed as stored, the same bytes once, whether or not a decision came before it, which
// Decision would answer instead. ErrRecordApprovalPending while none is there, and Decision's other errors. That a
// cancel's signer is its approver's is the requester's to check (§16.6's cancel row, MCP-M3-05's inbox): the first here
// may be a member's whose approval nobody gave, and the approver's own come after it.
func (self *RecordApprovals) Cancels(ctx context.Context, approvalId Id) ([][]byte, error) {
	places, err := self.requestPlaces(ctx, approvalId)
	if err != nil {
		return nil, err
	}
	auth := self.writer.auth()
	cancels := [][]byte{}
	for _, place := range places {
		request, err := ParseStoredApprovalRequest(place.entry.Body)
		if err != nil {
			return nil, err
		}
		for _, entry := range self.answers(place.logId) {
			if answered, ok := recordAnswerApprovalId(entry); ok && answered == approvalId && entry.Kind() == RecordKindApprovalCancel &&
				recordAnswerStops(auth, request, entry) &&
				!slices.ContainsFunc(cancels, func(cancel []byte) bool { return bytes.Equal(cancel, entry.Body) }) {
				cancels = append(cancels, bytes.Clone(entry.Body))
			}
		}
	}
	if len(cancels) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrRecordApprovalPending, approvalId)
	}
	return cancels, nil
}

// See ApprovalAnswerLog: the logs requestPlaces reads.
func (self *RecordApprovals) AnswerLogs() (streams RecordStreams, streamsVersion uint64, logIds []Id) {
	streams, streamsVersion, _ = self.writer.binding()
	logIds, _, _ = self.answerLogs()
	return streams, streamsVersion, logIds
}

// The logs an answer to this device's requests is read from: the author's vault and the team record, each where this
// device reads it. unreadTeam where the network has a team record that it does not read, whose decisions cannot reach it
// here. ErrRecordApprovalUndeliverable for a requester that reads neither.
func (self *RecordApprovals) answerLogs() (logIds []Id, unreadTeam bool, err error) {
	auth := self.writer.auth()
	teamRecordId, _ := recordTeamLogs(auth)
	readsTeam := teamRecordId != nil && auth.Reads(*teamRecordId, self.writer.sidecarId)
	route, err := self.route()
	switch {
	case err == nil && !route.deposit:
		logIds = append(logIds, route.logId)
	case err == nil && !readsTeam:
		return nil, false, ErrRecordApprovalUndeliverable
	case err != nil && (!errors.Is(err, ErrRecordApprovalTeamRoute) || teamRecordId == nil):
		return nil, false, err
	case err != nil && !readsTeam:
		// a tagged sidecar with no sponsor filed to the team record, which it does not read
		return nil, false, ErrRecordApprovalUndeliverable
	}
	if readsTeam {
		logIds = append(logIds, *teamRecordId)
	}
	return logIds, teamRecordId != nil && !readsTeam, nil
}

// One log that holds a request, and its entry there.
type recordApprovalPlace struct {
	logId Id
	entry *RecordReadEntry
}

// The logs a requester's request of approvalId is in, each synced, with its request entry: the author's vault, and the
// team record where this device reads it and the request asks another than the author, or the vault does not hold it. The
// request is this device's own where one stands, since another's may stand under its id, whose answers are not its own.
// ErrRecordApprovalUndeliverable to a deposit-only requester and to one whose request went to a team record it does not
// read, and ErrRecordApprovalUnknown where no read log holds it.
func (self *RecordApprovals) requestPlaces(ctx context.Context, approvalId Id) ([]*recordApprovalPlace, error) {
	logIds, unreadTeam, err := self.answerLogs()
	if errors.Is(err, ErrRecordApprovalUndeliverable) {
		return nil, fmt.Errorf("%w: %s", err, approvalId)
	}
	if err != nil {
		return nil, err
	}
	authorId, hasAuthor := recordApprovalAuthor(self.writer.auth(), self.writer.sidecarId)
	places := []*recordApprovalPlace{}
	own, repeats := false, false
	for _, logId := range logIds {
		if err := self.reader.Sync(ctx, logId); err != nil {
			return nil, err
		}
		entry, request, ok := self.ownRequestEntry(logId, approvalId)
		if ok && !own {
			// what an earlier log showed was another's
			own, places = true, nil
		}
		if !ok && !own && !repeats {
			entry, request, ok = self.requestEntry(logId, approvalId)
		}
		if !ok {
			continue
		}
		places = append(places, &recordApprovalPlace{logId: logId, entry: entry})
		if _, others := recordApprovalNames(request, authorId); hasAuthor && !others {
			// the author's answer goes by the vault, and the team record only repeats it
			if own {
				break
			}
			// this is another's, and this device's own, where it asks an admin alone, stands in the team record only
			repeats = true
		}
	}
	switch {
	case 0 < len(places):
		return places, nil
	case unreadTeam:
		// filed to the team record, which this device does not read: an admin's decision cannot reach it here
		return nil, fmt.Errorf("%w: %s", ErrRecordApprovalUndeliverable, approvalId)
	}
	return nil, fmt.Errorf("%w: %s", ErrRecordApprovalUnknown, approvalId)
}

// The first decision on approvalId in logId, beside its request's entry, with Decision's errors.
func (self *RecordApprovals) decisionIn(logId Id, approvalId Id, requestEntry *RecordReadEntry) (*StoredApprovalDecision, error) {
	decisions, cancelled, err := self.decisionsIn(&recordApprovalPlace{logId: logId, entry: requestEntry}, approvalId)
	switch {
	case err != nil:
		return nil, err
	case cancelled:
		return nil, fmt.Errorf("%w: %s", ErrRecordApprovalCancelled, approvalId)
	case len(decisions) == 0:
		return nil, fmt.Errorf("%w: %s", ErrRecordApprovalPending, approvalId)
	}
	return decisions[0], nil
}

// The decisions on approvalId in place's log up to an asked member's cancel, and whether that came before any. A denial
// or a cancel that closes nothing alarms (recordAnswerCloses), as a decision on other bytes does, and is read past. A
// refusal whose writer's right was not judged is no decision to hand on: ErrRecordApprovalCancelled, whatever was
// approved before it.
func (self *RecordApprovals) decisionsIn(place *recordApprovalPlace, approvalId Id) ([]*StoredApprovalDecision, bool, error) {
	request, err := ParseStoredApprovalRequest(place.entry.Body)
	if err != nil {
		return nil, false, err
	}
	auth := self.writer.auth()
	decisions := []*StoredApprovalDecision{}
	answers := slices.DeleteFunc(self.answers(place.logId), func(entry *RecordReadEntry) bool {
		answered, ok := recordAnswerApprovalId(entry)
		return !ok || answered != approvalId
	})
	if slices.ContainsFunc(answers, func(entry *RecordReadEntry) bool { return entry.Right != RecordEntryRightJudged }) {
		return nil, false, fmt.Errorf("%w: %s", ErrRecordApprovalCancelled, approvalId)
	}
	for _, entry := range answers {
		bad := func() {
			writerId := recordIdOf(entry.Header.Header.GetWriterSidecarId())
			self.writer.raise(SidecarRecordAlarmBadDecision, place.logId, &writerId)
		}
		if entry.Kind() == RecordKindApprovalCancel {
			if recordAnswerCloses(auth, request, entry) {
				return decisions, len(decisions) == 0, nil
			}
			bad()
			continue
		}
		decision, err := ParseStoredApprovalDecision(entry.Body)
		if err != nil || !decision.Binds(request) || !recordEntryApproves(entry) && !recordAnswerCloses(auth, request, entry) {
			bad()
			continue
		}
		decisions = append(decisions, decision)
	}
	return decisions, false, nil
}
