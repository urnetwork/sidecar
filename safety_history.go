//go:build !ios_extension && !sidecar_http

// The plain history of automatic decisions (DESIGN-COMPUTE §27.9, as the owner's simplification of 2026-12-02 left it:
// QD-1676, S-GOV-7, in place of the 18:00 digest and its reproducible-or-recorded marking; SAFE-M13-11): what a person
// reviews of what the device's check approved, `ur approvals --auto`, approvals.history and AutoApprovals().History.
//
//	source     the member's vault as this device's record reads it (SafetyComponent's vault): every channel-4
//	           decision there, from any of the member's devices or their enclaves, with the request it answers and the
//	           auto_verdict entry (kind 56) it names by evidence_sha256
//	item       each decision as SafetyDecisionNote shows it, "approved automatically by this device's check", naming
//	           the device and the model, never the person: its time, the action's kind, the run and agent, the reason
//	           and score, this run's and the device's counts, and each input the verdict names
//	inputs     each with its session entry, SHA-256, size and score, and how the record holds it: whole or by a mail
//	           reference opens as read; a stub, a part kept by hash and size, or a redaction is named with its size
//	           and why it cannot be shown. A review says which: what the record holds as read, or that it holds
//	           nothing of it (Review)
//	verdict    a decision whose auto_verdict entry this device's read does not hold, or whose entry's SHA-256 is not
//	           the decision's evidence_sha256, says so (Verdict) and shows no inputs, since none can be tied to it
//	asked      each request the check left to the person: its newest auto_verdict entry that asks, where no automatic
//	           decision answers it, with the reasons as the request's own card names them. One that asked because the person
//	           never acknowledged approvals:auto is none: the check isn't on
//	marked     when the person said that an act should have been asked (safety_marks.go)
//	order      newest first, at most SafetySettings.HistoryMaxCount, those before args.SinceMillis left out
//	complete   false where this device's last sync of the vault did not reach every stream's head, so the history may
//	           lack decisions
//	unchecked  how many decisions the vault holds beside the items, whose writer's right this device could not judge
//
// SafetyAskReason reads the same vault for the reason this device's own check journaled for an ask, which the card of a
// request it sent to the person shows on the device that runs the run alone (approval_auto_card.go).
//
// Opening an input's text in a review (CTXH's SessionReader, checked against the entry's SHA-256) is not built: a
// review names what the record holds and where, and opens nothing yet. Nothing here creates, derives or unwraps a key.
// Pure reads, safe for concurrent use.

package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// How the record holds one input (AutoInput.held), by its number.
var safetyHistoryHeldNames = map[uint32]string{
	1: "whole",
	2: "mail_reference",
	3: "stub",
	4: "hash_and_size",
	5: "redacted",
}

// Why an input held otherwise than as read cannot be shown.
var safetyHistoryHeldWhy = map[uint32]string{
	3: "a web search's results are kept as a stub, never stored",
	4: "the record keeps only its SHA-256 and size",
	5: "the record keeps it redacted",
}

// What a history reads.
type SafetyHistoryArgs struct {
	// Only decisions at or after this time, in Unix milliseconds; 0 for every one the vault holds.
	SinceMillis int64 `json:"since_ms,omitempty"`
}

// One input the verdict names.
type SafetyHistoryInput struct {
	// Its session entry, nil for the action's own text.
	EntryId *Id `json:"entry_id,omitempty"`
	// The SHA-256 of what the check read, in hex, its size in bytes, and its highest window's score.
	Sha256           string `json:"sha256"`
	ByteCount        uint64 `json:"byte_count"`
	ScoreBasisPoints uint32 `json:"score_basis_points"`
	// How the record holds it, and whether a review can open it as read.
	Held  string `json:"held"`
	Opens bool   `json:"opens"`
	// Why it cannot be shown, empty where it opens.
	Why string `json:"why,omitempty"`
}

// One automatic decision.
type SafetyHistoryItem struct {
	ApprovalId Id    `json:"approval_id"`
	TimeMillis int64 `json:"time_ms"`
	// The check left it to the person, by the reasons in Notes; else it approved it.
	Asked bool            `json:"asked,omitempty"`
	Notes []*ApprovalNote `json:"notes,omitempty"`
	// Where it went, in the words of whoever named it: the site, the enclave, the calendar or the connected service. Empty
	// where the vault does not hold the request or it names none.
	Place string `json:"place,omitempty"`
	// When the person said that it should have been asked, 0 for never.
	MarkedMillis int64 `json:"marked_ms,omitempty"`
	// The action's kind by record.proto's name, empty where the vault does not hold the request.
	Kind    string `json:"kind,omitempty"`
	RunId   *Id    `json:"run_id,omitempty"`
	AgentId *Id    `json:"agent_id,omitempty"`
	// The decision as every surface shows it. Of one the check left to the person only the device, the model, the score and
	// the threshold are set.
	Note *SafetyDecisionNote `json:"note"`
	// This run's and the deciding device's automatic approvals that day, this one included.
	RunCount uint32 `json:"run_count"`
	DayCount uint32 `json:"day_count"`
	// held, missing or mismatch: whether the verdict entry the decision names is held and is the one it names.
	Verdict string `json:"verdict"`
	// What the check read, from the verdict entry, and the action's own text last.
	Inputs []*SafetyHistoryInput `json:"inputs"`
	// What a review can open, in words.
	Review string `json:"review"`
}

// The history.
type SafetyHistory struct {
	Items []*SafetyHistoryItem `json:"items"`
	// approvals:auto's summary line (§27.11), empty where none rendered.
	Summary string `json:"summary,omitempty"`
	// Whether this device's read of the vault reached every stream's head.
	Complete bool `json:"complete"`
	// How many more automatic decisions since the time asked for the vault holds that this device could not check, their
	// writer's right having ended before it read them (record_unchecked.go): counted, and none of them an item.
	UncheckedCount int `json:"unchecked_count,omitempty"`
}

// The verdict entry states.
const (
	safetyHistoryVerdictHeld     = "held"
	safetyHistoryVerdictMissing  = "missing"
	safetyHistoryVerdictMismatch = "mismatch"
)

// A vault reader that can sync first (*RecordReader is one).
type safetyHistorySyncer interface {
	Sync(ctx context.Context, logId Id) error
}

// A vault reader that keeps apart what it did not judge (*RecordReader is one).
type safetyHistoryApart interface {
	EntriesApart(logId Id) []*RecordReadEntry
}

// How many automatic decisions since sinceMillis are among the vault's entries whose writer's right was not judged.
func safetyHistoryUncheckedCount(vault *SafetyVault, sinceMillis int64, summary string) int {
	reader, ok := vault.Reader.(safetyHistoryApart)
	if !ok {
		return 0
	}
	count := 0
	for _, entry := range reader.EntriesApart(vault.LogId) {
		if entry.Kind() != RecordKindApprovalDecision || entry.Header.Header.GetTimeMillis() < sinceMillis {
			continue
		}
		decision, err := ParseStoredApprovalDecision(entry.Body)
		if err != nil {
			continue
		}
		if _, auto := SafetyDecisionNoteOf(decision, summary); auto {
			count += 1
		}
	}
	return count
}

// The history of vault, summary its approvals:auto line (see the file comment).
func ReadSafetyHistory(ctx context.Context, vault *SafetyVault, args *SafetyHistoryArgs, summary string, settings *SafetySettings) (*SafetyHistory, error) {
	if vault == nil || vault.Reader == nil {
		return nil, errors.New("no vault to read the history from")
	}
	if args == nil {
		args = &SafetyHistoryArgs{}
	}
	if settings == nil {
		settings = DefaultSafetySettings()
	}
	if syncer, ok := vault.Reader.(safetyHistorySyncer); ok {
		if err := syncer.Sync(ctx, vault.LogId); err != nil {
			return nil, err
		}
	}
	_, complete := vault.Reader.Streams(vault.LogId)
	entries, _ := vault.Reader.EntriesOfKinds(vault.LogId, 0, RecordKindApproval, RecordKindApprovalDecision, RecordKindAutoVerdict)
	requests := map[Id]*StoredApprovalRequest{}
	verdicts := map[Id][]*safetyHistoryVerdict{}
	decisions := []*safetyHistoryDecision{}
	decided := map[Id]bool{}
	asks := map[Id]*safetyHistoryVerdict{}
	for _, entry := range entries {
		if entry.Header == nil || entry.Body == nil || entry.BodyInvalid {
			continue
		}
		switch entry.Kind() {
		case RecordKindApproval:
			if request, err := ParseStoredApprovalRequest(entry.Body); err == nil {
				requests[recordIdOf(request.Request.GetApprovalId())] = request
			}
		case RecordKindAutoVerdict:
			body := &protocol.AutoVerdictBody{}
			if proto.Unmarshal(entry.Body, body) == nil && len(body.GetApprovalId()) == recordIdByteCount && !safetyAmbiguousVerdict(body) {
				approvalId := recordIdOf(body.GetApprovalId())
				verdict := &safetyHistoryVerdict{body: body, sha256: sha256.Sum256(entry.Body), millis: entry.Header.Header.GetTimeMillis(),
					sidecarId: recordIdOf(entry.Header.Header.GetWriterSidecarId())}
				verdicts[approvalId] = append(verdicts[approvalId], verdict)
				if verdict.isAsk() {
					asks[approvalId] = verdict
				}
			}
		case RecordKindApprovalDecision:
			decision, err := ParseStoredApprovalDecision(entry.Body)
			if err != nil {
				continue
			}
			millis := entry.Header.Header.GetTimeMillis()
			if _, ok := SafetyDecisionNoteOf(decision, summary); ok {
				decided[recordIdOf(decision.Decision.GetApprovalId())] = true
				if millis < args.SinceMillis {
					continue
				}
				decisions = append(decisions, &safetyHistoryDecision{decision: decision, millis: millis})
			}
		}
	}
	history := &SafetyHistory{Items: []*SafetyHistoryItem{}, Summary: ApprovalPrintable(summary), Complete: complete,
		UncheckedCount: safetyHistoryUncheckedCount(vault, args.SinceMillis, summary)}
	// newest first, before any is left out: the vault reads one device's stream after another's, so what it read last is
	// not what was decided last. The vault's read order breaks a tie
	for i := len(decisions) - 1; 0 <= i; i -= 1 {
		history.Items = append(history.Items, safetyHistoryItemOf(decisions[i], requests, verdicts, summary))
	}
	for _, approvalId := range slices.SortedFunc(maps.Keys(asks), func(a Id, b Id) int { return a.Cmp(b) }) {
		if ask := asks[approvalId]; !decided[approvalId] && args.SinceMillis <= ask.millis {
			history.Items = append(history.Items, safetyHistoryAskOf(ask, approvalId, requests[approvalId]))
		}
	}
	slices.SortStableFunc(history.Items, func(a *SafetyHistoryItem, b *SafetyHistoryItem) int {
		return cmp.Compare(b.TimeMillis, a.TimeMillis)
	})
	history.Items = history.Items[:min(len(history.Items), max(settings.HistoryMaxCount, 0))]
	return history, nil
}

// A decision the history shows, and its entry's time.
type safetyHistoryDecision struct {
	decision *StoredApprovalDecision
	millis   int64
}

// An auto_verdict entry's body and the SHA-256 of the body as stored.
type safetyHistoryVerdict struct {
	body      *protocol.AutoVerdictBody
	sha256    [sha256.Size]byte
	millis    int64
	sidecarId Id
}

// Whether the check left the request to the person.
func (self *safetyHistoryVerdict) isAsk() bool {
	return self.body.GetVerdict() == uint32(SafetyVerdictAsk) && self.body.GetReason() != uint32(SafetyReasonNotAcknowledged)
}

// How many requests sidecarId's check left to the person in vault from sinceMillis on, each counted once.
func safetyAskedCount(vault *SafetyVault, sidecarId Id, sinceMillis int64) int {
	entries, _ := vault.Reader.EntriesOfKinds(vault.LogId, 0, RecordKindAutoVerdict)
	asked := map[Id]bool{}
	for _, entry := range entries {
		if entry.Header == nil || entry.Body == nil || entry.BodyInvalid || entry.Header.Header.GetTimeMillis() < sinceMillis ||
			recordIdOf(entry.Header.Header.GetWriterSidecarId()) != sidecarId {
			continue
		}
		verdict := &safetyHistoryVerdict{body: &protocol.AutoVerdictBody{}}
		if proto.Unmarshal(entry.Body, verdict.body) == nil && !safetyAmbiguousVerdict(verdict.body) && verdict.isAsk() {
			asked[recordIdOf(verdict.body.GetApprovalId())] = true
		}
	}
	return len(asked)
}

// One item, its verdict entry the one whose SHA-256 the decision names.
func safetyHistoryItemOf(held *safetyHistoryDecision, requests map[Id]*StoredApprovalRequest, verdicts map[Id][]*safetyHistoryVerdict, summary string) *SafetyHistoryItem {
	decision := held.decision
	body := decision.Decision
	note, _ := SafetyDecisionNoteOf(decision, summary)
	approvalId := recordIdOf(body.GetApprovalId())
	item := &SafetyHistoryItem{
		ApprovalId: approvalId,
		TimeMillis: held.millis,
		Note:       note,
		RunCount:   body.GetAutoVerdict().GetRunCount(),
		DayCount:   body.GetAutoVerdict().GetDayCount(),
		Verdict:    safetyHistoryVerdictMissing,
		Inputs:     []*SafetyHistoryInput{},
	}
	item.name(requests[approvalId])
	for _, verdict := range verdicts[approvalId] {
		if !slices.Equal(verdict.sha256[:], body.GetEvidenceSha256()) {
			item.Verdict = safetyHistoryVerdictMismatch
			continue
		}
		item.Verdict = safetyHistoryVerdictHeld
		item.read(verdict.body)
		break
	}
	item.Review = safetyHistoryReview(item)
	return item
}

// Names what request asked for and where, nothing where the vault holds none.
func (self *SafetyHistoryItem) name(request *StoredApprovalRequest) {
	if request == nil {
		return
	}
	action := request.Action.Action
	self.Kind = approvalKindName(SidecarActionKind(action.GetKind()))
	self.Place = safetyPlaceText(action)
	if runId := request.Request.GetRunId(); len(runId) == recordIdByteCount {
		id := recordIdOf(runId)
		self.RunId = &id
	}
	if agentId := request.Request.GetAgentId(); len(agentId) == recordIdByteCount {
		id := recordIdOf(agentId)
		self.AgentId = &id
	}
}

// Names what the check read by its verdict entry.
func (self *SafetyHistoryItem) read(body *protocol.AutoVerdictBody) {
	for _, input := range body.GetInputs() {
		self.Inputs = append(self.Inputs, safetyHistoryInputOf(input))
	}
	if payload := body.GetPayload(); payload != nil {
		self.Inputs = append(self.Inputs, safetyHistoryInputOf(payload))
	}
}

// Where action went, as its approval's card names it.
func safetyPlaceText(action *protocol.CanonicalAction) string {
	text := ""
	switch SidecarActionKind(action.GetKind()) {
	case SidecarActionFetchUnlistedUrl:
		text = action.GetHost()
	case SidecarActionTaintedSend:
		text = action.GetEnclave().GetName()
	case SidecarActionCalendarWrite:
		text = cmp.Or(action.GetCalendarName(), action.GetCalendarLabel())
	case SidecarActionServiceWrite:
		text = cmp.Or(action.GetServiceCall().GetLabel(), action.GetServiceCall().GetService())
	}
	return ApprovalPrintable(text)
}

// The item of a request that the check left to the person: its rules' notes and its reason's, as its card says them.
func safetyHistoryAskOf(ask *safetyHistoryVerdict, approvalId Id, request *StoredApprovalRequest) *SafetyHistoryItem {
	body := ask.body
	item := &SafetyHistoryItem{
		ApprovalId: approvalId, TimeMillis: ask.millis, Asked: true, Verdict: safetyHistoryVerdictHeld, Inputs: []*SafetyHistoryInput{},
		Note: &SafetyDecisionNote{DeviceId: ask.sidecarId, Model: ApprovalPrintable(body.GetModel()),
			ScoreBasisPoints: body.GetScore(), ThresholdBasisPoints: body.GetThreshold()},
		RunCount: body.GetRunCount(), DayCount: body.GetDayCount(),
	}
	for _, rule := range body.GetRules() {
		item.Notes = append(item.Notes, safetyCheckNote(safetyRuleNotes, rule, SafetyRuleWords(rule)))
	}
	// a rule's own note says more than that one held
	if reason := body.GetReason(); reason != uint32(SafetyReasonRule) || len(body.GetRules()) == 0 {
		note := safetyCheckNote(safetyReasonNotes, reason, safetyReasonText(reason))
		if !slices.ContainsFunc(item.Notes, func(held *ApprovalNote) bool { return held.Id == note.Id }) {
			item.Notes = append(item.Notes, note)
		}
	}
	item.name(request)
	item.read(body)
	item.Review = safetyHistoryReview(item)
	return item
}

// One input as the history names it.
func safetyHistoryInputOf(input *protocol.AutoInput) *SafetyHistoryInput {
	held, ok := safetyHistoryHeldNames[input.GetHeld()]
	if !ok {
		held = fmt.Sprintf("held %d", input.GetHeld())
	}
	shown := &SafetyHistoryInput{
		Sha256:           fmt.Sprintf("%x", input.GetSha256()),
		ByteCount:        input.GetSize(),
		ScoreBasisPoints: input.GetScore(),
		Held:             held,
		Opens:            input.GetHeld() == 1 || input.GetHeld() == 2,
	}
	if entryId := input.GetEntryId(); len(entryId) == recordIdByteCount {
		id := recordIdOf(entryId)
		shown.EntryId = &id
	}
	if !shown.Opens {
		shown.Why = safetyHistoryHeldWhy[input.GetHeld()]
		if shown.Why == "" {
			shown.Why = "this build does not know how the record holds it"
		}
	}
	return shown
}

// What a review of item can open, in words.
func safetyHistoryReview(item *SafetyHistoryItem) string {
	switch item.Verdict {
	case safetyHistoryVerdictMissing:
		return "this device holds no record of what the check read for it"
	case safetyHistoryVerdictMismatch:
		return "the record's verdict is not the one the decision names, so nothing it read is shown"
	}
	opens := 0
	for _, input := range item.Inputs {
		if input.Opens {
			opens += 1
		}
	}
	switch {
	case len(item.Inputs) == 0:
		return "the record holds nothing of what the check read"
	case opens == len(item.Inputs):
		return "the record holds what the check read"
	case opens == 0:
		return "the record holds nothing of what the check read as it read it; each input is named with its size"
	}
	return fmt.Sprintf("the record holds %d of the %d things the check read as it read them; the rest are named with their size", opens, len(item.Inputs))
}

// This Sidecar's history of automatic decisions over the member's vault, with approvals:auto's summary line where the
// newest verified policy renders it.
func (self *Sidecar) SafetyAutoHistory(ctx context.Context, args *SafetyHistoryArgs) (*SafetyHistory, error) {
	component, err := self.Safety()
	if err != nil {
		return nil, err
	}
	vault, err := component.vault()
	if err != nil {
		return nil, err
	}
	summary := ""
	if registry, err := self.ComputeDisclosureRegistry(); err == nil {
		if line, err := registry.Line(safetyAutoOfferDisclosureId, ""); err == nil {
			summary = line
		}
	}
	history, err := ReadSafetyHistory(ctx, vault, args, summary, component.settings)
	if err != nil {
		return nil, err
	}
	marked := self.safetyMarkMillis(ctx)
	for _, item := range history.Items {
		item.MarkedMillis = marked[item.ApprovalId]
	}
	return history, nil
}

// The reason this device's own check journaled for approvalId's ask, false where its read of the member's vault holds
// none this device wrote (ApprovalAutoAskReasons).
func (self *Sidecar) SafetyAskReason(approvalId Id) (uint32, bool) {
	component, err := self.Safety()
	if err != nil {
		return 0, false
	}
	vault, err := component.vault()
	if err != nil {
		return 0, false
	}
	identity := self.Identity()
	if identity == nil {
		return 0, false
	}
	return safetyAskReasonIn(vault, identity.SidecarId, approvalId)
}

// The reason sidecarId's newest ask verdict for approvalId in vault names, false where it wrote none.
func safetyAskReasonIn(vault *SafetyVault, sidecarId Id, approvalId Id) (uint32, bool) {
	entries, _ := vault.Reader.EntriesOfKinds(vault.LogId, 0, RecordKindAutoVerdict)
	reason, found := uint32(0), false
	for _, entry := range entries {
		if entry.Header == nil || entry.Body == nil || entry.BodyInvalid ||
			recordIdOf(entry.Header.Header.GetWriterSidecarId()) != sidecarId {
			continue
		}
		body := &protocol.AutoVerdictBody{}
		if proto.Unmarshal(entry.Body, body) != nil || recordIdOf(body.GetApprovalId()) != approvalId {
			continue
		}
		if safetyAmbiguousVerdict(body) {
			reason, found = 0, false
			continue
		}
		if body.GetVerdict() != uint32(SafetyVerdictAsk) {
			continue
		}
		reason, found = body.GetReason(), true
	}
	return reason, found
}
