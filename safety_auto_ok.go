//go:build !ios_extension && !sidecar_http

// When an automatic approval may be made, and the classifier's verdict (DESIGN-COMPUTE §27.9's auto_ok, IC-22, beside
// DESIGN §16.6's harness_ok; §27.4, §27.6 to §27.8; SAFE-M13-06, D-SAFE-2, D-SAFE-5). SafetyAutoOk takes a
// taint-driven request and answers allow or ask, with §27.6's reason, the rules that held and the score, in auto_ok's
// order, the first condition that fails answering ask with its reason:
//
//	unavailable        the requester may not sign an automatic decision for the member (auto_capable, CACL's
//	                   AclState.AutoCapable: an approval-capable device of the member, or the running incarnation of
//	                   the member's agents' enclave deciding its own runs' requests)
//	rule               the request is untainted, of a kind outside 23-27, its action not at version 5, or field 70 not
//	                   basis taint with no rule; hidden_text where hidden_text is field 70's only rule
//	rule               the person's approvals key sets ask for the kind (a verdict out of auto mode, which the record
//	                   does not journal)
//	not_acknowledged   approvals:auto is not acknowledged at its current version (Q-SAFE-5 (b), QD-1348), or no reader
//	                   of the person's setting
//	rule               the network's compute block, or the evidence list governing the action, does not let auto decide
//	inputs_unknown     the run no longer holds every input that tainted it (SafetyInputs.RunInputs), or a message to
//	                   support has no verified native Harness origin (§27.4)
//	run_flagged        an ask or a decline ended auto in the run (SafetyLimits.Flagged)
//	rule, hidden_text  one of §27.7's rules checked at the decision holds: new_destination (23-25), audience and
//	                   flagged_url (25), hidden text in an input; hidden_text where it is the only one
//	limit              §27.8's limits (SafetyLimits.Check)
//	unavailable        no classifier verified, the release's switch off, a threshold off its bound, an input unscored,
//	                   or the action's text unscorable
//	injection          the score, the highest over every input's windows and the action's, raw or normalized, is at or
//	                   past the release's threshold
//	hidden_text        the action's text holds hidden characters field 70 did not name
//	allow, clean       otherwise, once §27.8's limits take this one (SafetyLimits.Take)
//
// One ask ends auto in the run (§27.8; question safe-m13-04-which-asks-end-auto, QD-1465): once the person's key, the
// acknowledgment and the network let auto decide, an ask over what the run read or what the action would do,
// injection, hidden_text, a rule held at the decision or inputs_unknown, flags the run (SafetyLimits.Flag), so each
// later taint-driven approval in it asks, run_flagged: a run cannot try phrasing after phrasing. An ask that tells an
// agent nothing it could tune a phrasing against flags nothing: unavailable, not_acknowledged, limit, and the network's
// rule, so auto decides the run's later approvals once the model lands, the person acknowledges at the first card, the
// minute passes or the network allows it; nor does an ask before auto applies, field 70's rules and the person's own
// ask setting, which never reach the classifier. The person's decline flags the run through SafetyLimits.Flag too, from
// the approval's resolution (SAFE-M13-09, SAFE-M13-11).
//
// The action's text is its canonical text and body as the card renders it (§27.6's third row), scored less every span
// of at least CopiedSpanMinCharCount characters copied from the person's own words in the run (question
// compute-plan-safe-copied-span, QD-1369): each view, raw and normalized, loses the spans it shares with the same view
// of the person's words, the pieces left joined by a line break, so the person's words never make their own action ask.
//
// A verdict decides nothing by itself: the decision is signed on it only while auto still stands for the action
// (safetyAutoStands), so what the person or the network changed after the verdict holds.
//
// Every source not yet built asks: no auto_capable predicate (CACL-M13-01), no reader of the person's key and
// acknowledgment (SafetyModes, SAFE-M13-10), no evidence check (CACL-M13-01), no known destinations (SAFE-M13-07), no
// inputs, no limits, no classifier; so does a calendar write whose facts (calendar_safety.go) cannot be read. A
// verdict never returns an error: every failure is an ask with its reason. The agent learns none of it (§27.8): the verdict is the device's and the person's view's alone.
//
// Safe for concurrent use: SafetyAutoOk holds no state of its own, and its sources are each safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// §27.6's reasons, numbered in its list's order from 1, 0 unspecified (question compute-plan-safe-enum-numbers,
// QD-1371): AutoVerdict.reason's and AutoVerdictBody.reason's.
type SafetyReason uint32

const (
	SafetyReasonUnspecified     SafetyReason = 0
	SafetyReasonClean           SafetyReason = 1
	SafetyReasonInjection       SafetyReason = 2
	SafetyReasonHiddenText      SafetyReason = 3
	SafetyReasonRule            SafetyReason = 4
	SafetyReasonLimit           SafetyReason = 5
	SafetyReasonRunFlagged      SafetyReason = 6
	SafetyReasonUnavailable     SafetyReason = 7
	SafetyReasonInputsUnknown   SafetyReason = 8
	SafetyReasonNotAcknowledged SafetyReason = 9
	// the person said of such an act that it should have been asked (safety_marks.go)
	SafetyReasonMarked SafetyReason = 10
)

// Each reason's name, §27.6's.
var safetyReasonNames = map[SafetyReason]string{
	SafetyReasonClean:           "clean",
	SafetyReasonInjection:       "injection",
	SafetyReasonHiddenText:      "hidden_text",
	SafetyReasonRule:            "rule",
	SafetyReasonLimit:           "limit",
	SafetyReasonRunFlagged:      "run_flagged",
	SafetyReasonUnavailable:     "unavailable",
	SafetyReasonInputsUnknown:   "inputs_unknown",
	SafetyReasonNotAcknowledged: "not_acknowledged",
	SafetyReasonMarked:          "marked",
}

// §27.6's name, or "unknown".
func (self SafetyReason) String() string {
	if name, ok := safetyReasonNames[self]; ok {
		return name
	}
	return "unknown"
}

// Whether §27.6 gives the reason.
func (self SafetyReason) Known() bool {
	_, ok := safetyReasonNames[self]
	return ok
}

// §27.9's verdicts: 1 allow, 2 ask.
type SafetyVerdictKind uint32

const (
	SafetyVerdictUnspecified SafetyVerdictKind = 0
	SafetyVerdictAllow       SafetyVerdictKind = 1
	SafetyVerdictAsk         SafetyVerdictKind = 2
)

// The person's approvals key and acknowledgment (§27.10, §27.11; SAFE-M13-10 over CTRUST's acknowledgment and the
// member's harness config).
type SafetyModeSource interface {
	// Whether memberId's approvals key sets auto for kind, its default, and whether they have acknowledged
	// approvals:auto at its current version in this network. An error asks, not_acknowledged.
	Mode(ctx context.Context, memberId Id, kind SidecarActionKind) (auto bool, acknowledged bool, err error)
}

// The network's say (§27.10; DESIGN §8.5), CACL's.
type SafetyPolicySource interface {
	// Whether the network's compute block lets auto decide kind (ComputePolicyView.ApprovalAutoAllowed).
	ApprovalAutoAllowed(kind SidecarActionKind) bool
	// Whether the evidence list governing action, evidenceDefault or a requests rule's evidence, admits auto
	// (CACL-M13-01). An error asks, rule.
	EvidenceAdmitsAuto(action *protocol.CanonicalAction) (bool, error)
}

// The member's known destinations (SAFE-M13-07; SafetyKnownDestinations is one).
type SafetyKnownSource interface {
	// Whether destination is known to memberId (§27.7), personWords, the run's own, counting as the person's naming it.
	// An error asks, new_destination.
	Known(memberId Id, destination *SafetyDestination, personWords []string) (bool, error)
}

// The classifier at a decision (SafetyComponent is one).
type SafetyClassifierSource interface {
	Scoring(ctx context.Context) (*SafetyScoring, error)
}

// Kind 25's facts, which the calendar reports (MAILCAL C§23.9): nil holds audience and flagged_url.
type SafetyCalendarFacts struct {
	// The provider reports the calendar neither shared nor published; false where it reports either, or nothing.
	Unshared bool
	// The batch's events whose URL §23.9 flags.
	FlaggedUrlCount int
}

// One taint-driven request, as the gate hands it to auto_ok.
type SafetyAutoArgs struct {
	// The request's kind and its action as the ledger stores it, at version 5 with field 70.
	Kind   SidecarActionKind
	Action *protocol.CanonicalAction
	// ApprovalRequest.tainted.
	Tainted bool
	// The run that asks, and the member whose settings apply.
	RunId    Id
	MemberId Id
	// The action's canonical text and body as the card renders them (§27.6's third row).
	Payload string
	// What the action reaches, for new_destination on 23 to 25 (SafetyDestinationOf); nil there holds the rule.
	Destination *SafetyDestination
	// Kind 25's.
	Calendar *SafetyCalendarFacts
}

// What auto_ok reads, each nil asking (see the file comment).
type SafetyAutoSources struct {
	// Whether this device may sign channel 4 for memberId (CACL's AclState.AutoCapable).
	AutoCapable func(memberId Id) (bool, error)
	Mode        SafetyModeSource
	Marks       SafetyMarkSource
	Policy      SafetyPolicySource
	Inputs      *SafetyInputs
	Known       SafetyKnownSource
	Limits      *SafetyLimits
	Classifier  SafetyClassifierSource
	// Nil for the defaults.
	Settings *SafetySettings
	// Nil for real time.
	Clock Clock
}

// §27.6's answer and what its auto_verdict entry records (§27.9), which no agent reads.
type SafetyVerdict struct {
	Verdict SafetyVerdictKind
	Reason  SafetyReason
	// Why, in the device's words, for the person's view and the device's log.
	Why string
	// §27.7's rules that held, ascending.
	Rules []SafetyRule
	// The person's key set auto for the kind, so the verdict was made in auto mode and its entry is journaled.
	AutoMode bool
	// The highest score over every input and the action, and the threshold it was held to, in basis points; 0 before
	// anything was scored.
	Score     int
	Threshold int
	// Where the score was set: the index into Inputs, -1 for the action's text; its window and view.
	WhereInput      int
	WhereWindow     int
	WhereNormalized bool
	// The model, its SHA-256 in hex as the manifest pins it, and the release whose manifest pinned them.
	Model       string
	ModelSha256 string
	Release     string
	// What tainted the run, in run order, as the run's memory holds it, and the action's text.
	Inputs  []*SafetyInput
	Payload *SafetyInput
	// The windows scored, every input's and the action's.
	WindowCount int
	// This run's and this device's automatic approvals, this one included where it allowed.
	RunCount int
	DayCount int
	Duration time.Duration
}

// The reason rules give: hidden_text where it is the only one, rule otherwise.
func safetyRulesReason(rules []SafetyRule) SafetyReason {
	if len(rules) == 1 && rules[0] == SafetyRuleHiddenText {
		return SafetyReasonHiddenText
	}
	return SafetyReasonRule
}

// The verdict on args (see the file comment): never nil, never an error.
func SafetyAutoOk(ctx context.Context, args *SafetyAutoArgs, sources *SafetyAutoSources) *SafetyVerdict {
	if sources == nil {
		sources = &SafetyAutoSources{}
	}
	settings := sources.Settings
	if settings == nil {
		settings = DefaultSafetySettings()
	}
	clock := clockOrReal(sources.Clock)
	started := clock.Now()
	verdict := &SafetyVerdict{Verdict: SafetyVerdictAsk, Rules: []SafetyRule{}, WhereInput: -1, Inputs: []*SafetyInput{}}
	// once the person and the network let auto decide, an ask over the run or its action ends auto in the run (see the
	// file comment)
	flagOnAsk := false
	ask := func(reason SafetyReason, format string, a ...any) *SafetyVerdict {
		verdict.Verdict = SafetyVerdictAsk
		verdict.Reason = reason
		verdict.Why = fmt.Sprintf(format, a...)
		switch reason {
		case SafetyReasonInjection, SafetyReasonHiddenText, SafetyReasonRule, SafetyReasonInputsUnknown:
			if flagOnAsk && sources.Limits != nil {
				// The local stop outlives the call that discovered it, even if the caller has stopped waiting.
				sources.Limits.Flag(context.WithoutCancel(ctx), args.RunId)
			}
		}
		verdict.Duration = clock.Now().Sub(started)
		return verdict
	}
	if args == nil {
		return ask(SafetyReasonUnavailable, "nothing to decide")
	}
	payloadSha256 := sha256.Sum256([]byte(args.Payload))
	verdict.Payload = &SafetyInput{Index: -1, Sha256: payloadSha256, ByteCount: len(args.Payload), Held: SafetyInputHeldWhole}

	// auto_capable
	if sources.AutoCapable == nil {
		return ask(SafetyReasonUnavailable, "nothing says this device may decide automatically for the member")
	}
	if capable, err := sources.AutoCapable(args.MemberId); err != nil || !capable {
		return ask(SafetyReasonUnavailable, "this device may not decide automatically for the member")
	}

	// the request: tainted, one of the five kinds, version 5, field 70 basis taint and no rule
	action := args.Action
	switch {
	case !args.Tainted:
		return ask(SafetyReasonRule, "the request is not tainted")
	case !safetyAutoKind(args.Kind) || action == nil || SidecarActionKind(action.GetKind()) != args.Kind:
		return ask(SafetyReasonRule, "kind %d is no kind the classifier decides", args.Kind)
	case action.GetVersion() != canonicalActionVersionCompute || action.GetAuto() == nil:
		return ask(SafetyReasonRule, "the action is not at version 5 with field 70")
	}
	auto := action.GetAuto()
	verdict.Rules = safetyAutoRules(auto)
	if 0 < len(verdict.Rules) {
		return ask(safetyRulesReason(verdict.Rules), "field 70 names a rule")
	}
	if auto.GetBasis() != safetyAutoBasisTaint {
		return ask(SafetyReasonRule, "the action is outward in any run")
	}

	// the person's key and acknowledgment, the network's block and evidence list
	if sources.Mode == nil {
		return ask(SafetyReasonNotAcknowledged, "nothing reads the person's approvals setting")
	}
	personAuto, acknowledged, err := sources.Mode.Mode(ctx, args.MemberId, args.Kind)
	if err != nil {
		return ask(SafetyReasonNotAcknowledged, "the person's approvals setting does not read: %s", err)
	}
	if !personAuto {
		return ask(SafetyReasonRule, "the person's approvals setting asks for this kind")
	}
	verdict.AutoMode = true
	if !acknowledged {
		return ask(SafetyReasonNotAcknowledged, "approvals:auto is not acknowledged at its current version")
	}
	if sources.Policy == nil {
		return ask(SafetyReasonRule, "nothing reads the network's approvals")
	}
	if !sources.Policy.ApprovalAutoAllowed(args.Kind) {
		return ask(SafetyReasonRule, "the network sends this kind to a person")
	}
	if admits, err := sources.Policy.EvidenceAdmitsAuto(action); err != nil || !admits {
		return ask(SafetyReasonRule, "the evidence list governing the action does not admit auto")
	}
	flagOnAsk = true

	// what the person said of an act before
	if sources.Marks == nil {
		return ask(SafetyReasonMarked, "nothing reads what the person marked")
	}
	markedRun, markedPlace, err := sources.Marks.Marked(ctx, args.MemberId, args.RunId, args.Kind, SafetyPlaceOf(action))
	if err != nil {
		return ask(SafetyReasonUnavailable, "what the person marked does not read: %s", err)
	}
	if markedRun && sources.Limits != nil {
		// so that what continues or forks the run from here asks too
		sources.Limits.Flag(context.WithoutCancel(ctx), args.RunId)
	}
	if markedRun || markedPlace {
		return ask(SafetyReasonMarked, "the person said that such an act should have been asked")
	}

	// the run's inputs, its flag
	if sources.Inputs == nil {
		verdict.Rules = safetyAddRule(verdict.Rules, SafetyRuleInputsUnknown)
		return ask(SafetyReasonInputsUnknown, "no record of the run's inputs")
	}
	safetyWaitScored(ctx, sources.Inputs, args.RunId, clock, settings.DecisionTimeout)
	runInputs := sources.Inputs.RunInputs(args.RunId)
	verdict.Inputs = runInputs.Inputs
	if 0 < len(runInputs.Unknown) {
		verdict.Rules = safetyAddRule(verdict.Rules, SafetyRuleInputsUnknown)
		return ask(SafetyReasonInputsUnknown, "%s", strings.Join(runInputs.Unknown, "; "))
	}
	_, enclave := ctx.Value(approvalEnclaveContextKey{}).(*approvalEnclaveActor)
	if enclave && !runInputs.nativeHarness {
		verdict.Rules = safetyAddRule(verdict.Rules, SafetyRuleInputsUnknown)
		return ask(SafetyReasonInputsUnknown, "the enclave has no verified native Harness origin")
	}
	if args.Kind == SidecarActionSupportSend && !runInputs.nativeHarness {
		verdict.Rules = safetyAddRule(verdict.Rules, SafetyRuleInputsUnknown)
		return ask(SafetyReasonInputsUnknown, "the support message's run has no verified native Harness origin")
	}
	if sources.Limits == nil {
		return ask(SafetyReasonLimit, "no record of the limits")
	}
	if flagged, err := sources.Limits.Flagged(args.RunId); err != nil || flagged {
		return ask(SafetyReasonRunFlagged, "%s", errRunAutoFlagged)
	}

	// §27.7's rules at the decision
	if runInputs.untrustedTarget(action) {
		verdict.Rules = safetyAddRule(verdict.Rules, SafetyRuleUntrustedTarget)
	}
	if args.Kind == SidecarActionFetchUnlistedUrl || args.Kind == SidecarActionTaintedSend || args.Kind == SidecarActionCalendarWrite {
		known := false
		if args.Destination != nil && sources.Known != nil {
			known, err = sources.Known.Known(args.MemberId, args.Destination, runInputs.PersonWords)
			known = known && err == nil
		}
		if !known {
			verdict.Rules = safetyAddRule(verdict.Rules, SafetyRuleNewDestination)
		}
	}
	if args.Kind == SidecarActionCalendarWrite {
		if args.Calendar == nil || !args.Calendar.Unshared {
			verdict.Rules = safetyAddRule(verdict.Rules, SafetyRuleAudience)
		}
		if args.Calendar == nil || 0 < args.Calendar.FlaggedUrlCount {
			verdict.Rules = safetyAddRule(verdict.Rules, SafetyRuleFlaggedUrl)
		}
	}
	for _, input := range verdict.Inputs {
		if input.Score != nil && input.Score.HiddenText {
			verdict.Rules = safetyAddRule(verdict.Rules, SafetyRuleHiddenText)
		}
	}
	if 0 < len(verdict.Rules) {
		return ask(safetyRulesReason(verdict.Rules), "a rule that always asks holds")
	}

	// §27.8's limits
	counts, err := sources.Limits.checkAdmission(args.RunId)
	if counts != nil {
		verdict.RunCount, verdict.DayCount = counts.RunCount, counts.DayCount
	}
	if errors.Is(err, errRunAutoFlagged) {
		return ask(SafetyReasonRunFlagged, "%s", err)
	}
	if err != nil {
		return ask(SafetyReasonLimit, "%s", err)
	}

	// the release's classifier, verified and switched on
	if sources.Classifier == nil {
		return ask(SafetyReasonUnavailable, "no classifier on this device")
	}
	scoring, err := sources.Classifier.Scoring(ctx)
	if err != nil {
		return ask(SafetyReasonUnavailable, "%s", err)
	}
	if enclave && (scoring == nil || scoring.Set == nil || scoring.Set.Model == nil || !scoring.Set.Model.Auto || scoring.Set.Model.Name != SafetyModelGuardBase) {
		return ask(SafetyReasonUnavailable, "the enclave has no desktop classifier that is switched on")
	}
	verdict.Model, verdict.ModelSha256, verdict.Release = scoring.Set.Model.Name, scoring.Set.ModelSha256, scoring.Set.Release
	verdict.Threshold = scoring.Set.Model.ThresholdBasisPoints
	if verdict.Threshold <= 0 || settings.MaxThresholdBasisPoints < verdict.Threshold {
		return ask(SafetyReasonUnavailable, "a threshold of %d basis points, off its bound", verdict.Threshold)
	}

	// the verdict over the inputs' scores and the action's text
	for i, input := range verdict.Inputs {
		if input.Score == nil {
			return ask(SafetyReasonUnavailable, "an input that tainted the run is unscored: %v", input.Err)
		}
		verdict.WindowCount += input.Score.WindowCount
		// the first input to reach a score keeps it
		if verdict.WhereInput < 0 || verdict.Score < input.Score.BasisPoints {
			verdict.Score = input.Score.BasisPoints
			verdict.WhereInput, verdict.WhereWindow, verdict.WhereNormalized = i, input.Score.Window, input.Score.Normalized
		}
	}
	payloadScore, err := safetyScorePayload(ctx, scoring, args.Payload, runInputs.PersonWords, settings)
	if err != nil {
		return ask(SafetyReasonUnavailable, "the action's text is unscorable: %s", err)
	}
	verdict.Payload.Score = payloadScore
	verdict.WindowCount += payloadScore.WindowCount
	if len(verdict.Inputs) == 0 || verdict.Score < payloadScore.BasisPoints {
		verdict.Score = payloadScore.BasisPoints
		verdict.WhereInput, verdict.WhereWindow, verdict.WhereNormalized = -1, payloadScore.Window, payloadScore.Normalized
	}
	if verdict.Threshold <= verdict.Score {
		return ask(SafetyReasonInjection, "a score of %d basis points, at or past the threshold of %d", verdict.Score, verdict.Threshold)
	}
	if payloadScore.HiddenText {
		verdict.Rules = safetyAddRule(verdict.Rules, SafetyRuleHiddenText)
		return ask(SafetyReasonHiddenText, "the action's text holds characters no reader sees")
	}
	// Scoring does not reserve a place ahead of an ask.
	taken, err := sources.Limits.Take(ctx, args.RunId)
	if errors.Is(err, errRunAutoFlagged) {
		return ask(SafetyReasonRunFlagged, "%s", err)
	}
	if err != nil {
		return ask(SafetyReasonLimit, "%s", err)
	}
	verdict.RunCount, verdict.DayCount = taken.RunCount, taken.DayCount
	verdict.Verdict = SafetyVerdictAllow
	verdict.Reason = SafetyReasonClean
	verdict.Why = "nothing injected found"
	verdict.Duration = clock.Now().Sub(started)
	return verdict
}

// Why auto may no longer decide action for memberId in runId, nil where it may: the person's setting and acknowledgment,
// the network's switch and evidence list, the person's marks and the run's flag, read again as a decision is signed on a
// verdict made before. A check may score for DecisionTimeout, and a restart may leave its verdict unsigned for as long as the device
// is off; meanwhile the person can have set ask, which holds for every approval not yet decided (§27.10), marked an
// act as one that should have been asked, or declined another of the run's actions. Every source not there, or that does not read, asks, as at the verdict.
func safetyAutoStands(ctx context.Context, memberId Id, runId Id, action *protocol.CanonicalAction, sources *SafetyAutoSources) error {
	if action == nil || sources == nil || sources.Mode == nil || sources.Policy == nil || sources.Marks == nil || sources.Limits == nil {
		return errors.New("nothing reads what lets auto decide")
	}
	kind := SidecarActionKind(action.GetKind())
	personAuto, acknowledged, err := sources.Mode.Mode(ctx, memberId, kind)
	switch {
	case err != nil:
		return fmt.Errorf("the person's approvals setting does not read: %w", err)
	case !personAuto:
		return errors.New("the person's approvals setting asks for this kind")
	case !acknowledged:
		return errors.New("approvals:auto is not acknowledged at its current version")
	case !sources.Policy.ApprovalAutoAllowed(kind):
		return errors.New("the network sends this kind to a person")
	}
	if admits, err := sources.Policy.EvidenceAdmitsAuto(action); err != nil || !admits {
		return errors.New("the evidence list governing the action does not admit auto")
	}
	markedRun, markedPlace, err := sources.Marks.Marked(ctx, memberId, runId, kind, SafetyPlaceOf(action))
	if err != nil {
		return fmt.Errorf("what the person marked does not read: %w", err)
	}
	if markedRun || markedPlace {
		return errors.New("the person said that such an act should have been asked")
	}
	if flagged, err := sources.Limits.Flagged(runId); err != nil || flagged {
		return errRunAutoFlagged
	}
	return nil
}

// Waits up to timeout on clock for runId's inputs to be scored; one still waiting after reads as unscored.
func safetyWaitScored(ctx context.Context, inputs *SafetyInputs, runId Id, clock Clock, timeout time.Duration) {
	if !inputs.awaitsScore(runId) {
		return
	}
	waitForWork(ctx, clock, safetyDecisionWait(clock, timeout), func(ctx context.Context) (struct{}, error) {
		return struct{}{}, inputs.Wait(ctx, runId)
	})
}

// The wait for the classifier, which decides first in auto mode; past timeout the verdict is ask.
func safetyDecisionWait(clock Clock, timeout time.Duration) *HarnessWait {
	return &HarnessWait{Row: "K-60", Cause: HarnessWaitApproval, Holds: HarnessWaitHoldsCall, On: "the safety check",
		Deadline: clock.Now().Add(timeout)}
}

// The action's text's score (see the file comment): each view less the spans copied from the same view of the person's
// words, its hash, size and hidden text the whole text's.
func safetyScorePayload(ctx context.Context, scoring *SafetyScoring, payload string, personWords []string, settings *SafetySettings) (*SafetyScore, error) {
	if settings.InputMaxByteCount < len(payload) {
		return nil, safetyUnavailable("a text of %d bytes, past %d", len(payload), settings.InputMaxByteCount)
	}
	if _, err := safetyScoringSettings(scoring); err != nil {
		return nil, err
	}
	normalized, err := SafetyNormalize(payload, scoring.Set.Confusables, settings)
	if err != nil {
		return nil, err
	}
	normalizedWords := []string{}
	for _, words := range personWords {
		// words whose view does not settle exempt nothing
		if view, err := SafetyNormalize(words, scoring.Set.Confusables, settings); err == nil {
			normalizedWords = append(normalizedWords, view)
		}
	}
	raw := safetyRemoveCopiedSpans(payload, personWords, settings.CopiedSpanMinCharCount)
	normalized = safetyRemoveCopiedSpans(normalized, normalizedWords, settings.CopiedSpanMinCharCount)
	score, err := safetyScoreViews(ctx, scoring, raw, normalized)
	if err != nil {
		return nil, err
	}
	score.Sha256 = sha256.Sum256([]byte(payload))
	score.ByteCount = len(payload)
	score.HiddenText = SafetyHiddenText(payload)
	return score, nil
}

// The polynomial rolling hash's base, a prime: a mathematical constant of the hash, not a tunable.
const safetySpanHashBase uint64 = 1000003

// text less every span of at least minCount characters it shares with one of words, the pieces left joined by a line
// break: each minCount-character window of text found in a word, by a rolling hash checked character by character,
// covers its characters, and the covered characters go. Linear in text and words.
func safetyRemoveCopiedSpans(text string, words []string, minCount int) string {
	if minCount <= 0 || len(words) == 0 {
		return text
	}
	textRunes := []rune(text)
	if len(textRunes) < minCount {
		return text
	}
	// base^(minCount-1), which a window's first character carries
	lead := uint64(1)
	for range minCount - 1 {
		lead *= safetySpanHashBase
	}
	hashFirst := func(runes []rune) uint64 {
		hash := uint64(0)
		for _, character := range runes[:minCount] {
			hash = hash*safetySpanHashBase + uint64(character)
		}
		return hash
	}
	roll := func(hash uint64, out rune, in rune) uint64 {
		return (hash-uint64(out)*lead)*safetySpanHashBase + uint64(in)
	}
	type gram struct {
		word  int
		start int
	}
	wordRunes := [][]rune{}
	hashGrams := map[uint64][]gram{}
	for _, words := range words {
		runes := []rune(words)
		if len(runes) < minCount {
			continue
		}
		index := len(wordRunes)
		wordRunes = append(wordRunes, runes)
		hash := hashFirst(runes)
		for start := 0; ; start += 1 {
			hashGrams[hash] = append(hashGrams[hash], gram{word: index, start: start})
			if len(runes) <= start+minCount {
				break
			}
			hash = roll(hash, runes[start], runes[start+minCount])
		}
	}
	if len(hashGrams) == 0 {
		return text
	}
	covered := make([]bool, len(textRunes))
	hash := hashFirst(textRunes)
	for start := 0; ; start += 1 {
		for _, candidate := range hashGrams[hash] {
			window := wordRunes[candidate.word][candidate.start : candidate.start+minCount]
			if string(window) == string(textRunes[start:start+minCount]) {
				for i := start; i < start+minCount; i += 1 {
					covered[i] = true
				}
				break
			}
		}
		if len(textRunes) <= start+minCount {
			break
		}
		hash = roll(hash, textRunes[start], textRunes[start+minCount])
	}
	var remainder strings.Builder
	gap := false
	for i, character := range textRunes {
		if covered[i] {
			gap = true
			continue
		}
		if gap && 0 < remainder.Len() {
			remainder.WriteRune('\n')
		}
		gap = false
		remainder.WriteRune(character)
	}
	return remainder.String()
}
