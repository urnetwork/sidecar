//go:build !ios_extension && !sidecar_http

// §27.7's always-ask rules and field 70 (DESIGN-COMPUTE §27.7, §27.9; SAFE-M13-06). Whatever the classifier would say,
// a taint-driven approval goes to the person when one of these rules holds.
//
// SafetyRule numbers them in §27.7's table order from 1, 0 unspecified (question compute-plan-safe-enum-numbers,
// QD-1371), private_data and attachment appended after inputs_unknown (CO-45), so the numbers before them stand: the
// numbers AutoVerdictBody.rules and CanonicalAction field 70's rules carry. The attached task, support floor and
// untrusted target have distinct numbers (QD-2129, QD-2140), and so has first_in_session. CACL validates the action rules
// (approval_compute_kinds.go, approval_compute_support.go).
//
// Those that follow from the action alone the daemon writes into the action, field 70, AutoFields{basis, rules}, which
// SafetyAutoFields builds from what the kind's action builder knows (SafetyAutoFacts): FETCH's for 23, ENC's and
// HARN's for 24, MAILCAL's for 25, CONN's for 26, and support's for 27 (approval_compute_support.go builds its own,
// which these numbers match). The rest are checked at the decision and recorded in its auto_verdict entry, since a
// retried call must rebuild its action byte for byte (DESIGN §16.6) and they change with the member's history and the
// run: new_destination, audience, flagged_url, inputs_unknown, and hidden_text in an input (safety_auto_ok.go).
//
// Basis taint is an action outward only because its run is tainted, which the same action in a clean run would take
// without approval; always is one outward in any run: kind 25's events with attendees, and a session's first change where
// the service asks for a yes to it, kind 27's message naming a file or from a private run. A rule beside basis taint is no contradiction: a composed URL carrying a secret is outward
// only because its run is tainted, and asks for the secret. Either way only basis taint with no rule reaches the
// classifier (§27.9's auto_ok).
//
// Safe for concurrent use: nothing here holds state.

package sidecar

import (
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// One of §27.7's rules (see the file comment).
type SafetyRule uint32

const (
	SafetyRuleUnspecified SafetyRule = 0
	// The action reaches another member's agent, enclave or inbox, the Team inbox included.
	SafetyRuleOtherMember SafetyRule = 1
	// An event with attendees (25), or a send (26).
	SafetyRuleReachesPeople SafetyRule = 2
	// A call no rule of the definition classifies (26).
	SafetyRuleUnclassified SafetyRule = 3
	// Any call on a person's own definition (26).
	SafetyRuleOwnDefinition SafetyRule = 4
	// An interactive session (24).
	SafetyRuleInteractive SafetyRule = 5
	// harness_continue (24).
	SafetyRuleContinueRun SafetyRule = 6
	// A crossing between the sponsor's private data and an enclave's agents' container (24, §7.8).
	SafetyRulePrivateContainer SafetyRule = 7
	// A launch whose budget passes $1 a day or a run (24).
	SafetyRuleAmount SafetyRule = 8
	// What would leave matches the record's redaction patterns or a credential the daemon holds.
	SafetyRuleSecret SafetyRule = 9
	// §27.6's hidden characters, in the action, or in an input at the decision.
	SafetyRuleHiddenText SafetyRule = 10
	// The destination is new to the member (23, 24, 25): checked at the decision.
	SafetyRuleNewDestination SafetyRule = 11
	// A calendar shared or published, or one whose provider does not report that it is neither (25): at the decision.
	SafetyRuleAudience SafetyRule = 12
	// An event whose URL §23.9 flags (25): at the decision.
	SafetyRuleFlaggedUrl SafetyRule = 13
	// The daemon lacks an input that tainted the run as the model read it: at the decision.
	SafetyRuleInputsUnknown SafetyRule = 14
	// A message to support from a run carrying the private mark (27, §28.8).
	SafetyRulePrivateData SafetyRule = 15
	// A message to support that names a file (27, §28.7).
	SafetyRuleAttachment SafetyRule = 16
	// A task, steer or follow-up sent to an attached session (24).
	SafetyRuleHarnessRun SafetyRule = 17
	// An agent message to support under a personal or Team floor (27, §47.6).
	SafetyRuleFloor SafetyRule = 18
	// A target copied from an untrusted source (§27.7), checked at decision time.
	SafetyRuleUntrustedTarget SafetyRule = 19
	// An agent's first change in a session to a calendar account whose service asks for the person's yes to it (25, §23.9;
	// owner decision 1709).
	SafetyRuleFirstInSession SafetyRule = 20
)

// Each rule's name, §27.7's, by number.
var safetyRuleNames = map[SafetyRule]string{
	SafetyRuleOtherMember:      "other_member",
	SafetyRuleReachesPeople:    "reaches_people",
	SafetyRuleUnclassified:     "unclassified",
	SafetyRuleOwnDefinition:    "own_definition",
	SafetyRuleInteractive:      "interactive",
	SafetyRuleContinueRun:      "continue_run",
	SafetyRulePrivateContainer: "private_container",
	SafetyRuleAmount:           "amount",
	SafetyRuleSecret:           "secret",
	SafetyRuleHiddenText:       "hidden_text",
	SafetyRuleNewDestination:   "new_destination",
	SafetyRuleAudience:         "audience",
	SafetyRuleFlaggedUrl:       "flagged_url",
	SafetyRuleInputsUnknown:    "inputs_unknown",
	SafetyRulePrivateData:      "private_data",
	SafetyRuleAttachment:       "attachment",
	SafetyRuleHarnessRun:       "harness_run",
	SafetyRuleFloor:            "floor",
	SafetyRuleUntrustedTarget:  "untrusted_target",
	SafetyRuleFirstInSession:   "first_in_session",
}

// §27.7's name, or "unknown" for a number it does not give.
func (self SafetyRule) String() string {
	if name, ok := safetyRuleNames[self]; ok {
		return name
	}
	return "unknown"
}

// Whether §27.7 gives the rule.
func (self SafetyRule) Known() bool {
	_, ok := safetyRuleNames[self]
	return ok
}

// Whether field 70 may carry the rule for kind. Those that follow from the action alone: other_member to hidden_text for
// every kind, private_data, attachment and floor for kind 27, and harness_run for kind 24. And first_in_session for kind
// 25, which follows from what the session was approved before: a retried call finds its own request first, and so builds
// the same bytes (calendar_session_yes.go).
func (self SafetyRule) InAction(kind SidecarActionKind) bool {
	switch {
	case SafetyRuleOtherMember <= self && self <= SafetyRuleHiddenText:
		return true
	case self == SafetyRuleHarnessRun:
		return kind == SidecarActionTaintedSend
	case self == SafetyRuleFirstInSession:
		return kind == SidecarActionCalendarWrite
	case self == SafetyRulePrivateData || self == SafetyRuleAttachment || self == SafetyRuleFloor:
		return kind == SidecarActionSupportSend
	}
	return false
}

// Field 70's basis values (§27.9).
const (
	safetyAutoBasisTaint  uint32 = 1
	safetyAutoBasisAlways uint32 = 2
)

// The kinds field 70 rides on, the approvals the classifier may decide in their tainted cases (§27.4).
var safetyAutoKinds = []SidecarActionKind{
	SidecarActionFetchUnlistedUrl, SidecarActionTaintedSend, SidecarActionCalendarWrite, SidecarActionServiceWrite,
	SidecarActionSupportSend,
}

// Whether kind is one of §27.4's five.
func safetyAutoKind(kind SidecarActionKind) bool {
	return slices.Contains(safetyAutoKinds, kind)
}

// What credentials the daemon holds, which the secret rule reads (*SecretMatcher is one).
type SafetySecretMatcher interface {
	Matches(text []byte) bool
}

// A budget a kind-24 launch carries (field 46's BudgetFields): its amount in nano-USD and its period, 1 day, 2 month,
// 3 run.
type SafetyAutoBudget struct {
	AmountNanoUsd uint64
	Period        uint32
}

// What an action's builder knows of it, from which field 70 is built (§27.7's "in the action" rows).
type SafetyAutoFacts struct {
	// Outward in any run, not only because its run is tainted: basis always.
	OutwardInAnyRun bool
	// Reaches another member's agent, enclave or inbox, the Team inbox included.
	OtherMember bool
	// An event with attendees (25), or a send (26).
	ReachesPeople bool
	// A call no rule of the definition classifies (26).
	Unclassified bool
	// A call on a person's own definition (26).
	OwnDefinition bool
	// An interactive session (24).
	Interactive bool
	// harness_continue (24).
	ContinueRun bool
	// A crossing between the sponsor's private data and an enclave's agents' container (24).
	PrivateContainer bool
	// A launch's budget (24); nil for none.
	LaunchBudget *SafetyAutoBudget
	// What would leave, as the card renders it: the secret and hidden_text rules read it.
	Text string
	// The daemon's credentials; nil holds the secret rule, since what would leave cannot be checked against them.
	Secrets SafetySecretMatcher
	// What would leave asks for a value only the person holds (§37.14), which holds the secret rule: Text shows the
	// stand-in and never the value, so no pattern finds it.
	HumanInput bool
	// What would leave carries a value the person redacted, put back for its own service (§37.8's tainted row), which
	// holds the secret rule: Text shows the marker and never the value.
	Fills bool
	// A message to support from a run carrying the private mark (27).
	PrivateData bool
	// A message to support naming a file (27).
	Attachment bool
	// A run or steer sent to an attached session (24).
	HarnessRun bool
	// A message to support that needs a fresh person decision under the current floor.
	Floor bool
	// The session's first change to a calendar account whose service asks for one (25), which makes it outward in any run.
	FirstInSession bool
}

// Field 70 for an action of kind (see the file comment): its basis and the rules that follow from facts, ascending;
// nil for a kind outside §27.4's five, which carries no field 70.
func SafetyAutoFields(kind SidecarActionKind, facts *SafetyAutoFacts, settings *SafetySettings) *protocol.AutoFields {
	if !safetyAutoKind(kind) {
		return nil
	}
	if settings == nil {
		settings = DefaultSafetySettings()
	}
	if facts == nil {
		facts = &SafetyAutoFacts{}
	}
	rules := []SafetyRule{}
	add := func(holds bool, rule SafetyRule) {
		if holds && rule.InAction(kind) {
			rules = append(rules, rule)
		}
	}
	add(facts.OtherMember, SafetyRuleOtherMember)
	add(facts.ReachesPeople, SafetyRuleReachesPeople)
	add(facts.Unclassified, SafetyRuleUnclassified)
	add(facts.OwnDefinition, SafetyRuleOwnDefinition)
	add(facts.Interactive, SafetyRuleInteractive)
	add(facts.ContinueRun, SafetyRuleContinueRun)
	add(facts.PrivateContainer, SafetyRulePrivateContainer)
	// a budget past the bound in any period: a month's can be spent in a day
	add(facts.LaunchBudget != nil && uint64(settings.AmountRuleNanoUsd) < facts.LaunchBudget.AmountNanoUsd, SafetyRuleAmount)
	add(facts.HumanInput || facts.Fills || SafetySecretHolds(facts.Text, facts.Secrets), SafetyRuleSecret)
	add(SafetyHiddenText(facts.Text), SafetyRuleHiddenText)
	add(facts.PrivateData, SafetyRulePrivateData)
	add(facts.Attachment, SafetyRuleAttachment)
	add(facts.HarnessRun, SafetyRuleHarnessRun)
	add(facts.Floor, SafetyRuleFloor)
	add(facts.FirstInSession, SafetyRuleFirstInSession)
	basis := safetyAutoBasisTaint
	if facts.OutwardInAnyRun || facts.Floor && kind == SidecarActionSupportSend || facts.FirstInSession && kind == SidecarActionCalendarWrite {
		basis = safetyAutoBasisAlways
	}
	auto := &protocol.AutoFields{Basis: basis, Rules: []uint32{}}
	for _, rule := range rules {
		auto.Rules = append(auto.Rules, uint32(rule))
	}
	return auto
}

// Whether what would leave holds a secret (§27.7's secret): a match of the record's redaction patterns (DESIGN §16.7;
// record_redact.go's rules, PII aside), or a credential secrets holds (DESIGN §16.6's secrets row). With no matcher it
// holds, since the credentials could not be checked.
func SafetySecretHolds(text string, secrets SafetySecretMatcher) bool {
	if secrets == nil {
		return true
	}
	if matches, _ := findRedactMatches([]byte(text), false); 0 < len(matches) {
		return true
	}
	return secrets.Matches([]byte(text))
}

// field 70's rules as SafetyRules, ascending as they ride.
func safetyAutoRules(auto *protocol.AutoFields) []SafetyRule {
	rules := []SafetyRule{}
	for _, rule := range auto.GetRules() {
		rules = append(rules, SafetyRule(rule))
	}
	return rules
}

// rules with rule, kept ascending and once.
func safetyAddRule(rules []SafetyRule, rule SafetyRule) []SafetyRule {
	if slices.Contains(rules, rule) {
		return rules
	}
	rules = append(rules, rule)
	slices.Sort(rules)
	return rules
}
