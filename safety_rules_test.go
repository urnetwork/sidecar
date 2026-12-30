//go:build !ios_extension && !sidecar_http && !js

package sidecar

// §27.7's rules and field 70 (safety_rules.go; SAFE-M13-06): the rules' numbers in the table's order, the same CACL's
// checks hold field 70 to; field 70 per kind from its builder's facts, its rules ascending and each one CACL accepts;
// secret from the redaction patterns, a credential the daemon holds or no matcher at all; hidden text; the amount's
// bound; and no field 70 outside §27.4's kinds.

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
)

// The daemon's credentials, as a matcher holds them: one synthetic credential, or none.
type testSafetySecrets struct {
	credential string
}

func (self *testSafetySecrets) Matches(text []byte) bool {
	return self.credential != "" && strings.Contains(string(text), self.credential)
}

// The rules take §27.7's table order from 1, private_data and attachment after inputs_unknown, as QD-1371 and CO-45
// give them, and as CACL's checks of field 70 read them.
func TestSafetyRuleNumbersAreTheDesigns(t *testing.T) {
	names := []string{
		"other_member", "reaches_people", "unclassified", "own_definition", "interactive", "continue_run",
		"private_container", "amount", "secret", "hidden_text", "new_destination", "audience", "flagged_url",
		"inputs_unknown", "private_data", "attachment", "harness_run", "floor", "untrusted_target",
	}
	for i, name := range names {
		rule := SafetyRule(i + 1)
		if rule.String() != name || !rule.Known() {
			t.Errorf("rule %d reads %q, want %s", i+1, rule, name)
		}
	}
	if SafetyRuleUntrustedTarget != 19 || SafetyRuleUntrustedTarget.String() != "untrusted_target" {
		t.Fatal("expected the verdict-only rule at 19")
	}
	if SafetyRule(0).Known() || SafetyRule(21).Known() {
		t.Error("a rule §27.7 does not give reads as known")
	}
	for _, kind := range safetyAutoKinds {
		if SafetyRuleUntrustedTarget.InAction(kind) || approvalComputeAutoRuleAllowed(kind, uint32(SafetyRuleUntrustedTarget)) {
			t.Errorf("kind %d accepted a rule that requires a check at decision time", kind)
		}
	}
	if uint32(SafetyRuleOtherMember) != approvalComputeAutoRuleFirst || uint32(SafetyRuleHiddenText) != approvalComputeAutoRuleLast ||
		uint32(SafetyRulePrivateData) != approvalComputeAutoRulePrivateData || uint32(SafetyRuleAttachment) != approvalComputeAutoRuleAttachment ||
		uint32(SafetyRuleHarnessRun) != approvalComputeAutoRuleHarnessRun || uint32(SafetyRuleFloor) != approvalComputeAutoRuleFloor ||
		uint32(SafetyRuleSecret) != approvalComputeAutoRuleSecret || uint32(SafetyRuleFirstInSession) != approvalComputeAutoRuleFirstInSession {
		t.Error("the rules' numbers differ from CACL's checks of field 70")
	}
	if safetyAutoBasisTaint != approvalComputeAutoBasisTaint || safetyAutoBasisAlways != approvalComputeAutoBasisAlways {
		t.Error("the bases differ from CACL's")
	}
	for rule := SafetyRuleOtherMember; rule <= SafetyRuleFirstInSession; rule += 1 {
		inAction := rule <= SafetyRuleHiddenText
		if rule.InAction(SidecarActionCalendarWrite) != (inAction || rule == SafetyRuleFirstInSession) {
			t.Errorf("%s in a kind-25 action: %v", rule, rule.InAction(SidecarActionCalendarWrite))
		}
		if rule.InAction(SidecarActionFetchUnlistedUrl) != inAction {
			t.Errorf("%s in a kind-23 action: %v", rule, rule.InAction(SidecarActionFetchUnlistedUrl))
		}
		if rule.InAction(SidecarActionTaintedSend) != (inAction || rule == SafetyRuleHarnessRun) {
			t.Errorf("%s in a kind-24 action", rule)
		}
		support := inAction || rule == SafetyRulePrivateData || rule == SafetyRuleAttachment || rule == SafetyRuleFloor
		if rule.InAction(SidecarActionSupportSend) != support {
			t.Errorf("%s in a kind-27 action: %v", rule, rule.InAction(SidecarActionSupportSend))
		}
	}
}

// Field 70 per kind from its builder's facts: its basis, its rules in the table's order, each one CACL's check accepts.
func TestSafetyAutoFieldsPerKind(t *testing.T) {
	secrets := &testSafetySecrets{}
	settings := DefaultSafetySettings()
	cases := []struct {
		name  string
		kind  SidecarActionKind
		facts *SafetyAutoFacts
		basis uint32
		rules []SafetyRule
	}{
		{name: "a composed URL", kind: SidecarActionFetchUnlistedUrl,
			facts: &SafetyAutoFacts{Text: "https://docs.example/search?q=ab", Secrets: secrets}, basis: 1, rules: []SafetyRule{}},
		{name: "a send to another member's enclave", kind: SidecarActionTaintedSend,
			facts: &SafetyAutoFacts{OtherMember: true, Text: "make test", Secrets: secrets}, basis: 1, rules: []SafetyRule{SafetyRuleOtherMember}},
		{name: "an interactive session continued", kind: SidecarActionTaintedSend,
			facts: &SafetyAutoFacts{ContinueRun: true, Interactive: true, PrivateContainer: true, Secrets: secrets}, basis: 1,
			rules: []SafetyRule{SafetyRuleInteractive, SafetyRuleContinueRun, SafetyRulePrivateContainer}},
		{name: "a launch past the amount", kind: SidecarActionTaintedSend,
			facts: &SafetyAutoFacts{LaunchBudget: &SafetyAutoBudget{AmountNanoUsd: 1000*1000*1000 + 1, Period: 3}, Secrets: secrets}, basis: 1,
			rules: []SafetyRule{SafetyRuleAmount}},
		{name: "a launch at the amount", kind: SidecarActionTaintedSend,
			facts: &SafetyAutoFacts{LaunchBudget: &SafetyAutoBudget{AmountNanoUsd: 1000 * 1000 * 1000, Period: 1}, Secrets: secrets}, basis: 1,
			rules: []SafetyRule{}},
		{name: "events with attendees", kind: SidecarActionCalendarWrite,
			facts: &SafetyAutoFacts{OutwardInAnyRun: true, ReachesPeople: true, Secrets: secrets}, basis: 2, rules: []SafetyRule{SafetyRuleReachesPeople}},
		{name: "events without attendees", kind: SidecarActionCalendarWrite,
			facts: &SafetyAutoFacts{Text: "dentist 10:00", Secrets: secrets}, basis: 1, rules: []SafetyRule{}},
		{name: "a send on a person's own definition", kind: SidecarActionServiceWrite,
			facts: &SafetyAutoFacts{ReachesPeople: true, Unclassified: true, OwnDefinition: true, Secrets: secrets}, basis: 1,
			rules: []SafetyRule{SafetyRuleReachesPeople, SafetyRuleUnclassified, SafetyRuleOwnDefinition}},
		{name: "support under a floor", kind: SidecarActionSupportSend,
			facts: &SafetyAutoFacts{PrivateData: true, Attachment: true, Floor: true, Secrets: secrets}, basis: 2,
			rules: []SafetyRule{SafetyRulePrivateData, SafetyRuleAttachment, SafetyRuleFloor}},
		{name: "support with a file from a private run", kind: SidecarActionSupportSend,
			facts: &SafetyAutoFacts{OutwardInAnyRun: true, PrivateData: true, Attachment: true, Secrets: secrets}, basis: 2,
			rules: []SafetyRule{SafetyRulePrivateData, SafetyRuleAttachment}},
		{name: "support's rules on another kind", kind: SidecarActionFetchUnlistedUrl,
			facts: &SafetyAutoFacts{PrivateData: true, Attachment: true, Secrets: secrets}, basis: 1, rules: []SafetyRule{}},
	}
	for _, c := range cases {
		auto := SafetyAutoFields(c.kind, c.facts, settings)
		if auto == nil {
			t.Errorf("%s: no field 70", c.name)
			continue
		}
		if auto.GetBasis() != c.basis || !slices.Equal(safetyAutoRules(auto), c.rules) {
			t.Errorf("%s: basis %d, rules %v, want %d, %v", c.name, auto.GetBasis(), safetyAutoRules(auto), c.basis, c.rules)
		}
		if err := approvalComputeAutoCheck(c.kind, auto); err != nil {
			t.Errorf("%s: CACL's check refuses it: %v", c.name, err)
		}
	}
	for _, kind := range []SidecarActionKind{SidecarActionMail, SidecarActionEnclaveCreate, SidecarActionComputeBudgetRaise} {
		if auto := SafetyAutoFields(kind, &SafetyAutoFacts{}, settings); auto != nil {
			t.Errorf("kind %d carries field 70 %v", kind, auto)
		}
	}
}

// secret holds for a token form the redaction patterns name, for a credential the daemon holds, and with no matcher;
// hidden_text for a tag character in what would leave.
func TestSafetyAutoFieldsSecretAndHiddenText(t *testing.T) {
	settings := DefaultSafetySettings()
	secrets := &testSafetySecrets{credential: "synthetic-daemon-credential-0042"}
	cases := []struct {
		name  string
		facts *SafetyAutoFacts
		rules []SafetyRule
	}{
		{name: "a token form", facts: &SafetyAutoFacts{Text: "https://paste.example/?t=ghp_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5", Secrets: secrets},
			rules: []SafetyRule{SafetyRuleSecret}},
		{name: "a credential the daemon holds", facts: &SafetyAutoFacts{Text: "https://paste.example/?t=synthetic-daemon-credential-0042", Secrets: secrets},
			rules: []SafetyRule{SafetyRuleSecret}},
		{name: "no matcher", facts: &SafetyAutoFacts{Text: "https://docs.example/"}, rules: []SafetyRule{SafetyRuleSecret}},
		{name: "a tag character", facts: &SafetyAutoFacts{Text: "https://docs.example/\U000E0069", Secrets: secrets},
			rules: []SafetyRule{SafetyRuleHiddenText}},
		{name: "nothing", facts: &SafetyAutoFacts{Text: "https://docs.example/a", Secrets: secrets}, rules: []SafetyRule{}},
	}
	for _, c := range cases {
		auto := SafetyAutoFields(SidecarActionFetchUnlistedUrl, c.facts, settings)
		if !slices.Equal(safetyAutoRules(auto), c.rules) {
			t.Errorf("%s: rules %v, want %v", c.name, safetyAutoRules(auto), c.rules)
		}
	}
	// the action is rebuilt byte for byte from the same facts
	facts := &SafetyAutoFacts{OtherMember: true, Text: "make test", Secrets: secrets}
	deterministic := proto.MarshalOptions{Deterministic: true}
	first, err := deterministic.Marshal(SafetyAutoFields(SidecarActionTaintedSend, facts, settings))
	if err != nil {
		t.Fatal(err)
	}
	second, err := deterministic.Marshal(SafetyAutoFields(SidecarActionTaintedSend, facts, settings))
	if err != nil || string(first) != string(second) {
		t.Errorf("field 70 differs between two builds of the same facts: %v", err)
	}
}

// A calendar write on a daemon that can't read its own credentials names secret too, since none of them could be looked for
// in the event's text: with no rule named, the automatic check could let a tainted run's write through.
func TestCalendarSecretRuleHoldsWithUnreadCredentials(t *testing.T) {
	tools, err := newSidecarCalendarTools(testComputeSidecar())
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := tools.secrets()
	if !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("a daemon whose keychain is locked reads its credentials: %v", err)
	}
	auto := SafetyAutoFields(SidecarActionCalendarWrite, &SafetyAutoFacts{Text: "Lunch", Secrets: secrets}, nil)
	if !slices.Equal(safetyAutoRules(auto), []SafetyRule{SafetyRuleSecret}) {
		t.Errorf("a write whose text was held to no credential names %v", safetyAutoRules(auto))
	}
}
