//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"strings"
	"testing"
)

// Every rule §27.7 numbers has its words, and every reason that asks has its words.
func TestSafetyRenderWordsEveryRuleAndReason(t *testing.T) {
	for rule := range safetyRuleNames {
		if words := SafetyRuleWords(uint32(rule)); words == "" || strings.HasPrefix(words, "rule ") {
			t.Errorf("rule %s has no words", rule)
		}
	}
	if words := SafetyRuleWords(uint32(SafetyRuleUntrustedTarget)); words != "the action's target may have been copied from untrusted text" {
		t.Errorf("untrusted_target reads %q", words)
	}
	if SafetyRuleWords(99) != "rule 99" {
		t.Errorf("an unknown rule reads %q", SafetyRuleWords(99))
	}
	for reason := range safetyReasonNames {
		if reason != SafetyReasonClean && safetyReasonText(uint32(reason)) == "" {
			t.Errorf("reason %s has no words", reason)
		}
	}
	if safetyRenderReasonNotAcknowledged != uint32(SafetyReasonNotAcknowledged) {
		t.Fatal("the card's not_acknowledged is not §27.6's")
	}
	if safetyReasonName(uint32(SafetyReasonClean)) != "clean" {
		t.Fatal("clean does not read as clean")
	}
}

// The card of a request the check sent to the person: the check did not approve it, field 70's rules in words, the
// reason on the running device alone, and the offer where the reason is not_acknowledged; an untainted request, or one
// without field 70, has no such card. The render's text carries it.
func TestSafetyAskCardOnTheApprovalCard(t *testing.T) {
	_, _, request := testSafetyFetchRequest(t, "docs.example")
	request.Action.Action.Auto.Rules = []uint32{uint32(SafetyRuleSecret), uint32(SafetyRuleHiddenText)}
	elsewhere := SafetyAskCardOf(request, uint32(SafetyReasonNotAcknowledged), false)
	if elsewhere == nil || elsewhere.Text != SafetyAskCardText || len(elsewhere.Rules) != 2 ||
		elsewhere.Rules[0] != SafetyRuleWords(uint32(SafetyRuleSecret)) || elsewhere.Reason != "" || elsewhere.Offer != "" {
		t.Fatalf("the card on another device %+v", elsewhere)
	}
	running := SafetyAskCardOf(request, uint32(SafetyReasonNotAcknowledged), true)
	if running.Reason != safetyReasonText(uint32(SafetyReasonNotAcknowledged)) || running.Offer != SafetyAutoOfferText ||
		running.OfferDisclosureId != "approvals:auto" {
		t.Fatalf("the card on the running device %+v", running)
	}
	if injected := SafetyAskCardOf(request, uint32(SafetyReasonInjection), true); injected.Offer != "" || injected.Reason == "" {
		t.Fatalf("an injection's card %+v", injected)
	}
	lines := strings.Join(running.Lines(), "\n")
	for _, want := range []string{
		"  your automatic check did not approve this",
		"  it always asks you when what would leave looks like a secret; it holds hidden characters",
		"  why: you have not acknowledged approvals:auto",
		"  Let the check decide these: read approvals:auto and acknowledge it (ur disclosures ack approvals:auto)",
	} {
		if !strings.Contains(lines, want) {
			t.Fatalf("the card's lines lack %q:\n%s", want, lines)
		}
	}

	render := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: request, AutoReason: uint32(SafetyReasonInjection), RunningDevice: true})
	if render.Compute.Auto == nil || !strings.Contains(render.Text(), "  your automatic check did not approve this\n") ||
		!strings.Contains(render.Text(), "  why: "+safetyReasonText(uint32(SafetyReasonInjection))) {
		t.Fatalf("the render's text:\n%s", render.Text())
	}

	request.Request.Tainted = false
	if card := SafetyAskCardOf(request, 0, true); card != nil {
		t.Fatalf("an untainted request's card %+v", card)
	}
	request.Request.Tainted = true
	request.Action.Action.Auto = nil
	if card := SafetyAskCardOf(request, 0, true); card != nil {
		t.Fatalf("a request without field 70's card %+v", card)
	}
}
