//go:build !ios_extension && !sidecar_http && !js

// Kind 26's action (oauth_action.go; CONN-M13-08): the fields §16.3 and §25.10 name and no other, the body bound by its
// hash and shown whole and escaped, field 70's rules by the call alone, and the same call built byte for byte.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The daemon's credentials as a test fixes them: those that hold any of these.
type testServiceSecrets [][]byte

// See SafetySecretMatcher.
func (self testServiceSecrets) Matches(text []byte) bool {
	return slices.ContainsFunc(self, func(secret []byte) bool { return bytes.Contains(text, secret) })
}

// A ruled write of a policy's connection, whose body is a JSON object.
func testServiceWriteCall() *ServiceCall {
	return &ServiceCall{
		RepoId: Id{0x59, 0x59}, Label: "work", Service: "microsoft", Account: "person@mail.example", Method: "POST",
		Host: "graph.microsoft.example", Path: "/v1.0/me/notes", Query: "a=b%26c", Body: `{"title":"buy milk"}`, HasBody: true,
		Class: ServiceRuleWrite, Feature: "notes", Ruled: true,
	}
}

// The rules of field 70 stored.
func testServiceAutoRules(stored *StoredCanonicalAction) []SafetyRule {
	rules := []SafetyRule{}
	for _, rule := range stored.Action.GetAuto().GetRules() {
		rules = append(rules, SafetyRule(rule))
	}
	return rules
}

// Kind 26's fields: version 5's 3, 5, 48, 60 and 70 and no other; field 3 hashes exactly the body sent, the empty
// string's where there is none; the class is write or send, and any other call is refused; field 70's basis is taint,
// its rules those that follow from the call alone; the card shows the body whole, its hidden characters escaped; the
// same call builds the same bytes.
func TestServiceWriteActionFields(t *testing.T) {
	secrets := testServiceSecrets{[]byte("a-credential-the-daemon-holds")}
	build := func(edit func(call *ServiceCall), reasons ...RunTaintReason) (*StoredCanonicalAction, error) {
		call := testServiceWriteCall()
		if edit != nil {
			edit(call)
		}
		return ServiceWriteAction(&ServiceWriteActionArgs{Call: call, TaintReasons: reasons, Secrets: secrets})
	}
	must := func(edit func(call *ServiceCall), reasons ...RunTaintReason) *StoredCanonicalAction {
		t.Helper()
		stored, err := build(edit, reasons...)
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}
	stored := must(nil, RunTaintUntrustedData, "")
	action := stored.Action
	call := action.GetServiceCall()
	sum := sha256.Sum256([]byte(`{"title":"buy milk"}`))
	if SidecarActionKind(action.GetKind()) != SidecarActionServiceWrite || action.GetVersion() != canonicalActionVersionCompute ||
		!bytes.Equal(action.GetBodySha256(), sum[:]) || action.GetHost() != "graph.microsoft.example" ||
		!slices.Equal(action.GetTaintReasons(), []string{string(RunTaintUntrustedData)}) {
		t.Errorf("the action: %v", action)
	}
	if !bytes.Equal(call.GetConnection(), Id{0x59, 0x59}.Bytes()) || call.GetLabel() != "work" || call.GetService() != "microsoft" ||
		call.GetAccount() != "person@mail.example" || call.GetMethod() != "POST" || call.GetPath() != "/v1.0/me/notes" || call.GetQuery() != "a=b%26c" ||
		call.GetContentType() != "application/json" || call.GetBody() != `{"title":"buy milk"}` || call.GetClass() != approvalComputeServiceClassWrite ||
		call.GetFeature() != "notes" {
		t.Errorf("field 60: %v", call)
	}
	if action.GetAuto().GetBasis() != safetyAutoBasisTaint || len(action.GetAuto().GetRules()) != 0 {
		t.Errorf("field 70: %v", action.GetAuto())
	}
	if again := must(nil, RunTaintUntrustedData); !bytes.Equal(again.Bytes, stored.Bytes) {
		t.Error("the same call built other bytes")
	}
	if parsed, err := ParseStoredCanonicalAction(stored.Bytes); err != nil || parsed.Action.GetServiceCall().GetBody() != call.GetBody() {
		t.Errorf("the stored action: %v", err)
	}
	// a run whose reasons do not read is tainted all the same
	if reasons := must(nil).Action.GetTaintReasons(); !slices.Equal(reasons, []string{string(RunTaintFileMissing)}) {
		t.Errorf("no reasons: %v", reasons)
	}
	empty := sha256.Sum256(nil)
	if none := must(func(call *ServiceCall) { call.Body, call.HasBody = "", false }).Action; !bytes.Equal(none.GetBodySha256(), empty[:]) || none.GetServiceCall().GetContentType() != "" {
		t.Errorf("no body: %v", none)
	}

	for _, rules := range []struct {
		name string
		edit func(call *ServiceCall)
		want []SafetyRule
	}{
		{name: "a send", edit: func(call *ServiceCall) { call.Class = ServiceRuleSend }, want: []SafetyRule{SafetyRuleReachesPeople}},
		{name: "a call no rule classes", edit: func(call *ServiceCall) { call.Class, call.Feature, call.Ruled = ServiceRuleSend, "", false },
			want: []SafetyRule{SafetyRuleReachesPeople, SafetyRuleUnclassified}},
		{name: "a person's own definition's", edit: func(call *ServiceCall) {
			call.Service, call.Class, call.Feature, call.Ruled, call.OwnDefinition = ServiceCustomId, ServiceRuleSend, "", false, true
		}, want: []SafetyRule{SafetyRuleReachesPeople, SafetyRuleUnclassified, SafetyRuleOwnDefinition}},
		{name: "a credential in the body", edit: func(call *ServiceCall) { call.Body = `{"a":"a-credential-the-daemon-holds"}` }, want: []SafetyRule{SafetyRuleSecret}},
		{name: "a credential in the query, encoded", edit: func(call *ServiceCall) { call.Query = "q=a%2Dcredential-the-daemon-holds" }, want: []SafetyRule{SafetyRuleSecret}},
		{name: "a token form in the path", edit: func(call *ServiceCall) { call.Path = "/v1.0/ghp_" + strings.Repeat("aB3dE6gH9", 4) }, want: []SafetyRule{SafetyRuleSecret}},
		// §37.20: the person's own answer, never the classifier's
		{name: "a value only the person holds", edit: func(call *ServiceCall) { call.Body = `{"a":"⟦ask:password:GitHub⟧"}` }, want: []SafetyRule{SafetyRuleSecret}},
		{name: "a saved value", edit: func(call *ServiceCall) { call.Body = `{"a":"⟦secret:registry⟧"}` }, want: []SafetyRule{SafetyRuleSecret}},
		{name: "hidden text in the body", edit: func(call *ServiceCall) { call.Body = "{\"a\":\"x\u202ey\"}" }, want: []SafetyRule{SafetyRuleHiddenText}},
		{name: "hidden text in the query", edit: func(call *ServiceCall) { call.Query = "q=%E2%80%AEx" }, want: []SafetyRule{SafetyRuleHiddenText}},
	} {
		if got := testServiceAutoRules(must(rules.edit, RunTaintUntrustedData)); !slices.Equal(got, rules.want) {
			t.Errorf("%s: %v, want %v", rules.name, got, rules.want)
		}
	}
	// with no matcher the secret rule holds
	blind, err := ServiceWriteAction(&ServiceWriteActionArgs{Call: testServiceWriteCall()})
	if err != nil || !slices.Equal(testServiceAutoRules(blind), []SafetyRule{SafetyRuleSecret}) {
		t.Errorf("no matcher: %v %v", err, testServiceAutoRules(blind))
	}

	for _, refused := range []struct {
		name string
		edit func(call *ServiceCall)
	}{
		{name: "a read", edit: func(call *ServiceCall) { call.Class = ServiceRuleRead }},
		{name: "a typed path", edit: func(call *ServiceCall) { call.Class = ServiceRuleTyped }},
		{name: "a refused path", edit: func(call *ServiceCall) { call.Class = ServiceRuleRefused }},
		{name: "a body past the card", edit: func(call *ServiceCall) { call.Body = strings.Repeat("a", 32*1024+1) }},
		{name: "a host that is not in its one form", edit: func(call *ServiceCall) { call.Host = "Graph.example" }},
	} {
		if _, err := build(refused.edit); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("%s: %v", refused.name, err)
		}
	}
	for _, args := range []*ServiceWriteActionArgs{nil, {}} {
		if _, err := ServiceWriteAction(args); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("no call: %v", err)
		}
	}

	card := testComputeRender(t, must(func(call *ServiceCall) {
		call.Class = ServiceRuleSend
		call.Body = "{\"a\":\"x\u202ey\u200b\"}"
	}), testComputeDisclosures()).Text()
	for _, shown := range []string{"Send POST https://graph.microsoft.example/v1.0/me/notes?a=b%26c through connection work to microsoft as person@mail.example",
		"it reaches other people", "the whole body the call sends"} {
		if !strings.Contains(card, shown) {
			t.Errorf("the card shows no %q: %s", shown, card)
		}
	}
	if strings.ContainsAny(card, "\u202e\u200b") {
		t.Errorf("the card shows hidden characters as they are: %q", card)
	}
}
