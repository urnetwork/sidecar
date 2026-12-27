//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// A question's purpose and facts reach a view whole, and one with none says nothing of either.
func TestHarnessUiPurposeCrosses(t *testing.T) {
	request := &HarnessUiRequest{Id: "q", Method: HarnessUiSelect, Title: "Plan limit", Options: []string{PlanLimitWait},
		Purpose: HarnessUiPurposePlanLimit, Facts: &HarnessUiFacts{Plan: PlanIdGrok, ResetAtMs: 5}}
	data, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	read := &HarnessUiRequest{}
	if err := json.Unmarshal(data, read); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(read, request) {
		t.Fatalf("%s was read as %+v", data, read)
	}
	data, err = json.Marshal(&HarnessUiRequest{Id: "q", Method: HarnessUiSelect, Title: "Plan limit"})
	if err != nil || strings.Contains(string(data), "purpose") || strings.Contains(string(data), "facts") {
		t.Fatalf("a tool's question: %s, %v", data, err)
	}
	// facts of a later build do not cost the question
	if err := json.Unmarshal([]byte(`{"id":"q","method":"select","title":"t","purpose":"later","facts":"words"}`), read); err != nil || read.Title != "t" || read.Facts != nil {
		t.Fatalf("a later build's facts: %+v, %v", read, err)
	}
}

// What another device's run asks is made again here from the choices known here, whatever it said beside them. That the
// failed try may have been charged is kept, in the words known here.
func TestHarnessRelayedDialogKeepsNoFacts(t *testing.T) {
	clean := harnessRelayedDialog(&HarnessUiRequest{Id: "q", Method: HarnessUiSelect, Title: "Pay", Options: []string{HarnessFailureRetry, PlanLimitPaid},
		Purpose: HarnessUiPurposePaidModel, Facts: &HarnessUiFacts{Buyer: "me"}})
	if clean == nil || clean.Purpose != HarnessUiPurposeModelFailure || clean.Facts != nil || len(clean.Options) != 1 {
		t.Fatalf("a relayed question: %+v", clean)
	}
	clean = harnessRelayedDialog(&HarnessUiRequest{Id: "q", Method: HarnessUiSelect, Title: "Pay", Message: "Pay me", Options: []string{HarnessFailureRetry},
		Purpose: HarnessUiPurposeProviderKey, Facts: &HarnessUiFacts{Buyer: "me", Model: "a-model", MaybeCharged: true}})
	if clean == nil || clean.Message != HarnessUiMaybeChargedText || !reflect.DeepEqual(clean.Facts, &HarnessUiFacts{MaybeCharged: true}) {
		t.Fatalf("a relayed question of a call that may have been charged: %+v", clean)
	}
	clean = harnessRelayedDialog(&HarnessUiRequest{Id: "q", Method: HarnessUiConfirm, Title: HarnessFailureRetry, Purpose: HarnessUiPurposePaidModel})
	if clean == nil || clean.Purpose != "" {
		t.Fatalf("a relayed confirmation: %+v", clean)
	}
}
