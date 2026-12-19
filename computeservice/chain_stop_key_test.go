// Verify that a pending clear names the two operators and distinct
// key identities that actually approved the same active payment stop.
package computeservice

import (
	"bytes"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/model"
)

// Removing the first operator or rotating its key in place retires
// the first approval. The next eligible signer starts a fresh pair.
func TestChainStopFirstApprovalKeepsItsKey(t *testing.T) {
	for _, removed := range []bool{false, true} {
		now := time.Date(2026, 12, 1, 2, 3, 4, 0, time.UTC)
		set := now.Add(-time.Minute)
		before := [32]byte{1}
		keys := &ComputeChainOperators{window: time.Hour, operators: map[string]*computeChainOperator{
			"first":  {digest: before},
			"second": {digest: [32]byte{2}},
		}}
		state := &model.ComputeChainStopState{Revision: 1, IncidentId: "incident", SetTime: &set}
		sign := func(by string) {
			t.Helper()
			clear := &ComputeChainClear{By: by, IncidentId: state.IncidentId, Signed: now}
			if ok, err := keys.approve(state, clear, now); !ok || err != nil {
				t.Fatalf("removed %v signer %s returned %v, %v", removed, by, ok, err)
			}
			now = now.Add(time.Second)
		}
		sign("first")
		replacement := &computeChainOperator{digest: [32]byte{3}}
		if removed {
			delete(keys.operators, "first")
		} else {
			keys.operators["first"].digest = replacement.digest
		}
		if !bytes.Equal(state.FirstKey, before[:]) {
			t.Fatal("changing the roster changed the pending approval")
		}
		sign("second")
		if state.Revision != 1 || state.FirstBy != "second" || state.SecondBy != "" || !bytes.Equal(state.FirstKey, keys.operators["second"].digest[:]) {
			t.Fatalf("retired signer counted after removal %v", removed)
		}
		if removed {
			keys.operators["first"] = replacement
		}
		sign("first")
		if state.Revision != 2 || state.FirstBy != "second" || state.SecondBy != "first" {
			t.Fatalf("fresh approval pair refused after removal %v", removed)
		}
	}
}

// A second name for the same current key cannot fill the second seat.
// A refusal must preserve the first approval for a distinct operator.
func TestChainStopSameKeyCannotClear(t *testing.T) {
	now := time.Date(2026, 12, 1, 2, 3, 4, 0, time.UTC)
	set := now.Add(-time.Minute)
	digest := [32]byte{1}
	keys := &ComputeChainOperators{window: time.Hour, operators: map[string]*computeChainOperator{
		"one":   {digest: digest},
		"alias": {digest: digest},
		"other": {digest: [32]byte{2}},
	}}
	state := &model.ComputeChainStopState{Revision: 1, IncidentId: "incident", SetTime: &set}
	clear := &ComputeChainClear{By: "one", IncidentId: "incident", Signed: now}
	if ok, err := keys.approve(state, clear, now); !ok || err != nil {
		t.Fatal("missing first approval", err)
	}
	clear.By = "alias"
	if ok, err := keys.approve(state, clear, now); ok || err == nil || state.Revision != 1 || state.FirstBy != "one" || state.SecondBy != "" || !bytes.Equal(state.FirstKey, digest[:]) {
		t.Fatal("duplicate key changed the stop")
	}
	clear.By = "other"
	if ok, err := keys.approve(state, clear, now); !ok || err != nil || state.Revision != 2 || state.FirstBy != "one" || state.SecondBy != "other" {
		t.Fatal("distinct signer could not complete the pending clear", err)
	}
}
