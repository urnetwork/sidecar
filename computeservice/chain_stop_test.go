// The durable stop's fail-closed reads and time and identity checks without any live operators.
package computeservice

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/model"
)

// An absent primary is a pause even when a caller ignores the error.
func TestChainStopUnreadableIsStopped(t *testing.T) {
	for _, s := range []*ComputeChainStop{nil, NewComputeChainStop(nil)} {
		stopped, err := s.Standing(t.Context())
		if !stopped || !errors.Is(err, model.ErrComputeChainStopUnreadable) {
			t.Fatalf("stopped=%t err=%v", stopped, err)
		}
	}
}

// Refuse before reaching the store if either the operator or the reason is absent.
func TestChainStopAsksForAReason(t *testing.T) {
	for by, reason := range map[string]string{"": "unsupported payment", "operator": " ", "another": "bad\nreason"} {
		if _, err := NewComputeChainStop(nil).Set(t.Context(), by, reason); err == nil || errors.Is(err, model.ErrComputeChainStopUnreadable) {
			t.Fatalf("invalid stop %q %q reached the store", by, reason)
		}
	}
}

// Only two current, different operators, both within the window, can advance one stopped revision.
func TestChainStopClearNeedsTwo(t *testing.T) {
	now := time.Date(2026, 12, 1, 2, 3, 4, 0, time.UTC)
	set := now.Add(-2 * time.Hour)
	keys := &ComputeChainOperators{window: time.Hour, operators: map[string]*computeChainOperator{
		"one": {digest: [32]byte{1}},
		"two": {digest: [32]byte{2}},
	}}
	state := &model.ComputeChainStopState{Revision: 1, IncidentId: "incident", SetTime: &set}
	sign := func(by string, incident string, when time.Time, want bool) {
		t.Helper()
		ok, err := keys.approve(state, &ComputeChainClear{By: by, IncidentId: incident, Signed: when}, now)
		if ok != want || (err == nil) != want {
			t.Fatalf("%s %s at %v got %v %v", by, incident, when, ok, err)
		}
	}
	sign("one", "old", now, false)
	sign("one", "incident", set, false)
	sign("one", "incident", now.Add(time.Second), false)
	sign("one", "incident", now, true)
	sign("one", "incident", now, false)
	now = now.Add(time.Hour + time.Second)
	sign("two", "incident", now, true)
	if state.Revision != 1 || state.FirstBy != "two" {
		t.Fatal("expired clear counted")
	}
	keys.operators["two"].digest = [32]byte{3}
	sign("one", "incident", now, true)
	if state.Revision != 1 || state.FirstBy != "one" {
		t.Fatal("revoked key counted")
	}
	sign("two", "incident", now, true)
	if state.Revision != 2 || state.SecondBy != "two" {
		t.Fatal("two different approvals failed")
	}
	sign("two", "incident", now, false)
}
