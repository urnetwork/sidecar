//go:build sidecar_testhooks

package fault

// FS-99's cards case on T2 (fs99_cards_evs.go): the row's format-2 case under the explorer's seeds, and its mutant.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestFs99Cards(t *testing.T) {
	RunRow(t, "FS-99", "cards", nil)
}

// §7.8's directory rule gone: where X's tokens carry what its client asks for, evs takes its ERASE of A's card's keys,
// and the case fails at that step.
func TestFs99CardsMutantExchangeMintingXAdminFails(t *testing.T) {
	ctx := t.Context()
	net := sidecartest.NewNet(ctx, nil)
	defer net.Close()
	settings := DefaultFs99CardsSettings()
	settings.Mutant = true
	schedule := Fs99CardsOnEvsOf(net, settings)
	schedule.Id = "FS-99's cards mutant"
	result := Run(ctx, schedule, net)
	if result.Err == nil {
		t.Fatal("the mutant passed")
	}
	if !strings.Contains(result.Err.Error(), "was not refused") {
		t.Fatalf("the mutant failed elsewhere: %v", result.Err)
	}
}

// The schedule's oracle rejects committed work attributed to another request
// even after the original actions and checks have all succeeded.
func TestFs99CardsErasureAuthorityRejectsAnUnexpectedRequest(t *testing.T) {
	ctx := t.Context()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	schedule, state := newFs99CardsSchedule(net, nil)
	mismatchStep := len(schedule.Steps)
	schedule.Steps = append(schedule.Steps, &Step{Actor: "check", Action: func(_ context.Context, _ *Net) error {
		if state.revocation == nil {
			return errors.New("the revocation was not observed")
		}
		expected := *state.revocation
		expected.RequestId = sidecar.NewId()
		state.revocation = &expected
		return nil
	}})
	result := Run(ctx, schedule, net)
	if result.FailedStep != mismatchStep || len(result.Violations) != 1 ||
		result.Violations[0].Invariant != "FI-25/erasers" ||
		!strings.Contains(result.Violations[0].Err.Error(), "not the request's by its runner") {
		t.Fatalf("the request mismatch was not caught by the erasure invariant: %v", result.Err)
	}
}
