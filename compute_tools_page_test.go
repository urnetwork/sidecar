//go:build js && !ios_extension && !sidecar_http

package sidecar

import (
	"slices"
	"strings"
	"testing"
)

// An agent in a browser has the three compute tools, by the sources every Sidecar's Harness is built with. A browser
// keeps no budget ledger, so the balance tool says that what is left isn't known, and names no figure of the network's;
// and nothing on this leg tells what is left behind the tools' back.
func TestComputeToolsInABrowser(t *testing.T) {
	if computeRegisteredBudgetLeftSource() != nil {
		t.Error("a browser has a budget ledger")
	}
	registered := slices.IndexFunc(harnessSourcesRegistrations, func(registration *harnessSourcesRegistration) bool {
		return registration.name == computeHarnessSourcesName
	})
	if registered < 0 {
		t.Fatal("the compute tools have no sources on this leg")
	}
	sources := installHarnessSources(&Sidecar{}, harnessSourcesRegistrations[registered:registered+1])
	harness := &Harness{purchases: sources.Purchases, budgetRaiser: sources.BudgetRaiser}
	for _, name := range []string{HarnessToolComputeBalance, HarnessToolComputeSpend, HarnessToolComputeBudgetRaise} {
		spec := harnessToolSpecs[name]
		if spec == nil || !slices.Contains(spec.Profiles, HarnessProfileLocal) {
			t.Fatalf("%s isn't among this leg's tools", name)
		}
		if tool, err := spec.New(harness); err != nil || tool.Name() != name {
			t.Errorf("%s: %v", name, err)
		}
	}
	answer, err := NewComputeTools(newTestComputeToolHost(t, ComputeAccountStateActive)).BalanceAnswer(t.Context(), NewId(), &HarnessBudget{RunNanoUsd: 2_000_000_000})
	if err != nil {
		t.Fatal(err)
	}
	text := answer.ModelText()
	if answer.LeftKnown || !strings.Contains(text, "Your budget for the run: $2.00, what is left is not known on this device.") ||
		!strings.Contains(text, "Your budget for the day: not known on this device.") || strings.Contains(text, "987") {
		t.Errorf("left known %t: %s", answer.LeftKnown, text)
	}
}
