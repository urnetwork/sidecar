package controller

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/model"
)

// The host's terms time puts the expiry in force for whoever reads the settings through it, a source that names none
// keeps the rule off, settings that name their own keep it, and a removed install leaves a later one in place.
func TestComputeCreditTermsComeFromTheHost(t *testing.T) {
	defer computeCreditTermsSource.Store(computeCreditTermsSource.Load())
	computeCreditTermsSource.Store(nil)
	settings := model.DefaultComputeLedgerSettings()
	if ComputeCreditTermsOf(settings) != settings {
		t.Fatal("a process whose host installs nothing changed the settings")
	}
	var published *time.Time
	remove := InstallComputeCreditTerms(func() *time.Time { return published })
	if ComputeCreditTermsOf(settings).CreditExpiryInForce() {
		t.Fatal("the rule is in force before the terms are published")
	}
	terms := time.Date(2027, time.January, 1, 0, 0, 0, 0, time.UTC)
	published = &terms
	if inForce := ComputeCreditTermsOf(settings); !inForce.CreditExpiryInForce() || !inForce.CreditExpiryFloor().Equal(terms.AddDate(1, 0, 0)) {
		t.Fatalf("the published terms are not in force: %v", inForce.CreditExpiryFloor())
	}
	if settings.CreditExpiryTermsTime != nil {
		t.Fatal("the shared settings were changed")
	}
	own := terms.AddDate(-1, 0, 0)
	settings.CreditExpiryTermsTime = &own
	if ComputeCreditTermsOf(settings) != settings {
		t.Fatal("settings that name their own terms took the host's")
	}
	settings.CreditExpiryTermsTime = nil
	removeLater := InstallComputeCreditTerms(func() *time.Time { return &terms })
	remove()
	if !ComputeCreditTermsOf(settings).CreditExpiryInForce() {
		t.Fatal("removing an earlier install took the later one")
	}
	removeLater()
	if ComputeCreditTermsOf(settings).CreditExpiryInForce() {
		t.Fatal("a removed install is still read")
	}
}
