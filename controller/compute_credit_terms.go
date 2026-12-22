// When the credit-expiry terms take effect (DESIGN-COMPUTE.md §48.7, D-TIER-39), as this process's host reads it: the
// balance route shows a balance's date by it and compute_credit_expiry sends its notices and lapses by it, so what a
// person is told and what the job does never come from two places. The owner sets it once the terms are published; until
// then nothing is installed or the source answers nil, and the rule stays off.

package controller

import (
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/model"
)

// Answers the terms' effective time, nil while none are published. Read on each use, since a host rereads its config.
type ComputeCreditTermsSource func() *time.Time

// What the newest install gave.
var computeCreditTermsSource atomic.Pointer[ComputeCreditTermsSource]

// Installs the host's source. Answers what removes it, which leaves a later install in place.
func InstallComputeCreditTerms(source ComputeCreditTermsSource) func() {
	installed := &source
	computeCreditTermsSource.Store(installed)
	return func() {
		computeCreditTermsSource.CompareAndSwap(installed, nil)
	}
}

// settings with the host's terms time, or settings itself where they name their own or the host names none.
func ComputeCreditTermsOf(settings *model.ComputeLedgerSettings) *model.ComputeLedgerSettings {
	source := computeCreditTermsSource.Load()
	if settings.CreditExpiryTermsTime != nil || source == nil || *source == nil {
		return settings
	}
	terms := (*source)()
	if terms == nil {
		return settings
	}
	inForce := *settings
	inForce.CreditExpiryTermsTime = terms
	return &inForce
}
