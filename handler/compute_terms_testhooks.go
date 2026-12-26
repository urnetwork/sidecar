//go:build sidecar_testhooks

// A private test deployment supplies a clause to the real compute terms routes.

package handler

import (
	"net/http"

	"github.com/urnetwork/sidecar/model"
)

// InstallComputeTermsPublicationForTest publishes a synthetic web-search clause
// for a serial test's lifetime. The API mount, caller checks and ledger writes
// use the normal handlers. Restore after the test's API has stopped.
func InstallComputeTermsPublicationForTest(settings *model.ComputeLedgerSettings, clause model.ComputeTermsClauseText) func() {
	return installComputeTermsPublicationForTest(settings, func() *model.ComputeTermsClauseText { return &clause })
}

// InstallNoComputeTermsPublicationForTest publishes no clause, whatever text
// this build carries, as InstallComputeTermsPublicationForTest does one.
func InstallNoComputeTermsPublicationForTest(settings *model.ComputeLedgerSettings) func() {
	return installComputeTermsPublicationForTest(settings, func() *model.ComputeTermsClauseText { return nil })
}

func installComputeTermsPublicationForTest(settings *model.ComputeLedgerSettings, published func() *model.ComputeTermsClauseText) func() {
	get, post := NewComputeTermsHandlers(settings, published)
	getKey := computeApiRouteKey(http.MethodGet, "/compute/terms")
	postKey := computeApiRouteKey(http.MethodPost, "/compute/terms")
	computeApiStateLock.Lock()
	previousGet, previousPost := computeApiHandlers[getKey], computeApiHandlers[postKey]
	computeApiHandlers[getKey], computeApiHandlers[postKey] = get, post
	computeApiStateLock.Unlock()
	return func() {
		computeApiStateLock.Lock()
		defer computeApiStateLock.Unlock()
		computeApiHandlers[getKey], computeApiHandlers[postKey] = previousGet, previousPost
	}
}
