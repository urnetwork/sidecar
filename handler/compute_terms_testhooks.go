//go:build sidecar_testhooks

// A private test deployment supplies a clause to the real compute terms routes.

package handler

import (
	"context"
	"net/http"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

// InstallComputeTermsPublicationForTest publishes a synthetic web-search clause
// for a serial test's lifetime. The API mount, caller checks and ledger writes
// use the normal handlers. Restore after the test's API has stopped.
func InstallComputeTermsPublicationForTest(settings *model.ComputeLedgerSettings, clause model.ComputeTermsClauseText) func() {
	return installComputeTermsPublicationForTest(settings, func() *model.ComputeTermsClauseText { return &clause }, controller.ComputeSearchOpen)
}

// InstallComputeTermsSearchOpenForTest publishes clause as InstallComputeTermsPublicationForTest does, with open in
// place of the broker's word on whether a network's searches are open.
func InstallComputeTermsSearchOpenForTest(settings *model.ComputeLedgerSettings, clause model.ComputeTermsClauseText, open func() bool) func() {
	return installComputeTermsPublicationForTest(settings, func() *model.ComputeTermsClauseText { return &clause },
		func(operator.Env, context.Context, operator.Id) bool { return open() })
}

// InstallNoComputeTermsPublicationForTest publishes no clause, whatever text
// this build carries, as InstallComputeTermsPublicationForTest does one.
func InstallNoComputeTermsPublicationForTest(settings *model.ComputeLedgerSettings) func() {
	return installComputeTermsPublicationForTest(settings, func() *model.ComputeTermsClauseText { return nil }, controller.ComputeSearchOpen)
}

func installComputeTermsPublicationForTest(settings *model.ComputeLedgerSettings, published func() *model.ComputeTermsClauseText, open computeTermsSearchOpen) func() {
	get, post := newComputeTermsHandlers(settings, published, open)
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
