//go:build !ios_extension && !sidecar_http

// What the device asks of the broker for a search (DESIGN-COMPUTE §21.5, §21.8, §14.3; SRCH-M13-02): whether it takes
// this device's searches, GET compute/v1/search/admission, before a query leaves; the authorization's admission, POST
// compute/v1/search/authorize; and the day's outcomes, POST compute/v1/search/outcomes, over the device's broker
// transport (INFER's ComputeServiceClient: the compute audience's service token with the ClientKey's DPoP proof,
// deterministic protobuf bodies, the broker's JSON refusals, QD-1246).
//
// WebSearchBroker is the seam: webSearchComputeBroker on a Sidecar, and a test's own over the fakes. Its refusals are
// the broker's codes, which webSearchBrokerRefusal turns into the search's: search_off, insufficient_quota,
// rate_limited (with its retry time), payee_refused, capacity and catalog_stale; any other code reads as capacity, and a
// request that never reached the broker, or whose answer was lost, as an error with no code, which the client asks
// again with the same bytes. The broker sees what the request carries and nothing else: never a payee, a nonce, a query
// or a result.

package sidecar

import (
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// The routes, from the broker's base url.
const (
	webSearchAdmissionPath = "/v1/search/admission"
	webSearchAuthorizePath = "/v1/search/authorize"
	webSearchOutcomesPath  = "/v1/search/outcomes"
)

// search_off's reason where one engine alone is closed, by an operator, by the engine's gate or since the signer pays it
// no more: the next engine may take over (websearch_engine.go). An identifier of the broker's refusals.
const WebSearchReasonEngine = "engine"

// The broker's admission of search authorizations, and its intake of outcomes. Safe for concurrent use.
type WebSearchBroker interface {
	// GET compute/v1/search/admission: nil where the broker takes this device's searches, its web search clause accepted
	// among the rest, or the broker's refusal, a *ComputeServiceError. It holds and signs nothing.
	CheckAdmission(ctx context.Context) error
	// POST compute/v1/search/authorize: the sealed authorization, or the broker's refusal, a *ComputeServiceError.
	Authorize(ctx context.Context, request *protocol.ComputeSearchAuthorizeRequest) (*protocol.ComputeSearchAuthorizeResponse, error)
	// POST compute/v1/search/outcomes: nil once the broker took them.
	ReportOutcomes(ctx context.Context, request *protocol.ComputeSearchOutcomesRequest) error
}

// A Sidecar's broker, through its compute service client, read at use.
type webSearchComputeBroker struct {
	sidecar *Sidecar
}

// See WebSearchBroker.
func (self *webSearchComputeBroker) CheckAdmission(ctx context.Context) error {
	client, err := self.sidecar.ComputeServiceClient()
	if err != nil {
		return err
	}
	return client.Get(ctx, webSearchAdmissionPath, nil, 0)
}

// See WebSearchBroker.
func (self *webSearchComputeBroker) Authorize(ctx context.Context, request *protocol.ComputeSearchAuthorizeRequest) (*protocol.ComputeSearchAuthorizeResponse, error) {
	client, err := self.sidecar.ComputeServiceClient()
	if err != nil {
		return nil, err
	}
	response := &protocol.ComputeSearchAuthorizeResponse{}
	if err := client.Post(ctx, webSearchAuthorizePath, request, response, 0); err != nil {
		return nil, err
	}
	return response, nil
}

// See WebSearchBroker.
func (self *webSearchComputeBroker) ReportOutcomes(ctx context.Context, request *protocol.ComputeSearchOutcomesRequest) error {
	client, err := self.sidecar.ComputeServiceClient()
	if err != nil {
		return err
	}
	return client.Post(ctx, webSearchOutcomesPath, request, nil, 0)
}

// The broker's codes a search answers as its own; the rest read as capacity.
var webSearchBrokerCodes = []string{
	WebSearchCodeSearchOff, WebSearchCodeInsufficientQuota, WebSearchCodeRateLimited, WebSearchCodePayeeRefused,
	WebSearchCodeCapacity, WebSearchCodeCatalogStale, WebSearchCodePaused,
}

// The broker's refusal as the search's, naming the clause not accepted, the pause, or the balance or the budget that ran
// out, and true; false for an error that is no refusal, a request that never reached the broker or an answer lost, which
// the client may ask again with the same bytes.
func webSearchBrokerRefusal(err error) (*WebSearchError, bool) {
	var refusal *ComputeServiceError
	if !errors.As(err, &refusal) {
		return nil, false
	}
	code := WebSearchCodeCapacity
	for _, known := range webSearchBrokerCodes {
		if refusal.Code == known {
			code = known
		}
	}
	message := "the broker refused the authorization"
	if code == WebSearchCodePaused {
		message = "Paid search is paused. Continue without web search."
	}
	if code == WebSearchCodeSearchOff && refusal.Reason == WebSearchOffReasonClause {
		message = "the network has not accepted the compute terms' web search clause; an Owner or Admin accepts it with ur compute terms accept"
	}
	if code == WebSearchCodeInsufficientQuota {
		switch {
		case refusal.Budget != "":
			message = fmt.Sprintf("the %s budget for the %s ran out", refusal.Budget, refusal.Period)
		case refusal.Reason == InferQuotaReasonBalance:
			message = "the compute balance ran out"
		case refusal.Reason != "":
			message += ": " + refusal.Reason
		}
	}
	return &WebSearchError{Code: code, Message: message, RetryAfter: refusal.RetryAfter, cause: err}, true
}
