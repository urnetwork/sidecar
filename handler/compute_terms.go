// GET and POST /compute/terms (DESIGN-COMPUTE §14.3, §21.9; BAL-M13-03): api's compute terms routes, registered with
// the api/compute frame (compute_api.go), which has checked by then that a GET comes from a member device, untagged,
// from a device of a network that keeps its own storage, for which api knows no member, or from the network's own
// credential, and that a POST comes from an Owner or an Admin on a person's surface (an untagged
// member device, neither an enclave nor admitted by a Delegation, or the network's credential), so no agent, MCP
// session, tagged sidecar or enclave accepts, and that a POST's body is a JSON object of bounded size with no query.
//
//	GET    the compute terms' version, the web search clause as this build publishes it, whole, every clause the
//	       network accepted, by whom and when, whether the caller may accept, and whether the broker says that the
//	       network's searches are open now, which is asked only once the clause published now is accepted:
//	       {"terms_version", "web_search_clause": {"version", "text"} or null, "accepted": [{"clause", "version",
//	       "member_id", "accept_time_ms"}], "may_accept", "search_open"}
//	POST   {"clause": "web_search", "version": <the version the person was shown>}, no other field: the clause accepted
//	       for the network into compute_terms and the broker's projection; answers as GET does, after it
//	refusal  400 bad_request for another clause or body; 409 terms_unpublished while this build publishes no clause,
//	         terms_changed where the version is not the one published now; 503 unavailable, with a retry, where the
//	         acceptance committed and the projection could not take it yet, which a retry writes
//
// The member ids a GET answers are the network's own members', which every member device holds in the config already;
// a time is Unix milliseconds. No acceptance is logged.

package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The terms routes' own refusals.
const (
	// No web search clause is published in this build: nothing to accept.
	ComputeApiRefusalTermsUnpublished = "terms_unpublished"
	// The version accepted is not the one published now: the person reads the new text and accepts again.
	ComputeApiRefusalTermsChanged = "terms_changed"
)

func init() {
	get, post := NewComputeTermsHandlers(nil, model.ComputeTermsWebSearchClause)
	RegisterComputeApiHandler(http.MethodGet, "/compute/terms", get)
	RegisterComputeApiHandler(http.MethodPost, "/compute/terms", post)
}

// The web search clause as an answer carries it.
type computeTermsClauseAnswer struct {
	Version int64  `json:"version"`
	Text    string `json:"text"`
}

// One accepted clause as an answer carries it.
type computeTermsAcceptedAnswer struct {
	Clause       string      `json:"clause"`
	Version      int64       `json:"version"`
	MemberId     operator.Id `json:"member_id"`
	AcceptTimeMs int64       `json:"accept_time_ms"`
}

// Both routes' answer.
type computeTermsAnswer struct {
	TermsVersion    int64                         `json:"terms_version"`
	WebSearchClause *computeTermsClauseAnswer     `json:"web_search_clause"`
	Accepted        []*computeTermsAcceptedAnswer `json:"accepted"`
	MayAccept       bool                          `json:"may_accept"`
	// may_accept is the caller's alone: here the owner accepts with their own sign-in, as they buy (compute_balance.go)
	OwnerSignIn bool `json:"owner_sign_in,omitempty"`
	SearchOpen  bool `json:"search_open"`
}

// Whether a network's searches are open now, by its id: controller.ComputeSearchOpen in production.
type computeTermsSearchOpen func(env operator.Env, ctx context.Context, networkId operator.Id) bool

// Whether view's network accepted the web search clause published now and open says that its searches are open. open is
// not asked before that, since its yes takes the acceptance for granted.
func (self computeTermsSearchOpen) of(env operator.Env, ctx context.Context, networkId operator.Id, view *controller.ComputeTermsView) bool {
	accepted := view.AcceptedClause(model.ComputeTermsClauseWebSearch)
	if view.WebSearchClause == nil || accepted == nil || accepted.TermsVersion != view.WebSearchClause.Version {
		return false
	}
	return self(env, ctx, networkId)
}

// The answer of view for caller, its searches open or not.
func computeTermsAnswerOf(view *controller.ComputeTermsView, caller *ComputeApiCaller, searchOpen bool) *computeTermsAnswer {
	answer := &computeTermsAnswer{
		TermsVersion: view.TermsVersion,
		Accepted:     []*computeTermsAcceptedAnswer{},
		MayAccept:    caller.hasRole(bridge.MemberRole_MEMBER_ROLE_OWNER, bridge.MemberRole_MEMBER_ROLE_ADMIN),
		OwnerSignIn:  caller.OwnerSignsIn(),
		SearchOpen:   searchOpen,
	}
	if clause := view.WebSearchClause; clause != nil {
		answer.WebSearchClause = &computeTermsClauseAnswer{Version: clause.Version, Text: clause.Text}
	}
	for _, terms := range view.Accepted {
		answer.Accepted = append(answer.Accepted, &computeTermsAcceptedAnswer{
			Clause: terms.Clause, Version: terms.TermsVersion, MemberId: terms.UserId, AcceptTimeMs: terms.AcceptTime.UnixMilli(),
		})
	}
	return answer
}

// The two routes' handlers over the ledger's settings, nil taking the defaults, and the web search clause as published
// asks it at each call: model.ComputeTermsWebSearchClause in production.
func NewComputeTermsHandlers(settings *model.ComputeLedgerSettings, published func() *model.ComputeTermsClauseText) (ComputeApiHandler, ComputeApiHandler) {
	return newComputeTermsHandlers(settings, published, controller.ComputeSearchOpen)
}

// NewComputeTermsHandlers with open in place of the broker's word.
func newComputeTermsHandlers(settings *model.ComputeLedgerSettings, published func() *model.ComputeTermsClauseText, open computeTermsSearchOpen) (ComputeApiHandler, ComputeApiHandler) {
	if settings == nil {
		settings = model.DefaultComputeLedgerSettings()
	}
	get := func(env operator.Env, ctx context.Context, caller *ComputeApiCaller, request *ComputeApiRequest) (any, error) {
		view, err := controller.ComputeTermsOf(env, ctx, caller.NetworkId, published())
		if err != nil {
			return nil, err
		}
		return computeTermsAnswerOf(view, caller, open.of(env, ctx, caller.NetworkId, view)), nil
	}
	post := func(env operator.Env, ctx context.Context, caller *ComputeApiCaller, request *ComputeApiRequest) (any, error) {
		body := struct {
			Clause  *string `json:"clause"`
			Version *int64  `json:"version"`
		}{}
		decoder := json.NewDecoder(bytes.NewReader(request.Body))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&body); err != nil || decoder.More() || body.Clause == nil || body.Version == nil ||
			*body.Clause != model.ComputeTermsClauseWebSearch || *body.Version <= 0 {
			return nil, computeApiRefusal(http.StatusBadRequest, ComputeApiRefusalBadRequest)
		}
		if caller.MemberId == nil {
			// a person's surface names its member; one that does not accepts nothing
			return nil, computeApiRefusal(http.StatusForbidden, ComputeApiRefusalRoleRequired)
		}
		clause := published()
		_, err := controller.ComputeAcceptSearchClause(env, ctx, settings, clause, &controller.ComputeSearchClauseAcceptRequest{
			NetworkId: caller.NetworkId, UserId: *caller.MemberId, Version: *body.Version,
		})
		switch {
		case errors.Is(err, controller.ErrComputeTermsUnpublished):
			return nil, computeApiRefusal(http.StatusConflict, ComputeApiRefusalTermsUnpublished)
		case errors.Is(err, controller.ErrComputeTermsChanged):
			return nil, computeApiRefusal(http.StatusConflict, ComputeApiRefusalTermsChanged)
		case errors.Is(err, controller.ErrComputeTermsUnprojected):
			retryAfterMs := settings.CapacityRetry.Milliseconds()
			return nil, &ComputeApiRefusal{Status: http.StatusServiceUnavailable, Code: ComputeApiRefusalUnavailable, RetryAfterMs: uint32(min(max(retryAfterMs, 0), int64(^uint32(0))))}
		case err != nil:
			return nil, err
		}
		view, err := controller.ComputeTermsOf(env, ctx, caller.NetworkId, clause)
		if err != nil {
			return nil, err
		}
		return computeTermsAnswerOf(view, caller, open.of(env, ctx, caller.NetworkId, view)), nil
	}
	return get, post
}
