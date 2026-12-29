//go:build !ios_extension && !sidecar_http

// The compute terms on the device (DESIGN-COMPUTE §14.3, §15.1, §15.3, §21.9; BAL-M13-03): GET and POST
// api/compute/terms on SidecarApi, and the compute client's Terms and AcceptTerms over them, which `ur compute terms`
// (through the daemon's compute.terms methods, compute_daemon_terms.go) and the sdk's Compute().Terms() and
// AcceptTerms(version) call:
//
//	GET  /compute/terms   the compute terms' version, the web search clause as the server publishes it now, whole,
//	                      every clause the network accepted, by whom and when, whether this caller may accept, and
//	                      whether the service takes the network's searches now
//	POST /compute/terms   {"clause": "web_search", "version"}: the clause accepted for the network at the version
//	                      the person was shown, answered as GET is after it
//
// Accepting is an Owner's or an Admin's act after the clause's whole text was shown to them: on /dev/tty by `ur compute
// terms accept`, or in the apps' compute settings; never an agent's, an MCP tool's or a run's. The server holds the
// caller to its role and the version to the one published now (terms_changed); the client only refuses what no route
// could take. The clause's text reaches a terminal and an app's screen whole, so an answer whose text holds a control
// character other than a line break or a tab, or passes ComputeClientSettings.TermsTextMaxByteCount, is refused whole.
// Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The routes, as errors name them.
const (
	computeTermsRoute       = "GET /compute/terms"
	computeAcceptTermsRoute = "POST /compute/terms"
	computeTermsPath        = "/compute/terms"
)

// The clauses compute_terms keeps, as the server names them: identifiers.
const (
	// The compute terms themselves, which a network accepts with its first purchase (§21.9).
	ComputeTermsClauseCompute = "compute"
	// The web search clause, carrying Parallel's terms (§21.11), under which a network's searches run.
	ComputeTermsClauseWebSearch = "web_search"
)

// The terms routes' refusal codes.
const (
	// No web search clause is published yet: nothing to accept.
	ComputeRefusalTermsUnpublished = "terms_unpublished"
	// The version accepted is not the one published now: the clause changed since it was shown.
	ComputeRefusalTermsChanged = "terms_changed"
	// The route asks for an Owner or an Admin.
	ComputeRefusalRoleRequired = "role_required"
	// The device is none that reads or accepts the terms: it signed in with a network key, or isn't admitted.
	ComputeRefusalCredentialRefused = "credential_refused"
)

// The web search clause as the server publishes it now.
type ComputeTermsClause struct {
	// Raised with each revision of its text.
	Version int64 `json:"version"`
	// The whole text, which a surface shows before an Owner or Admin accepts it.
	Text string `json:"text"`
}

// One clause the network accepted.
type ComputeTermsAcceptance struct {
	// compute or web_search.
	Clause  string `json:"clause"`
	Version int64  `json:"version"`
	// Who accepted it: a member of the network, whom the device names from its config.
	MemberId   Id        `json:"member_id"`
	AcceptTime time.Time `json:"accept_time"`
}

// The network's compute terms, the state a compute settings screen shows (§15.4): the clause to accept and who accepted
// what, and when.
type ComputeTerms struct {
	// The compute terms' version a checkout shows now.
	TermsVersion int64 `json:"terms_version"`
	// The web search clause published now; nil while none is, when no network can accept it and no search runs.
	WebSearchClause *ComputeTermsClause `json:"web_search_clause,omitempty"`
	// Every clause the network accepted, by clause.
	Accepted []*ComputeTermsAcceptance `json:"accepted"`
	// Whether this caller may accept: an Owner or an Admin on a person's surface.
	MayAccept bool `json:"may_accept"`
	// Whether the service asks for the owner's own sign-in here: this caller is a device of a network whose log is on its
	// own devices, which reads the terms, and only the owner accepts them (D-CACL-9; ComputeTiers.OwnerSignIn).
	OwnerSignIn bool `json:"owner_sign_in,omitempty"`
	// Whether the network accepted the web search clause, at any version.
	SearchAccepted bool `json:"search_accepted"`
	// Whether it accepted the version published now: no device sends a search before that, one of a network that
	// accepted an older version neither (websearch_terms.go).
	SearchCurrent bool `json:"search_current"`
	// Whether the service says that the network's searches are open now; false where it doesn't say.
	SearchOpen bool `json:"search_open"`
}

// The network's acceptance of clause, nil for none.
func (self *ComputeTerms) AcceptedClause(clause string) *ComputeTermsAcceptance {
	for _, acceptance := range self.Accepted {
		if acceptance.Clause == clause {
			return acceptance
		}
	}
	return nil
}

// Both routes' answer as the client reads it: every field checked, nothing taken in part.
type computeTermsAnswer struct {
	TermsVersion    *int64 `json:"terms_version"`
	WebSearchClause *struct {
		Version *int64  `json:"version"`
		Text    *string `json:"text"`
	} `json:"web_search_clause"`
	Accepted []*struct {
		Clause       *string `json:"clause"`
		Version      *int64  `json:"version"`
		MemberId     *Id     `json:"member_id"`
		AcceptTimeMs *int64  `json:"accept_time_ms"`
	} `json:"accepted"`
	MayAccept   *bool `json:"may_accept"`
	OwnerSignIn bool  `json:"owner_sign_in"`
	SearchOpen  bool  `json:"search_open"`
}

// The answer as the client's type, refused whole where it is out of shape.
func (self *computeTermsAnswer) read(route string, settings *ComputeClientSettings) (*ComputeTerms, error) {
	if self.TermsVersion == nil || *self.TermsVersion <= 0 || self.MayAccept == nil {
		return nil, computeReplyError(route, "a required field is absent")
	}
	if settings.AnswerMaxRowCount < len(self.Accepted) {
		return nil, computeReplyError(route, "past %d accepted clauses", settings.AnswerMaxRowCount)
	}
	terms := &ComputeTerms{
		TermsVersion: *self.TermsVersion, Accepted: []*ComputeTermsAcceptance{}, MayAccept: *self.MayAccept, OwnerSignIn: self.OwnerSignIn,
	}
	if clause := self.WebSearchClause; clause != nil {
		if clause.Version == nil || *clause.Version <= 0 || clause.Text == nil || *clause.Text == "" {
			return nil, computeReplyError(route, "the web search clause lacks its version or text")
		}
		if settings.TermsTextMaxByteCount < len(*clause.Text) || !protocol.ComputeTermsClauseTextValid(*clause.Text) {
			return nil, computeReplyError(route, "the web search clause's text is past its bound or holds a control character")
		}
		terms.WebSearchClause = &ComputeTermsClause{Version: *clause.Version, Text: *clause.Text}
	}
	seen := map[string]bool{}
	for index, accepted := range self.Accepted {
		if accepted == nil || accepted.Clause == nil || accepted.Version == nil || accepted.MemberId == nil || accepted.AcceptTimeMs == nil {
			return nil, computeReplyError(route, "accepted clause %d lacks a field", index)
		}
		if !isSidecarApiCode(*accepted.Clause) || seen[*accepted.Clause] || *accepted.Version <= 0 || *accepted.MemberId == (Id{}) || *accepted.AcceptTimeMs <= 0 {
			return nil, computeReplyError(route, "accepted clause %d is out of shape", index)
		}
		seen[*accepted.Clause] = true
		terms.Accepted = append(terms.Accepted, &ComputeTermsAcceptance{
			Clause: *accepted.Clause, Version: *accepted.Version, MemberId: *accepted.MemberId, AcceptTime: computeTimeOf(*accepted.AcceptTimeMs),
		})
	}
	if search := terms.AcceptedClause(ComputeTermsClauseWebSearch); search != nil {
		terms.SearchAccepted = true
		terms.SearchCurrent = terms.WebSearchClause != nil && search.Version == terms.WebSearchClause.Version
	}
	terms.SearchOpen = terms.SearchCurrent && self.SearchOpen
	return terms, nil
}

// GET /compute/terms (§14.3): the token's network's compute terms.
func (self *SidecarApi) ComputeTerms(ctx context.Context) (*ComputeTerms, error) {
	answer := &computeTermsAnswer{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route:     computeTermsRoute,
		operation: "compute_terms",
		method:    "GET",
		url:       self.computeUrl("/compute/terms", nil),
		bearer:    true,
	}, nil, answer)
	if err != nil {
		return nil, err
	}
	return answer.read(computeTermsRoute, self.computeSettings())
}

// POST /compute/terms (§14.3, §21.9): the web search clause accepted for the token's network at version, the one the
// person was shown. A refusal names its code: role_required for a caller who is no Owner or Admin, terms_changed where
// version is not the one published now, terms_unpublished while none is.
func (self *SidecarApi) ComputeAcceptTerms(ctx context.Context, version int64) (*ComputeTerms, error) {
	if version <= 0 {
		return nil, computeArgsError(computeAcceptTermsRoute, "a clause's version is positive")
	}
	answer := &computeTermsAnswer{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route:     computeAcceptTermsRoute,
		operation: "compute_accept_terms",
		method:    "POST",
		url:       self.computeUrl("/compute/terms", nil),
		bearer:    true,
	}, &computeAcceptTermsArgs{Clause: ComputeTermsClauseWebSearch, Version: version}, answer)
	if err != nil {
		return nil, err
	}
	return answer.accepted(version, self.computeSettings())
}

// What POST /compute/terms takes.
type computeAcceptTermsArgs struct {
	Clause  string `json:"clause"`
	Version int64  `json:"version"`
}

// The terms after the web search clause was accepted at version; an error for an answer that holds no such acceptance.
func (self *computeTermsAnswer) accepted(version int64, settings *ComputeClientSettings) (*ComputeTerms, error) {
	terms, err := self.read(computeAcceptTermsRoute, settings)
	if err != nil {
		return nil, err
	}
	if search := terms.AcceptedClause(ComputeTermsClauseWebSearch); search == nil || search.Version < version {
		return nil, computeReplyError(computeAcceptTermsRoute, "the answer holds no acceptance of the version sent")
	}
	return terms, nil
}

// GET /compute/terms' answer body, read with the owner's own sign-in (compute_view_command.go), checked as the client
// checks its own.
func ReadComputeTerms(body []byte) (*ComputeTerms, error) {
	answer := &computeTermsAnswer{}
	if json.Unmarshal(body, answer) != nil {
		return nil, computeReplyError(computeTermsRoute, "not an answer")
	}
	return answer.read(computeTermsRoute, DefaultComputeClientSettings())
}

// POST /compute/terms' answer body to the web search clause accepted at version with the owner's own sign-in
// (compute_act_command.go), checked as the client checks its own.
func ReadComputeAcceptedTerms(body []byte, version int64) (*ComputeTerms, error) {
	answer := &computeTermsAnswer{}
	if json.Unmarshal(body, answer) != nil {
		return nil, computeReplyError(computeAcceptTermsRoute, "not an answer")
	}
	return answer.accepted(version, DefaultComputeClientSettings())
}

// The network's compute terms (§21.9): the compute terms' version, the web search clause published now, whole, and
// every clause accepted, by whom and when. Any member device reads them.
func (self *ComputeClient) Terms(ctx context.Context) (*ComputeTerms, error) {
	api, err := self.api()
	if err != nil {
		return nil, err
	}
	ctx, cancel := self.bounded(ctx)
	defer cancel()
	return api.ComputeTerms(ctx)
}

// Accepts the web search clause at version for the network (§21.9): an Owner's or an Admin's act after the clause's
// whole text was shown to them, which the daemon takes only confirmed (D-CORE-13) and never under a harness. The
// network's terms after it.
func (self *ComputeClient) AcceptTerms(ctx context.Context, version int64) (*ComputeTerms, error) {
	api, err := self.api()
	if err != nil {
		return nil, err
	}
	ctx, cancel := self.bounded(ctx)
	defer cancel()
	return api.ComputeAcceptTerms(ctx, version)
}
