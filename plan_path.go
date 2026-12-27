//go:build !ios_extension && !sidecar_http

// Personal subscriptions (§30.7). Each request rechecks the same person's
// login and the same signed plan through waits at the disclosure and exit.
// Neither model lookup nor dispatch on this path requests a broker ticket.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync/atomic"
)

// One device's catalog and Responses transport. A nil service refuses work.
type planPath struct {
	settings    *PlanSettings
	infer       *InferSettings
	clock       Clock
	chatGptList atomic.Bool
	grokList    atomic.Bool
	checker     *inferSourceChecker
	store       func() (*PlanStore, error)
	tokens      func() (PlanTokenSource, error)
	http        PlanHttpSource
}

// Register the path alongside the other routes. The shared checks are bound
// when the router is assembled, before anyone can make a call.
func init() {
	registerInferRemotePath(InferCatalogKindPlan, func(local *Sidecar, settings *InferSettings) (InferRemotePath, error) {
		if local == nil {
			return nil, errComputeComponentNil
		}
		return &planPath{settings: DefaultPlanSettings(), infer: settings, clock: local.clock, store: local.PlanStore, tokens: local.PlanTokenSource, http: local.planHttpClient}, nil
	})
}

// Check the current signed line, personal allow, network and marks in order.
// A stale or withdrawn list row is never authority to send the request.
func (self *inferSourceChecker) checkPlan(ctx context.Context, call *InferCall) error {
	selection := call.Entry.plan
	sources := self.sources
	if selection == nil || selection.path == nil || self.sourcesErr != nil || sources.Policy == nil || sources.ModelsKey == nil || sources.ComputeBlock == nil || sources.Marks == nil || sources.Acknowledgments == nil {
		return inferRefused(call, InferRefusedRuleSource, "this device cannot use a personal plan")
	}
	if call.Request != nil && call.Request.Binding != nil && (call.Request.gatewayPlan == nil || !call.Request.gatewayPlan(call.Entry.Provider)) {
		return inferRefused(call, InferRefusedRuleSource, "this gateway has no permission to use a personal plan")
	}
	path := selection.path
	policy, err := sources.Policy.PolicyCurrent()
	if err != nil || policy == nil || policy.Version != selection.version {
		return inferRefused(call, InferRefusedRulePolicy, "the plan's policy is no longer current")
	}
	store, err := path.store()
	if err != nil {
		return planNotAllowed()
	}
	id := call.Entry.Provider
	definition, version, err := store.Definition(id)
	if err != nil || version != selection.version {
		return inferRefused(call, InferRefusedRulePolicy, "the plan is off in the current policy")
	}
	gate, choice, err := self.checkPersonal(ctx, call)
	if err != nil {
		return err
	}
	if err := self.checkMarks(ctx, call, policy); err != nil {
		return err
	}
	entry, err := store.Get(ctx, id)
	if err == nil && call.Request != nil {
		if err := call.Request.planWork.check(call, entry.Connection.Plan); err != nil {
			return err
		}
	}
	if err == nil && entry.RepoId == selection.repoId && entry.Connection.State == ConnectionStateLimited {
		if err := path.checkLimit(ctx, store, entry); err != nil {
			return err
		}
		entry, err = store.Get(ctx, id)
	}
	if err != nil || entry.RepoId != selection.repoId || entry.Connection.State != ConnectionStateActive {
		return planNotAllowed()
	}
	if selection.review != "" {
		if _, binding := call.Entry.planReviewFamily(policy); binding == "" {
			return inferSelectionRefused(call)
		}
	}
	rows := path.planLoginEntries(selection, definition, entry)
	if !slices.ContainsFunc(rows, func(row *InferCatalogEntry) bool {
		return row.planModelId() == call.Entry.planModelId() && row.Model == call.Entry.Model &&
			(selection.review == "" || row.plan.review == selection.review) && row.ContextWindow == call.Entry.ContextWindow &&
			row.MaxOutput == call.Entry.MaxOutput && slices.Contains(row.Efforts, call.Effort)
	}) {
		return inferSelectionRefused(call)
	}
	if err := self.checkDisclosure(ctx, call, policy); err != nil {
		return err
	}
	call.Policy = policy
	call.Floor = gate.Assurance().EffectiveFloor()
	call.Egress = choice
	return nil
}

// Only messages from this device cross the error boundary.
func planNotAllowed() *InferError {
	return newInferError(InferErrorPlanNotAllowed, "check that you are signed in and your plan includes this model")
}

// Reads a personal Responses stream on the same route as the plan's login.
func (self *planPath) Infer(ctx context.Context, call *InferCall, emit InferEmit) error {
	if call.Entry.plan == nil || call.Entry.plan.path != self || self.checker == nil {
		return planNotAllowed()
	}
	if call.Request == nil || call.Request.planWork == nil && call.Request.gatewayPlan == nil {
		return inferRefused(call, InferRefusedRuleSource, "this call doesn't say whose work it is, so no plan answers it")
	}
	// A caller may retain the selection for its own record. Revalidate a local copy.
	checked := *call
	call = &checked
	body, err := planResponseBody(call)
	if err != nil {
		return err
	}
	defer clear(body)
	if err := self.request(ctx, call.Entry.plan, call.Entry.Provider, call, body, func(reader io.Reader) error {
		return self.responses(reader, call, emit)
	}); err != nil {
		return err
	}
	self.answered(ctx, call.Entry.Provider)
	return nil
}

// The login's usable credentials may change while the HTTP client waits for
// a route. Check again after each wait, including after the one allowed 401.
func (self *planPath) request(ctx context.Context, selection *planSelection, id string, call *InferCall, body []byte, consume func(io.Reader) error) error {
	if self.settings.CallTimeout <= 0 || self.checker == nil || self.http == nil || self.tokens == nil {
		return planNotAllowed()
	}
	ctx, cancel := context.WithTimeout(inferCheckWithoutAsking(ctx), self.settings.CallTimeout)
	defer cancel()
	store, err := self.store()
	if err != nil {
		return planNotAllowed()
	}
	source, err := self.tokens()
	if err != nil {
		return planNotAllowed()
	}
	for retry := false; ; retry = true {
		if call != nil {
			if err := self.checker.checkPlan(ctx, call); err != nil {
				return err
			}
		}
		access, err := source.PlanToken(ctx, id)
		if err != nil || access == nil {
			return planNotAllowed()
		}
		unauthorized, err := self.send(ctx, store, selection, id, call, body, access, consume)
		access.Clear()
		if !unauthorized {
			return err
		}
		if source.PlanUnauthorized(ctx, access) != nil || retry {
			return planNotAllowed()
		}
	}
}

// One attempt, fixed origin and method from the newest signed definition.
// Keep the bearer out of redirects, logs, returned errors and other providers.
func (self *planPath) send(ctx context.Context, store *PlanStore, selection *planSelection, id string, call *InferCall, body []byte, access *PlanAccess, consume func(io.Reader) error) (bool, error) {
	if access.PlanId != id || access.RepoId != selection.repoId || len(access.AccessToken()) == 0 {
		return false, planNotAllowed()
	}
	if call != nil && call.Egress != access.Egress {
		return false, newInferError(InferErrorEgressUnavailable, "the selected exit changed")
	}
	client, err := self.http(ctx, id, access.Egress)
	if err != nil || client == nil {
		return false, newInferError(InferErrorEgressUnavailable, "%s", (&ModelEgressUnavailable{Choice: access.Egress}).Error())
	}
	if call != nil {
		if err := self.checker.checkPlan(ctx, call); err != nil {
			return false, err
		}
	}
	definition, version, err := store.Definition(id)
	if err != nil || version != selection.version {
		return false, planNotAllowed()
	}
	current, err := store.Get(ctx, id)
	if err != nil || current.RepoId != selection.repoId || current.Connection.State != ConnectionStateActive || current.Connection.Plan.AccessGeneration != access.Generation {
		return false, planNotAllowed()
	}
	endpoint, limit := definition.Api.Responses, self.settings.ResponseMaxByteCount
	if call == nil {
		endpoint, limit = definition.Api.Models, self.settings.ModelListMaxByteCount
		policy, err := self.checker.sources.Policy.PolicyCurrent()
		if err != nil || policy == nil || policy.Version != version {
			return false, planNotAllowed()
		}
		if err := self.checker.checkDisclosureOf(ctx, &InferCall{Name: definition.Name}, policy, definition.Disclosure); err != nil {
			return false, err
		}
	}
	if limit <= 0 {
		return false, planNotAllowed()
	}
	request, err := http.NewRequestWithContext(ctx, endpoint.Method, definition.Hosts.Api+endpoint.Path, bytes.NewReader(body))
	if err != nil {
		return false, planNotAllowed()
	}
	request.Header.Set("Authorization", "Bearer "+string(access.AccessToken()))
	if call != nil {
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Accept", "text/event-stream")
	}
	if definition.SignIn.Referrer != "" {
		request.Header.Set(planReferrerHeader, definition.SignIn.Referrer)
	}
	response, err := planHttpDoer(client).Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return false, newInferError(InferErrorCanceled, "the plan request ended")
		}
		return false, newInferError(InferErrorEgressUnavailable, "%s", (&ModelEgressUnavailable{Choice: access.Egress}).Error())
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusUnauthorized:
		return true, nil
	case http.StatusTooManyRequests:
		return false, self.limited(ctx, store, definition, access, self.refusal(response.Body))
	case http.StatusForbidden:
		return false, self.forbidden(ctx, store, definition, access, self.refusal(response.Body))
	case http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout:
		return false, newInferError(InferErrorCapacity, "the plan's company can't answer right now")
	case http.StatusBadRequest:
		return false, newInferError(InferErrorRequestRefused, "the plan's company refused this request (%s)", planRefusalWord(self.refusal(response.Body).Code))
	case http.StatusOK:
		reader := &io.LimitedReader{R: response.Body, N: int64(limit) + 1}
		err := consume(reader)
		if err == nil && reader.N > 0 {
			return false, nil
		}
		var stopped *planStreamRefusal
		if errors.As(err, &stopped) {
			if slices.Contains(definition.Errors.Limit, stopped.refusal.Code) {
				return false, self.limited(ctx, store, definition, access, stopped.refusal)
			}
			return false, newInferError(InferErrorEngineFailed, "the plan's company ended its answer (%s)", planRefusalWord(stopped.refusal.Code))
		}
		var refused *InferError
		if errors.As(err, &refused) {
			return false, refused
		}
	}
	return false, newInferError(InferErrorEngineFailed, "the plan did not return a usable response")
}

// The company let the call in no further: an account whose plan it lets into no other app turns the login off, a sign-in
// that lacks the use of the plan ends, so that the person is asked to sign in again, and anything else fails this call alone.
func (self *planPath) forbidden(ctx context.Context, store *PlanStore, definition *PlanDefinition, access *PlanAccess, refusal planCallRefusal) error {
	notAllowed, revoked := slices.Contains(definition.Errors.NotAllowed, refusal.Code), slices.Contains(definition.Errors.Revoked, refusal.Code)
	if notAllowed || revoked {
		// a late answer changes no newer login
		_, _ = store.Update(ctx, access.RepoId, func(connection *Connection) (*Connection, error) {
			if connection.Plan.Id != definition.Id || access.Generation != connection.Plan.AccessGeneration ||
				connection.State != ConnectionStateActive && connection.State != ConnectionStateLimited {
				return nil, nil
			}
			if notAllowed {
				connection.turnOff(ConnectionReasonNotAllowed)
			} else {
				connection.reject(ConnectionReasonUnauthorized)
			}
			return connection, nil
		})
	}
	return planNotAllowed()
}

// The account answered, so it is at no limit any more, and another may take its place.
func (self *planPath) answered(ctx context.Context, id string) {
	store, err := self.store()
	if err != nil || !store.known.mayHold() {
		return
	}
	if entry, err := store.Get(ctx, id); err == nil && entry.Connection.State == ConnectionStateActive {
		if err := store.known.hold(entry.Connection, 0); err != nil {
			store.connections.log.Warningf("[plans]an account whose limit ended was not noted: %v", err)
		}
	}
}
