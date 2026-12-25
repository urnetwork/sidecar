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
	"sync"
	"time"
)

// One device's catalog and Responses transport. A nil service refuses work.
type planPath struct {
	settings *PlanSettings
	infer    *InferSettings
	clock    Clock
	checker  *inferSourceChecker
	store    func() (*PlanStore, error)
	tokens   func() (PlanTokenSource, error)
	http     PlanHttpSource
	// Whether this device's calls leave as a page's do; nil reads the build alone.
	page func() bool
	// Ends with the Sidecar, and with it a list's refresh that outlives its reader; nil never ends.
	life context.Context

	stateLock sync.Mutex
	// the logins whose list is being read, and when each login's last refresh failed, until one succeeds. Both are by the
	// login's repo: a plan signed in to again waits for nothing the login before it left.
	listing      map[Id]bool
	listFailedAt map[Id]time.Time
}

// The bound on one request to a company, as its context's cause.
var errPlanCallBound = errors.New("plans: the request reached its bound")

// How the person's choice for planId leaves from this device.
func (self *planPath) egress(models *HarnessModelsKey, planId string) ModelEgress {
	return models.modelEgressOnLeg(planId, true, modelEgressInPage || (self.page != nil && self.page()))
}

// Register the path alongside the other routes. The shared checks are bound
// when the router is assembled, before anyone can make a call.
func init() {
	registerInferRemotePath(InferCatalogKindPlan, func(local *Sidecar, settings *InferSettings) (InferRemotePath, error) {
		if local == nil {
			return nil, errComputeComponentNil
		}
		return &planPath{settings: local.planSettings(), infer: settings, clock: local.clock, store: local.PlanStore, tokens: local.PlanTokenSource, http: local.planHttpClient, page: local.modelEgressPage, life: local.ctx}, nil
	})
}

// The person's allow list and the network's rules on a plan's model named call.Name, with what they were read from.
// Needs both sources wired.
func (self *inferSourceChecker) planGate(ctx context.Context, call *InferCall) (*ComputeNetworkModels, *HarnessModelsKeyRead, *InferError) {
	key, err := self.sources.ModelsKey.ModelsKey(ctx)
	if err != nil {
		return nil, nil, inferRefused(call, string(ComputeModelRuleAllow), "the models key does not read")
	}
	// Evaluate allow before any network rule, including tee_only.
	personal := NewComputeModelGate(nil, key, self.settings)
	personal.teeOnly = false
	if refused := inferModelGateRefusal(call, personal.Allows(call.Name, ComputeLabelNone)); refused != nil {
		return nil, nil, refused
	}
	network, err := self.sources.ComputeBlock.ComputeNetworkModels(ctx)
	if err != nil {
		return nil, nil, inferRefused(call, InferRefusedRuleSource, "the network's compute block does not read")
	}
	gate := NewComputeModelGate(network, key, self.settings)
	return network, key, inferModelGateRefusal(call, gate.Allows(call.Name, ComputeLabelNone))
}

// Check the current signed line, personal allow, network and marks in order.
// A stale or withdrawn list row is never authority to send the request.
func (self *inferSourceChecker) checkPlan(ctx context.Context, call *InferCall) error {
	selection := call.Entry.plan
	sources := self.sources
	if selection == nil || selection.path == nil || !selection.path.settings.SignInOn || self.sourcesErr != nil || sources.Policy == nil || sources.ModelsKey == nil || sources.ComputeBlock == nil || sources.Marks == nil || sources.Acknowledgments == nil {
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
	network, key, refused := self.planGate(ctx, call)
	if refused != nil {
		return refused
	}
	var models *HarnessModelsKey
	if key != nil {
		models = key.Key
	}
	choice := path.egress(models, id)
	if (network != nil && network.Egress != "" && !network.Egress.allows(choice)) || (call.Egress != "" && call.Egress != choice) {
		return inferRefused(call, inferRefusedRuleModelEgress, "the selected exit is no longer allowed")
	}
	if err := self.checkMarks(ctx, call, policy); err != nil {
		return err
	}
	entry, err := store.Get(ctx, id)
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
			(selection.review == "" || row.plan.review == selection.review) && row.plan.strength == selection.strength && row.plan.settings == selection.settings && row.ContextWindow == call.Entry.ContextWindow &&
			row.MaxOutput == call.Entry.MaxOutput && slices.Contains(row.Efforts, call.Effort)
	}) {
		return inferSelectionRefused(call)
	}
	if err := self.checkDisclosure(ctx, call, policy); err != nil {
		return err
	}
	call.Policy = policy
	call.Floor = NewComputeModelGate(network, key, self.settings).Assurance().EffectiveFloor()
	call.Egress = choice
	return nil
}

// Only messages from this device cross the error boundary.
func planNotAllowed() *InferError {
	return newInferError(InferErrorPlanNotAllowed, "check that you are signed in and your plan includes this model")
}

// Another device wrote a newer access token between this device's read and its call. Nothing was sent.
var errPlanAccessMoved = errors.New("plans: a newer access token was written")

// What the person reads where planId's login gives no token. Only an ended login asks for a new sign-in: where the
// company does not let the account's plan in, signing in again changes nothing (§30.3).
func planTokenRefused(planId string, err error) *InferError {
	var refusal *PlanRefusal
	if errors.As(err, &refusal) {
		switch refusal.Code {
		case PlanCodeSignInRequired:
			return newInferError(InferErrorPlanNotAllowed, "your %s login ended: sign in again", planId)
		case PlanCodeNotAllowed:
			return planTierRefused(planId)
		}
	}
	return planNotAllowed()
}

// The company answered that the account's plan is not let in.
func planTierRefused(planId string) *InferError {
	return newInferError(InferErrorPlanNotAllowed, "the company does not let your %s plan in, and signing in again does not change that", planId)
}

// Reads a personal Responses stream on the same route as the plan's login.
func (self *planPath) Infer(ctx context.Context, call *InferCall, emit InferEmit) error {
	if call.Entry.plan == nil || call.Entry.plan.path != self || self.checker == nil {
		return planNotAllowed()
	}
	// A caller may retain the selection for its own record. Revalidate a local copy.
	checked := *call
	call = &checked
	body, err := planResponseBody(call)
	if err != nil {
		return err
	}
	defer clear(body)
	return self.request(ctx, call.Entry.plan, call.Entry.Provider, call, body, func(reader io.Reader) error {
		return self.responses(reader, call, emit)
	})
}

// One request within its bound: a model call's ResponseMaxDuration, a list's CallTimeout. A call the bound ends says so,
// as a direct one does, instead of reading as canceled.
func (self *planPath) request(ctx context.Context, selection *planSelection, id string, call *InferCall, body []byte, consume func(io.Reader) error) error {
	bound := self.settings.CallTimeout
	if call != nil {
		bound = self.settings.ResponseMaxDuration
	}
	if !self.settings.SignInOn || self.settings.CallTimeout <= 0 || bound <= 0 || self.checker == nil || self.http == nil || self.tokens == nil {
		return planNotAllowed()
	}
	ctx, cancel := context.WithCancelCause(inferCheckWithoutAsking(ctx))
	defer cancel(nil)
	stopTimer := self.clock.AfterFunc(bound, func() { cancel(errPlanCallBound) })
	defer stopTimer()
	err := self.ask(ctx, selection, id, call, body, consume)
	if err != nil && errors.Is(context.Cause(ctx), errPlanCallBound) {
		return newInferError(InferErrorEngineFailed, "the call reached its bound of %s", bound)
	}
	return err
}

// The login's usable credentials may change while the HTTP client waits for
// a route. Check again after each wait, including after the one allowed 401.
func (self *planPath) ask(ctx context.Context, selection *planSelection, id string, call *InferCall, body []byte, consume func(io.Reader) error) error {
	store, err := self.store()
	if err != nil {
		return planNotAllowed()
	}
	source, err := self.tokens()
	if err != nil {
		return planNotAllowed()
	}
	retry := false
	for reads := 0; ; {
		if call != nil {
			if err := self.checker.checkPlan(ctx, call); err != nil {
				return err
			}
		}
		access, err := source.PlanToken(ctx, id)
		if err != nil || access == nil {
			return planTokenRefused(id, err)
		}
		unauthorized, err := self.send(ctx, store, selection, id, call, body, access, consume)
		access.Clear()
		if errors.Is(err, errPlanAccessMoved) {
			if reads += 1; max(0, store.settings.RenewalReadMaxCount) < reads {
				return planNotAllowed()
			}
			continue
		}
		if !unauthorized {
			return err
		}
		if err := source.PlanUnauthorized(ctx, access); err != nil || retry {
			return planTokenRefused(id, err)
		}
		retry = true
	}
}

// Remembers that an answer's connection broke, which its parser reads as an answer of the wrong form.
type planAnswerReader struct {
	reader io.Reader
	broke  bool
}

// See io.Reader.
func (self *planAnswerReader) Read(p []byte) (int, error) {
	n, err := self.reader.Read(p)
	if err != nil && err != io.EOF {
		self.broke = true
	}
	return n, err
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
	if err != nil || current.RepoId != selection.repoId || current.Connection.State != ConnectionStateActive {
		return false, planNotAllowed()
	}
	if current.Connection.Plan.AccessGeneration != access.Generation {
		return false, errPlanAccessMoved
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
		return false, self.limited(ctx, store, definition, access, response.Body)
	case http.StatusForbidden:
		return false, planTierRefused(id)
	case http.StatusOK:
		answer := &planAnswerReader{reader: response.Body}
		reader := &io.LimitedReader{R: answer, N: int64(limit) + 1}
		err := consume(reader)
		if err == nil && reader.N > 0 {
			return false, nil
		}
		if answer.broke {
			if ctx.Err() != nil {
				return false, newInferError(InferErrorCanceled, "the plan request ended")
			}
			return false, newInferError(InferErrorEngineFailed, "the plan's answer stopped before its end: %s", modelEgressLeftBy(access.Egress))
		}
		var refused *InferError
		if errors.As(err, &refused) {
			return false, refused
		}
	}
	return false, newInferError(InferErrorEngineFailed, "the plan did not return a usable response")
}
