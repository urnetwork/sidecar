//go:build !ios_extension && !sidecar_http

// The company's reset is shared by the person's devices (§30.9). A limit
// never spends the network's money. Only a new, explicit choice can move a
// run to a priced path, where all normal budget and model checks still apply.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"time"
)

// No option can permanently select another model.
const (
	PlanLimitWait  = "wait until reset"
	PlanLimitLocal = "use a local model"
	PlanLimitPaid  = "choose a paid model"
)

// A limit safe for a view, carrying no provider response or account details.
type PlanLimit struct {
	Plan      string `json:"plan"`
	ResetAtMs int64  `json:"reset_at_ms"`
	Wait      bool   `json:"wait,omitempty"`
}

// The message is ours, even if the company sent an error description.
func (self *PlanLimit) failure() *InferError {
	return &InferError{Code: InferErrorPlanLimit, Reason: self.Plan, RetryAtMs: self.ResetAtMs, planWait: self.Wait,
		Message: fmt.Sprintf("Your %s plan reached its limit. It resets at %s.", self.Plan, time.UnixMilli(self.ResetAtMs).UTC().Format(time.RFC3339))}
}

// Check and clear only a reset whose time has come. A second company's
// answer racing this call must not shorten the newer interval.
func (self *planPath) checkLimit(ctx context.Context, store *PlanStore, entry *ConnectionEntry) error {
	if entry.Connection.State != ConnectionStateLimited {
		return nil
	}
	now := self.clock.Now().UnixMilli()
	login := entry.Connection.Plan
	if now < login.LimitedUntilMs {
		return (&PlanLimit{Plan: login.Id, ResetAtMs: login.LimitedUntilMs, Wait: login.WaitAtLimit}).failure()
	}
	_, err := store.Update(ctx, entry.RepoId, func(connection *Connection) (*Connection, error) {
		if connection.State != ConnectionStateLimited || now < connection.Plan.LimitedUntilMs {
			return nil, nil
		}
		connection.State = ConnectionStateActive
		connection.Plan.LimitedUntilMs = 0
		return connection, nil
	})
	if err != nil {
		return planNotAllowed()
	}
	return nil
}

// Read only the signed limit code and its reset, never the company's text.
// A late answer cannot suspend a different login or a replacement token.
func (self *planPath) limited(ctx context.Context, store *PlanStore, definition *PlanDefinition, access *PlanAccess, body io.Reader) error {
	var reply struct {
		Error struct {
			Code    string `json:"code"`
			ResetAt int64  `json:"reset_at"`
		} `json:"error"`
	}
	raw, err := io.ReadAll(io.LimitReader(body, int64(self.settings.SignInResponseMaxByteCount)+1))
	if err != nil || len(raw) > self.settings.SignInResponseMaxByteCount || json.Unmarshal(raw, &reply) != nil ||
		!slices.Contains(definition.Errors.Limit, reply.Error.Code) || reply.Error.ResetAt <= self.clock.Now().Unix() || reply.Error.ResetAt > math.MaxInt64/1000 {
		return newInferError(InferErrorPlanNotAllowed, "the plan did not give a usable reset time")
	}
	requested := time.Unix(reply.Error.ResetAt, 0).UnixMilli()
	limit := &PlanLimit{Plan: definition.Id}
	_, err = store.Update(ctx, access.RepoId, func(connection *Connection) (*Connection, error) {
		limit.ResetAtMs = 0
		if connection.Plan.Id != definition.Id || access.Generation != connection.Plan.AccessGeneration || connection.State != ConnectionStateActive && connection.State != ConnectionStateLimited {
			return nil, nil
		}
		connection.State = ConnectionStateLimited
		connection.Plan.LimitedUntilMs = max(connection.Plan.LimitedUntilMs, requested)
		limit.ResetAtMs = connection.Plan.LimitedUntilMs
		limit.Wait = connection.Plan.WaitAtLimit
		return connection, nil
	})
	if err != nil || limit.ResetAtMs == 0 {
		return planNotAllowed()
	}
	return limit.failure()
}

// A person's standing answer. Never accept a model name in its place.
func (self *PlanEnd) SetLimitWait(ctx context.Context, origin SidecarActOrigin, id string, wait bool) error {
	_, memberId, err := self.who(origin)
	if err != nil {
		return err
	}
	login, err := self.login(ctx, memberId, id, false)
	if err != nil {
		return err
	}
	_, err = self.ender.store.Update(ctx, login.RepoId, func(connection *Connection) (*Connection, error) {
		if connection.State == ConnectionStateRemoved || connection.Plan.Id != id {
			return nil, ErrPlanNotConnected
		}
		connection.Plan.WaitAtLimit = wait
		return connection, nil
	})
	return err
}

// A standing wait observes the real deadline. A detached run stops with a
// waiting status visible to the person's other devices.
func (self *harnessAgent) planLimitChoice(ctx context.Context, failure *InferError) (bool, *harnessRunEnd) {
	limit := &PlanLimit{Plan: failure.Reason, ResetAtMs: failure.RetryAtMs, Wait: failure.planWait}
	options := self.planLimitOptions(ctx)
	self.emit(NewHarnessPlanLimitEvent(limit, options))
	stop := &harnessRunEnd{stopReason: string(InferErrorPlanLimit), errorMessage: failure.Message}
	if !self.harness.ui.Attached(self.run.Id()) {
		return false, stop
	}
	choice := PlanLimitWait
	if !limit.Wait {
		response, err := self.harness.ui.Ask(ctx, self.run.Id(), self.id, &HarnessUiRequest{Method: HarnessUiSelect, Title: "Plan limit", Message: failure.Message, Options: options,
			Purpose: HarnessUiPurposePlanLimit, Facts: &HarnessUiFacts{Plan: limit.Plan, ResetAtMs: limit.ResetAtMs}})
		if ctx.Err() != nil || errors.Is(err, errHarnessWaitRunLimit) {
			if end := self.cutEnd(ctx); end != nil {
				return false, end
			}
		}
		if err != nil || response.Cancelled || response.Value == nil {
			return false, stop
		}
		choice = *response.Value
	}
	switch choice {
	case PlanLimitWait:
		if limit.ResetAtMs <= 0 {
			return false, stop
		}
		wait := self.beginWorkOperation(failure.Message, true)
		defer wait.finish()
		reset := &HarnessWait{Row: "K-90", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsAgent, On: limit.Plan + " to reset",
			RunId: self.run.Id(), AgentId: self.id, Deadline: time.UnixMilli(limit.ResetAtMs)}
		switch err := self.harness.Wait(ctx, reset, nil, func() error { return nil }); {
		case err == nil:
			return true, nil
		case ctx.Err() != nil || errors.Is(err, errHarnessWaitRunLimit):
			if end := self.cutEnd(ctx); end != nil {
				return false, end
			}
		}
	case PlanLimitLocal:
		err := self.pickLocal(ctx)
		if err == nil {
			return true, nil
		}
		return false, planLimitRefusal(stop, err)
	case PlanLimitPaid:
		picked, err := self.pickPaidPlanAlternative(ctx)
		switch {
		case ctx.Err() != nil:
			return false, self.aborted()
		case err != nil:
			return false, planLimitRefusal(stop, err)
		case picked:
			return true, nil
		}
	}
	return false, stop
}

// The end of a run whose person picked a model that it could not take: err's words beside the limit's.
func planLimitRefusal(stop *harnessRunEnd, err error) *harnessRunEnd {
	return &harnessRunEnd{stopReason: stop.stopReason, errorMessage: fmt.Sprintf("%s The run did not go on: %v.", stop.errorMessage, err)}
}

// The choices the person has now: to wait, and to go on with a local or a paid model where this device has one to go on
// with. One it could not carry out would only end the run.
func (self *harnessAgent) planLimitOptions(ctx context.Context) []string {
	options := []string{PlanLimitWait}
	catalog, err := self.harness.router.Catalog(ctx)
	if err != nil {
		return options
	}
	if name, _ := catalog.Recommended(); name != "" {
		options = append(options, PlanLimitLocal)
	}
	if len(planLimitPaidChoices(catalog, nil)) != 0 {
		options = append(options, PlanLimitPaid)
	}
	return options
}

// The choices of planLimitOptions by a listing of the device's models, for an app that tells of a limit beside no run.
func (self *InferModelsListing) PlanLimitChoices() []string {
	choices := []string{PlanLimitWait}
	if self.Recommended != "" {
		choices = append(choices, PlanLimitLocal)
	}
	if slices.ContainsFunc(self.Entries, func(entry *InferModelsEntry) bool {
		return entry != nil && planLimitPaidModel(entry.Kind, entry.Unavailable, entry.Remote)
	}) {
		choices = append(choices, PlanLimitPaid)
	}
	return choices
}

// Whether a model can take a run on at a price the person can be shown.
func planLimitPaidModel(kind InferCatalogKind, unavailable string, price *InferRemoteModel) bool {
	return price != nil && unavailable == "" && (kind == InferCatalogKindDirect || kind == InferCatalogKindTee) &&
		0 <= price.InputNanoUsdPerMillion && 0 <= price.CachedInputNanoUsdPerMillion && 0 <= price.OutputNanoUsdPerMillion
}

// Moves the run to a paid model the person picks: false with no error where they picked none.
func (self *harnessAgent) pickPaidPlanAlternative(ctx context.Context) (bool, error) {
	name, err := self.askPaidModel(ctx, &HarnessUiRequest{Method: HarnessUiSelect, Title: "Paid model for this run"}, nil)
	if err != nil || name == "" {
		return false, err
	}
	if err := self.setModel(name, HarnessModelChangedByFailureChoice); err != nil {
		return false, err
	}
	return true, nil
}

// Asks request's question over the priced, available models offered takes, every one where it is nil: the name picked, or
// empty. A stale or invented answer cannot pick a model the person never saw on this price list.
func (self *harnessAgent) askPaidModel(ctx context.Context, request *HarnessUiRequest, offered func(string, *InferCatalogEntry) bool) (string, error) {
	catalog, err := self.harness.router.Catalog(ctx)
	if err != nil {
		return "", err
	}
	choices := planLimitPaidChoices(catalog, offered)
	if len(choices) == 0 {
		return "", errors.New("no paid model is available")
	}
	request.Options, request.Purpose, request.Facts = []string{}, HarnessUiPurposePaidModel, &HarnessUiFacts{Prices: choices}
	for _, choice := range choices {
		request.Options = append(request.Options, choice.Option)
	}
	response, err := self.harness.ui.Ask(ctx, self.run.Id(), self.id, request)
	if err != nil || response.Cancelled || response.Value == nil {
		return "", err
	}
	for _, choice := range choices {
		if choice.Option == *response.Value {
			return choice.Model, nil
		}
	}
	return "", nil
}

// The price list of askPaidModel, by the line that shows each model.
func planLimitPaidChoices(catalog *InferCatalog, offered func(string, *InferCatalogEntry) bool) []HarnessUiPrice {
	prices := []HarnessUiPrice{}
	for _, entry := range catalog.Entries() {
		price := entry.Remote
		if !planLimitPaidModel(entry.Kind, entry.Unavailable, price) {
			continue
		}
		name := entry.Name(entry.DefaultEffort)
		if offered != nil && !offered(name, entry) {
			continue
		}
		label := fmt.Sprintf("%s · %s input, %s cached, %s output per million tokens", name,
			harnessMeterMoney(uint64(price.InputNanoUsdPerMillion)),
			harnessMeterMoney(uint64(price.CachedInputNanoUsdPerMillion)),
			harnessMeterMoney(uint64(price.OutputNanoUsdPerMillion)))
		prices = append(prices, HarnessUiPrice{Option: label, Model: name, Tier: entry.modelTier(), InputNanoUsdPerMillion: price.InputNanoUsdPerMillion,
			CachedInputNanoUsdPerMillion: price.CachedInputNanoUsdPerMillion, OutputNanoUsdPerMillion: price.OutputNanoUsdPerMillion})
	}
	slices.SortFunc(prices, func(a HarnessUiPrice, b HarnessUiPrice) int {
		return strings.Compare(a.Option, b.Option)
	})
	return prices
}
