//go:build !ios_extension && !sidecar_http

// A plan at its limit (§30.9), which is the company's own and counts every app the person uses. A limit
// never spends the network's money. Only a new, explicit choice can move a
// run to a priced path, where all normal budget and model checks still apply.
//
// Where the company names a reset, the plan waits until then. OpenAI names none and asks apps not to guess one, so the
// person reads that the time is not known, and the plan is asked again after LimitRetryInterval or when they say so, which
// also wakes the runs that wait for it.
package sidecar

import (
	"context"
	"encoding/json"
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
	PlanLimitRetry = "try again now"
	PlanLimitLocal = "use a local model"
	PlanLimitPaid  = "choose a paid model"
)

// A limit safe for a view, carrying no provider response or account details.
type PlanLimit struct {
	Plan string `json:"plan"`
	// When the company says it ends, 0 where it says nothing.
	ResetAtMs int64 `json:"reset_at_ms"`
	// When this device asks the company again: the reset, or our own time.
	RetryAtMs int64 `json:"retry_at_ms"`
	Wait      bool  `json:"wait,omitempty"`
}

// The login's limit while it stands.
func (self *PlanLogin) limit() *PlanLimit {
	limit := &PlanLimit{Plan: self.Id, ResetAtMs: self.LimitedUntilMs, RetryAtMs: self.LimitedUntilMs, Wait: self.WaitAtLimit}
	if self.LimitUnknown {
		limit.ResetAtMs = 0
	}
	return limit
}

// The message is ours, even if the company sent an error description.
func (self *PlanLimit) failure(store *PlanStore, repoId Id) *InferError {
	message := fmt.Sprintf("Your %s plan reached its limit. The company gives no reset time.", planCompanyPlanName(self.Plan))
	if 0 < self.ResetAtMs {
		message = fmt.Sprintf("Your %s plan reached its limit. It resets at %s.", planCompanyPlanName(self.Plan), time.UnixMilli(self.ResetAtMs).UTC().Format(time.RFC3339))
	}
	return &InferError{Code: InferErrorPlanLimit, Reason: self.Plan, RetryAtMs: self.RetryAtMs, planWait: self.Wait, Message: message,
		planLimit: &inferPlanLimit{over: store.limitOver(repoId), resetAtMs: self.ResetAtMs, retry: func(ctx context.Context) error {
			_, err := store.Update(ctx, repoId, func(connection *Connection) (*Connection, error) {
				if connection.State != ConnectionStateLimited {
					return nil, nil
				}
				connection.retry()
				return connection, nil
			})
			return err
		}}}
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
		return login.limit().failure(store, entry.RepoId)
	}
	_, err := store.Update(ctx, entry.RepoId, func(connection *Connection) (*Connection, error) {
		if connection.State != ConnectionStateLimited || now < connection.Plan.LimitedUntilMs {
			return nil, nil
		}
		connection.State = ConnectionStateActive
		connection.Plan.LimitedUntilMs, connection.Plan.LimitUnknown = 0, false
		return connection, nil
	})
	if err != nil {
		return planNotAllowed()
	}
	return nil
}

// What a company answers in place of a response: its code, and a reset where it names one. Never its text.
type planCallRefusal struct {
	Code    string `json:"code"`
	ResetAt int64  `json:"reset_at"`
}

// The refusal in body, whether under error or in OpenAI's detail; a zero one where it does not read.
func (self *planPath) refusal(body io.Reader) planCallRefusal {
	var reply struct {
		Error planCallRefusal `json:"error"`
	}
	raw, err := io.ReadAll(io.LimitReader(body, int64(self.settings.SignInResponseMaxByteCount)+1))
	if err != nil || len(raw) > self.settings.SignInResponseMaxByteCount || json.Unmarshal(raw, &reply) != nil {
		return planCallRefusal{}
	}
	return reply.Error
}

// Marks the login limited, by the signed limit code alone, and answers the limit: until the reset the company names, or
// with none for LimitRetryInterval. The account is held at its limit too, so that no other takes its place.
// A late answer cannot suspend a different login or a replacement token.
func (self *planPath) limited(ctx context.Context, store *PlanStore, definition *PlanDefinition, access *PlanAccess, refusal planCallRefusal) error {
	if !slices.Contains(definition.Errors.Limit, refusal.Code) {
		return newInferError(InferErrorCapacity, "the plan's company answers too many requests")
	}
	now := self.clock.Now()
	named := now.Unix() < refusal.ResetAt && refusal.ResetAt <= math.MaxInt64/1000
	until, held := now.Add(self.settings.LimitRetryInterval), now.Add(self.settings.AccountHoldMax)
	if named {
		until = time.Unix(refusal.ResetAt, 0)
		held = until
	}
	var limit *PlanLimit
	entry, err := store.Update(ctx, access.RepoId, func(connection *Connection) (*Connection, error) {
		limit = nil
		if connection.Plan.Id != definition.Id || access.Generation != connection.Plan.AccessGeneration || connection.State != ConnectionStateActive && connection.State != ConnectionStateLimited {
			return nil, nil
		}
		login := connection.Plan
		if connection.State == ConnectionStateLimited && !login.LimitUnknown && (!named || until.UnixMilli() <= login.LimitedUntilMs) {
			// the later of two resets the company named stands
			limit = login.limit()
			return nil, nil
		}
		connection.State = ConnectionStateLimited
		login.LimitedUntilMs, login.LimitUnknown = until.UnixMilli(), !named
		limit = login.limit()
		return connection, nil
	})
	if err != nil || limit == nil {
		return planNotAllowed()
	}
	if err := store.known.hold(entry.Connection, held.UnixMilli()); err != nil {
		store.connections.log.Warningf("[plans]an account at its limit was not noted: %v", err)
	}
	return limit.failure(store, access.RepoId)
}

// Changes the person's standing login of id by their own confirmed act.
func (self *PlanEnd) change(ctx context.Context, origin SidecarActOrigin, id string, change func(connection *Connection)) error {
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
		change(connection)
		return connection, nil
	})
	return err
}

// A person's standing answer. Never accept a model name in its place.
func (self *PlanEnd) SetLimitWait(ctx context.Context, origin SidecarActOrigin, id string, wait bool) error {
	return self.change(ctx, origin, id, func(connection *Connection) { connection.Plan.WaitAtLimit = wait })
}

// The person agrees, or no longer does, that runs nobody started use the plan on this device (planWork).
func (self *PlanEnd) SetBackground(ctx context.Context, origin SidecarActOrigin, id string, on bool) error {
	return self.change(ctx, origin, id, func(connection *Connection) { connection.Plan.Background = on })
}

// Asks the company again at the next call, before the time it named or ours, or after it did not let the plan in.
func (self *PlanEnd) Retry(ctx context.Context, origin SidecarActOrigin, id string) error {
	return self.change(ctx, origin, id, func(connection *Connection) {
		if connection.State == ConnectionStateLimited || connection.State == ConnectionStateOff {
			connection.retry()
		}
	})
}

// Puts a login at its limit, or one its company did not let in, back in use: the next call asks.
func (self *Connection) retry() {
	self.State, self.Reason = ConnectionStateActive, ""
	self.Plan.LimitedUntilMs, self.Plan.LimitUnknown = 0, false
}

// The plan's name as a person knows it.
func planCompanyPlanName(id string) string {
	switch id {
	case PlanIdChatGpt:
		return "ChatGPT"
	case PlanIdGrok:
		return "Grok"
	}
	return id
}

// A standing wait observes the real deadline. A detached run stops with a
// waiting status visible to the person's other devices.
func (self *harnessAgent) planLimitChoice(ctx context.Context, failure *InferError) (bool, *harnessRunEnd) {
	limit := &PlanLimit{Plan: failure.Reason, RetryAtMs: failure.RetryAtMs, Wait: failure.planWait}
	if failure.planLimit != nil {
		limit.ResetAtMs = failure.planLimit.resetAtMs
	}
	self.emit(NewHarnessPlanLimitEvent(limit))
	stop := &harnessRunEnd{stopReason: string(InferErrorPlanLimit), errorMessage: failure.Message}
	if !self.harness.ui.Attached(self.run.Id()) {
		return false, stop
	}
	choice := PlanLimitWait
	if !limit.Wait {
		response, err := self.harness.ui.Ask(ctx, self.run.Id(), self.id, &HarnessUiRequest{Method: HarnessUiSelect, Title: "Plan limit", Message: failure.Message, Options: []string{PlanLimitWait, PlanLimitRetry, PlanLimitLocal, PlanLimitPaid},
			Purpose: HarnessUiPurposePlanLimit, Facts: &HarnessUiFacts{Plan: limit.Plan, ResetAtMs: limit.ResetAtMs, RetryAtMs: limit.RetryAtMs}})
		if ctx.Err() != nil {
			return false, self.aborted()
		}
		if err != nil || response.Cancelled || response.Value == nil {
			return false, stop
		}
		choice = *response.Value
	}
	switch choice {
	case PlanLimitWait:
		if limit.RetryAtMs <= 0 {
			return false, stop
		}
		over := (<-chan struct{})(nil)
		if failure.planLimit != nil {
			over = failure.planLimit.over
		}
		wait := self.beginWorkOperation(failure.Message, true)
		defer wait.finish()
		select {
		case <-ClockAfterAt(self.harness.clock, time.UnixMilli(limit.RetryAtMs)):
			return true, nil
		case <-over:
			// the person had the plan asked again, in Plans or for another run
			return true, nil
		case <-ctx.Done():
			return false, self.aborted()
		}
	case PlanLimitRetry:
		// the person's answer to this question, on their own device
		if failure.planLimit != nil && failure.planLimit.retry(ctx) == nil {
			return true, nil
		}
	case PlanLimitLocal:
		if self.pickLocal(ctx) == nil {
			return true, nil
		}
	case PlanLimitPaid:
		if self.pickPaidPlanAlternative(ctx) {
			return true, nil
		}
	}
	return false, stop
}

// Select among priced, available models alone. A stale or invented answer
// cannot pick a model the person never saw on this price list.
func (self *harnessAgent) pickPaidPlanAlternative(ctx context.Context) bool {
	catalog, err := self.harness.router.Catalog(ctx)
	if err != nil {
		return false
	}
	choices := map[string]string{}
	prices := []HarnessUiPrice{}
	for _, entry := range catalog.Entries() {
		price := entry.Remote
		if price == nil || entry.Unavailable != "" || (entry.Kind != InferCatalogKindDirect && entry.Kind != InferCatalogKindTee) {
			continue
		}
		if price.InputNanoUsdPerMillion < 0 || price.CachedInputNanoUsdPerMillion < 0 || price.OutputNanoUsdPerMillion < 0 {
			continue
		}
		name := entry.Name(entry.DefaultEffort)
		label := fmt.Sprintf("%s · %s input, %s cached, %s output per million tokens", name,
			harnessMeterMoney(uint64(price.InputNanoUsdPerMillion)),
			harnessMeterMoney(uint64(price.CachedInputNanoUsdPerMillion)),
			harnessMeterMoney(uint64(price.OutputNanoUsdPerMillion)))
		choices[label] = name
		prices = append(prices, HarnessUiPrice{Option: label, Model: name, Tier: entry.modelTier(), InputNanoUsdPerMillion: price.InputNanoUsdPerMillion,
			CachedInputNanoUsdPerMillion: price.CachedInputNanoUsdPerMillion, OutputNanoUsdPerMillion: price.OutputNanoUsdPerMillion})
	}
	if len(prices) == 0 {
		return false
	}
	slices.SortFunc(prices, func(a HarnessUiPrice, b HarnessUiPrice) int {
		return strings.Compare(a.Option, b.Option)
	})
	options := []string{}
	for _, price := range prices {
		options = append(options, price.Option)
	}
	response, err := self.harness.ui.Ask(ctx, self.run.Id(), self.id, &HarnessUiRequest{Method: HarnessUiSelect, Title: "Paid model for this run", Options: options, Purpose: HarnessUiPurposePaidModel, Facts: &HarnessUiFacts{Prices: prices}})
	if err != nil || response.Cancelled || response.Value == nil {
		return false
	}
	name, ok := choices[*response.Value]
	return ok && self.setModel(name, HarnessModelChangedByFailureChoice) == nil
}
