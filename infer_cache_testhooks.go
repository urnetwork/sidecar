//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The hosted cache scenarios feed the router's actual placement, waiting,
// accounting and provider encoders into an in-process cache. This fixture
// has no network, credentials, dispatch path to a provider or signed grant.
package sidecar

import (
	"context"
	"strings"
	"time"
)

// One isolated synthetic program and its worker. The call data below
// consists only of test messages and synthetic prices.
type InferCacheTestFixture struct {
	clock                 Clock
	fanout                *inferCacheFanout
	bursts                harnessCacheBursts
	policy                *ComputePolicy
	run, program, version Id
	salt                  string
}

// The clock is owned by the scenario, as is the fake provider's clock.
func NewInferCacheTestFixture(clock Clock) (*InferCacheTestFixture, error) {
	salt, err := NewInferCacheSalt(nil)
	if err != nil {
		return nil, err
	}
	return &InferCacheTestFixture{clock: clock, fanout: newInferCacheFanout(nil, clock), run: NewId(), program: NewId(), version: NewId(), salt: salt,
		policy: &ComputePolicy{Version: 1, NotAfterMs: clock.Now().Add(72 * time.Hour).UnixMilli(), Cache: &ComputePolicyCache{BurstSeconds: 1800, Priors: []ComputePolicyCachePrior{{TaskType: "code", Observations: 10, WaitReturns: 9}}}}}, nil
}

// The synthetic catalog includes the short and long write rates, the
// exact version token and a separate active policy reference.
func (self *InferCacheTestFixture) call(kind InferCatalogKind, tokens int, input string) *InferCall {
	cache := &InferRemoteCache{Mode: InferCacheModeMarked, ReadRenews: true, Lifetimes: []*InferRemoteCacheLifetime{
		{Seconds: 300, WriteNanoUsdPerMillion: 125}, {Seconds: 3600, WriteNanoUsdPerMillion: 200},
	}}
	entry := &InferCatalogEntry{Kind: kind, Provider: "ptest", Model: "example", MaxOutput: 400, Remote: &InferRemoteModel{
		ProviderModelId: "pin", InputNanoUsdPerMillion: 100, CachedInputNanoUsdPerMillion: 10, Cache: cache},
		policyModel: &inferCatalogPolicyModel{policy: self.policy, provider: "ptest", model: "example", providerModelId: "pin", kind: kind}}
	request := &InferRequest{Model: "ptest-example-high", affinity: &InferAffinity{RunId: self.run}, Messages: []*InferMessage{
		{Role: InferRoleSystem, Parts: []*InferPart{{Kind: InferPartText, Text: strings.Repeat("head", tokens)}}},
		{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: input}}},
	}}
	return &InferCall{Entry: entry, Name: request.Model, Request: request, Policy: self.policy}
}

// Encode the very bytes observed by the synthetic cache. A variable
// user input is deliberately last, after the fixed program instruction.
func (self *InferCacheTestFixture) Body(ctx context.Context, api InferApiForm, kind InferCatalogKind, template, input string, mode func(context.Context) string) ([]byte, error) {
	call := self.call(kind, 6000, input)
	request := call.Request
	if template != "" {
		request.cacheProgramId = self.version
		opening := &InferMessage{Role: InferRoleUser, cacheOpening: true, Parts: []*InferPart{{Kind: InferPartText, Text: template}}}
		request.Messages = []*InferMessage{request.Messages[0], opening, request.Messages[1]}
	}
	if api == InferApiResponses {
		call.Entry.Remote.Cache.Mode = InferCacheModeAutomatic
		// a model before GPT-5.6, which keeps an entry up to 24 hours and charges nothing for a write
		call.Entry.Remote.Cache.Lifetimes[1].Seconds = 24 * 60 * 60
		for _, lifetime := range call.Entry.Remote.Cache.Lifetimes {
			lifetime.WriteNanoUsdPerMillion = 0
		}
	}
	call.cacheRetention = self.fanout.retention(call, api, mode, ctx)
	return self.encode(call, api)
}

// A stable, local account token scopes only the test cache.
func (self *InferCacheTestFixture) encode(call *InferCall, api InferApiForm) ([]byte, error) {
	model := "synthetic"
	if api == InferApiResponses {
		model = "gpt-5.5"
	}
	form := &InferCacheForm{Api: api, Settings: DefaultInferCacheFormSettings(), Now: self.clock.Now()}
	prepared, err := form.BuildRequest(&InferProviderRequestArgs{Call: call, ProviderModelId: model, CallerValue: []byte("fixture"), CacheSaltLine: self.salt})
	if err != nil {
		return nil, err
	}
	return prepared.Body, nil
}

// A completed synthetic program use under the same release and policy.
// Only a routing identity is exposed, never the salt or its source data.
func (self *InferCacheTestFixture) Burst(kind InferCatalogKind, run Id, cached uint64) (Id, string, error) {
	call := self.call(kind, 6000, "fixture")
	if kind == InferCatalogKindDirect {
		call.Entry.Remote.Cache.Lifetimes[0].Seconds = 1800
	}
	now := self.clock.Now()
	burst := self.bursts.begin(now, self.program, self.version, run, &InferCatalogResolution{Name: call.Name, Entry: call.Entry})
	if burst == nil {
		return Id{}, "", ErrModelsKeyInvalid
	}
	if burst.salt == "" {
		salt, err := NewInferCacheSalt(nil)
		if err != nil {
			return Id{}, "", err
		}
		burst.salt = salt
	}
	burst.used(call, now, &InferUsage{InputTokens: 6000, CachedTokens: cached}, 32)
	key, err := InferCacheSaltRoutingKey(burst.salt)
	return burst.root, key, err
}

// Wait on the production first-token gate, on a synthetic provider
// carrying no remote authorization. The fake decides when its first
// token can be produced. The receiver observes the same stream as a run.
func (self *InferCacheTestFixture) Dispatch(ctx context.Context, tokens int, input string, firstToken time.Duration, provider func(context.Context, []byte, InferEmit) error) error {
	call := self.call(InferCatalogKindTee, tokens, input)
	call.Entry.Remote.Cache.Mode = InferCacheModeAutomatic
	call.Request.cacheFirstTokenP95 = firstToken
	settings := DefaultInferSettings()
	router := &inferRouter{settings: settings, fanout: self.fanout, background: newInferBackground(settings, self.clock)}
	stream, err := router.dispatch(ctx, call, func(ctx context.Context, current *InferCall, emit InferEmit) error {
		body, err := self.encode(current, InferApiResponses)
		if err != nil {
			return err
		}
		return provider(ctx, body, emit)
	}, false)
	if err != nil {
		return err
	}
	for event := range stream {
		if event.Kind == InferEventError {
			return event.Error
		}
	}
	return nil
}

// No wait estimate is inferred from a caller's timeout. A zero estimate
// takes the measured code task prior in this private test policy.
func (self *InferCacheTestFixture) Renew(ctx context.Context, kind InferCatalogKind, until time.Time, mode func(context.Context) string, read func(context.Context) bool) uint64 {
	call := self.call(kind, 6000, ".")
	renewal := &inferCacheRenewal{clock: self.clock, start: self.clock.Now(), until: until, quote: inferQuoteCache(call.Entry, false, false),
		enabled: func(ctx context.Context) bool { return mode(ctx) == HarnessCacheLongerAuto },
		send: func(ctx context.Context, expires time.Time) bool {
			return self.clock.Now().Before(expires) && read(ctx)
		},
		chances: func(now time.Time, sent uint64) inferCacheFrequency { return self.policy.cachePrior(now, "code", true) }}
	return renewal.run(ctx)
}
