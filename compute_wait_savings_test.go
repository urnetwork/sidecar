//go:build !ios_extension && !sidecar_http && !js

// T7 and T18. Synthetic settlements on the actual AU29 relay decoder.
// No purchase, personal device, broker or credential is used here.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Prove the request, offer, quote and final charge together. Mutations
// change only one part while keeping the displayed price plausible.
func TestTeePlacementWaitReceipt(t *testing.T) {
	for _, tc := range []string{"complete", "duplicate", "request", "catalog", "alternate", "changed quote", "mixed", "covered", "clamped", "unit", "model", "weight", "incomplete", "late", "replay"} {
		choice, before, _ := testTeeSellerOffers()
		choice.independent = true
		choice.cheapestBy = true
		choice.deadline = choice.now.Add(time.Hour)
		after := before
		after.duration = time.Minute
		after.tier = InferOfferTier{Name: inferTierBatch, WindowSeconds: 60, InputNanoUsdPerMillion: 50, OutputNanoUsdPerMillion: 50, CachedInputNanoUsdPerMillion: 5}
		chosen, actual := choice.begin(t.Context(), before, []inferTeeOffer{after})
		if chosen.due == nil || actual != after || *chosen.due != before {
			t.Fatal("price selection", actual)
		}
		request := testTeeClientInvoke(false)
		usage := testTeeClientUsage(request)
		usage.ChargeNanoUsd = 33
		usage.Usage = &protocol.InferSettleUsage{InputTokens: 1_000_000, CachedTokens: 400_000, OutputTokens: 1}
		if tc == "mixed" {
			usage.Usage.CacheWriteTokens = 1
		}
		if tc == "clamped" {
			usage.Usage.CacheWriteLongTokens = 1
		}
		body := &inferTeeRelayBody{requestId: request.RequestId, catalogVersion: request.CatalogVersion}
		body.takeCharge([]byte(testTeeUsageEvent(t, usage)))
		charge := body.charge()
		if charge == nil {
			t.Fatal("relay lost its settled charge")
		}
		run := NewId()
		call := &InferCall{
			Name: before.name, offer: &actual, dueOffer: chosen.due,
			Entry:   &InferCatalogEntry{Kind: InferCatalogKindTee, Provider: before.provider, Remote: &InferRemoteModel{Weights: before.weights, ProviderModelId: request.ProviderModelId}},
			Request: &InferRequest{RunId: &run, AgentId: request.AgentId},
		}
		plan := &inferTeePlan{requestId: request.RequestId, catalogVersion: request.CatalogVersion,
			scope: &inferTeeScope{name: before.name, provider: before.provider, providerModelId: request.ProviderModelId}}
		count := 0
		var saved uint64
		held := &inferTeeWaitCapture{agent: *request.AgentId, run: run, offer: after, original: before, complete: func(r *inferTeeWaitReceipt) {
			count++
			saved = r.savings(after, before)
		}}
		held.begin(call, plan)
		sealed := &InferUsage{InputTokens: 1_000_000, CachedTokens: 400_000, OutputTokens: 1}
		switch tc {
		case "duplicate":
			held.begin(call, plan)
		case "request":
			plan.requestId = NewId()
		case "catalog":
			plan.catalogVersion++
		case "alternate":
			call.Entry.Provider = "alternate"
		case "changed quote":
			call.dueOffer.tier.OutputNanoUsdPerMillion++
		case "covered":
			charge.Usage.CoveredNanoUsd = 1
		case "unit":
			sealed.InputTokens++
		case "model":
			call.Name = "alias"
		case "weight":
			call.Entry.Remote.Weights = "changed"
		case "late":
			charge = nil
		}
		if tc != "incomplete" {
			held.end(call, plan, charge, sealed)
		}
		if tc == "replay" {
			held.end(call, plan, charge, sealed)
		}
		held.publish()
		held.publish()
		if count != 1 || tc == "complete" && saved != 32 || tc != "complete" && saved != 0 {
			t.Fatal(tc, count, saved)
		}
	}
}

// Include both sides of a UTC month change. Replays are idempotent,
// an unknown refund is never subtracted from the wrong schedule, and
// neither changing enrollment nor a stale view can publish a saving.
func TestTeePlacementWaitWindow(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	now := time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)
	today := now.Truncate(24 * time.Hour)
	scope := computeSavingScope{done: ctx.Done(), device: NewId(), network: NewId(), member: NewId(), generation: 2}
	line := &ComputeSpendViewLine{Kind: ComputeChargeKindInference, Total: &ComputeSpendFigures{Count: 2, AmountNanoUsd: 13},
		Days: []*ComputeSpendFigures{{Count: 1, AmountNanoUsd: 7}, {Count: 1, AmountNanoUsd: 6}}}
	view := &ComputeSpendView{By: ComputeSpendByModel, Days: []string{"2026-11-30", "2026-12-01"}, WindowStart: today.AddDate(0, 0, -1),
		WindowEnd: today.AddDate(0, 0, 1), UpdateTime: now.Add(-time.Minute), Lines: []*ComputeSpendViewLine{line}}
	one := computeWaitSaving{at: today.Add(-time.Hour), computeWaitTarget: computeWaitTarget{program: NewId(), schedule: NewId(), approval: NewId()}, charge: NewId(), paid: 7, amount: 3}
	two := computeWaitSaving{at: today.Add(time.Hour), computeWaitTarget: one.computeWaitTarget, charge: NewId(), paid: 6, amount: 4}
	var book computeWaitBook
	request := NewId()
	book.add(scope, 2, NewId(), one)
	book.add(scope, 2, request, two)
	book.add(scope, 2, request, two)
	if got := book.total(scope, view, now, computeWaitTarget{}); got != 7 || book.total(scope, view, now, one.computeWaitTarget) != 4 || book.total(scope, view, now, computeWaitTarget{schedule: NewId()}) != 0 {
		t.Fatal("recent and monthly", got)
	}
	for _, wrong := range []computeWaitTarget{
		{schedule: one.schedule, program: NewId(), approval: one.approval},
		{schedule: one.schedule, program: one.program, approval: NewId()},
		{schedule: NewId(), program: one.program, approval: one.approval},
	} {
		if book.total(scope, view, now, wrong) != 0 {
			t.Fatal("other activation")
		}
	}
	base, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	absent, err := json.Marshal(&computeLocalSpend{ComputeSpendView: view})
	if err != nil || !bytes.Equal(absent, base) || bytes.Contains(base, []byte("saved_by_waiting")) {
		t.Fatal("shared view changed", err)
	}
	local, err := json.Marshal(&computeLocalSpend{ComputeSpendView: view, SavedByWaitingNanoUsd: 7})
	if err != nil || !bytes.Contains(local, []byte(`"saved_by_waiting_nano_usd":7`)) || bytes.Contains(local, []byte(one.schedule.String())) {
		t.Fatal("wrong local response", err)
	}
	for _, tc := range []string{"credential", "generation", "refund", "partial", "stale", "delayed", "account", "overflow", "reused", "changed", "missing"} {
		candidate := scope
		copyView := *view
		day := *line.Days[1]
		detail := *line
		detail.Days = []*ComputeSpendFigures{line.Days[0], &day}
		copyView.Lines = []*ComputeSpendViewLine{&detail}
		copyBook := book
		switch tc {
		case "credential":
			candidate.member = NewId()
		case "generation":
			candidate.generation++
		case "refund":
			day.RefundedNanoUsd = 1
		case "partial":
			day.AmountNanoUsd--
		case "stale":
			copyView.UpdateTime = two.at.Add(-time.Second)
		case "delayed":
			copyView.UpdateTime = now.Add(time.Second)
		case "account":
			candidate.network = NewId()
		case "overflow":
			copyBook.add(scope, 2, NewId(), two)
		case "reused":
			copyBook.add(scope, 3, NewId(), two)
		case "changed":
			changed := two
			changed.amount++
			copyBook.add(scope, 3, request, changed)
		case "missing":
			copyBook.add(scope, 3, Id{}, computeWaitSaving{})
		}
		if copyBook.total(candidate, &copyView, now, computeWaitTarget{}) != 0 {
			t.Fatal(tc)
		}
	}
	cancel()
	if book.total(scope, view, now, computeWaitTarget{}) != 0 {
		t.Fatal("expired generation")
	}
}
