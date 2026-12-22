//go:build !ios_extension && !sidecar_http && !js

// Verify a signed timing choice using the local seller fixture and
// the same authenticated schedule store as the personal setup.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// Supply comparable last-run evidence for a compatible test reader.
// The callback simulates withdrawal of the current grant.
func ProgramTimingForTest(standing *ProgramStanding) func() {
	grant := true
	last := NewId()
	standing.timing = func(ctx context.Context, schedule ProgramStandingSchedule) *programTimingQuote {
		quote := testTimingQuote(schedule)
		quote.current = func() bool { return grant }
		quote.proof.lastRun = last
		return quote
	}
	return func() { grant = false }
}

// A complete offer on one seller and one unchanged model.
func testTimingQuote(schedule ProgramStandingSchedule) *programTimingQuote {
	choice, due, sale := testTeeSellerOffers()
	choice.independent = true
	due.name, due.label = "example-model", ComputeLabelA1
	sale.name, sale.provider, sale.label = due.name, due.provider, due.label
	sale.duration = 10 * time.Minute
	sale.tier.Name, sale.tier.WindowSeconds = inferTierBatch, 600
	return &programTimingQuote{proof: programTimingProof{
		lastRun: NewId(), entry: schedule.ProgramEntryId, manifest: schedule.ManifestSha256, readers: 1, policy: 1,
		agent: "entry", units: inferTeeEstimate{input: 1_000_000, output: 1_000_000}, original: due, discount: sale,
	}, current: func() bool { return true }, choice: *choice}
}

// The historical strict reader accepted only these signed schedule
// fields. A positive timing choice requires a compatible reader.
func TestProgramScheduleTimingWire(t *testing.T) {
	type priorSchedule struct {
		ProgramId         Id            `json:"program_id"`
		ProgramEntryId    Id            `json:"program_entry_id"`
		Name              string        `json:"name"`
		ManifestSha256    ProgramSha256 `json:"manifest_sha256"`
		Trigger           string        `json:"trigger"`
		Zone              string        `json:"zone"`
		RunnerSidecarId   Id            `json:"runner_sidecar_id"`
		RunnerName        string        `json:"runner_name"`
		CatchUpMinutes    uint32        `json:"catch_up_minutes"`
		PauseLimitMinutes uint32        `json:"pause_limit_minutes"`
		ScheduleId        Id            `json:"schedule_id"`
	}
	approval := testStandingApproval()
	approval.Schedule.Trigger = "every 1h due in 30m"
	original, err := approval.Body(nil)
	if err != nil || bytes.Contains(original, []byte("cheapest_by")) {
		t.Fatal("changed on-time action", err)
	}
	reader := func(body []byte) error {
		var envelope struct {
			Schedule json.RawMessage `json:"schedule"`
		}
		if err := json.Unmarshal(body, &envelope); err != nil {
			return err
		}
		var old priorSchedule
		if err := programActionDecode(envelope.Schedule, &old); err != nil {
			return err
		}
		prior, err := programActionCanonical(&old)
		if err != nil || !bytes.Equal(prior, envelope.Schedule) {
			t.Fatal("altered historical bytes", err)
		}
		return nil
	}
	if err := reader(original); err != nil {
		t.Fatal("historical reader", err)
	}
	next := *approval
	next.Schedule.CheapestBy = true
	stored, err := NewProgramScheduleAction(&next, nil)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := ParseProgramScheduleAction(stored.Bytes, nil)
	if err != nil || !actual.Schedule.CheapestBy || reader(stored.Action.GetDeviceAction().GetBody()) == nil {
		t.Fatal("incompatible timing mode", err)
	}
	text := strings.Join(actual.Lines(), "\n")
	if !strings.Contains(text, "Cheapest by") || !strings.Contains(text, "30 minutes after it starts") ||
		len(ProgramStandingWidens(approval, actual)) == 0 || len(ProgramStandingWidens(actual, approval)) == 0 {
		t.Fatal("timing needs fresh consent in either direction")
	}
	next.Schedule.Trigger = "every 1h"
	if _, err := next.Body(nil); err == nil {
		t.Fatal("unsigned deadline")
	}
	_, err = (&ProgramPageHost{}).scheduleReview(t.Context(), &programPageRequest{Schedule: &ProgramPageScheduleRequest{CheapestBy: true}})
	if !errors.Is(err, errProgramPageRequest) {
		t.Fatal("page scheduling", err)
	}
}

// Both prices, the signed window, same weights, comparable history,
// compatible readers, independent work and final checks are required.
func TestProgramScheduleTimingPrices(t *testing.T) {
	standing := &ProgramStanding{program: *DefaultProgramSettings()}
	approval := testStandingApproval()
	approval.Schedule.Trigger = "every 1h due in 30m"
	approval.Schedule.CheapestBy = true
	approval.Agents[0].Model = "example-model"
	if _, err := standing.reviewTiming(t.Context(), approval); err == nil {
		t.Fatal("unpublished seller")
	}
	for _, name := range []string{"positive", "ten percent", "under ten", "no readers", "stale", "incomplete", "wrong worker", "weights", "behind", "dependent", "window", "price", "withdrawn", "mixed", "old run", "missing policy", "moved"} {
		quote := testTimingQuote(approval.Schedule)
		checks := 0
		quote.current = func() bool { checks++; return name != "withdrawn" || checks == 1 }
		standing.timing = func(context.Context, ProgramStandingSchedule) *programTimingQuote { return quote }
		sale := &quote.proof.discount
		switch name {
		case "ten percent", "under ten":
			sale.tier.InputNanoUsdPerMillion, sale.tier.OutputNanoUsdPerMillion = 90, 90
			if name == "under ten" {
				sale.tier.OutputNanoUsdPerMillion++
			}
		case "no readers":
			quote.proof.readers = 0
		case "stale":
			quote.current = func() bool { return false }
		case "incomplete":
			quote.proof.units.input = 0
		case "wrong worker":
			quote.proof.agent = "helper"
		case "weights":
			sale.weights = "changed"
		case "behind":
			quote.choice.behind = true
		case "dependent":
			quote.choice.independent = false
		case "window":
			sale.tier.WindowSeconds = 1801
		case "price":
			quote.choice.sellerPrice = func(context.Context, inferTeeOffer) (InferOfferTier, error) { return InferOfferTier{}, nil }
		case "mixed":
			sale.provider = "other"
		case "old run":
			quote.proof.lastRun = Id{}
		case "missing policy":
			quote.proof.policy = 0
		case "moved":
			quote.proof.entry = NewId()
		}
		got, err := standing.reviewTiming(t.Context(), approval)
		if name == "positive" || name == "ten percent" {
			if err != nil || got != quote.proof {
				t.Fatal(name, err)
			}
		} else if err == nil {
			t.Fatal(name)
		}
	}
}

// Give a real local agent an in-memory activation. Every fresh check
// reads the original deadline and the exact mode back from its claim.
func testTimingOccurrence(t *testing.T, ctx context.Context, agent *harnessAgent, model string) (context.Context, *ProgramScheduledStart) {
	t.Helper()
	start := testScheduledOrigin()
	start.Version = &ProgramVersion{EntryId: NewId()}
	start.Approval.Schedule.CheapestBy = true
	start.Approval.Schedule.RunnerSidecarId = NewId()
	start.Approval.Schedule.Trigger = "every 6h due in 240m"
	start.Approval.Agents = []*ProgramStandingAgent{{Name: agent.spec.Name, Model: model, Label: string(ComputeLabelAp)}}
	start.RunId = agent.run.Id()
	start.Deadline = agent.harness.clock.Now().Add(4 * time.Hour)
	run := start.origin()
	run.clock = agent.harness.clock
	run.refresh = func(context.Context) (*ProgramScheduledStart, error) { return start, nil }
	run.life.started = true
	run.life.agents = []*harnessAgent{agent}
	original, restricted := agent.run.schedule, agent.run.scheduleRestricted
	agent.run.schedule, agent.run.scheduleRestricted = run, true
	t.Cleanup(func() { agent.run.schedule, agent.run.scheduleRestricted = original, restricted })
	return run.bind(ctx), start
}

// Delayed work cannot be attempted under a new choice, a renewed
// clock, a different agent, an expired occurrence or an old grant.
func TestProgramScheduleTimingDispatch(t *testing.T) {
	for _, name := range []string{"batch", "pace", "no discount", "withdrawn", "changed mode", "new deadline", "agent", "missing", "withdrawn checks", "expired", "approval"} {
		world := newHarnessTestWorld(t, nil, nil, nil)
		agent := world.agent(t, &HarnessAgentSpec{Name: "entry"}).(*harnessAgent)
		_, due, sale := testTeeSellerOffers()
		sale.name, sale.provider = due.name, due.provider
		sale.tier.Name, sale.tier.WindowSeconds = inferTierBatch, 120
		ctx, start := testTimingOccurrence(t, t.Context(), agent, due.name)
		var called []string
		step := &inferTeeScheduleStep{agent: agent, clock: world.clock, eligible: func(ctx context.Context, offer inferTeeOffer) bool {
			return name != "withdrawn" && (name != "no discount" || offer == due)
		}, dispatch: func(ctx context.Context, offer inferTeeOffer) error {
			called = append(called, offer.tier.Name)
			return nil
		}}
		pace := time.Time{}
		switch name {
		case "pace":
			pace = world.clock.Now()
		case "changed mode":
			start.Approval.Schedule.CheapestBy = false
		case "new deadline":
			start.Deadline = start.Deadline.Add(time.Minute)
		case "missing":
			step.agent = nil
		case "withdrawn checks":
			step.eligible = nil
		case "agent":
			agent.run.schedule.life.agents = nil
		case "expired":
			world.clock.Advance(4 * time.Hour)
		case "approval":
			start.ApprovalId = NewId()
		}
		err := step.run(ctx, sale, due, pace)
		switch name {
		case "batch":
			if err != nil || len(called) != 1 || called[0] != inferTierBatch {
				t.Fatal(name, called, err)
			}
		case "pace", "no discount":
			if err != nil || len(called) != 1 || called[0] != inferTierInteractive {
				t.Fatal(name, called, err)
			}
		default:
			if err == nil || len(called) != 0 {
				t.Fatal(name, called, err)
			}
		}
	}
}
