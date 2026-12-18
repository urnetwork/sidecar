// Record synthetic provider calls through the same attribution path as the private bench.
package computetest

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

// Exercise both sides of a tag with the loopback provider. No live baseline account,
// official private fixture, production key or user prompt participates.
func TestPickerFakeProviderMeasurements(t *testing.T) {
	world := newTestProviderWorld(t, FakeInferenceProviderEngy)
	held := make([]harnessbench.TagFixture, 20)
	tasks := sidecar.PickerTasks()[1:]
	for i := range held {
		held[i] = harnessbench.TagFixture{Id: fmt.Sprintf("synthetic-%d", i), Task: tasks[i%len(tasks)], Size: "M"}
	}
	extra, err := harnessbench.TagAdditions(held)
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range [][]harnessbench.TagFixture{held, extra} {
		for i := range group {
			group[i].Fixture = []byte(group[i].Id)
			group[i].Key = []byte("ok")
			group[i].Checker = []byte("exact synthetic answer")
		}
	}
	published, err := harnessbench.TagCommitments(held, extra)
	if err != nil {
		t.Fatal(err)
	}
	bench, err := harnessbench.NewTagBench("offline", published)
	if err != nil {
		t.Fatal(err)
	}
	run := func(ctx context.Context, task harnessbench.TagFixture, request sidecar.PickerMeasurement, round int64, limit int64) (harnessbench.TagTrial, error) {
		world.provider.Script(&FakeInferenceTurn{Deltas: []string{"ok"}, Usage: &FakeInferenceUsage{InputTokens: 120, CachedInputTokens: 20, OutputTokens: 10}})
		body := bytes.Replace(testProviderBody(t, request.Combination, false, false), []byte("a synthetic prompt"), task.Fixture, 1)
		response, raw, _ := world.send(t, &testProviderRequest{body: body})
		if response.StatusCode != http.StatusOK {
			t.Fatalf("provider returned %d", response.StatusCode)
		}
		var reply struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
		}
		if err := json.Unmarshal(raw, &reply); err != nil || len(reply.Choices) != 1 || reply.Choices[0].Message.Content != string(task.Key) {
			t.Fatalf("fixture checker refused the answer for %s", task.Id)
		}
		calls := world.provider.Calls()
		call := calls[len(calls)-1]
		if call.ServedModel != request.Combination || call.Usage == nil {
			t.Fatal("missing observed usage or wrong model")
		}
		observed := call.Usage
		usage := sidecar.PickerUsage{Tokens: sidecar.PickerClasses{Fresh: int64(observed.InputTokens - observed.CachedInputTokens - observed.CacheWriteTokens),
			Read: int64(observed.CachedInputTokens), Write: int64(observed.CacheWriteTokens), Output: int64(observed.OutputTokens)}, ActiveMs: 700}
		var id harnessbench.RunId
		binary.BigEndian.PutUint64(id[:8], uint64(len(calls)))
		return harnessbench.TagTrial{Id: id, Checker: harnessbench.CheckerPass, Record: harnessbench.RecordClean, ChargeNanoUsd: call.ChargeMicro * 1000,
			CallRecord: harnessbench.RecordedRun{ElapsedMs: 1000, Kept: []string{"answer"}, Calls: []harnessbench.RecordedCall{{Id: "answer", Usage: usage}}}}, nil
	}
	setup := sidecar.PickerSetup{Provider: "test", Serving: "v1", Quantization: "fixture", Effort: "high", Strength: "strong"}
	rates := sidecar.PickerReferenceRates(sidecar.PickerClasses{Fresh: 100, Output: 500}, 100_000_000)
	release := sidecar.PickerRelease{Version: "test", PriceSource: "fixture", PriceDate: "2026-12-17", Analysis: "v3.1", Baseline: "fake-kimi-3", BaselineName: "test baseline", BaselineSetup: setup, Rates: rates}
	for _, id := range []string{"fake-kimi-3", "fake-glm-5"} {
		cost := int64(100)
		if id == release.Baseline {
			cost = 1700
		}
		release.Models = append(release.Models, sidecar.PickerModel{Id: id, Provider: "test", Serving: "v1", Route: "direct",
			Price: sidecar.PickerPrice{NanoUsd: sidecar.PickerClasses{Fresh: cost, Output: cost, Read: cost}}})
		cell := sidecar.PickerMeasurement{Combination: id, Task: sidecar.PickerFiles, Bench: "offline", Date: "2026-12-17", Worker: setup}
		if err := bench.Measure(t.Context(), cell, slices.Concat(held, extra), nil, run); err != nil {
			t.Fatal(err)
		}
	}
	table, err := sidecar.NewPickerTable(release, &bench.Results)
	if err != nil {
		t.Fatal(err)
	}
	tag := table.Lookup(sidecar.PickerFiles, "fake-glm-5")
	if len(world.provider.Calls()) != 48 || tag.Display != "17×" || tag.Projected || tag.Stale {
		t.Fatalf("unexpected measurement %+v", tag)
	}
}
