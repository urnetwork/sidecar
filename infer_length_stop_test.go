//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// How the device knows that an output limit cut an answer (DESIGN-COMPUTE §7.4's Length stop row, §8.5): the provider's
// own finish_reason, read by each half and carried by the usage event, or the count of the output.

// A count that reaches the maximum is a cut, one short of it is not; an unknown maximum tells nothing; the provider's
// word outranks the count; no usage says nothing.
func TestInferUsageCutByLength(t *testing.T) {
	for _, each := range []struct {
		usage     *InferUsage
		maxOutput int64
		want      bool
	}{
		{usage: &InferUsage{OutputTokens: 99}, maxOutput: 100},
		{usage: &InferUsage{OutputTokens: 100}, maxOutput: 100, want: true},
		{usage: &InferUsage{OutputTokens: 101}, maxOutput: 100, want: true},
		{usage: &InferUsage{OutputTokens: 1 << 40}},
		{usage: &InferUsage{OutputTokens: 1, outputCut: true}, maxOutput: 100, want: true},
		{usage: &InferUsage{outputCut: true}, want: true},
		{usage: &InferUsage{}, maxOutput: 100},
		{maxOutput: 100},
	} {
		if got := each.usage.CutByLength(each.maxOutput); got != each.want {
			t.Errorf("%+v of at most %d: cut %v", each.usage, each.maxOutput, got)
		}
	}
}

// Each half says that the provider ended the answer at a token limit, streamed or whole, and says it of no other end.
func TestInferHalvesReadALengthStop(t *testing.T) {
	engy, err := newInferProviderEngy(DefaultInferProviderOpenAiSettings(), DefaultInferEngySettings())
	if err != nil {
		t.Fatal(err)
	}
	saygm, err := newInferProviderSaygm(DefaultInferProviderOpenAiSettings(), DefaultInferSaygmSettings())
	if err != nil {
		t.Fatal(err)
	}
	chutes, err := newInferProviderChutes(DefaultInferProviderOpenAiSettings(), DefaultInferChutesSettings())
	if err != nil {
		t.Fatal(err)
	}
	streamed := func(finish string) string {
		return "data: {\"model\":\"synthetic\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"half an\"}}]}\n\n" +
			"data: {\"model\":\"synthetic\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"" + finish + "\"}]}\n\n" +
			"data: {\"model\":\"synthetic\",\"choices\":[],\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":2}}\n\n" +
			"data: [DONE]\n\n"
	}
	whole := func(finish string) string {
		return `{"model":"` + testChutesAdapterChuteId + `","choices":[{"index":0,"message":{"role":"assistant","content":"half an"},"finish_reason":"` + finish +
			`"}],"usage":{"prompt_tokens":7,"completion_tokens":2}}`
	}
	for _, half := range []struct {
		name        string
		half        InferProviderHalf
		contentType string
		body        func(finish string) string
	}{
		{name: "engy", half: engy, contentType: "text/event-stream", body: streamed},
		{name: "saygm", half: saygm, contentType: "text/event-stream", body: streamed},
		{name: "chutes", half: chutes, contentType: "application/json", body: whole},
	} {
		for _, finish := range []string{"length", "stop", "tool_calls"} {
			end, err := half.half.ReadStream(context.Background(), &InferProviderAnswer{
				StatusCode:      http.StatusOK,
				Header:          http.Header{"Content-Type": []string{half.contentType}},
				Body:            strings.NewReader(half.body(finish)),
				ProviderModelId: testChutesAdapterChuteId,
			}, func(*InferEvent) {})
			if err != nil {
				t.Fatalf("%s, %s: %v", half.name, finish, err)
			}
			if !end.Complete || end.Usage == nil || end.CutByLength != (finish == "length") {
				t.Errorf("%s, %s: the end %+v", half.name, finish, end)
			}
		}
	}
}

// A TEE answer whose provider says a token limit cut it shows that in its usage, beside the broker's charge, however few
// tokens it gave; the charge check, which compares counts, sees no mismatch in it. An answer the model ended shows none.
func TestTeePathShowsALengthStop(t *testing.T) {
	for _, cut := range []bool{true, false} {
		world := newTestTeePathWorld(t, func(world *testTeePathWorld) {
			provider := world.provider("teeone")
			usage := provider.clearUsage
			provider.sealedUsage, provider.cut = &usage, cut
		})
		events, err := world.infer(t, "teeone")
		if err != nil {
			t.Fatal(err)
		}
		usages := testTeeEventsOf(events, InferEventUsage)
		if len(usages) != 1 || usages[0].Usage.CutByLength(0) != cut || usages[0].Usage.ChargeNanoUsd == 0 {
			t.Fatalf("cut %v: the usage shown %+v", cut, usages)
		}
		world.watch.Wait()
		if mismatches := world.watch.Mismatches(); len(mismatches) != 0 {
			t.Fatalf("cut %v: mismatches %+v", cut, mismatches)
		}
	}
}
