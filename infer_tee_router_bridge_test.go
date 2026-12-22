//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// Bridge the router's private synthetic TDX world to an external consumer test.
// The root package has no dependency on the broker.
package sidecar

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

// Run the registered Chutes half on the device with the broker the consumer installs.
// Its fake provider must open the actual encrypted request, then seal its answer.
func RunTeeChutesPath(t *testing.T, install func(*ComputePolicy, Clock, http.Handler) (string, *http.Client, string)) {
	t.Helper()
	client := &inferComputeTeeBroker{}
	instance := &testChutesAdapterInstance{}
	world := newTestChutesAdapterWorld(t, instance, func(world *testTeePathWorld) { world.pathBroker = client })
	clock := world.chutes.tdx.clock
	baseUrl, transport, token := install(world.policy, clock, http.HandlerFunc(world.serve))
	// This fixture requires exactly one prepare. Surface any refusal directly
	// instead of letting the client wait for a retry on the stopped test clock.
	settings := *world.settings
	settings.ComputeServiceRetryCount = 0
	broker, err := NewComputeTeeBrokerClientForTest(&ComputeTeeBrokerClientTestArgs{
		BaseUrl: baseUrl, HttpClient: transport, Token: token, CatalogVersion: testTeeClientCatalogVersion, Settings: &settings, Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	*client = *broker.broker
	provider := world.provider(inferChutesProvider)
	events, err := world.infer(t, inferChutesProvider)
	requests, refusals := instance.seen()
	if err != nil || len(requests) != 1 || len(refusals) != 0 {
		t.Fatalf("router: %v, %d decrypted requests, refusals %v, calls %v", err, len(requests), refusals, world.endpointsOf(inferChutesProvider))
	}
	attestations := testTeeEventsOf(events, InferEventAttestation)
	texts := testTeeEventsOf(events, InferEventText)
	if len(attestations) != 1 || len(texts) == 0 || slices.Index(events, attestations[0]) > slices.Index(events, texts[0]) {
		t.Fatal("no attestation before the first token")
	}
	answer := ""
	for _, text := range texts {
		answer += text.Text
	}
	if answer != strings.Join(provider.answer, "") {
		t.Fatalf("unexpected answer %q", answer)
	}
	usage := testTeeEventsOf(events, InferEventUsage)
	if len(usage) != 1 || usage[0].Usage.InputTokens != provider.sealedUsage.InputTokens ||
		usage[0].Usage.OutputTokens != provider.sealedUsage.OutputTokens ||
		usage[0].Usage.ChargeNanoUsd != (provider.clearUsage.InputTokens+provider.clearUsage.OutputTokens)*1000 {
		t.Fatalf("device counts or clear billing charge: %+v", usage)
	}
	if calls := world.endpointsOf(inferChutesProvider); !slices.Equal(calls, []string{"evidence", "instances", "invoke"}) {
		t.Fatalf("unexpected provider paths: %v", calls)
	}
	world.requireNoPromptOutside(t)
	world.requireNoOtherPath(t)
	world.watch.Wait()
	if len(world.watch.Mismatches()) != 0 || len(world.disputes.filed()) != 0 {
		t.Fatal("the in-tolerance difference triggered a dispute")
	}
}
