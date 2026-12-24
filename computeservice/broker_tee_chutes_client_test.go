//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The broker's end of the TEE path on Chutes, as one chain: the device's client of the broker's TEE routes (the root's
// infer_tee_broker_client.go), the broker's real routes (broker_tee_routes.go) and its prepare and invoke, and Chutes'
// provider adapter (provider_chutes.go) with its broker half (broker_chutes.go) over the synthetic Chutes API
// (broker_chutes_test.go). The broker's billing authority, prepaid account and durable operation store are the relay
// world's synthetic ones (broker_tee_prepare_test.go), since no deployment has any yet. The device's own half, its
// evidence checks and its seal, is the root's TestTeePathServesAChutesModelThroughTheBrokerClient.
package computeservice

import (
	"context"
	"net/http"
	"slices"
	"testing"
)

// The device's client prepares through the broker's route, which reads the chute's instance list through Chutes'
// provider with URnetwork's key and grants every instance's nonces; its invoke goes once to Chutes' invoke route with
// the envelope unread and the four headers, the answer comes back to the device byte for byte (a buffered call's in the
// broker's e2e_buffered event, a streamed call's as Chutes' frames), and the hold settles from the provider's clear
// usage as the broker's authority reads it, the device reading the charge from ur_usage. The same call again reaches no
// provider and carries no charge.
func TestComputeChutesProviderCarriesTheDevicesCall(t *testing.T) {
	ctx := context.Background()
	for _, stream := range []bool{false, true} {
		routes := newTestTeeRoutes(t)
		relay := routes.relay
		api := testChutesTeeOnRelay(t, relay)
		provider := newTestChutesProvider(t, relay, api, testChutesProviderCredentials)
		adapter, err := provider.teeAdapter(relay.pinned)
		if err != nil {
			t.Fatal(err)
		}
		relay.broker.adapter = &testChutesTeeRecorded{adapter: adapter, relay: relay}
		relay.header.Stream = stream
		if !stream {
			// Chutes' buffered answer is its sealed envelope's octets, whatever bytes they hold (QD-1832)
			relay.body = "\x00sealed\r\nanswer\n\nevent: ur_usage\n"
			api.setBody(relay.body)
		}
		relay.broker.settings.AnswerMaxByteCount = int64(len(relay.body))
		client := newTestTeeDeviceClient(t, routes)
		request := relay.terms.request
		agentId := request.agentId

		prepared, err := client.Prepare(ctx, request.model, request.requestId, &agentId, relay.policy.Version)
		routes.awaitHandled()
		if err != nil {
			t.Fatalf("stream %v: prepare: %v", stream, err)
		}
		if prepared.CatalogVersion != request.catalogVersion || !slices.Equal(prepared.InstanceIds, []string{"first", "other"}) ||
			!slices.Equal(prepared.Nonces["first"], []string{"same", "second"}) || len(relay.operations.grants) != 3 {
			t.Fatalf("stream %v: prepare read %+v", stream, prepared)
		}

		answer, err := client.Invoke(ctx, testTeeDeviceInvoke(relay))
		routes.awaitHandled()
		if err != nil || answer.ReadError != nil {
			t.Fatalf("stream %v: invoke: %v, %+v", stream, err, answer)
		}
		if string(answer.Answer) != relay.body {
			t.Fatalf("stream %v: the answer read %q", stream, answer.Answer)
		}
		op := relay.operations.op
		if answer.ChargeId == nil || *answer.ChargeId != op.opKey || answer.Usage.ChargeNanoUsd != 110 ||
			answer.Usage.InputTokens != 100 || answer.Usage.CachedTokens != 20 || answer.Usage.OutputTokens != 10 ||
			answer.Usage.ReasoningTokens != 4 {
			t.Fatalf("stream %v: the charge read %v %+v", stream, answer.ChargeId, answer.Usage)
		}
		if !relay.operations.finished || relay.submitted != relay.confirmed || relay.submitted.opKey != op.opKey {
			t.Fatalf("stream %v: the call's operation did not settle under the dispatch Chutes' adapter submitted", stream)
		}
		received := api.requests()
		if len(received) != 2 || received[0].method != http.MethodGet || received[0].path != "/e2e/instances/chute-test-0001" ||
			received[0].header.Get("Authorization") != "Bearer "+testChutesTeeApiKey {
			t.Fatalf("stream %v: the API received %d requests", stream, len(received))
		}
		invoke := received[1]
		wantStream := "false"
		if stream {
			wantStream = "true"
		}
		if invoke.method != http.MethodPost || invoke.path != "/e2e/invoke" || string(invoke.body) != "\xff\x00\x01" ||
			invoke.header.Get("X-Chute-Id") != "chute-test-0001" || invoke.header.Get("X-Instance-Id") != "first" ||
			invoke.header.Get("X-E2E-Nonce") != "same" || invoke.header.Get("X-E2E-Stream") != wantStream ||
			invoke.header.Get("X-E2E-Path") != "/v1/chat/completions" ||
			invoke.header.Get("Authorization") != "Bearer "+testChutesTeeApiKey ||
			invoke.header.Get(ComputeInferHeaderName) != "" {
			t.Fatalf("stream %v: the invoke went as %s %s with %v", stream, invoke.method, invoke.path, invoke.header)
		}

		again, err := client.Invoke(ctx, testTeeDeviceInvoke(relay))
		routes.awaitHandled()
		if err != nil || again.ReadError != nil || len(again.Answer) != 0 || again.ChargeId != nil || len(api.requests()) != 2 {
			t.Fatalf("stream %v: a replayed call read %v, %+v", stream, err, again)
		}
	}
}

// A call Chutes refuses reaches the device as the refusal's status in place of an answer, with no charge, and the device
// takes the same request to its next instance, which serves it: through the broker's real routes and the device's client.
func TestComputeChutesRefusalLetsTheDeviceMoveOn(t *testing.T) {
	ctx := context.Background()
	routes := newTestTeeRoutes(t)
	relay := routes.relay
	api := testChutesTeeOnRelay(t, relay)
	provider := newTestChutesProvider(t, relay, api, testChutesProviderCredentials)
	adapter, err := provider.teeAdapter(relay.pinned)
	if err != nil {
		t.Fatal(err)
	}
	relay.broker.adapter = &testChutesTeeRecorded{adapter: adapter, relay: relay}
	client := newTestTeeDeviceClient(t, routes)
	request := relay.terms.request
	agentId := request.agentId
	_, err = client.Prepare(ctx, request.model, request.requestId, &agentId, relay.policy.Version)
	routes.awaitHandled()
	if err != nil {
		t.Fatal(err)
	}

	api.setAnswer(func(writer http.ResponseWriter) { writer.WriteHeader(http.StatusTooManyRequests) })
	refused, err := client.Invoke(ctx, testTeeDeviceInvoke(relay))
	routes.awaitHandled()
	if err != nil || refused.Refused != http.StatusTooManyRequests || len(refused.Answer) != 0 || refused.ChargeId != nil {
		t.Fatalf("the refusal read %v, %+v", err, refused)
	}
	if exposure, held := relay.accountStore.exposure(); held != 0 || exposure.heldUnits != 0 || !relay.operations.reopened {
		t.Fatalf("%d holds stayed: %+v", held, exposure)
	}

	api.setAnswer(nil)
	relay.header.InstanceId = "other"
	answer, err := client.Invoke(ctx, testTeeDeviceInvoke(relay))
	routes.awaitHandled()
	if err != nil || answer.ReadError != nil || answer.Refused != 0 || string(answer.Answer) != relay.body || answer.ChargeId == nil {
		t.Fatalf("the next instance's answer read %v, %+v", err, answer)
	}
	if received := api.requests(); len(received) != 3 || received[2].header.Get("X-Instance-Id") != "other" {
		t.Fatalf("the API received %d requests", len(received))
	}
}
