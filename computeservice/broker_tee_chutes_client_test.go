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
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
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

// A network whose sealed calls Chutes can't use waits after the last one allowed, before its device seals another, and
// is served again when the window is over. A full instance counts for nothing.
func TestComputeTeeCallsChutesCantUseMakeTheNetworkWait(t *testing.T) {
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
	relay.broker.settings.UnpaidCallMaxCount = 1
	client := newTestTeeDeviceClient(t, routes)
	request := relay.terms.request
	agentId := request.agentId
	_, err = client.Prepare(ctx, request.model, request.requestId, &agentId, relay.policy.Version)
	routes.awaitHandled()
	if err != nil {
		t.Fatal(err)
	}

	for i, status := range []int{http.StatusTooManyRequests, http.StatusBadRequest} {
		api.setAnswer(func(writer http.ResponseWriter) { writer.WriteHeader(status) })
		relay.header.InstanceId = []string{"first", "other"}[i]
		refused, err := client.Invoke(ctx, testTeeDeviceInvoke(relay))
		routes.awaitHandled()
		if err != nil || refused.Refused != status {
			t.Fatalf("a %d read %v, %+v", status, err, refused)
		}
	}
	sent := len(api.requests())
	for name, call := range map[string]func() error{
		"prepare": func() error {
			_, err := client.Prepare(ctx, request.model, request.requestId, &agentId, relay.policy.Version)
			return err
		},
		"invoke": func() error {
			_, err := client.Invoke(ctx, testTeeDeviceInvoke(relay))
			return err
		},
	} {
		err := call()
		routes.awaitHandled()
		var refusal *sidecar.ComputeServiceError
		if !errors.As(err, &refusal) || refusal.Code != string(ComputeRefusalCapacity) || refusal.RetryAfter <= 0 || time.Minute < refusal.RetryAfter {
			t.Fatalf("%s of a network that has to wait: %v", name, err)
		}
	}
	if len(api.requests()) != sent {
		t.Fatal("a call of a network that has to wait reached Chutes")
	}
	refusals := &routes.fixture.engine.teeUnpaid
	if wait := refusals.wait(request.networkId, relay.broker.now().Add(relay.broker.settings.UnpaidCallWindow), 1); wait != 0 {
		t.Fatalf("the network waits %v past the window", wait)
	}
}

// The count of calls that cost nothing: one network's never makes another wait, the window runs from the first of them, and a
// window that is over leaves nothing behind.
func TestComputeTeeUnpaidCallsCountOneNetworkAWindow(t *testing.T) {
	refusals := &computeTeeUnpaid{}
	now := time.Unix(1_800_000_000, 0)
	network, other := sidecar.NewId(), sidecar.NewId()
	for i := range 3 {
		if wait := refusals.wait(network, now, 3); wait != 0 {
			t.Fatalf("a wait of %v after %d calls", wait, i)
		}
		refusals.note(network, now.Add(time.Duration(i)*time.Second), time.Minute)
	}
	if wait := refusals.wait(network, now.Add(2*time.Second), 3); wait != 58*time.Second {
		t.Fatalf("the network waits %v", wait)
	}
	if wait := refusals.wait(other, now, 3); wait != 0 {
		t.Fatalf("another network waits %v", wait)
	}
	if wait := refusals.wait(network, now.Add(time.Minute), 3); wait != 0 {
		t.Fatalf("the network waits %v past its window", wait)
	}
	refusals.note(other, now.Add(time.Minute), time.Minute)
	if len(refusals.windows) != 1 {
		t.Fatalf("%d windows are kept", len(refusals.windows))
	}
	for status, body := range map[int]bool{400: true, 413: true, 422: true, 401: false, 402: false, 403: false, 404: false, 409: false, 429: false, 503: false, 529: false} {
		if computeTeeBodyRefused(status) != body {
			t.Errorf("a %d counts as the call's own fault: %v", status, !body)
		}
	}
}

// Chutes' status for a dispatched call reaches the device, with no answer and no charge, for a buffered call and a
// streamed one, and the broker sends the call once, to no other instance. A refusal after which nothing ran gives both
// holds back (owner decision 1283). Any other status is no proof of that and leaves the operation, holds and all, for the
// authenticated lookup.
func TestComputeChutesProviderRelaysARefusalsStatus(t *testing.T) {
	ctx := context.Background()
	for _, stream := range []bool{false, true} {
		for _, status := range []int{http.StatusTooManyRequests, http.StatusInternalServerError} {
			routes := newTestTeeRoutes(t)
			relay := routes.relay
			api := testChutesTeeOnRelay(t, relay)
			adapter, err := newTestChutesProvider(t, relay, api, testChutesProviderCredentials).teeAdapter(relay.pinned)
			if err != nil {
				t.Fatal(err)
			}
			relay.broker.adapter = &testChutesTeeRecorded{adapter: adapter, relay: relay}
			relay.header.Stream = stream
			api.setAnswer(func(writer http.ResponseWriter) {
				writer.WriteHeader(status)
				writer.Write([]byte("the provider's own words"))
			})
			client := newTestTeeDeviceClient(t, routes)
			request := relay.terms.request
			agentId := request.agentId
			if _, err := client.Prepare(ctx, request.model, request.requestId, &agentId, relay.policy.Version); err != nil {
				t.Fatal(err)
			}
			routes.awaitHandled()
			answer, err := client.Invoke(ctx, testTeeDeviceInvoke(relay))
			routes.awaitHandled()
			// the path reads the status either way, and only the broker's word that nothing ran sets them apart
			refused := http.StatusTooManyRequests
			if status == http.StatusInternalServerError {
				refused = 0
			}
			if err != nil || answer.Refused != refused || answer.StatusCode != status || answer.ReadError != nil || len(answer.Answer) != 0 || answer.ChargeId != nil {
				t.Fatalf("stream %v: a refusal with %d read %v, %+v", stream, status, err, answer)
			}
			// what gives the request back is a finished release of its operation
			releases := refused != 0
			operations := relay.operations
			isReleased := operations.decision != nil && operations.decision.release
			if received := api.requests(); len(received) != 2 || operations.finished != releases || isReleased != releases || operations.reopened != releases {
				t.Fatalf("stream %v: after a refusal with %d the API received %d requests, the operation finished: %v, released: %v, given back: %v",
					stream, status, len(received), operations.finished, isReleased, operations.reopened)
			}
			if _, held := relay.accountStore.exposure(); (held == 0) != (refused != 0) {
				t.Fatalf("stream %v: after a refusal with %d the account holds %d calls", stream, status, held)
			}
		}
	}
}
