//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The device's client of the broker's TEE routes (the root's infer_tee_broker_client.go) against the broker's real
// routes (broker_tee_routes.go) over the routes tests' in-memory connections, with the broker's synthetic authority,
// adapter, account and operation store (broker_tee_prepare_test.go): the two halves of the same wire, each as built.
package computeservice

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Carries the device client's https requests to the routes' in-memory server, as the lb forwards them.
type testTeeClientTransport struct {
	routes *testTeeRoutes
}

// See http.RoundTripper.
func (self *testTeeClientTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	forwarded := request.Clone(request.Context())
	target := *request.URL
	target.Scheme = "http"
	forwarded.URL = &target
	forwarded.Header.Set(computeForwardedForHeader, "192.0.2.10")
	return self.routes.client.Transport.RoundTrip(forwarded)
}

// The device's client over routes, with the fixture's token, asking under the relay's catalog version.
func newTestTeeDeviceClient(t *testing.T, routes *testTeeRoutes) *sidecar.ComputeTeeBrokerClientTest {
	t.Helper()
	settings := sidecar.DefaultInferSettings()
	client, err := sidecar.NewComputeTeeBrokerClientForTest(&sidecar.ComputeTeeBrokerClientTestArgs{
		BaseUrl:        "https://compute.example",
		HttpClient:     &http.Client{Transport: &testTeeClientTransport{routes: routes}},
		Token:          routes.fixture.token(),
		CatalogVersion: routes.relay.terms.request.catalogVersion,
		Settings:       settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// The relay's header as the device's invoke.
func testTeeDeviceInvoke(relay *testTeeRelay) *sidecar.ComputeTeeInvokeTestArgs {
	request := relay.terms.request
	agentId := request.agentId
	return &sidecar.ComputeTeeInvokeTestArgs{
		Model:           request.model,
		RequestId:       request.requestId,
		AgentId:         &agentId,
		CatalogVersion:  request.catalogVersion,
		InstanceId:      relay.header.InstanceId,
		Nonce:           relay.header.E2ENonce,
		MaxInputTokens:  relay.header.MaxInputTokens,
		MaxOutputTokens: relay.header.MaxOutputTokens,
		Stream:          relay.header.Stream,
		Envelope:        []byte{255, 0, 1},
	}
}

// The device's client prepares through the broker's route and reads its grants, then invokes once: a buffered call's
// answer arrives whole and byte for byte from the broker's e2e_buffered event, a streamed call's from the provider's
// frames, and each call's charge from the broker's ur_usage, the usage settled from the provider's clear usage. The same
// call again reaches no provider and carries neither answer nor charge.
func TestComputeTeeRoutesServeTheDevicesClient(t *testing.T) {
	for _, stream := range []bool{false, true} {
		routes := newTestTeeRoutes(t)
		relay := routes.relay
		relay.header.Stream = stream
		if !stream {
			relay.body = "\x00opaque\r\nsealed\n\nevent: ur_usage\n"
		}
		relay.broker.settings.AnswerMaxByteCount = int64(len(relay.body))
		client := newTestTeeDeviceClient(t, routes)
		request := relay.terms.request
		agentId := request.agentId

		prepared, err := client.Prepare(context.Background(), request.model, request.requestId, &agentId, relay.policy.Version)
		routes.awaitHandled()
		if err != nil {
			t.Fatalf("stream %v: prepare: %v", stream, err)
		}
		if prepared.CatalogVersion != request.catalogVersion || !slices.Equal(prepared.InstanceIds, []string{"first", "other"}) ||
			!slices.Equal(prepared.Nonces["first"], relay.keys[0].Nonces) || len(relay.operations.grants) != 3 {
			t.Fatalf("stream %v: prepare read %+v", stream, prepared)
		}

		answer, err := client.Invoke(context.Background(), testTeeDeviceInvoke(relay))
		routes.awaitHandled()
		if err != nil || answer.ReadError != nil {
			t.Fatalf("stream %v: invoke: %v, %v", stream, err, answer)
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
		if len(relay.calls) != 1 || relay.calls[0].Stream != stream || !bytes.Equal(relay.calls[0].Envelope, []byte{255, 0, 1}) ||
			!relay.operations.finished {
			t.Fatalf("stream %v: the call did not reach the provider once, or did not settle", stream)
		}

		again, err := client.Invoke(context.Background(), testTeeDeviceInvoke(relay))
		routes.awaitHandled()
		if err != nil || again.ReadError != nil || len(again.Answer) != 0 || again.ChargeId != nil || len(relay.calls) != 1 {
			t.Fatalf("stream %v: a replayed call read %v, %+v", stream, err, again)
		}
	}
}

// A call the broker refuses before its stream opens reaches the device as the broker's refusal.
func TestComputeTeeRoutesRefuseTheDevicesClient(t *testing.T) {
	routes := newTestTeeRoutes(t)
	relay := routes.relay
	relay.fault = "denied"
	client := newTestTeeDeviceClient(t, routes)
	_, err := client.Invoke(context.Background(), testTeeDeviceInvoke(relay))
	routes.awaitHandled()
	var refusal *sidecar.ComputeServiceError
	if !errors.As(err, &refusal) || refusal.Code != string(ComputeRefusalCapacity) || len(relay.calls) != 0 {
		t.Fatalf("the refused call read %v", err)
	}
}
