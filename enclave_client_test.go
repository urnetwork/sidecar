//go:build !ios_extension && !sidecar_http

// ENC-M14-07's client of the broker's enclave routes (DESIGN-COMPUTE §14.3, §11.3, §11.7) over an injected transport
// and scripted credentials: the view, the evidence and the create, their typed refusals, the catalog's gate on a create,
// and what never reaches a caller or the transport.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

const testEnclaveClientBrokerUrl = "https://compute.example"

var testEnclaveClientId = Id{0: 0xab, 15: 0x12}

// A transport a test scripts.
type testEnclaveClientRoundTrip func(*http.Request) (*http.Response, error)

// See http.RoundTripper.
func (self testEnclaveClientRoundTrip) RoundTrip(request *http.Request) (*http.Response, error) {
	return self(request)
}

// A client of the broker at brokerUrl over credentials and transport.
func newTestEnclaveClient(t *testing.T, brokerUrl string, credentials *testComputeCredentials, transport testEnclaveClientRoundTrip) *EnclaveClient {
	t.Helper()
	compute, err := newComputeServiceClient(&computeServiceClientArgs{
		BaseUrl:     brokerUrl,
		Credentials: credentials,
		Settings:    DefaultInferSettings(),
		HttpClient:  &http.Client{Transport: transport},
		Clock:       newTestEnvelopeClock(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return newEnclaveClient(&enclaveClientArgs{Compute: func() (*ComputeServiceClient, error) { return compute, nil }})
}

// An answer of status, contentType and body.
func testEnclaveClientReply(status int, contentType string, body []byte) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{contentType}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
}

// A running agents' enclave's view.
func testEnclaveClientView() *protocol.EnclaveView {
	return &protocol.EnclaveView{
		EnclaveId:   testEnclaveClientId.Bytes(),
		Incarnation: 1,
		State:       protocol.EnclaveState_ENCLAVE_STATE_RUNNING,
		Role:        protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS,
	}
}

// The view of one enclave is read with the compute credentials, the ClientKey's proof and the protobuf media type.
func TestEnclaveClientReadsView(t *testing.T) {
	view := testEnclaveClientView()
	body, err := proto.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	const accessToken = "synthetic-compute-token"
	credentials := &testComputeCredentials{tokens: []string{accessToken}}
	var requests int
	client := newTestEnclaveClient(t, testEnclaveClientBrokerUrl, credentials, func(request *http.Request) (*http.Response, error) {
		requests++
		const target = testEnclaveClientBrokerUrl + "/v1/enclaves/ab000000000000000000000000000012"
		if request.Method != http.MethodGet || request.URL.String() != target || request.Body != nil {
			t.Error("request did not match the enclave item read")
		}
		if request.Header.Get("Authorization") != "Bearer "+accessToken ||
			request.Header.Get("DPoP") != "proof GET "+target+" "+dpopAth(accessToken) ||
			request.Header.Get("Accept") != "application/x-protobuf" {
			t.Error("request was missing the compute credentials or protobuf media type")
		}
		return testEnclaveClientReply(http.StatusOK, "application/x-protobuf", body), nil
	})
	got, err := client.Get(t.Context(), testEnclaveClientId)
	if requests != 1 || err != nil || !proto.Equal(view, got) {
		t.Errorf("enclave view: %v, %v after %d requests", got, err, requests)
	}
}

// Each of the view route's refusals comes back typed with its route and status, and unavailable with its retry time.
func TestEnclaveClientTypedErrors(t *testing.T) {
	cases := []struct {
		status     int
		code       string
		body       string
		retryAfter time.Duration
	}{
		{status: http.StatusBadRequest, code: "invalid"},
		{status: http.StatusForbidden, code: "scope"},
		{status: http.StatusNotFound, code: "not_found"},
		{status: http.StatusServiceUnavailable, code: "not_built"},
		{status: http.StatusServiceUnavailable, code: "upgrade_required"},
		{status: http.StatusServiceUnavailable, code: "unavailable", body: `{"code":"unavailable","retry_after_ms":1250}`, retryAfter: 1250 * time.Millisecond},
	}
	for _, test := range cases {
		body := test.body
		if body == "" {
			body = `{"code":"` + test.code + `"}`
		}
		credentials := &testComputeCredentials{tokens: []string{"synthetic-compute-token"}}
		var requests int
		client := newTestEnclaveClient(t, testEnclaveClientBrokerUrl, credentials, func(*http.Request) (*http.Response, error) {
			requests++
			return testEnclaveClientReply(test.status, "application/json", []byte(body)), nil
		})
		view, err := client.Get(t.Context(), testEnclaveClientId)
		var refusal *ComputeServiceError
		if requests != 1 || view != nil || !errors.As(err, &refusal) || !errors.Is(err, &ComputeServiceError{Code: test.code}) {
			t.Errorf("%s: got view %v and error %v after %d requests", test.code, view, err, requests)
			continue
		}
		if refusal.Route != "GET /v1/enclaves/{id}" || refusal.Status != test.status ||
			refusal.Code != test.code || refusal.Reason != "" || refusal.RetryAfter != test.retryAfter {
			t.Errorf("%s: got %+v", test.code, refusal)
		}
	}
}

// Only a well-formed unauthenticated renews the token, once; a malformed one renews nothing.
func TestEnclaveClientRenewsOnlyAfterTypedUnauthenticated(t *testing.T) {
	cases := []struct {
		body         string
		wantRequests int
		wantErr      error
	}{
		{body: `{"code":"unauthenticated"}`, wantRequests: 2, wantErr: &ComputeServiceError{Code: "unauthenticated"}},
		{body: `{"code":"scope"}`, wantRequests: 1, wantErr: ErrComputeServiceAnswer},
		{body: `{"code":"unauthenticated","reason":null}`, wantRequests: 1, wantErr: ErrComputeServiceAnswer},
		{body: `{"code":"unauthenticated","reason":""}`, wantRequests: 1, wantErr: ErrComputeServiceAnswer},
		{body: `{"code":"unauthenticated","retry_after_ms":null}`, wantRequests: 1, wantErr: ErrComputeServiceAnswer},
		{body: `{"code":"unauthenticated","retry_after_ms":0}`, wantRequests: 1, wantErr: ErrComputeServiceAnswer},
	}
	for _, test := range cases {
		tokens := []string{"synthetic-compute-token-one", "synthetic-compute-token-two"}
		credentials := &testComputeCredentials{tokens: tokens}
		var requests int
		client := newTestEnclaveClient(t, testEnclaveClientBrokerUrl, credentials, func(request *http.Request) (*http.Response, error) {
			if len(tokens) <= requests || request.Header.Get("Authorization") != "Bearer "+tokens[requests] {
				t.Fatal("unexpected token on the enclave read")
			}
			requests++
			return testEnclaveClientReply(http.StatusUnauthorized, "application/json", []byte(test.body)), nil
		})
		view, err := client.Get(t.Context(), testEnclaveClientId)
		if view != nil || !errors.Is(err, test.wantErr) || requests != test.wantRequests || credentials.forgotten != test.wantRequests-1 {
			t.Errorf("%s: got %v, %v after %d requests and %d renewals", test.body, view, err, requests, credentials.forgotten)
		}
	}
}

// An answer with two Content-Type headers is refused before it is read, and renews no token.
func TestEnclaveClientRejectsAmbiguousContentType(t *testing.T) {
	viewBody, err := proto.Marshal(testEnclaveClientView())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		status           int
		contentType      string
		extraContentType string
		body             []byte
	}{
		{
			status:           http.StatusOK,
			contentType:      "application/x-protobuf",
			extraContentType: "application/json",
			body:             viewBody,
		},
		{
			status:           http.StatusUnauthorized,
			contentType:      "application/json",
			extraContentType: "application/x-protobuf",
			body:             []byte(`{"code":"unauthenticated"}`),
		},
	}
	for _, test := range cases {
		credentials := &testComputeCredentials{tokens: []string{"synthetic-compute-token"}}
		var requests int
		client := newTestEnclaveClient(t, testEnclaveClientBrokerUrl, credentials, func(*http.Request) (*http.Response, error) {
			requests++
			reply := testEnclaveClientReply(test.status, test.contentType, test.body)
			reply.Header.Add("Content-Type", test.extraContentType)
			return reply, nil
		})
		view, err := client.Get(t.Context(), testEnclaveClientId)
		if view != nil || err != ErrComputeServiceAnswer || requests != 1 || credentials.forgotten != 0 {
			t.Errorf("status %d: got %v, %v after %d requests and %d invalidations",
				test.status, view, err, requests, credentials.forgotten)
		}
	}
}

// A refusal outside the broker's shape for the route is refused whole, so no upstream word reaches a caller.
func TestEnclaveClientRejectsUnreviewedRefusals(t *testing.T) {
	cases := []struct {
		name        string
		status      int
		contentType string
		body        string
	}{
		{name: "provider code without a wire contract", status: http.StatusServiceUnavailable, contentType: "application/json", body: `{"code":"no_enclave_provider"}`},
		{name: "unreviewed code", status: http.StatusForbidden, contentType: "application/json", body: `{"code":"synthetic_secret"}`},
		{name: "unreviewed reason", status: http.StatusForbidden, contentType: "application/json", body: `{"code":"scope","reason":"synthetic_secret"}`},
		{name: "unreviewed field", status: http.StatusForbidden, contentType: "application/json", body: `{"code":"scope","detail":"synthetic_secret"}`},
		{name: "reason for another route", status: http.StatusForbidden, contentType: "application/json", body: `{"code":"suspended","reason":"hold"}`},
		{name: "duplicate code", status: http.StatusForbidden, contentType: "application/json", body: `{"code":"synthetic_secret","code":"scope"}`},
		{name: "wrong content type", status: http.StatusForbidden, contentType: "application/json-more", body: `{"code":"scope"}`},
		{name: "plain proxy error", status: http.StatusServiceUnavailable, contentType: "text/plain", body: "synthetic_secret"},
		{name: "null retry duration", status: http.StatusServiceUnavailable, contentType: "application/json", body: `{"code":"unavailable","retry_after_ms":null}`},
		{name: "zero retry duration", status: http.StatusServiceUnavailable, contentType: "application/json", body: `{"code":"unavailable","retry_after_ms":0}`},
		{name: "retry duration overflow", status: http.StatusServiceUnavailable, contentType: "application/json", body: `{"code":"unavailable","retry_after_ms":9223372036854775807}`},
	}
	for _, test := range cases {
		credentials := &testComputeCredentials{tokens: []string{"synthetic-compute-token"}}
		client := newTestEnclaveClient(t, testEnclaveClientBrokerUrl, credentials, func(*http.Request) (*http.Response, error) {
			return testEnclaveClientReply(test.status, test.contentType, []byte(test.body)), nil
		})
		view, err := client.Get(t.Context(), testEnclaveClientId)
		if view != nil || err != ErrComputeServiceAnswer {
			t.Errorf("%s: got %v, %v", test.name, view, err)
		}
	}
}

// A view of another enclave, of an unknown field or state, or with a malformed hash or port is refused.
func TestEnclaveClientRejectsInvalidViews(t *testing.T) {
	marshalView := func(view *protocol.EnclaveView) []byte {
		t.Helper()
		body, err := proto.Marshal(view)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	body := marshalView(testEnclaveClientView())
	shortDigestView := testEnclaveClientView()
	shortDigestView.BootstrapSha256 = []byte{0x01}
	outOfRangePortView := testEnclaveClientView()
	outOfRangePortView.SetupPort = 65536
	for _, test := range []struct {
		name        string
		enclaveId   Id
		contentType string
		body        []byte
	}{
		{name: "unexpected content type", enclaveId: testEnclaveClientId, contentType: "text/plain", body: body},
		{name: "missing view", enclaveId: testEnclaveClientId, contentType: "application/x-protobuf"},
		{name: "different id", enclaveId: Id{0: 0x12}, contentType: "application/x-protobuf", body: body},
		{name: "unknown field", enclaveId: testEnclaveClientId, contentType: "application/x-protobuf", body: append(bytes.Clone(body), 0x80, 0x01, 0x01)},
		{name: "unknown state", enclaveId: testEnclaveClientId, contentType: "application/x-protobuf", body: append(bytes.Clone(body), 0x18, 0x7f)},
		{name: "short bootstrap hash", enclaveId: testEnclaveClientId, contentType: "application/x-protobuf", body: marshalView(shortDigestView)},
		{name: "out of range setup port", enclaveId: testEnclaveClientId, contentType: "application/x-protobuf", body: marshalView(outOfRangePortView)},
		{name: "invalid protobuf", enclaveId: testEnclaveClientId, contentType: "application/x-protobuf", body: []byte{0x00}},
	} {
		credentials := &testComputeCredentials{tokens: []string{"synthetic-compute-token"}}
		client := newTestEnclaveClient(t, testEnclaveClientBrokerUrl, credentials, func(*http.Request) (*http.Response, error) {
			return testEnclaveClientReply(http.StatusOK, test.contentType, test.body), nil
		})
		if view, err := client.Get(t.Context(), test.enclaveId); view != nil || err != ErrComputeServiceAnswer {
			t.Errorf("%s: got %v, %v", test.name, view, err)
		}
	}
}

// With no broker, or no enclave id, nothing reaches the transport or the credentials.
func TestEnclaveClientRequiresBrokerAndId(t *testing.T) {
	transport := func(*http.Request) (*http.Response, error) {
		t.Fatal("read reached the transport without a broker or an enclave id")
		return nil, nil
	}
	credentials := &testComputeCredentials{tokenErr: errors.New("the fixture must not request credentials")}
	unconfigured := newTestEnclaveClient(t, "", credentials, transport)
	if view, err := unconfigured.Get(t.Context(), testEnclaveClientId); view != nil || err != ErrComputeServiceUnconfigured {
		t.Errorf("missing broker: got %v, %v", view, err)
	}
	client := newTestEnclaveClient(t, testEnclaveClientBrokerUrl, credentials, transport)
	if view, err := client.Get(t.Context(), Id{}); view != nil || err != ErrComputeServiceRequest {
		t.Errorf("missing id: got %v, %v", view, err)
	}
}

// A transport's own error, which may name a url or upstream text, comes back as one stable error.
func TestEnclaveClientKeepsTransportErrorsPrivate(t *testing.T) {
	credentials := &testComputeCredentials{tokens: []string{"synthetic-compute-token"}}
	client := newTestEnclaveClient(t, testEnclaveClientBrokerUrl, credentials, func(*http.Request) (*http.Response, error) {
		return nil, errors.New("synthetic_secret")
	})
	view, err := client.Get(t.Context(), testEnclaveClientId)
	if view != nil || err != errEnclaveReadTransport {
		t.Errorf("transport error: got %v, %v", view, err)
	}
}

// A credential's own error comes back as one stable error, and nothing reaches the transport.
func TestEnclaveClientKeepsCredentialErrorsPrivate(t *testing.T) {
	credentials := &testComputeCredentials{tokenErr: errors.New("synthetic_secret")}
	client := newTestEnclaveClient(t, testEnclaveClientBrokerUrl, credentials, func(*http.Request) (*http.Response, error) {
		t.Fatal("read reached the transport without compute credentials")
		return nil, nil
	})
	view, err := client.Get(t.Context(), testEnclaveClientId)
	if view != nil || err != errComputeServiceCredentials {
		t.Errorf("credential error: got %v, %v", view, err)
	}
}

// A shape source a test scripts.
type testEnclaveShapes []*EnclaveShape

// See EnclaveShapeSource.
func (self testEnclaveShapes) EnclaveShapes(ctx context.Context) ([]*EnclaveShape, error) {
	return self, nil
}

// A client like newTestEnclaveClient's whose catalog offers shapes.
func newTestEnclaveClientOffering(t *testing.T, shapes testEnclaveShapes, transport testEnclaveClientRoundTrip) *EnclaveClient {
	t.Helper()
	client := newTestEnclaveClient(t, testEnclaveClientBrokerUrl, &testComputeCredentials{tokens: []string{"synthetic-compute-token"}}, transport)
	client.shapes = shapes
	return client
}

// A test incarnation's evidence answer, its keys fresh.
func testEnclaveClientAnswer(t *testing.T) *protocol.EnclaveEvidenceAnswer {
	t.Helper()
	keys, _ := testEnclaveKeys(t)
	return &protocol.EnclaveEvidenceAnswer{Evidence: bytes.Repeat([]byte{0x51}, 640), Keys: keys, CertificateTable: []byte{0x01, 0x02}}
}

// The evidence route asks for the device's nonce in 64 lowercase hex digits with the compute credentials, and the answer
// comes back as the broker relayed it, read for its form alone.
func TestEnclaveClientReadsEvidence(t *testing.T) {
	answer := testEnclaveClientAnswer(t)
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{0xa5, 0x5a}, 16)
	const accessToken = "synthetic-compute-token"
	credentials := &testComputeCredentials{tokens: []string{accessToken}}
	requests := 0
	client := newTestEnclaveClient(t, testEnclaveClientBrokerUrl, credentials, func(request *http.Request) (*http.Response, error) {
		requests += 1
		target := testEnclaveClientBrokerUrl + "/v1/enclaves/ab000000000000000000000000000012/evidence?nonce=" + strings.Repeat("a55a", 16)
		if request.Method != http.MethodGet || request.URL.String() != target || request.Body != nil {
			t.Errorf("request %s %s did not match the evidence read", request.Method, request.URL)
		}
		if request.Header.Get("Authorization") != "Bearer "+accessToken || request.Header.Get("DPoP") != "proof GET "+target+" "+dpopAth(accessToken) ||
			request.Header.Get("Accept") != "application/x-protobuf" {
			t.Error("request was missing the compute credentials or protobuf media type")
		}
		return testEnclaveClientReply(http.StatusOK, "application/x-protobuf", body), nil
	})
	got, err := client.Evidence(t.Context(), testEnclaveClientId, nonce)
	if requests != 1 || err != nil || !proto.Equal(got, answer) {
		t.Errorf("evidence: %v, %v after %d requests", got, err, requests)
	}
}

// An evidence answer outside its form is refused: an unknown field, at the top or inside the keys, no evidence, a key of
// the wrong size, past the client's bound, not protobuf. A refusal comes back typed under the evidence route, and a
// create's code there is no refusal; no enclave id or no nonce of the form reaches nothing.
func TestEnclaveClientRejectsInvalidEvidence(t *testing.T) {
	marshal := func(answer *protocol.EnclaveEvidenceAnswer) []byte {
		t.Helper()
		body, err := proto.Marshal(answer)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	nonce := bytes.Repeat([]byte{0x33}, 32)
	good := testEnclaveClientAnswer(t)
	keysUnknown := proto.Clone(good).(*protocol.EnclaveEvidenceAnswer)
	keysUnknown.Keys.ProtoReflect().SetUnknown([]byte{0x80, 0x01, 0x01})
	noEvidence := proto.Clone(good).(*protocol.EnclaveEvidenceAnswer)
	noEvidence.Evidence = nil
	shortKey := proto.Clone(good).(*protocol.EnclaveEvidenceAnswer)
	shortKey.Keys.ClientPublicKey = shortKey.Keys.ClientPublicKey[:31]
	oversized := proto.Clone(good).(*protocol.EnclaveEvidenceAnswer)
	oversized.Evidence = make([]byte, DefaultEnclaveFormatSettings().EvidenceMaxByteCount)
	oversized.EventLog = make([]byte, DefaultEnclaveFormatSettings().EvidenceMaxByteCount)
	oversized.CertificateTable = make([]byte, DefaultEnclaveFormatSettings().EvidenceMaxByteCount)
	oversized.GpuEvidence = [][]byte{make([]byte, DefaultEnclaveFormatSettings().EvidenceMaxByteCount)}
	for _, c := range []struct {
		name        string
		contentType string
		body        []byte
	}{
		{name: "an unknown field", contentType: "application/x-protobuf", body: append(marshal(good), 0x80, 0x01, 0x01)},
		{name: "an unknown field in the keys", contentType: "application/x-protobuf", body: marshal(keysUnknown)},
		{name: "no evidence", contentType: "application/x-protobuf", body: marshal(noEvidence)},
		{name: "a key of the wrong size", contentType: "application/x-protobuf", body: marshal(shortKey)},
		{name: "past the client's bound", contentType: "application/x-protobuf", body: marshal(oversized)},
		{name: "not protobuf", contentType: "text/plain", body: marshal(good)},
		{name: "a create's code", contentType: "application/json", body: []byte(`{"code":"capacity"}`)},
	} {
		client := newTestEnclaveClient(t, testEnclaveClientBrokerUrl, &testComputeCredentials{tokens: []string{"synthetic-compute-token"}}, func(*http.Request) (*http.Response, error) {
			status := http.StatusOK
			if c.contentType == "application/json" {
				status = http.StatusServiceUnavailable
			}
			return testEnclaveClientReply(status, c.contentType, c.body), nil
		})
		if answer, err := client.Evidence(t.Context(), testEnclaveClientId, nonce); answer != nil || err != ErrComputeServiceAnswer {
			t.Errorf("%s: %v, %v", c.name, answer, err)
		}
	}

	client := newTestEnclaveClient(t, testEnclaveClientBrokerUrl, &testComputeCredentials{tokens: []string{"synthetic-compute-token"}}, func(*http.Request) (*http.Response, error) {
		return testEnclaveClientReply(http.StatusServiceUnavailable, "application/json", []byte(`{"code":"not_built"}`)), nil
	})
	_, err := client.Evidence(t.Context(), testEnclaveClientId, nonce)
	refusal := (*ComputeServiceError)(nil)
	if !errors.As(err, &refusal) || refusal.Route != "GET /v1/enclaves/{id}/evidence" || refusal.Code != "not_built" || refusal.Status != http.StatusServiceUnavailable {
		t.Errorf("not built: %v", err)
	}

	unreached := newTestEnclaveClient(t, testEnclaveClientBrokerUrl, &testComputeCredentials{tokens: []string{"synthetic-compute-token"}}, func(*http.Request) (*http.Response, error) {
		t.Fatal("an evidence read without an enclave or a nonce reached the transport")
		return nil, nil
	})
	for _, c := range []struct {
		name      string
		enclaveId Id
		nonce     []byte
	}{
		{name: "no enclave", enclaveId: Id{}, nonce: nonce},
		{name: "a short nonce", enclaveId: testEnclaveClientId, nonce: nonce[:31]},
		{name: "an all-zero nonce", enclaveId: testEnclaveClientId, nonce: make([]byte, 32)},
	} {
		if answer, err := unreached.Evidence(t.Context(), c.enclaveId, c.nonce); answer != nil || err != ErrComputeServiceRequest {
			t.Errorf("%s: %v, %v", c.name, answer, err)
		}
	}
}

// With no enclave shape in the catalog, a create answers no_enclave_provider naming the three gates, on the device: the
// request never reaches the transport (§11.3).
func TestEnclaveNoProviderNamesGates(t *testing.T) {
	client := newTestEnclaveClient(t, testEnclaveClientBrokerUrl, &testComputeCredentials{tokens: []string{"synthetic-compute-token"}}, func(*http.Request) (*http.Response, error) {
		t.Fatal("a create with no shape offered reached the transport")
		return nil, nil
	})
	request := testEnclaveCreateRequest(t)
	view, err := client.Create(t.Context(), request, "synthetic-effect-key")
	noProvider := (*EnclaveNoProviderError)(nil)
	if view != nil || !errors.Is(err, ErrEnclaveNoProvider) || !errors.As(err, &noProvider) {
		t.Fatalf("got %v, %v", view, err)
	}
	gates := []string{"G-PROV-hippius", "G-PROV-cathedral", "G-PROV-lium"}
	if !slices.Equal(noProvider.Gates, gates) || !strings.HasPrefix(err.Error(), "no_enclave_provider: ") {
		t.Errorf("gates %v, text %q", noProvider.Gates, err)
	}
	for _, gate := range gates {
		if !strings.Contains(err.Error(), gate) {
			t.Errorf("%q does not name %s", err, gate)
		}
	}
}

// A create request for the test B, on cpu-2 at any provider.
func testEnclaveCreateRequest(t *testing.T) *protocol.EnclaveCreateRequest {
	t.Helper()
	bootstrap, args := testEnclaveBootstrap(t)
	bootstrapSha256 := EnclaveBootstrapSha256(bootstrap)
	return &protocol.EnclaveCreateRequest{
		Shape:           "cpu-2",
		Role:            args.Role,
		Bootstrap:       bootstrap,
		BootstrapSha256: bootstrapSha256[:],
		Decisions:       [][]byte{{0x01}},
		Action:          []byte{0x02},
	}
}

// A create for a shape the catalog offers is posted under its effect key, its body the request in deterministic
// protobuf, and its answer read as the new enclave's view. A shape or provider not offered, a hash or role that is not
// B's, and no effect key are refused on the device.
func TestEnclaveClientCreate(t *testing.T) {
	request := testEnclaveCreateRequest(t)
	parsed, err := ParseEnclaveBootstrap(request.GetBootstrap(), DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	view := testEnclaveClientView()
	view.EnclaveId = parsed.GetEnclaveId()
	view.State = protocol.EnclaveState_ENCLAVE_STATE_REQUESTED
	viewBody, err := proto.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	wantBody, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	offered := testEnclaveShapes{{Provider: EnclaveProviderReference, ShapeId: "cpu-2"}}
	requests := 0
	client := newTestEnclaveClientOffering(t, offered, func(httpRequest *http.Request) (*http.Response, error) {
		requests += 1
		body, err := io.ReadAll(httpRequest.Body)
		if err != nil || httpRequest.Method != http.MethodPost || httpRequest.URL.String() != testEnclaveClientBrokerUrl+"/v1/enclaves" ||
			httpRequest.Header.Get("Idempotency-Key") != "synthetic-effect-key" || httpRequest.Header.Get("Content-Type") != "application/x-protobuf" ||
			!bytes.Equal(body, wantBody) {
			t.Errorf("create %s %s %v", httpRequest.Method, httpRequest.URL, httpRequest.Header)
		}
		return testEnclaveClientReply(http.StatusOK, "application/x-protobuf", viewBody), nil
	})
	got, err := client.Create(t.Context(), request, "synthetic-effect-key")
	if requests != 1 || err != nil || !proto.Equal(got, view) {
		t.Fatalf("create: %v, %v after %d requests", got, err, requests)
	}

	unreached := newTestEnclaveClientOffering(t, offered, func(*http.Request) (*http.Response, error) {
		t.Fatal("a refused create reached the transport")
		return nil, nil
	})
	otherShape := proto.Clone(request).(*protocol.EnclaveCreateRequest)
	otherShape.Shape = "cpu-8"
	otherProvider := proto.Clone(request).(*protocol.EnclaveCreateRequest)
	otherProvider.ProviderPreference = []string{"hippius"}
	otherHash := proto.Clone(request).(*protocol.EnclaveCreateRequest)
	otherHash.BootstrapSha256 = bytes.Repeat([]byte{0x01}, 32)
	otherRole := proto.Clone(request).(*protocol.EnclaveCreateRequest)
	otherRole.Role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
	for _, c := range []struct {
		name    string
		request *protocol.EnclaveCreateRequest
		key     string
		want    error
	}{
		{name: "a shape not offered", request: otherShape, key: "synthetic-effect-key", want: ErrEnclaveShapeUnoffered},
		{name: "a provider not offering it", request: otherProvider, key: "synthetic-effect-key", want: ErrEnclaveShapeUnoffered},
		{name: "a hash that is not B's", request: otherHash, key: "synthetic-effect-key", want: ErrEnclaveBootstrapInvalid},
		{name: "a role that is not B's", request: otherRole, key: "synthetic-effect-key", want: ErrEnclaveBootstrapInvalid},
		{name: "no effect key", request: request, key: "", want: ErrComputeServiceRequest},
		{name: "no request", request: nil, key: "synthetic-effect-key", want: ErrComputeServiceRequest},
	} {
		if view, err := unreached.Create(t.Context(), c.request, c.key); view != nil || !errors.Is(err, c.want) {
			t.Errorf("%s: %v, %v", c.name, view, err)
		}
	}
}

// A create's refusals come back typed under its route, a reason kept only for a code with a closed set; a reason on
// another code, a code at another status, and a code the create does not answer are no refusals.
func TestEnclaveClientCreateTypedErrors(t *testing.T) {
	request := testEnclaveCreateRequest(t)
	offered := testEnclaveShapes{{Provider: EnclaveProviderReference, ShapeId: "cpu-2"}}
	for _, c := range []struct {
		status int
		body   string
		code   string
		reason string
	}{
		{status: http.StatusPaymentRequired, body: `{"code":"insufficient_quota","reason":"balance"}`, code: "insufficient_quota", reason: "balance"},
		{status: http.StatusTooManyRequests, body: `{"code":"held"}`, code: "held"},
		{status: http.StatusForbidden, body: `{"code":"approval_refused","reason":"spend_missing"}`, code: "approval_refused", reason: "spend_missing"},
		{status: http.StatusConflict, body: `{"code":"spent"}`, code: "spent"},
		{status: http.StatusForbidden, body: `{"code":"disclosure_required"}`, code: "disclosure_required"},
		{status: http.StatusUnavailableForLegalReasons, body: `{"code":"region_refused"}`, code: "region_refused"},
		{status: http.StatusServiceUnavailable, body: `{"code":"not_built"}`, code: "not_built"},
		{status: http.StatusForbidden, body: `{"code":"suspended","reason":"hold"}`, code: "suspended", reason: "hold"},
		{status: http.StatusForbidden, body: `{"code":"suspended","reason":"standing"}`, code: "suspended", reason: "standing"},
	} {
		client := newTestEnclaveClientOffering(t, offered, func(*http.Request) (*http.Response, error) {
			return testEnclaveClientReply(c.status, "application/json", []byte(c.body)), nil
		})
		view, err := client.Create(t.Context(), request, "synthetic-effect-key")
		refusal := (*ComputeServiceError)(nil)
		if view != nil || !errors.As(err, &refusal) || refusal.Route != "POST /v1/enclaves" || refusal.Status != c.status ||
			refusal.Code != c.code || refusal.Reason != c.reason {
			t.Errorf("%s: %v, %v", c.body, view, err)
		}
		// only an operator's hold is told as one, here and by the daemon to an app
		data := newDaemonRpcErrorData(err)
		if held := c.reason == "hold"; errors.Is(err, ErrComputeHold) != held || (data != nil) != held ||
			held && (data.Reason != DaemonReasonComputeHold || !errors.Is(&DaemonRpcError{Message: err.Error(), Data: data}, ErrComputeHold)) {
			t.Errorf("%s: a client of the daemon reads %+v", c.body, data)
		}
	}
	for _, c := range []struct {
		name   string
		status int
		body   string
	}{
		{name: "a reason on a code without one", status: http.StatusTooManyRequests, body: `{"code":"held","reason":"balance"}`},
		{name: "a reason that is no code word", status: http.StatusPaymentRequired, body: `{"code":"insufficient_quota","reason":"Balance too low"}`},
		{name: "a code at another status", status: http.StatusForbidden, body: `{"code":"insufficient_quota","reason":"balance"}`},
		{name: "a code the create does not answer", status: http.StatusForbidden, body: `{"code":"tunnel_refused"}`},
		{name: "a provider code without a wire contract", status: http.StatusServiceUnavailable, body: `{"code":"no_enclave_provider"}`},
	} {
		client := newTestEnclaveClientOffering(t, offered, func(*http.Request) (*http.Response, error) {
			return testEnclaveClientReply(c.status, "application/json", []byte(c.body)), nil
		})
		if view, err := client.Create(t.Context(), request, "synthetic-effect-key"); view != nil || err != ErrComputeServiceAnswer {
			t.Errorf("%s: %v, %v", c.name, view, err)
		}
	}
}
