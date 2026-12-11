//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

const testEnclaveClientBrokerUrl = "https://compute.example"

var testEnclaveClientId = Id{0: 0xab, 15: 0x12}

type testEnclaveClientRoundTrip func(*http.Request) (*http.Response, error)

func (self testEnclaveClientRoundTrip) RoundTrip(request *http.Request) (*http.Response, error) {
	return self(request)
}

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
	return &EnclaveClient{compute: compute}
}

func testEnclaveClientReply(status int, contentType string, body []byte) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{contentType}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
}

func testEnclaveClientView() *protocol.EnclaveView {
	return &protocol.EnclaveView{
		EnclaveId:   testEnclaveClientId.Bytes(),
		Incarnation: 1,
		State:       protocol.EnclaveState_ENCLAVE_STATE_RUNNING,
		Role:        protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS,
	}
}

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
