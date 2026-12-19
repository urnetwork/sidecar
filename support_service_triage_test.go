//go:build !ios_extension && !sidecar_http && !js

// Exercise the device's outbound request policy and the operator's scoped pause.
package sidecar

import (
	"crypto/tls"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// A redirect would resend a POST body to the location even without a token.
type testSupportRefusalTransport struct {
	status   int
	response string
	posts    int
}

// No sockets. Other requests see a closed stream.
func (self *testSupportRefusalTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Body != nil {
		defer request.Body.Close()
	}
	if request.Method == http.MethodPost {
		self.posts++
	}
	header := http.Header{}
	header.Set("Location", "https://other.example/forward")
	return &http.Response{StatusCode: self.status, Header: header, Body: io.NopCloser(strings.NewReader(self.response))}, nil
}

// Keep the policy's host for both reads and writes, including on caller-provided clients.
func TestSupportServiceRefusesRedirects(t *testing.T) {
	settings := DefaultSupportSettings()
	transport := newSupportService(nil, settings).client.Transport.(*serviceTlsTransport).transport.(*http.Transport)
	config := transport.TLSClientConfig
	if transport.Proxy != nil || config.MinVersion != tls.VersionTLS13 || config.VerifyConnection == nil ||
		!slices.Equal(config.CurvePreferences, []tls.CurveID{tls.X25519MLKEM768}) {
		t.Fatal("feedback dial dropped the service TLS rule")
	}
	fake := &testSupportRefusalTransport{status: http.StatusTemporaryRedirect}
	client := &http.Client{Transport: fake}
	service := newSupportService(client, settings)
	_, err := service.postMessage(t.Context(), testSupportServiceHost, "synthetic", "ref", "", []byte("test"), "human", "")
	if err == nil || fake.posts != 1 || client.CheckRedirect != nil {
		t.Fatal("the device followed a redirect or changed its caller's client")
	}
}

// Only a typed operator pause is shown as support_paused. Never persist the service's text.
func TestSupportServicePauseAppearsOnTheUnsentMessage(t *testing.T) {
	for _, c := range []struct {
		body string
		hold SupportHold
	}{
		{body: `{"error":"support_paused"}`, hold: SupportHoldPaused},
		{body: `{"error":"other"}`},
	} {
		world := newTestSupportWorld(t)
		fake := &testSupportRefusalTransport{status: http.StatusForbidden, response: c.body}
		world.client.service.client.Transport = fake
		result, err := world.send(world.harnessArgs("a message", testSupportCleanRun("test-paused")))
		if err != nil {
			t.Fatal(err)
		}
		world.pass()
		world.pass()
		outbox, err := world.client.Outbox(t.Context())
		if err != nil || len(outbox) != 1 || outbox[0].Hold != c.hold {
			t.Fatal("the app's conversation omitted the sender pause")
		}
		stubs, err := world.client.List(&SupportListArgs{AgentName: "release-bot"})
		if err != nil || len(stubs) != 1 || stubs[0].Status != "not_sent" || stubs[0].Hold != c.hold ||
			!slices.Equal(stubs[0].NotSent, []string{result.ClientRef}) || fake.posts != 1 {
			t.Fatal("refused submission was retried or showed the wrong reason")
		}
	}
}
