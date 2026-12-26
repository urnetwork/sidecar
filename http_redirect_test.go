//go:build !ios_extension && !sidecar_http && !sidecar_page

package sidecar

// Clients that send a credential and follow no redirect (http_redirect.go).

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A server on this host whose every answer points to another of its ports, and how often each was asked.
type testRedirectServers struct {
	origin, other          *httptest.Server
	originCount, elsewhere atomic.Int64
}

// An origin that redirects with status, and the other server, which counts what reaches it.
func newTestRedirectServers(t *testing.T, status int) *testRedirectServers {
	t.Helper()
	self := &testRedirectServers{}
	self.other = httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { self.elsewhere.Add(1) }))
	t.Cleanup(self.other.Close)
	self.origin = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		self.originCount.Add(1)
		http.Redirect(w, r, self.other.URL+r.URL.Path, status)
	}))
	t.Cleanup(self.origin.Close)
	return self
}

// A credential's client gives its caller the redirect, and the client it is a copy of still follows one.
func TestHttpClientWithoutRedirectsAnswersTheRedirect(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		servers := newTestRedirectServers(t, status)
		client := servers.origin.Client()
		send := func(client *http.Client) *http.Response {
			t.Helper()
			request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, servers.origin.URL+"/token", strings.NewReader("refresh_token=synthetic"))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Authorization", "Bearer synthetic")
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if _, err := io.Copy(io.Discard, response.Body); err != nil {
				t.Fatal(err)
			}
			return response
		}
		if response := send(HttpClientWithoutRedirects(client)); response.StatusCode != status || servers.elsewhere.Load() != 0 {
			t.Fatalf("a credential's client answered %d, and the other port was asked %d times", response.StatusCode, servers.elsewhere.Load())
		}
		if response := send(client); response.StatusCode != http.StatusOK || servers.elsewhere.Load() != 1 {
			t.Fatalf("the client it was made of answered %d, and the other port was asked %d times", response.StatusCode, servers.elsewhere.Load())
		}
	}
}

// Each of these is given its client by its host, and sends a credential with it.
func TestCredentialedClientsFollowNoRedirect(t *testing.T) {
	servers := newTestRedirectServers(t, http.StatusTemporaryRedirect)
	given := servers.origin.Client()
	source, err := NewAclGateApiSource(servers.origin.URL, given, func() (string, error) { return "synthetic", nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.Genesis(t.Context(), NewId()); err == nil {
		t.Error("the gate's source read a log elsewhere")
	}
	if servers.originCount.Load() == 0 || servers.elsewhere.Load() != 0 {
		t.Errorf("the gate's source asked api %d times and the other port %d times", servers.originCount.Load(), servers.elsewhere.Load())
	}
	enclaveId := NewId()
	broker, err := NewEnclaveGuestBrokerHttp(&EnclaveGuestBrokerTarget{BrokerUrl: "https://broker.example", EnclaveId: enclaveId[:]}, []byte("synthetic"), given, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	aws, err := newCloudAwsTestAdapter(t, &now, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, client := range map[string]*http.Client{
		"the AWS wizard":       aws.client,
		"the guest's broker":   broker.client,
		"the TLS edge's login": newTlsEdgeLogin(nil, servers.origin.URL, given).client,
		"a login of its own":   newTlsEdgeLogin(nil, servers.origin.URL, nil).client,
	} {
		if client.CheckRedirect == nil || client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
			t.Errorf("%s follows a redirect", name)
		}
	}
	if given.CheckRedirect != nil {
		t.Error("the host's client was changed")
	}
}
