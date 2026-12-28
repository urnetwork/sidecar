//go:build !ios_extension && !sidecar_http && !js

// §9.9's low balance told at once: a call the broker refuses for the balance has the device read it, so compute_low is
// raised then and not at the next hint or the hourly poll. On a Sidecar as a host starts one, with its own compute
// components; nothing here calls ComputeClient.HoldRefused, which its compute service client does.

package sidecar

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The test platform, with api and the broker answered by one transport in memory.
type testBrokerPlatform struct {
	*testSidecarPlatform
	transport http.RoundTripper
}

func (self *testBrokerPlatform) ApiTransport() http.RoundTripper {
	return self.transport
}

func (self *testBrokerPlatform) ComputeTransport() http.RoundTripper {
	return self.transport
}

// Refuses every compute call with refusal, and answers the balance low once it did.
type testBalanceService struct {
	stateLock sync.Mutex
	refusal   string
	refused   int
	reads     int
}

func (self *testBalanceService) RoundTrip(request *http.Request) (*http.Response, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	answer := func(status int, body string) (*http.Response, error) {
		return &http.Response{
			StatusCode: status, Header: http.Header{"Content-Type": []string{computeServiceJsonContentType}},
			Body: io.NopCloser(strings.NewReader(body)), Request: request,
		}, nil
	}
	switch {
	case request.URL.Path == "/oauth/token":
		return answer(http.StatusOK, `{"access_token":"synthetic-service-token","expires_in":900}`)
	case strings.HasPrefix(request.URL.Path, "/v1/"):
		self.refused += 1
		return answer(http.StatusPaymentRequired, self.refusal)
	case strings.HasSuffix(request.URL.Path, "/compute/balance"):
		self.reads += 1
		state, version := ComputeAccountStateActive, 1
		if 0 < self.refused {
			state, version = ComputeAccountStateLow, 2
		}
		return answer(http.StatusOK, fmt.Sprintf(`{"available_nano_usd":0,"held_nano_usd":0,"balance_nano_usd":0,"state":%q,"version":%d,`+
			`"may_buy":true,"sales_open":true,"update_time_ms":1767225600000}`, state, version))
	}
	return answer(http.StatusNotFound, "{}")
}

func (self *testBalanceService) balanceReads() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.reads
}

// A remote call refused for the balance raises compute_low on this device with no hint, and long before the hourly poll,
// which keeps its default here: the test is over by then.
func TestAComputeCallRefusedForTheBalanceTellsOfItAtOnce(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	service := &testBalanceService{refusal: `{"code":"insufficient_quota","reason":"balance"}`}
	platform := &testBrokerPlatform{testSidecarPlatform: newTestSidecarPlatform(), transport: service}
	platform.connected.Set(true)
	settings := testSidecarSettings(platform)
	settings.Infer.ComputeServiceUrl = "https://compute.example"
	settings.Compute.BalanceReadMinInterval = time.Millisecond
	running := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	low := make(chan SidecarEvent, 4)
	remove := running.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventComputeLow {
			low <- event
		}
	})
	defer remove()
	awaitSidecarStatus(t, running, atStatus(SidecarStateOnline, 1))

	compute, err := running.ComputeServiceClient()
	if err != nil {
		t.Fatal(err)
	}
	refusal := (*ComputeServiceError)(nil)
	if err := compute.Post(t.Context(), "/v1/hold", &protocol.EnclaveView{}, nil, 0); !errors.As(err, &refusal) || refusal.Reason != InferQuotaReasonBalance {
		t.Fatalf("the call was refused as %v", err)
	}
	select {
	case event := <-low:
		if event.Outcome != string(ComputeAccountStateLow) {
			t.Fatalf("the event: %+v", event)
		}
	case <-time.After(sidecarTestTimeout):
		t.Fatalf("nothing told of the balance after %d reads", service.balanceReads())
	}
}

// Every way the client reads a refusal tells of one for the balance, an enclave's create among them, and none of a
// budget's or an open hold's, which say nothing of the balance.
func TestOnlyABalanceRefusalTellsOfTheBalance(t *testing.T) {
	for _, c := range []struct {
		status  int
		refusal string
		told    int
	}{
		{status: http.StatusPaymentRequired, refusal: `{"code":"insufficient_quota","reason":"balance"}`, told: 1},
		{status: http.StatusPaymentRequired, refusal: `{"code":"insufficient_quota","reason":"budget"}`},
		{status: http.StatusPaymentRequired, refusal: `{"code":"insufficient_quota"}`},
		{status: http.StatusConflict, refusal: `{"code":"held","reason":"balance"}`},
	} {
		told := 0
		compute, err := newComputeServiceClient(&computeServiceClientArgs{
			BaseUrl: testEnclaveClientBrokerUrl, Credentials: &testComputeCredentials{tokens: []string{"synthetic-service-token"}},
			Settings: DefaultInferSettings(), BalanceRefused: func() { told += 1 },
			HttpClient: &http.Client{Transport: testEnclaveClientRoundTrip(func(request *http.Request) (*http.Response, error) {
				return testEnclaveClientReply(c.status, computeServiceJsonContentType, []byte(c.refusal)), nil
			})},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := compute.Post(t.Context(), "/v1/hold", &protocol.EnclaveView{}, nil, 0); err == nil || told != c.told {
			t.Errorf("%s on a call told %d times: %v", c.refusal, told, err)
		}
		if response, err := compute.postStream(t.Context(), "/v1/chat", nil, &protocol.EnclaveView{}, func() {}); err == nil || told != 2*c.told {
			t.Errorf("%s on a stream told %d times: %v, %v", c.refusal, told, response, err)
		}
		enclaves := newEnclaveClient(&enclaveClientArgs{Compute: func() (*ComputeServiceClient, error) { return compute, nil }})
		if _, err := enclaves.send(t.Context(), enclaveCreateRoute, http.MethodPost, enclavesPath, nil, "synthetic-effect-key", nil, 0); err == nil || told != 3*c.told {
			t.Errorf("%s on an enclave's create told %d times: %v", c.refusal, told, err)
		}
	}
}
