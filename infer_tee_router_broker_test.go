//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// A routed request through the guarded broker with synthetic Chutes evidence and billing.
package sidecar_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The device fixture's provider serves both evidence and the actual sealed request.
// Expose the instance-list spelling used by Chutes and retain clear billing separately.
type testRouterChutesTransport struct {
	handler   http.Handler
	stateLock sync.Mutex
	usage     *computeservice.ComputeUsage
}

// Adapt only the local fake response to the documented list and invoke wire.
func (self *testRouterChutesTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != "api.chutes.test" || req.Header.Get("Authorization") != "Bearer fixture-key" {
		return nil, errors.New("unexpected provider request")
	}
	if req.Body == nil {
		req.Body = http.NoBody
	}
	defer req.Body.Close()
	response := httptest.NewRecorder()
	self.handler.ServeHTTP(response, req)
	if req.Method == http.MethodGet {
		response.Body = bytes.NewBuffer(bytes.ReplaceAll(response.Body.Bytes(), []byte(`"e2e_public_key"`), []byte(`"e2e_pubkey"`)))
	} else if response.Code == http.StatusOK {
		var usage sidecar.InferUsage
		if err := json.Unmarshal([]byte(response.Header().Get("X-Test-Clear-Usage")), &usage); err != nil {
			return nil, err
		}
		self.stateLock.Lock()
		self.usage = &computeservice.ComputeUsage{State: computeservice.ComputeUsageFinished, ModelId: "chute-adapter-0001",
			RequestId: "served", InputTokens: usage.InputTokens, OutputTokens: usage.OutputTokens}
		self.stateLock.Unlock()
	}
	answer := response.Result()
	answer.Request = req
	answer.Header.Del("X-Test-Clear-Usage")
	answer.Header.Set("X-Test-Invocation", "served")
	answer.Body = io.NopCloser(bytes.NewReader(response.Body.Bytes()))
	answer.ContentLength = int64(response.Body.Len())
	return answer, nil
}

// Feed settlement the independently captured provider counts only.
func (self *testRouterChutesTransport) readUsage() *computeservice.ComputeUsage {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.usage
}

// AU-29. The router verifies synthetic TDX evidence before exposing any text. The two
// ledgers settle from the actual provider's clear count, deliberately distinct from
// the sealed device count. Only the in-memory fixture can answer provider requests.
func TestTeeRouterThroughGuardedBrokerToChutes(t *testing.T) {
	var store *computeservice.ComputeTeeFixture
	sidecar.RunTeeChutesPath(t, func(policy *sidecar.ComputePolicy, clock sidecar.Clock, handler http.Handler) (string, *http.Client, string) {
		fake := sidecartest.NewFakeHost(t.Context(), clock, nil, nil, nil)
		auth := computetest.NewFakeComputeAuthState(nil, clock)
		networkId, clientId, sidecarId, memberId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
		auth.LoadNetwork(networkId, 0)
		auth.SetMember(networkId, memberId, 1)
		if err := auth.Admit(networkId, &computetest.FakeComputeSidecar{SidecarId: sidecarId, ClientId: clientId, MemberId: memberId, Consented: true}); err != nil {
			t.Fatal(err)
		}
		fake.Gates.OpenService(sidecar.ServiceGateCompute, connect.Id(networkId))
		fake.Abuse.Set(connect.Id(networkId), sidecar.AbuseStandingStandard, true)
		subject := connect.Id(sidecarId)
		token := fake.Authenticator.Issue(&sidecar.Principal{NetworkId: connect.Id(networkId), ClientId: connect.Id(clientId), SidecarId: &subject,
			Audience: computeservice.ComputeAudience, IssuedAt: clock.Now(), ExpiresAt: clock.Now().Add(time.Hour)})
		deps := &computeservice.ComputeEngineDeps{AuthState: auth, AdmissionsRedis: fake.Redis, RegionLookup: computetest.NewFakeComputeRegions(),
			GroupLinked: func(computeservice.ComputeMigrationGroup) bool { return true }}
		if err := computeservice.SetComputeEngineTestDeps(deps, &computeservice.ComputeEngineTestDeps{AbuseHolds: computetest.NewFakeComputeAbuseHolds()}); err != nil {
			t.Fatal(err)
		}
		provider := &testRouterChutesTransport{handler: handler}
		var err error
		store, err = computeservice.SetComputeTeeFixture(deps, &computeservice.ComputeTeeFixtureArgs{Model: "synth-27b", Clock: clock, Policy: policy, Transport: provider, Usage: provider.readUsage})
		if err != nil {
			t.Fatal(err)
		}
		engine, err := computeservice.NewComputeEngine(t.Context(), fake.ServiceHost(), nil, deps)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(engine.Close)
		broker := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			request.Header.Set("X-UR-Forwarded-For", "192.0.2.10")
			engine.Handler().ServeHTTP(writer, request)
		}))
		t.Cleanup(broker.Close)
		return broker.URL, broker.Client(), token
	})
	held, charged, finished := store.Receipt()
	if !finished || held != 12_288_000 || charged != 3_030_000 {
		t.Fatalf("broker receipt held %d charged %d finished %v", held, charged, finished)
	}
}
