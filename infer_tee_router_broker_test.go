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
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/protocol"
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

// Give the admitted fixture network its own synthetic placement projection.
type testRouterChutesAuth struct {
	*computetest.FakeComputeAuthState
	networkId sidecar.Id
	snapshot  atomic.Pointer[sidecar.AclGateSnapshot]
}

// Leave revocation, membership, consent and the feature check with the fake authority.
func (self *testRouterChutesAuth) Caller(principal *sidecar.Principal) (*computeservice.ComputeCaller, computeservice.ComputeAuthAnswer) {
	caller, answer := self.FakeComputeAuthState.Caller(principal)
	if answer == computeservice.ComputeAuthAllowed && caller != nil && caller.NetworkId == self.networkId && caller.Snapshot == nil {
		caller.Snapshot = self.snapshot.Load()
	}
	return caller, answer
}

// An absent projection refuses before body decoding. Check the guard directly
// so the device never has to advance its synthetic clock for a service retry.
func (self *testRouterChutesAuth) install(t *testing.T, engine *computeservice.ComputeEngine, token string) {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/v1/infer/prepare", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("X-UR-Forwarded-For", "192.0.2.10")
	response := httptest.NewRecorder()
	engine.Handler().ServeHTTP(response, request)
	var refusal struct {
		Code         computeservice.ComputeRefusalCode `json:"code"`
		RetryAfterMs int64                             `json:"retry_after_ms"`
	}
	if self.CallerCount() != 1 || response.Code != http.StatusServiceUnavailable ||
		json.Unmarshal(response.Body.Bytes(), &refusal) != nil || refusal.Code != computeservice.ComputeRefusalUnavailable || refusal.RetryAfterMs <= 0 {
		t.Fatalf("prepare without a placement projection got %d %q", response.Code, refusal.Code)
	}
	view := sidecartest.NewFakeAclView()
	acl, err := sidecar.NewAclState(&protocol.AclRows{ComputeRows: &protocol.AclComputeRows{}}, view)
	if err != nil {
		t.Fatal(err)
	}
	self.snapshot.Store(&sidecar.AclGateSnapshot{Pin: view.Pin(), Config: &sidecar.ConfigState{}, Acl: acl})
}

// AU-29. The router verifies synthetic TDX evidence before exposing any text. The two
// ledgers settle from the actual provider's clear count, deliberately distinct from
// the sealed device count. Only the in-memory fixture can answer provider requests.
func TestTeeRouterThroughGuardedBrokerToChutes(t *testing.T) {
	var store *computeservice.ComputeTeeFixture
	var auth *testRouterChutesAuth
	sidecar.RunTeeChutesPath(t, func(policy *sidecar.ComputePolicy, clock sidecar.Clock, handler http.Handler) (string, *http.Client, string) {
		fake := sidecartest.NewFakeHost(t.Context(), clock, nil, nil, nil)
		networkId, clientId, sidecarId, memberId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
		auth = &testRouterChutesAuth{FakeComputeAuthState: computetest.NewFakeComputeAuthState(nil, clock), networkId: networkId}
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
		auth.install(t, engine, token)
		broker := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			request.Header.Set("X-UR-Forwarded-For", "192.0.2.10")
			engine.Handler().ServeHTTP(writer, request)
		}))
		t.Cleanup(broker.Close)
		return broker.URL, broker.Client(), token
	})
	if calls := auth.CallerCount(); calls != 3 {
		t.Fatalf("got %d authenticated requests, want the refusal, prepare and invoke", calls)
	}
	held, charged, finished := store.Receipt()
	if !finished || held != 12_288_000 || charged != 3_030_000 {
		t.Fatalf("broker receipt held %d charged %d finished %v", held, charged, finished)
	}
}
