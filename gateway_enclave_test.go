//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// A namespace with no OS listener. The daemon can exercise its entire
// bind and shutdown sequence without opening a port in the test runner.
type testContainerGatewayNamespace struct {
	binds    []string
	refused  bool
	departed bool
	// An address another process of the container holds, empty for none.
	held string
}

// The synthetic container includes the helper and its harness alone.
func (self *testContainerGatewayNamespace) Contains(pid int) (int, bool) {
	return pid - 400, !self.departed && (pid == 402 || pid == 403)
}

// Accept this fixture's mapped uid alone.
func (self *testContainerGatewayNamespace) OwnsUid(uid uint32) bool { return uid == 70001 }

// A failed switch cannot fall back to the host.
func (self *testContainerGatewayNamespace) ListenInNamespace(network string, address string) (net.Listener, error) {
	self.binds = append(self.binds, network+" "+address)
	if self.refused || self.held != "" && self.held == address {
		return nil, ErrEnclaveContainerCaller
	}
	return &testContainerGatewaySocket{done: make(chan struct{})}, nil
}

// Never connected to a host socket.
type testContainerGatewaySocket struct {
	closeOnce sync.Once
	done      chan struct{}
}

// Wait for shutdown as a real listener would.
func (self *testContainerGatewaySocket) Accept() (net.Conn, error) {
	<-self.done
	return nil, net.ErrClosed
}

// Close the fake listener once even if both the server and test close it.
func (self *testContainerGatewaySocket) Close() error {
	self.closeOnce.Do(func() { close(self.done) })
	return nil
}

// Never used for an outgoing connection.
func (self *testContainerGatewaySocket) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
}

// A verified model and the sponsor's current selection on one network.
type testContainerGatewayNetwork struct {
	*testGatewayNetwork
	key     *HarnessModelsKeyRead
	listing *InferModelsListing
}

// A preview may read a registration and cannot create one.
func (self *testContainerGatewayNetwork) resolveAgentId(label string, register bool) (Id, error) {
	if register {
		return self.ResolveAgentId(label)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	id, ok := self.labelAgentIds[label]
	if !ok {
		return Id{}, ErrSidecarStoreAbsent
	}
	return id, nil
}

// The current key, never a desktop prompt.
func (self *testContainerGatewayNetwork) ModelsKey(context.Context) (*HarnessModelsKeyRead, error) {
	return self.key, nil
}

// No external catalog or inference provider.
func (self *testContainerGatewayNetwork) InferModels(context.Context, *InferModelsFilter, *InferPull) (*InferModelsListing, error) {
	return self.listing, nil
}

// An isolated caller, its authenticated process tree, grant store and server.
type testContainerGatewayWorld struct {
	gateway   *GatewayContainerListener
	network   *testContainerGatewayNetwork
	namespace *testContainerGatewayNamespace
	caller    *EnclaveContainerCaller
	processes *testGatewayProcessTable
}

// The sole agent is Codex under this helper. Its parent is outside.
func newTestContainerGatewayWorld(t *testing.T) *testContainerGatewayWorld {
	t.Helper()
	clock := newRecordTestClock()
	settings := DefaultGatewaySettings()
	settings.PortFirst, settings.PortLast = 31897, 31897
	const model = "engy-glm-5.2-off"
	network := &testContainerGatewayNetwork{
		testGatewayNetwork: newTestGatewayNetwork(t, settings, clock),
		key: &HarnessModelsKeyRead{Key: &HarnessModelsKey{
			Harness: map[string]map[string]string{HarnessModelsCodex: {HarnessModelsTierModel: model}},
			Allow:   []string{"engy-*"},
		}},
		listing: &InferModelsListing{Entries: []*InferModelsEntry{{Name: model, Names: []string{model},
			Signed: true, Tier: ModelTierNotPrivate, Tools: true, ContextWindow: 18000, MaxOutput: 9000,
			DisclosureId: "inference:engy", DisclosureLine: "private description"}}},
	}
	harness := ProcessIdentity{Pid: 402, StartMillis: 15}
	peer := ProcessIdentity{Pid: 403, StartMillis: 18}
	outside := ProcessIdentity{Pid: 22, StartMillis: 3}
	caller := &EnclaveContainerCaller{Peer: EnclaveContainerPeer{Pid: peer.Pid, Uid: 70001}, NamespacePid: 3,
		Tainted: true, Harness: harness, Ancestors: []ProcessIdentity{peer, harness, outside}}
	processes := &testGatewayProcessTable{pidProcesses: map[int]*ProcessInfo{
		peer.Pid:    {Identity: peer, ParentPid: harness.Pid, Name: "ur"},
		harness.Pid: {Identity: harness, ParentPid: outside.Pid, Name: "codex"},
	}}
	namespace := &testContainerGatewayNamespace{}
	gateway := newGatewayContainerListener(namespace, testNetworkId, network, &GatewayServerArgs{
		Settings: settings, Clock: clock, Processes: processes,
		Listen: func(string, string) (net.Listener, error) { t.Error("host bind"); return nil, errors.New("host bind") },
	})
	gateway.server.SetHosts(&testGatewayHosts{networks: []GatewayHostedNetwork{{NetworkId: testNetworkId, Network: network}}})
	t.Cleanup(gateway.Close)
	if err := gateway.Start(); err != nil {
		t.Fatal(err)
	}
	return &testContainerGatewayWorld{gateway: gateway, network: network, namespace: namespace, caller: caller, processes: processes}
}

// Both port probes and both served sockets use the same namespace.
func TestContainerListenerOnlyInNamespace(t *testing.T) {
	w := newTestContainerGatewayWorld(t)
	want := []string{"tcp4 127.0.0.1:31897", "tcp6 [::1]:31897"}
	if !slices.Equal(w.namespace.binds, slices.Concat(want, want)) {
		t.Fatal(w.namespace.binds)
	}
	ns := &testContainerGatewayNamespace{refused: true}
	listener := newGatewayContainerListener(ns, testNetworkId, w.network, &GatewayServerArgs{})
	defer listener.Close()
	if err := listener.Start(); err == nil || listener.active.Load() || len(ns.binds) == 0 {
		t.Fatal("namespace refusal was lost")
	}
}

// A restored snapshot's harness settings name the port of the incarnation that made them, so the next one listens there.
func TestContainerGatewayKeepsItsPort(t *testing.T) {
	w := newTestContainerGatewayWorld(t)
	settings := DefaultGatewaySettings()
	start := func(held string) int {
		t.Helper()
		listener := newGatewayContainerListener(&testContainerGatewayNamespace{held: held}, testNetworkId, w.network, &GatewayServerArgs{Settings: settings})
		listener.server.SetHosts(&testGatewayHosts{networks: []GatewayHostedNetwork{{NetworkId: testNetworkId, Network: w.network}}})
		defer listener.Close()
		if err := listener.Start(); err != nil {
			t.Fatal(err)
		}
		return listener.port
	}
	for range 3 {
		if port := start(""); port != settings.PortFirst {
			t.Fatalf("an incarnation's gateway took port %d", port)
		}
	}
	if port := start(GatewayLoopbackAddresses(settings.PortFirst)[0]); port <= settings.PortFirst || settings.PortLast < port {
		t.Fatalf("with its port held, the gateway took %d", port)
	}
}

// A new incarnation's daemon has no grant for the settings an import's snapshot brings back, so its container gets no
// token until the room makes the grant again: the same subject, limits and models as an install's, and only those.
func TestContainerGrantRestored(t *testing.T) {
	w := newTestContainerGatewayWorld(t)
	token := func() error {
		grant, err := w.gateway.ContainerGrant(t.Context(), HarnessModelsCodex, "")
		if err != nil {
			return err
		}
		_, err = w.gateway.MintContainerToken(t.Context(), w.caller, grant)
		return err
	}
	if err := token(); !errors.Is(err, ErrGatewayGrantUnknown) {
		t.Fatalf("a token before any grant: %v", err)
	}
	if err := restoreGatewayContainerGrant(t.Context(), w.network, "unknown"); !errors.Is(err, ErrEnclaveContainerNoGrant) {
		t.Fatalf("a grant for no harness: %v", err)
	}
	if err := restoreGatewayContainerGrant(t.Context(), w.network, HarnessModelsCodex); err != nil {
		t.Fatal(err)
	}
	if err := token(); err != nil {
		t.Fatalf("a token of the grant made again: %v", err)
	}
	restored, err := w.network.grants.GrantOf(HarnessModelsCodex, HarnessModelsCodex)
	if err != nil || !restored.Container || restored.DayNanoUsd != nil || restored.MonthNanoUsd != nil || !slices.Equal(restored.Models, []string{"engy-glm-5.2-off"}) {
		t.Fatalf("%+v %v", restored, err)
	}
	w.network.key.Unreadable = true
	if err := restoreGatewayContainerGrant(t.Context(), w.network, HarnessModelsCodex); !errors.Is(err, ErrGatewayGrantInvalid) {
		t.Fatalf("a grant from settings that do not read: %v", err)
	}
}

// Preview an unregistered harness, install with its current settings, and
// verify that changed authority and unrecognized subjects fail closed.
func TestContainerGrantFromSponsorSettings(t *testing.T) {
	w := newTestContainerGatewayWorld(t)
	req := &EnclaveContainerGrantRequest{Harness: HarnessModelsCodex, Preview: true}
	preview, err := w.gateway.MakeContainerGrant(t.Context(), w.caller, req)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(preview)
	if err != nil || strings.Contains(string(encoded), "private") || strings.Contains(string(encoded), `"key":`) ||
		strings.Contains(string(encoded), "engy-*") || len(w.network.labelAgentIds) != 0 ||
		preview.Port != 31897 || preview.NetworkId != testNetworkId || preview.Tiers[HarnessModelsTierModel] != "engy-glm-5.2-off" {
		t.Fatal("preview changed identity or exposed settings")
	}
	req.Existing = true
	if _, err := w.gateway.MakeContainerGrant(t.Context(), w.caller, req); err == nil {
		t.Fatal("preview installed a grant")
	}
	req.Preview, req.Existing = false, false
	grant, err := w.gateway.MakeContainerGrant(t.Context(), w.caller, req)
	if err != nil {
		t.Fatal(err)
	}
	live, err := w.network.grants.GrantOf(grant.Harness, grant.Agent)
	if err != nil || !live.Container || live.MonthNanoUsd != nil || live.DayNanoUsd != nil ||
		!slices.Equal(live.Models, []string{"engy-glm-5.2-off"}) {
		t.Fatal("wrong subject, budget or models")
	}
	for _, request := range []*EnclaveContainerGrantRequest{
		{Harness: "unknown"}, {Harness: "codex", Agent: "other"}, {Harness: "codex", Network: NewId().String()},
		{Harness: "codex", Existing: true},
	} {
		if _, err := w.gateway.MakeContainerGrant(t.Context(), w.caller, request); err == nil {
			t.Fatal("caller chose its own authority")
		}
	}
	w.network.listing.Entries[0].Signed = false
	if _, err := w.gateway.ContainerGrant(t.Context(), "codex", ""); err == nil {
		t.Fatal("unsigned row")
	}
	w.network.listing.Entries[0].Signed = true
	w.network.key.Key.Allow = []string{}
	if _, err := w.gateway.ContainerGrant(t.Context(), "codex", ""); err == nil {
		t.Fatal("empty allow")
	}
	w.network.key.Unreadable = true
	if _, err := w.gateway.MakeContainerGrant(t.Context(), w.caller, req); err == nil {
		t.Fatal("unreadable selection")
	}
}

// Verify the actual reply, once per address. Neither a foreign holder
// nor someone who saw the digest can use it as the response.
func TestContainerProofOncePerAddress(t *testing.T) {
	w := newTestContainerGatewayWorld(t)
	draw := func() *EnclaveContainerGrant {
		grant, err := w.gateway.MakeContainerGrant(t.Context(), w.caller, &EnclaveContainerGrantRequest{Harness: "codex", Preview: true})
		if err != nil {
			t.Fatal(err)
		}
		return grant
	}
	ask := func(grant *EnclaveContainerGrant, replace bool) error {
		return proveContainerGateway(t.Context(), w.gateway.server.settings, grant, func(ctx context.Context, settings *GatewaySettings, keyId string, address string, nonce []byte, check func([]byte) bool) error {
			mac, err := w.gateway.server.proof.mac(keyId, nonce, address)
			if err != nil {
				return err
			}
			if replace {
				mac = grant.Challenge.Digests[address]
			}
			if !check(mac) {
				return ErrGatewayListenerUnproven
			}
			return nil
		})
	}
	grant := draw()
	if err := ask(grant, false); err != nil {
		t.Fatal(err)
	}
	if ask(grant, false) == nil || ask(draw(), true) == nil {
		t.Fatal("replay or exposed digest proved the listener")
	}
	changed := draw()
	changed.Challenge.Nonce[0] ^= 1
	if ask(changed, false) == nil {
		t.Fatal("nonce was mutable")
	}
	swapped := draw()
	endpoints := GatewayLoopbackAddresses(swapped.Port)
	swapped.Challenge.Digests[endpoints[0]] = swapped.Challenge.Digests[endpoints[1]]
	if ask(swapped, false) == nil {
		t.Fatal("wrong address proved the listener")
	}
}

// Exercise the same gateway.grant and gateway.token dispatch as a
// socket session, then the server's real bearer-token checks.
func (self *testContainerGatewayWorld) authenticate(t *testing.T) (*GatewayCaller, string) {
	t.Helper()
	socket := &EnclaveContainerSocket{gateway: self.gateway, local: DefaultSidecarSettings().LocalSettings}
	call := func(method string, result any) {
		raw := socket.gatewayCall(t.Context(), self.caller, &enclaveContainerRpcMessage{
			Method: method, Id: json.RawMessage("1"), Params: json.RawMessage(`{"harness":"codex"}`),
		})
		var reply struct {
			Result json.RawMessage `json:"result"`
		}
		if err := json.Unmarshal(raw, &reply); err != nil || len(reply.Result) == 0 {
			t.Fatalf("%s did not answer: %v", method, err)
		}
		if err := json.Unmarshal(reply.Result, result); err != nil {
			t.Fatal(err)
		}
	}
	grant := &EnclaveContainerGrant{}
	token := &EnclaveContainerToken{}
	call(EnclaveContainerGatewayGrantMethod, grant)
	call(EnclaveContainerGatewayTokenMethod, token)
	request := httptest.NewRequest("POST", "/v1/responses", nil)
	request.Header.Set("Authorization", "Bearer "+token.Token)
	caller, _, err := self.gateway.server.authenticate(request)
	if err != nil {
		t.Fatal(err)
	}
	if caller.Token.Handle.Process != self.caller.Harness || len(caller.Token.Handle.Above) != 0 ||
		caller.Token.ExpiresMillis-caller.Token.MintedMillis != DefaultGatewaySettings().TokenLife.Milliseconds() {
		t.Fatal("token scope")
	}
	return caller, token.Token
}

// A desktop grant and a container grant never borrow each other's
// issuer or token, and a departed or changed process loses its access.
func TestContainerTokensOnlyThroughSocket(t *testing.T) {
	w := newTestContainerGatewayWorld(t)
	caller, token := w.authenticate(t)
	if _, _, err := w.network.grants.Mint(t.Context(), caller.Grant.GrantId, caller.Token.Handle); err == nil {
		t.Fatal("desktop minted a container token")
	}
	desktop := NewGatewayServer(&GatewayServerArgs{})
	desktop.SetHosts(w.gateway.server.gatewayHosts())
	defer desktop.Close()
	check := func(server *GatewayServer, value string) error {
		req := httptest.NewRequest("POST", "/v1/responses", nil)
		req.Header.Set("Authorization", "Bearer "+value)
		_, _, err := server.authenticate(req)
		return err
	}
	credits := httptest.NewRequest("POST", "/v1/ur/compute/credits", nil)
	credits.Header.Set("Authorization", "Bearer "+token)
	out := httptest.NewRecorder()
	w.gateway.server.mux.ServeHTTP(out, credits)
	if out.Code != 403 {
		t.Fatal("container token reached payment")
	}
	if check(desktop, token) == nil {
		t.Fatal("desktop accepted a container token")
	}
	other, _, err := w.network.grants.Make(t.Context(), &GatewayGrantArgs{AgentId: NewId(), Harness: "claude", AgentLabel: "claude"})
	if err != nil {
		t.Fatal(err)
	}
	foreign, _, err := w.network.grants.Mint(t.Context(), other.GrantId, nil)
	if err != nil || check(w.gateway.server, foreign) == nil {
		t.Fatal("desktop token entered the container")
	}
	grant, err := w.gateway.ContainerGrant(t.Context(), "codex", "")
	if err != nil {
		t.Fatal(err)
	}
	missing := *w.caller
	missing.Harness = ProcessIdentity{}
	if _, err := w.gateway.MintContainerToken(t.Context(), &missing, grant); err == nil {
		t.Fatal("minted unbound")
	}
	missing = *w.caller
	missing.Tainted = false
	if _, err := w.gateway.MintContainerToken(t.Context(), &missing, grant); err == nil {
		t.Fatal("minted untainted")
	}
	w.namespace.departed = true
	if check(w.gateway.server, token) == nil {
		t.Fatal("departed")
	}
	w.namespace.departed = false
	w.processes.pidProcesses[402].Identity.StartMillis++
	if check(w.gateway.server, token) == nil {
		t.Fatal("PID reuse")
	}
	w.processes.pidProcesses[402].Identity.StartMillis--
	w.network.key.Unreadable = true
	if check(w.gateway.server, token) == nil {
		t.Fatal("severed sponsor")
	}
}

// Even a fresh, clean run bound by a hook takes the taint before the
// router sees it. No unbound replacement is attempted on a write failure.
func TestContainerCallsTainted(t *testing.T) {
	w := newTestContainerGatewayWorld(t)
	caller, _ := w.authenticate(t)
	run := &RunFile{RunId: NewId(), Harness: "codex", ProcessId: w.caller.Harness.Pid, ProcessStartMillis: w.caller.Harness.StartMillis}
	if err := w.network.runs.Create(t.Context(), run); err != nil {
		t.Fatal(err)
	}
	binder := &testGatewayBinder{runId: run.RunId, union: &GatewayRunUnion{}}
	w.gateway.server.SetRunBinder(binder)
	binding, err := w.gateway.server.BindCall(t.Context(), caller, "session")
	if err != nil || !binding.Tainted {
		t.Fatal("clean binding", err)
	}
	got, err := w.network.runs.Get(run.RunId)
	if err != nil || !got.Tainted || !slices.Contains(got.TaintReasons, RunTaintEnclaveContainer) {
		t.Fatal("missing durable taint")
	}
	binder.runId = NewId()
	if _, err := w.gateway.server.BindCall(t.Context(), caller, "session"); err == nil {
		t.Fatal("missing run accepted")
	}
}

// The sponsor's current acknowledgments govern the router. No attached
// person or network fallback can answer a disclosure for this grant.
func TestUnacknowledgedDisclosureInEnclave(t *testing.T) {
	owner := &Sidecar{settings: testDefaultSettings()}
	role := &enclaveHarnessRole{}
	owner.settings.Harness.container = role
	read := &MemberHarnessConfigRead{Source: MemberHarnessConfigSourceMissing}
	role.active = &enclaveHarnessService{ctx: t.Context(), read: func(context.Context) (*MemberHarnessConfigRead, error) { return read, nil }}
	world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.sources.Acknowledgments = &computeDisclosureInferAcks{sidecar: owner}
		world.sources.ModelsKey = owner
	})
	runId := NewId()
	world.asker.attached[runId] = true
	request := testInferRunRequest("engy-glm-5.2-off", runId)
	request.Binding = &InferBinding{GrantId: NewId(), Handle: "402@15"}
	testInferDisclosureRequired(t, world.infer(t, request), InferDisclosureReasonUnacknowledged)
	if world.dispatched() != 0 || len(world.asker.asked()) != 0 {
		t.Fatal("prompt or inference before acknowledgment")
	}
	raw := []byte(`{"compute":{"disclosures":{"inference:engy":2}}}`)
	obj, err := parseHarnessJsonObject(raw, 0, len(raw))
	if err != nil {
		t.Fatal(err)
	}
	read = &MemberHarnessConfigRead{Source: MemberHarnessConfigSourceFile, data: raw, object: obj}
	if err := world.router.Check(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	role.active = nil
	if err := world.router.Check(t.Context(), request); err == nil {
		t.Fatal("closed role inherited another setting")
	}
}
