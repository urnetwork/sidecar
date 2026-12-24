//go:build (darwin || linux) && !ios && !android && !ios_extension && !sdk_mobile_bind && !sidecar_http

package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// The HTTP server and its client meet only over net.Pipe. The listener's logical
// address supplies Host and the local address signed by the daemon's proof handler.
type testUrGatewayPipe struct {
	address *net.TCPAddr
	conns   chan net.Conn
	done    chan struct{}
	once    sync.Once
}

type testUrGatewayConn struct {
	net.Conn
	local net.Addr
}

func (self *testUrGatewayConn) LocalAddr() net.Addr { return self.local }
func (self *testUrGatewayPipe) Addr() net.Addr      { return self.address }

func (self *testUrGatewayPipe) listen(network, address string) (net.Listener, error) {
	if network != "tcp4" || address != self.address.String() {
		return nil, errors.New("only the fixture's IPv4 address is served")
	}
	return self, nil
}

func (self *testUrGatewayPipe) Accept() (net.Conn, error) {
	select {
	case conn := <-self.conns:
		return conn, nil
	case <-self.done:
		return nil, net.ErrClosed
	}
}

func (self *testUrGatewayPipe) Close() error {
	self.once.Do(func() { close(self.done) })
	return nil
}

func (self *testUrGatewayPipe) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" || address != self.address.String() {
		return nil, errors.New("unexpected gateway destination")
	}
	client, server := net.Pipe()
	select {
	case self.conns <- &testUrGatewayConn{Conn: server, local: self.address}:
		return client, nil
	case <-ctx.Done():
	case <-self.done:
	}
	client.Close()
	server.Close()
	return nil, net.ErrClosed
}

// The stock proof client dials TCP. Carry its challenge over the private pipe and
// require the daemon's actual MAC over the nonce, key id and local address.
func (self *testUrGatewayPipe) prove(ctx context.Context, key *sidecar.GatewayListenerKey, address string) error {
	settings := sidecar.DefaultGatewaySettings()
	ctx, cancel := context.WithTimeout(ctx, settings.ListenerProofTimeout)
	defer cancel()
	raw, err := base64.RawURLEncoding.DecodeString(key.Key)
	if err != nil || len(raw) != settings.ListenerProofKeyByteCount || address != self.address.String() {
		return sidecar.ErrGatewayListenerUnproven
	}
	defer clear(raw)
	nonce := make([]byte, settings.ListenerProofNonceByteCount)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+sidecar.GatewayListenerPath, nil)
	if err != nil {
		return err
	}
	query := request.URL.Query()
	query.Set("key_id", key.KeyId)
	query.Set("nonce", base64.RawURLEncoding.EncodeToString(nonce))
	request.URL.RawQuery = query.Encode()
	response, err := (&http.Transport{DialContext: self.dial, DisableKeepAlives: true}).RoundTrip(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, settings.ListenerProofAnswerByteCount+1))
	var answer struct{ Mac string }
	if err != nil || response.StatusCode != http.StatusOK || int64(len(body)) > settings.ListenerProofAnswerByteCount || json.Unmarshal(body, &answer) != nil {
		return sidecar.ErrGatewayListenerUnproven
	}
	mac, err := base64.RawURLEncoding.DecodeString(answer.Mac)
	if err != nil || !hmac.Equal(mac, sidecar.GatewayListenerMac(raw, key.KeyId, nonce, address)) {
		return sidecar.ErrGatewayListenerUnproven
	}
	return nil
}

// Substitute only the model router on the daemon's enrolled network. Its grant
// store, record writer, session journal and run files stay the Sidecar's.
type testUrHeaderHosts struct {
	sidecar.GatewayHosts
	host *testUrHeaderNetwork
}

func (self *testUrHeaderHosts) GatewayNetworks() []sidecar.GatewayHostedNetwork {
	networks := self.GatewayHosts.GatewayNetworks()
	for i := range networks {
		if networks[i].Network == self.host.Sidecar {
			networks[i].Network = self.host
		}
	}
	return networks
}

type testUrHeaderNetwork struct {
	*sidecar.Sidecar
	model   *computetest.ScriptedModel
	catalog *sidecar.InferCatalog
}

func (self *testUrHeaderNetwork) InferRouter() (sidecar.InferRouter, error) {
	return self, nil
}

func (self *testUrHeaderNetwork) Catalog(context.Context) (*sidecar.InferCatalog, error) {
	return self.catalog, nil
}

func (self *testUrHeaderNetwork) Check(ctx context.Context, request *sidecar.InferRequest) error {
	if request.Binding == nil || request.Binding.Handle == "" || request.RunId == nil || request.Model != computetest.ScriptedModelDefaultName {
		return errors.New("the fixture requires a bound run and the scripted local model")
	}
	return ctx.Err()
}

func (self *testUrHeaderNetwork) Infer(ctx context.Context, request *sidecar.InferRequest) (<-chan *sidecar.InferEvent, error) {
	if err := self.Check(ctx, request); err != nil {
		return nil, err
	}
	resolved, err := self.catalog.Resolve(request.Model, request.Reasoning)
	if err != nil {
		return nil, err
	}
	call := &sidecar.InferCall{Request: request, Name: resolved.Name, Entry: resolved.Entry, Effort: resolved.Effort}
	var events []*sidecar.InferEvent
	if err := self.model.Generate(ctx, call, func(event *sidecar.InferEvent) {
		events = append(events, event)
	}); err != nil {
		return nil, err
	}
	stream := make(chan *sidecar.InferEvent, len(events)+1)
	for _, event := range events {
		stream <- event
	}
	stream <- &sidecar.InferEvent{Kind: sidecar.InferEventEnd}
	close(stream)
	return stream, nil
}

// Each credential command runs under its own harness process. Both session
// headers travel on every request so reading the other harness's header fails.
func TestUrGatewayDaemonBindsHarnessSessionHeaders(t *testing.T) {
	directory := shortTestDirectory(t)
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	ctx := world.ctx
	engines := enginenet.NewEngines(t, world.net, testUrHostedEnginesSettings())
	engines.OpenNetwork(network.NetworkId())
	running := world.host(network, nil)
	world.standing(running, network)
	if err := engines.Sync(ctx, network.NetworkId()); err != nil {
		t.Fatal(err)
	}
	keys, err := urDaemonGkmClient(running)
	if err != nil {
		t.Fatal(err)
	}
	member := network.Owner().MemberId
	if _, err := engines.CreateRepo(ctx, &enginenet.CreateRepoArgs{
		Sidecar: running, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_VAULT, OwnerMemberId: &member,
	}); err != nil {
		t.Fatal(err)
	}
	record, err := running.Record()
	if err != nil {
		t.Fatal(err)
	}
	if err := record.PrepareDirectWrites(ctx); err != nil {
		t.Fatal(err)
	}
	model, err := computetest.NewScriptedModel(&computetest.ScriptedModelArgs{Turns: []*computetest.ScriptedTurn{
		{Match: &computetest.ScriptedMatch{UserText: "first prompt"}, Text: []string{"first answer"}},
		{Match: &computetest.ScriptedMatch{UserText: "second prompt"}, Text: []string{"second answer"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	device, err := model.Capabilities(ctx)
	if err != nil {
		t.Fatal(err)
	}
	settings := sidecar.DefaultSidecarSettings()
	catalog, err := sidecar.NewInferLocalCatalog(model.Manifest(), device, settings.Infer)
	if err != nil {
		t.Fatal(err)
	}
	processes, err := sidecartest.NewFakeProcessTableOfThisProcess()
	if err != nil {
		t.Fatal(err)
	}
	// A harness allocated by the fake table must never take the real peer pid.
	processes.SpawnPid(os.Getpid(), 1, "ur")
	state := &sidecar.GatewayState{Version: 1, Port: settings.Gateway.PortFirst}
	if err := sidecar.WriteGatewayState(directory, state); err != nil {
		t.Fatal(err)
	}
	pipe := &testUrGatewayPipe{
		address: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: state.Port},
		conns:   make(chan net.Conn),
		done:    make(chan struct{}),
	}
	gateway := sidecar.NewGatewayServer(&sidecar.GatewayServerArgs{
		StateDirectory: directory, Settings: settings.Gateway, Listen: pipe.listen, Processes: processes,
	})
	defer gateway.Close()
	socket := filepath.Join(directory, "s")
	if len(socket) > 103 {
		t.Fatal("the daemon socket path exceeds 103 bytes")
	}
	// startTestUrDaemon registers Close and the wait for Run after this check,
	// so the check runs after shutdown and before removal of the test directory.
	t.Cleanup(func() {
		if _, err := os.Lstat(socket); !errors.Is(err, os.ErrNotExist) {
			t.Error("the daemon left its socket behind")
		}
	})
	started := startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(network.NetworkId(), running); err != nil {
			t.Fatal(err)
		}
		if err := startUrDaemonGateway(daemon, gateway, settings, sidecar.NewNoopLogger()); err != nil {
			t.Fatal(err)
		}
		mcpSettings := mcp.NewMcpServerSettings(settings, sidecar.Version)
		mcpSettings.Processes = processes
		server := mcp.NewMcpServer(mcp.DaemonOf(daemon), mcpSettings)
		gateway.SetRunBinder(server.Binder().GatewayRunBinder())
		gateway.SetHosts(&testUrHeaderHosts{GatewayHosts: sidecar.GatewayDaemonHosts(daemon),
			host: &testUrHeaderNetwork{Sidecar: running, model: model, catalog: catalog}})
	})
	if addr := started.daemon.Addr(); addr.Network() != "unix" || addr.String() != socket || started.socketPath != socket {
		t.Fatal("unexpected daemon address")
	}
	if info, err := os.Lstat(socket); err != nil || info.Mode().Type() != os.ModeSocket || info.Mode().Perm() != 0o600 {
		t.Fatal("the daemon did not create a private socket")
	}
	previous := urGatewayProve
	defer func() { urGatewayProve = previous }()
	urGatewayProve = pipe.prove

	store, err := running.GatewayGrants()
	if err != nil {
		t.Fatal(err)
	}
	runs, err := running.Runs()
	if err != nil {
		t.Fatal(err)
	}
	for i, item := range []struct{ harness, session, path, body, answer string }{
		{"claude", "claude-session", "/v1/messages?beta=true",
			`{"model":"local-scripted-off","max_tokens":128,"messages":[{"role":"user","content":"first prompt"}]}`, "first answer"},
		{"codex", "codex-session", "/v1/responses",
			`{"model":"local-scripted-off","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"second prompt"}]}],"store":false,"stream":false}`, "second answer"},
	} {
		harness := sidecartest.NewFakeHarness(processes, 1, item.harness, directory, nil)
		identity := harness.Process().Identity
		processes.SpawnPid(os.Getpid(), identity.Pid, "ur")
		cli, stdout, stderr := newTestUrCli(started.socketPath)
		cli.cwd = func() (string, error) { return directory, nil }
		made := &sidecar.GatewayGrantsReply{}
		params := &sidecar.GatewayGrantsParams{Action: sidecar.GatewayGrantsActionMake, Harness: item.harness, Network: network.NetworkId().String()}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodGatewayGrants, params, false, made); err != nil {
			t.Fatal(err)
		}
		if len(made.Grants) != 1 || made.Grants[0].Grant == nil || made.Grants[0].Grant.Harness != item.harness {
			t.Fatal("wrong daemon grant")
		}
		if code := cli.main(ctx, []string{"ur", "gateway", "token", "--harness=" + item.harness}); code != urExitOk || stderr.Len() != 0 {
			t.Fatalf("%s credential command exited %d with %d bytes on stderr", item.harness, code, stderr.Len())
		}
		token := strings.TrimSpace(stdout.String())
		grant, bound, err := store.Authenticate(sidecar.GatewayTokenSha256(token))
		if err != nil || grant.GrantId != made.Grants[0].Grant.GrantId || bound.Handle == nil || bound.Handle.Process != identity {
			t.Fatalf("%s token did not bind the peer's harness", item.harness)
		}
		post := func(authenticated bool) (int, string) {
			t.Helper()
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+pipe.address.String()+item.path, strings.NewReader(item.body))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("X-Claude-Code-Session-Id", "claude-session")
			request.Header.Set("Session-Id", "codex-session")
			if item.harness == "claude" {
				request.Header.Set("Anthropic-Version", "2023-06-01")
				if authenticated {
					request.Header.Set("X-Api-Key", token)
				}
			} else if authenticated {
				request.Header.Set("Authorization", "Bearer "+token)
			}
			response, err := (&http.Transport{DialContext: pipe.dial, DisableKeepAlives: true}).RoundTrip(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(io.LimitReader(response.Body, settings.Gateway.RequestByteCount+1))
			if err != nil || int64(len(body)) > settings.Gateway.RequestByteCount {
				t.Fatal("gateway answer did not read")
			}
			return response.StatusCode, string(body)
		}
		if status, _ := post(false); status != http.StatusUnauthorized || len(model.Calls()) != i {
			t.Fatal("an unsigned request passed the token gate")
		}
		if status, body := post(true); status != http.StatusOK || !strings.Contains(body, item.answer) {
			t.Fatalf("%s did not return the scripted answer, status %d", item.harness, status)
		}
		calls := model.Calls()
		if len(calls) != i+1 || calls[i].Err != nil || calls[i].Request == nil {
			t.Fatal("unexpected scripted calls")
		}
		call := calls[i].Request
		if call.Binding == nil || call.Binding.GrantId != grant.GrantId || call.Binding.Handle != bound.Handle.Key() || call.RunId == nil {
			t.Fatal("the model did not receive the bound daemon grant")
		}
		run, err := runs.Get(*call.RunId)
		if err != nil || run.Harness != item.harness || run.ProcessId != identity.Pid || run.ProcessStartMillis != identity.StartMillis ||
			!slices.Equal(run.SessionIds, []string{item.session}) || !running.SessionGatewayRecorded(run.RunId) {
			t.Fatalf("the gateway did not record the matching %s process and session", item.harness)
		}
	}
	all, err := runs.List(ctx)
	if err != nil || len(all) != 2 || model.Remaining() != 0 {
		t.Fatal("expected exactly one recorded gateway run per harness")
	}
}
