//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// GW-M12-08's tests: `ur gateway run`'s runner (DESIGN-COMPUTE §8.8, Q-GW-6's answer (b)) and the daemon's run token.
// A fake gateway on loopback stands for the gateway's port, taking only the token the runner was last given; a fake
// Chat Completions harness is the test's own HTTP client, whose far end a fake peer lookup names; the clock is the
// front tests' fake (gateway_responses_test.go).

// A fake gateway: it answers a call carrying the token it last minted, a stream of two events, and refuses any other.
type testGatewayRunGateway struct {
	server *httptest.Server

	stateLock sync.Mutex
	tokens    []string
	calls     []string
	paths     []string
	// drops the connection after the first event, as a daemon that ends mid-answer does
	cut bool
}

func newTestGatewayRunGateway(t *testing.T) *testGatewayRunGateway {
	t.Helper()
	gateway := &testGatewayRunGateway{}
	gateway.server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		presented := strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer ")
		valid := func() bool {
			gateway.stateLock.Lock()
			defer gateway.stateLock.Unlock()
			gateway.calls = append(gateway.calls, presented)
			gateway.paths = append(gateway.paths, request.URL.Path)
			return 0 < len(gateway.tokens) && presented == gateway.tokens[len(gateway.tokens)-1]
		}()
		if !valid || request.Header.Get("X-Api-Key") != "" {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		io.Copy(io.Discard, request.Body)
		writer.Header().Set("Content-Type", "text/event-stream")
		writer.WriteHeader(http.StatusOK)
		writer.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n"))
		writer.(http.Flusher).Flush()
		gateway.stateLock.Lock()
		cut := gateway.cut
		gateway.stateLock.Unlock()
		if cut {
			panic(http.ErrAbortHandler)
		}
		writer.Write([]byte("data: [DONE]\n\n"))
	}))
	t.Cleanup(gateway.server.Close)
	return gateway
}

// The fake gateway's port.
func (self *testGatewayRunGateway) port(t *testing.T) int {
	t.Helper()
	_, portText, _ := net.SplitHostPort(self.server.Listener.Addr().String())
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// Mints the next token, valid an hour from now on clock, as gateway.run_token would answer.
func (self *testGatewayRunGateway) mint(clock Clock) func(ctx context.Context, child ProcessIdentity) (*GatewayRunnerToken, error) {
	return func(ctx context.Context, child ProcessIdentity) (*GatewayRunnerToken, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		token := fmt.Sprintf("%stoken-%d-for-%d", GatewayTokenPrefix, len(self.tokens), child.Pid)
		self.tokens = append(self.tokens, token)
		return &GatewayRunnerToken{Token: token, ExpiresMillis: clock.Now().Add(time.Hour).UnixMilli()}, nil
	}
}

// The tokens minted so far.
func (self *testGatewayRunGateway) minted() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]string{}, self.tokens...)
}

// A runner over a fake gateway whose far ends are the process peerPid names, the harness child, under a fake clock.
type testGatewayRunWorld struct {
	t        *testing.T
	clock    *testGatewayFrontClock
	gateway  *testGatewayRunGateway
	table    *testGatewayProcessTable
	runner   *GatewayRunner
	child    ProcessIdentity
	settings *GatewaySettings

	stateLock sync.Mutex
	peerPid   int
}

func newTestGatewayRunWorld(t *testing.T) *testGatewayRunWorld {
	t.Helper()
	return newTestGatewayRunWorldMinting(t, nil)
}

// A runner world whose tokens come from mint, the fake gateway's where nil.
func newTestGatewayRunWorldMinting(t *testing.T, mint func(ctx context.Context, child ProcessIdentity) (*GatewayRunnerToken, error)) *testGatewayRunWorld {
	t.Helper()
	world := &testGatewayRunWorld{
		t:        t,
		clock:    newTestGatewayFrontClock(),
		gateway:  newTestGatewayRunGateway(t),
		child:    ProcessIdentity{Pid: 7100, StartMillis: 50},
		settings: DefaultGatewaySettings(),
	}
	world.table = &testGatewayProcessTable{pidProcesses: map[int]*ProcessInfo{
		7000: {Identity: ProcessIdentity{Pid: 7000, StartMillis: 10}, ParentPid: 1, Name: "ur"},
		7100: {Identity: world.child, ParentPid: 7000, Name: "aider"},
		7200: {Identity: ProcessIdentity{Pid: 7200, StartMillis: 60}, ParentPid: 7100, Name: "python3"},
		7300: {Identity: ProcessIdentity{Pid: 7300, StartMillis: 70}, ParentPid: 1, Name: "curl"},
	}}
	world.peerPid = 7100
	if mint == nil {
		mint = world.gateway.mint(world.clock)
	}
	runner, err := NewGatewayRunner(&GatewayRunnerArgs{
		Settings:    world.settings,
		GatewayPort: world.gateway.port(t),
		Mint:        mint,
		Peer: func(conn net.Conn) (int, error) {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			if world.peerPid == 0 {
				return 0, ErrProcessUnknown
			}
			return world.peerPid, nil
		},
		Processes: world.table,
		Clock:     world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runner.Close)
	world.runner = runner
	if err := runner.Start(world.child); err != nil {
		t.Fatal(err)
	}
	return world
}

// Sets the process the next connections' far ends are, 0 for one the OS does not name.
func (self *testGatewayRunWorld) setPeer(pid int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.peerPid = pid
}

// The key the runner gave its harness, from the environment it hands it.
func (self *testGatewayRunWorld) key() string {
	for _, entry := range self.runner.Environment() {
		if value, ok := strings.CutPrefix(entry, GatewayRunKeyVariable+"="); ok {
			return value
		}
	}
	self.t.Fatal("no key in the runner's environment")
	return ""
}

// One call to the runner, on a connection of its own, with headers, answering the status and the body.
func (self *testGatewayRunWorld) call(host string, headers map[string]string) (int, string, http.Header) {
	self.t.Helper()
	request, err := http.NewRequest(http.MethodPost, self.runner.BaseUrl()+"/chat/completions", strings.NewReader(`{"model":"engy-glm-5.2-high","stream":true}`))
	if err != nil {
		self.t.Fatal(err)
	}
	if host != "" {
		request.Host = host
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: testGatewayWait}
	response, err := client.Do(request)
	if err != nil {
		self.t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return response.StatusCode, string(body), response.Header
}

// The harness keeps working past its token's hour: the runner mints the next token before the hour ends, proving the
// listener each time it asks, and every call goes on under the token in force, its answer streamed through whole.
func TestRunnerKeepsWorkingPastTheHour(t *testing.T) {
	world := newTestGatewayRunWorld(t)
	headers := map[string]string{"Authorization": "Bearer " + world.key()}
	status, body, _ := world.call("", headers)
	if status != http.StatusOK || !strings.Contains(body, `"hi"`) || !strings.Contains(body, "[DONE]") {
		t.Fatalf("the first call: %d %q", status, body)
	}
	// the renewal is armed for the hour less RunnerTokenRenewBefore; past it the next token is minted
	world.clock.awaitArmed(t, time.Hour-world.settings.RunnerTokenRenewBefore)
	world.clock.advance(time.Hour - world.settings.RunnerTokenRenewBefore)
	world.clock.awaitArmed(t, time.Hour-world.settings.RunnerTokenRenewBefore)
	world.clock.advance(world.settings.RunnerTokenRenewBefore + time.Minute)
	minted := world.gateway.minted()
	if len(minted) < 2 {
		t.Fatalf("%d tokens minted past the hour", len(minted))
	}
	status, body, _ = world.call("", headers)
	if status != http.StatusOK || !strings.Contains(body, "[DONE]") {
		t.Fatalf("a call past the first token's hour: %d %q", status, body)
	}
	world.gateway.stateLock.Lock()
	last := world.gateway.calls[len(world.gateway.calls)-1]
	world.gateway.stateLock.Unlock()
	if last != minted[len(minted)-1] {
		t.Errorf("the call past the hour went under %q, not the newest token", last)
	}
}

// An answer the gateway broke off reaches the harness broken off too: what came of it, then an error, never a clean end,
// which a harness that waits for no last event takes for the whole answer. The runner goes on serving after it.
func TestRunnerPassesACutAnswerOnAsCut(t *testing.T) {
	world := newTestGatewayRunWorld(t)
	setCut := func(cut bool) {
		world.gateway.stateLock.Lock()
		defer world.gateway.stateLock.Unlock()
		world.gateway.cut = cut
	}
	for _, cut := range []bool{true, false} {
		setCut(cut)
		request, err := http.NewRequest(http.MethodPost, world.runner.BaseUrl()+"/chat/completions", strings.NewReader(`{"stream":true}`))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+world.key())
		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: testGatewayWait}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if !strings.Contains(string(body), `"hi"`) || (err != nil) != cut || strings.Contains(string(body), "[DONE]") == cut {
			t.Fatalf("an answer cut %t reads %q and ends %v", cut, body, err)
		}
	}
}

// A computer sleeps through its token's hour: the renewal's timer slept with it, so the first call after it finds the
// token expired and has the next minted at once, not answered 503 until the timer runs out.
func TestRunnerRenewsAtOnceAfterASleep(t *testing.T) {
	world := newTestGatewayRunWorld(t)
	headers := map[string]string{"Authorization": "Bearer " + world.key()}
	if status, body, _ := world.call("", headers); status != http.StatusOK {
		t.Fatalf("the first call: %d %q", status, body)
	}
	world.clock.awaitArmed(t, time.Hour-world.settings.RunnerTokenRenewBefore)
	const slept = 2 * time.Hour
	func() {
		world.clock.stateLock.Lock()
		defer world.clock.stateLock.Unlock()
		// the wall clock moves on and the timers do not
		world.clock.now = world.clock.now.Add(slept)
		for _, wait := range world.clock.waits {
			wait.at = wait.at.Add(slept)
		}
	}()
	for range 2 {
		if status, body, _ := world.call("", headers); status != http.StatusOK || !strings.Contains(body, "[DONE]") {
			t.Fatalf("a call after the sleep: %d %q", status, body)
		}
	}
	if minted := world.gateway.minted(); len(minted) != 2 {
		t.Errorf("%d tokens minted for one lapsed hour", len(minted))
	}
}

// The session key is the harness's alone: a call without it, or with another, is refused 401; and a call carrying it
// from any process but the harness and its children, or from one the OS does not name, is refused 403, nothing
// relayed.
func TestRunnerKeyRefusedElsewhere(t *testing.T) {
	world := newTestGatewayRunWorld(t)
	key := world.key()
	cases := []struct {
		peer    int
		headers map[string]string
		status  int
	}{
		{peer: 7100, headers: map[string]string{}, status: http.StatusUnauthorized},
		{peer: 7100, headers: map[string]string{"Authorization": "Bearer " + key + "x"}, status: http.StatusUnauthorized},
		{peer: 7100, headers: map[string]string{"x-api-key": key}, status: http.StatusOK},
		{peer: 7200, headers: map[string]string{"Authorization": "Bearer " + key}, status: http.StatusOK},
		{peer: 7300, headers: map[string]string{"Authorization": "Bearer " + key}, status: http.StatusForbidden},
		{peer: 7000, headers: map[string]string{"Authorization": "Bearer " + key}, status: http.StatusForbidden},
		{peer: 0, headers: map[string]string{"Authorization": "Bearer " + key}, status: http.StatusForbidden},
	}
	for i, each := range cases {
		world.setPeer(each.peer)
		status, body, _ := world.call("", each.headers)
		if status != each.status {
			t.Errorf("case %d: %d %q, want %d", i, status, body, each.status)
		}
		if each.status != http.StatusOK && strings.Contains(body, "[DONE]") {
			t.Errorf("case %d: a refused call was relayed", i)
		}
	}
	world.gateway.stateLock.Lock()
	defer world.gateway.stateLock.Unlock()
	for _, presented := range world.gateway.calls {
		if presented == key {
			t.Error("the session key reached the gateway")
		}
	}
	if len(world.gateway.calls) != 2 {
		t.Errorf("%d calls relayed, want the two allowed", len(world.gateway.calls))
	}
}

// The runner keeps §8.7's checks on its own port: a Host other than its loopback names is refused 421, a browser's
// Origin or a Sec-Fetch-Site other than none 403, and no answer carries a CORS header.
func TestRunnerHostOriginChecks(t *testing.T) {
	world := newTestGatewayRunWorld(t)
	key := world.key()
	port := strconv.Itoa(world.runner.Port())
	cases := []struct {
		host    string
		headers map[string]string
		status  int
	}{
		{host: "127.0.0.1:" + port, status: http.StatusOK},
		{host: "localhost:" + port, status: http.StatusOK},
		{host: "[::1]:" + port, status: http.StatusOK},
		{host: "attacker.example:" + port, status: http.StatusMisdirectedRequest},
		{host: "127.0.0.1:1", status: http.StatusMisdirectedRequest},
		{host: "127.0.0.1:" + port, headers: map[string]string{"Origin": "https://page.example"}, status: http.StatusForbidden},
		{host: "127.0.0.1:" + port, headers: map[string]string{"Sec-Fetch-Site": "cross-site"}, status: http.StatusForbidden},
		{host: "127.0.0.1:" + port, headers: map[string]string{"Sec-Fetch-Site": "none"}, status: http.StatusOK},
	}
	for i, each := range cases {
		headers := map[string]string{"Authorization": "Bearer " + key}
		for name, value := range each.headers {
			headers[name] = value
		}
		status, body, header := world.call(each.host, headers)
		if status != each.status {
			t.Errorf("case %d (%s): %d %q, want %d", i, each.host, status, body, each.status)
		}
		for name := range header {
			if strings.HasPrefix(http.CanonicalHeaderKey(name), "Access-Control-") {
				t.Errorf("case %d: a CORS header %s", i, name)
			}
		}
	}
	if world.runner.BaseUrl() != "http://127.0.0.1:"+port+"/v1" {
		t.Errorf("the base URL %s", world.runner.BaseUrl())
	}
}

// The daemon mints a run token only for the asker's own child, started when the asker says, binding it to that child as
// its run handle with the asker and the processes above it as the handle's above; a process that is no child of the
// asker's, one whose start time differs, and an asker it cannot name are refused, and nothing is minted while the port
// is not served.
func TestRunnerBindsChildProcess(t *testing.T) {
	world := newTestGatewayWorld(t, false)
	table := &testGatewayProcessTable{pidProcesses: map[int]*ProcessInfo{
		8000: {Identity: ProcessIdentity{Pid: 8000, StartMillis: 1}, ParentPid: 1, Name: "zsh"},
		8100: {Identity: ProcessIdentity{Pid: 8100, StartMillis: 5}, ParentPid: 8000, Name: "ur"},
		8200: {Identity: ProcessIdentity{Pid: 8200, StartMillis: 9}, ParentPid: 8100, Name: "aider"},
		8300: {Identity: ProcessIdentity{Pid: 8300, StartMillis: 9}, ParentPid: 8000, Name: "aider"},
	}}
	world.server.processes = table
	world.make(&GatewayGrantsParams{Harness: "aider"})
	hello := &DaemonHello{Mode: DaemonModeControl, PeerPid: 8100}
	reply, err := world.server.MintRunToken(context.Background(), hello, &GatewayRunTokenParams{Harness: "aider", Child: ProcessIdentity{Pid: 8200, StartMillis: 9}})
	if err != nil {
		t.Fatal(err)
	}
	_, record, err := world.network.grants.Authenticate(GatewayTokenSha256(reply.Token))
	if err != nil || !reply.Bound || record.Handle == nil {
		t.Fatalf("the run token: %+v, %+v, %v", reply, record, err)
	}
	if record.Handle.Process != (ProcessIdentity{Pid: 8200, StartMillis: 9}) || len(record.Handle.Above) != 2 ||
		record.Handle.Above[0].Pid != 8100 || record.Handle.Above[1].Pid != 8000 {
		t.Errorf("the handle %+v", record.Handle)
	}
	if !strings.HasPrefix(reply.Token, GatewayTokenPrefix) || reply.ExpiresMillis != world.clock.Now().Add(world.settings.TokenLife).UnixMilli() {
		t.Errorf("the token's form or life: %+v", reply)
	}
	for i, each := range []struct {
		hello *DaemonHello
		child ProcessIdentity
	}{
		{hello: hello, child: ProcessIdentity{Pid: 8300, StartMillis: 9}},
		{hello: hello, child: ProcessIdentity{Pid: 8200, StartMillis: 10}},
		{hello: &DaemonHello{Mode: DaemonModeControl}, child: ProcessIdentity{Pid: 8200, StartMillis: 9}},
		{hello: hello, child: ProcessIdentity{Pid: 8400, StartMillis: 9}},
	} {
		if _, err := world.server.MintRunToken(context.Background(), each.hello, &GatewayRunTokenParams{Harness: "aider", Child: each.child}); !errors.Is(err, ErrGatewayRunNotChild) {
			t.Errorf("case %d: %v", i, err)
		}
	}
	if _, err := world.server.MintRunToken(context.Background(), hello, &GatewayRunTokenParams{Harness: "goose", Child: ProcessIdentity{Pid: 8200, StartMillis: 9}}); !errors.Is(err, ErrGatewayGrantUnknown) {
		t.Errorf("a harness with no grant: %v", err)
	}
	world.server.Close()
	if _, err := world.server.MintRunToken(context.Background(), hello, &GatewayRunTokenParams{Harness: "aider", Child: ProcessIdentity{Pid: 8200, StartMillis: 9}}); !errors.Is(err, ErrGatewayNotServing) {
		t.Errorf("a mint while the port is not served: %v", err)
	}
}

// The environment the harness takes names the runner's base URL and key under ur's names and the OpenAI-compatible
// ones the listed harnesses read, Goose's host without /v1, and ur's mark of an agent's programs; and only those names
// are the runner's.
func TestRunnerEnvironment(t *testing.T) {
	environment := GatewayRunEnvironment("http://127.0.0.1:41000/v1", "synthetic-key")
	want := map[string]string{
		GatewayRunBaseUrlVariable: "http://127.0.0.1:41000/v1",
		GatewayRunKeyVariable:     "synthetic-key",
		"OPENAI_BASE_URL":         "http://127.0.0.1:41000/v1",
		"OPENAI_API_BASE":         "http://127.0.0.1:41000/v1",
		"OPENAI_HOST":             "http://127.0.0.1:41000",
		"OPENAI_API_KEY":          "synthetic-key",
		"UR_API_KEY":              "synthetic-key",
		"UR_AGENT":                "1",
	}
	if len(environment) != len(want) {
		t.Fatalf("%d variables", len(environment))
	}
	for _, entry := range environment {
		name, value, _ := strings.Cut(entry, "=")
		if want[name] != value || !GatewayRunEnvironmentSets(entry) {
			t.Errorf("%s", entry)
		}
	}
	if GatewayRunEnvironmentSets("PATH=/usr/bin") || GatewayRunEnvironmentSets("HOME=/home/synthetic") {
		t.Error("a variable the runner does not set reads as one of its own")
	}
}

// A call that finds no token in force, its daemon down, waits RunnerTokenWait for the next mint and is then answered
// 503, never held: nothing is relayed, and the runner keeps asking each RunnerMintRetryInterval.
func TestRunnerAnswersUnavailableWithoutAToken(t *testing.T) {
	mints := make(chan struct{}, 64)
	world := newTestGatewayRunWorldMinting(t, func(ctx context.Context, child ProcessIdentity) (*GatewayRunnerToken, error) {
		mints <- struct{}{}
		return nil, errors.New("the daemon is down")
	})
	awaitMint := func(attempt int) {
		t.Helper()
		select {
		case <-mints:
		case <-time.After(testGatewayWait):
			t.Fatalf("mint %d was not asked while the daemon was down", attempt)
		}
	}
	// Wait for the first failure to arm the retry before starting the request.
	retryInterval := world.settings.RunnerMintRetryInterval
	tokenWait := world.settings.RunnerTokenWait
	awaitMint(1)
	world.clock.awaitArmed(t, retryInterval)

	answered := make(chan string, 1)
	go func() {
		request, err := http.NewRequest(http.MethodPost, world.runner.BaseUrl()+"/chat/completions", strings.NewReader(`{}`))
		if err != nil {
			answered <- err.Error()
			return
		}
		request.Header.Set("Authorization", "Bearer "+world.key())
		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: testGatewayWait}
		response, err := client.Do(request)
		if err != nil {
			answered <- err.Error()
			return
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(response.Body)
		answered <- fmt.Sprintf("%d %s", response.StatusCode, body)
	}()
	world.clock.awaitArmed(t, tokenWait)
	world.clock.advance(retryInterval)
	awaitMint(2)
	select {
	case answer := <-answered:
		t.Fatalf("the call answered before RunnerTokenWait with %s", answer)
	default:
	}
	world.clock.advance(tokenWait - retryInterval)
	select {
	case answer := <-answered:
		if !strings.HasPrefix(answer, "503 ") || !strings.Contains(answer, gatewayRunErrorNoToken) {
			t.Errorf("the call without a token: %s", answer)
		}
	case <-time.After(testGatewayWait):
		t.Fatal("the call was held past RunnerTokenWait")
	}
	world.gateway.stateLock.Lock()
	defer world.gateway.stateLock.Unlock()
	if len(world.gateway.calls) != 0 {
		t.Errorf("%d calls relayed with no token", len(world.gateway.calls))
	}
}
