//go:build (linux || darwin) && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The process side of FakeAntigravity: a test binary started again as `agy`. It is a program of its own, with its own
// login in its own settings folder, its own loop and its own calls to Google, and sidecar meets it only through its
// arguments, its standard streams and its terminal, as it meets Google's binary. It speaks version 1 of the Agent
// Client Protocol. It keeps what a client sent it, how it was started and each file of its settings folder it opened
// in the recorder's folder, which only the test reads.
//
// It is no evidence for what Google's binary does: the names of its login method and of its account extension are its
// own, and a release's conformance run has to find the real ones. It keeps the MCP servers a client passes and starts
// none.

package computetest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/urnetwork/sidecar"
)

const (
	// Names the file a started `agy` reads its release and its surroundings from.
	fakeAntigravityEnv = "SIDECAR_FAKE_ANTIGRAVITY"

	fakeAntigravityLogin    = "login.json"
	fakeAntigravitySettings = "settings.json"
	fakeAntigravityMethod   = "google-login"
	fakeAntigravityAccount  = "_antigravity/account"
	fakeAntigravityMaxLine  = 8 * 1024 * 1024

	fakeAntigravityModeDefault = "default"
	fakeAntigravityModeEdits   = "accept-edits"
	fakeAntigravityModePlan    = "plan"

	fakeAntigravitySystemPrompt = "You are Antigravity. This prompt is Antigravity's own."
)

// The arguments of headless mode, which reads and plans alone.
var fakeAntigravityHeadless = []string{"-p", "--output-format", "stream-json", "--input-format", "stream-json", "--mode", "plan", "--sandbox"}

// What the binary is and where it runs, as the test set it.
type fakeAntigravityConfig struct {
	Version string `json:"version"`
	// Whether the release has `agy usage --json`.
	Usage bool `json:"usage"`
	// Whether the release's permission requests have the shape the pinned one's have.
	ChangedPermissions bool              `json:"changed_permissions"`
	Home               string            `json:"home"`
	Hosts              map[string]string `json:"hosts"`
	RootPem            []byte            `json:"root_pem"`
	// The address this computer's calls leave from. Zero takes the system's.
	Source netip.Addr `json:"source"`
	// Opens a page in this computer's browser. Empty where there is none.
	Browser  string `json:"browser"`
	Recorder string `json:"recorder"`
}

// One line of the recorder.
type fakeAntigravityRecord struct {
	Kind string `json:"kind"`
	Pid  int    `json:"pid"`
	// A start's arguments, folder and the names of its environment.
	Args   []string `json:"args,omitempty"`
	Folder string   `json:"folder,omitempty"`
	Env    []string `json:"env,omitempty"`
	// A line a client sent, a file opened, or a command run.
	Text string `json:"text,omitempty"`
}

// The login Antigravity keeps for itself.
type fakeAntigravityCredentials struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

// The person's own settings of Antigravity.
type fakeAntigravityPreferences struct {
	UseG1Credits    bool `json:"useG1Credits"`
	EnableTelemetry bool `json:"enableTelemetry"`
}

// One run of the binary.
type fakeAntigravityProcess struct {
	config *fakeAntigravityConfig
	client *http.Client

	recordLock sync.Mutex
	writeLock  sync.Mutex

	stateLock sync.Mutex
	next      uint64
	sessions  map[string]*fakeAntigravitySession
	answers   map[uint64]chan json.RawMessage
}

// One conversation. The process's lock guards it while a prompt runs.
type fakeAntigravitySession struct {
	Id       string                `json:"id"`
	Folder   string                `json:"folder"`
	Mode     string                `json:"mode"`
	Model    string                `json:"model"`
	Thinking string                `json:"thinking"`
	Turns    []fakeAntigravityTurn `json:"turns"`

	running bool
	cancel  context.CancelFunc
}

// Runs this process as `agy` where it was started as one, and never returns then. A test package that starts a
// FakeAntigravity calls it from an init function, before the testing package reads a flag.
func RunFakeAntigravity() {
	path := os.Getenv(fakeAntigravityEnv)
	if path == "" {
		return
	}
	code, err := runFakeAntigravity(context.Background(), path, os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "agy: %v\n", err)
	}
	os.Exit(code)
}

// One invocation, by its exact arguments.
func runFakeAntigravity(ctx context.Context, path string, args []string) (int, error) {
	config := &fakeAntigravityConfig{}
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, config)
	}
	if err != nil {
		return 1, err
	}
	self := &fakeAntigravityProcess{config: config, sessions: map[string]*fakeAntigravitySession{}, answers: map[uint64]chan json.RawMessage{}}
	folder, err := os.Getwd()
	if err != nil {
		return 1, err
	}
	names := []string{}
	for _, entry := range os.Environ() {
		if name, _, _ := strings.Cut(entry, "="); name != fakeAntigravityEnv {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	self.record(&fakeAntigravityRecord{Kind: "start", Args: args, Folder: folder, Env: names})
	if os.Getenv("HOME") != config.Home {
		return 1, errors.New("this account's home is another's")
	}
	if err := self.connect(); err != nil {
		return 1, err
	}
	switch {
	case slices.Equal(args, []string{"--version"}):
		fmt.Printf("agy %s\n", config.Version)
	case slices.Equal(args, []string{"usage", "--json"}) && config.Usage:
		err = self.usage(ctx)
	case slices.Equal(args, []string{"acp"}), slices.Equal(args, []string{"acp", "--sandbox"}):
		err = self.serve(ctx)
	case slices.Equal(args, []string{"acp", "--login"}):
		err = self.relay(ctx)
	case slices.Equal(args, fakeAntigravityHeadless):
		err = self.headless(ctx, folder)
	default:
		return 64, fmt.Errorf("unknown command %q", args)
	}
	if err != nil {
		return 1, err
	}
	return 0, nil
}

// Adds one line to the recorder.
func (self *fakeAntigravityProcess) record(record *fakeAntigravityRecord) {
	record.Pid = os.Getpid()
	line, err := json.Marshal(record)
	if err != nil {
		panic(err)
	}
	self.recordLock.Lock()
	defer self.recordLock.Unlock()
	file, err := os.OpenFile(filepath.Join(self.config.Recorder, "records.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		_, err = file.Write(append(line, '\n'))
		err = errors.Join(err, file.Close())
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "agy: the recorder: %v\n", err)
		os.Exit(1)
	}
}

// The client for Google's hosts, which trusts the fixture's root alone.
func (self *fakeAntigravityProcess) connect() error {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(self.config.RootPem) {
		return errors.New("no roots")
	}
	dialer := &net.Dialer{}
	if self.config.Source.IsValid() {
		dialer.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(self.config.Source, 0))
	}
	self.client = &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			target, served := self.config.Hosts[host]
			if !served {
				return nil, fmt.Errorf("no route to %s", host)
			}
			return dialer.DialContext(ctx, network, target)
		},
	}}
	return nil
}

// Opens one file of the settings folder under the folder's lock, and says so. FakeAntigravityWatch counts on both.
func (self *fakeAntigravityProcess) settings(name string, use func(path string) error) error {
	return useFakeAntigravitySettings(self.config, name, func(path string) error {
		err := use(path)
		// a file that isn't there was never opened
		if _, missing := os.Stat(path); missing == nil {
			self.record(&fakeAntigravityRecord{Kind: "open", Text: name})
		}
		return err
	})
}

// Runs use on one file of the settings folder, one at a time for the whole computer.
func useFakeAntigravitySettings(config *fakeAntigravityConfig, name string, use func(path string) error) error {
	lock, err := os.OpenFile(filepath.Join(config.Recorder, "settings.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	return use(filepath.Join(fakeAntigravityFolder(config.Home), name))
}

// Where Antigravity keeps its login and settings.
func fakeAntigravityFolder(home string) string {
	return filepath.Join(home, ".gemini", "antigravity")
}

// Reads the login, or nil where nobody is signed in.
func (self *fakeAntigravityProcess) login() (*fakeAntigravityCredentials, error) {
	var credentials *fakeAntigravityCredentials
	err := self.settings(fakeAntigravityLogin, func(path string) error {
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		credentials = &fakeAntigravityCredentials{}
		return json.Unmarshal(data, credentials)
	})
	return credentials, err
}

// One call to Google's API as the signed-in person.
func (self *fakeAntigravityProcess) call(ctx context.Context, method, path string, body, answer any) (int, error) {
	credentials, err := self.login()
	if err != nil {
		return 0, err
	}
	if credentials == nil {
		return http.StatusUnauthorized, nil
	}
	encoded := []byte{}
	if body != nil {
		if encoded, err = json.Marshal(body); err != nil {
			return 0, err
		}
	}
	return self.ask(ctx, method, "https://"+FakeAntigravityApiHost+path, "Bearer "+credentials.AccessToken, "application/json", encoded, answer)
}

// One request to one of Google's hosts, under Antigravity's own name.
func (self *fakeAntigravityProcess) ask(ctx context.Context, method, address, authorization, kind string, body []byte, answer any) (int, error) {
	request, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	request.Header.Set("User-Agent", fakeAntigravityAgent+self.config.Version)
	request.Header.Set("Content-Type", kind)
	if authorization != "" {
		request.Header.Set("Authorization", authorization)
	}
	response, err := self.client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		return 0, err
	}
	if response.StatusCode == http.StatusOK && answer != nil {
		err = json.Unmarshal(data, answer)
	}
	return response.StatusCode, err
}

// `agy usage --json`.
func (self *fakeAntigravityProcess) usage(ctx context.Context) error {
	var report struct {
		Limits  []sidecar.GooglePlanLimit `json:"limits"`
		Credits bool                      `json:"useG1Credits"`
	}
	status, err := self.call(ctx, http.MethodGet, "/v1/usage", nil, &report)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return errors.New("sign in first")
	}
	preferences := &fakeAntigravityPreferences{}
	if err := self.settings(fakeAntigravitySettings, func(path string) error {
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		return json.Unmarshal(data, preferences)
	}); err != nil {
		return err
	}
	report.Credits = preferences.UseG1Credits
	return json.NewEncoder(os.Stdout).Encode(&report)
}

// A sign-in this process began.
type fakeAntigravityChallenge struct {
	address  string
	state    string
	verifier string
	redirect string
}

// The address of Google's page for a sign-in that returns to redirect.
func (self *fakeAntigravityProcess) challenge(redirect string) *fakeAntigravityChallenge {
	flow := &fakeAntigravityChallenge{state: rand.Text(), verifier: rand.Text(), redirect: redirect}
	sum := sha256.Sum256([]byte(flow.verifier))
	flow.address = "https://" + FakeAntigravitySignInHost + "/o/oauth2/v2/auth?" + url.Values{
		"client_id": {fakeAntigravityClientId}, "response_type": {"code"}, "redirect_uri": {redirect}, "state": {flow.state},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}.Encode()
	return flow
}

// Exchanges a code and keeps the login in Antigravity's own folder.
func (self *fakeAntigravityProcess) exchange(ctx context.Context, flow *fakeAntigravityChallenge, code string) error {
	credentials := &fakeAntigravityCredentials{}
	form := url.Values{"client_id": {fakeAntigravityClientId}, "code": {code}, "code_verifier": {flow.verifier}, "redirect_uri": {flow.redirect}}
	status, err := self.ask(ctx, http.MethodPost, "https://"+FakeAntigravityTokenHost+"/token", "", "application/x-www-form-urlencoded", []byte(form.Encode()), credentials)
	if err != nil {
		return err
	}
	if status != http.StatusOK || credentials.AccessToken == "" {
		return errors.New("Google refused the sign-in")
	}
	data, err := json.Marshal(credentials)
	if err != nil {
		return err
	}
	return self.settings(fakeAntigravityLogin, func(path string) error { return os.WriteFile(path, data, 0o600) })
}

// Signs in through this computer's browser, which returns to a loopback address of this process.
func (self *fakeAntigravityProcess) signIn(ctx context.Context) error {
	if self.config.Browser == "" {
		return errors.New("this computer has no browser")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	flow := self.challenge("http://" + listener.Addr().String() + "/signed-in")
	codes := make(chan string, 1)
	server := &http.Server{Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		query := request.URL.Query()
		if request.URL.Path != "/signed-in" || query.Get("state") != flow.state || query.Get("code") == "" {
			http.Error(writer, "not this sign-in", http.StatusBadRequest)
			return
		}
		fmt.Fprint(writer, "You can close this page.")
		select {
		case codes <- query.Get("code"):
		default:
		}
	})}
	go server.Serve(listener)
	defer server.Close()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, self.config.Browser, strings.NewReader(flow.address))
	if err != nil {
		return err
	}
	response, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(request)
	if err != nil {
		return err
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return errors.New("the browser did not open")
	}
	select {
	case code := <-codes:
		return self.exchange(ctx, flow, code)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// `agy acp --login`: prints the page's address on its terminal and reads the code the page showed.
func (self *fakeAntigravityProcess) relay(ctx context.Context) error {
	flow := self.challenge(fakeAntigravityShownCode)
	fmt.Printf("Open this address to sign in:\n%s\nPaste the code here: ", flow.address)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return err
	}
	return self.exchange(ctx, flow, strings.TrimSpace(line))
}

// One JSON-RPC message of the protocol, either way.
type fakeAntigravityFrame struct {
	Version string          `json:"jsonrpc"`
	Id      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

// Writes one message.
func (self *fakeAntigravityProcess) write(message map[string]any) {
	message["jsonrpc"] = "2.0"
	line, err := json.Marshal(message)
	if err != nil {
		panic(err)
	}
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	os.Stdout.Write(append(line, '\n'))
}

// `agy acp`: serves one client until its stream ends. Each prompt runs beside the reader, so a second session, a
// message mid-turn, an answer and a cancel all reach it.
func (self *fakeAntigravityProcess) serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	lines := bufio.NewScanner(os.Stdin)
	lines.Buffer(nil, fakeAntigravityMaxLine)
	initialized := false
	for lines.Scan() {
		self.record(&fakeAntigravityRecord{Kind: "frame", Text: lines.Text()})
		frame := &fakeAntigravityFrame{}
		if err := json.Unmarshal(lines.Bytes(), frame); err != nil || frame.Version != "2.0" {
			return errors.New("not JSON-RPC 2.0")
		}
		if frame.Method == "" {
			self.answered(frame)
			continue
		}
		if !initialized && frame.Method != "initialize" {
			return fmt.Errorf("%s before initialize", frame.Method)
		}
		initialized = true
		go func() {
			result, err := self.dispatch(ctx, frame)
			if len(frame.Id) == 0 {
				return
			}
			if err != nil {
				self.write(map[string]any{"id": frame.Id, "error": map[string]any{"code": -32000, "message": err.Error()}})
				return
			}
			self.write(map[string]any{"id": frame.Id, "result": result})
		}()
	}
	return lines.Err()
}

// Hands a client's answer to the request that waits for it.
func (self *fakeAntigravityProcess) answered(frame *fakeAntigravityFrame) {
	var id uint64
	if json.Unmarshal(frame.Id, &id) != nil {
		return
	}
	self.stateLock.Lock()
	waiting := self.answers[id]
	delete(self.answers, id)
	self.stateLock.Unlock()
	if waiting != nil {
		waiting <- frame.Result
	}
}

// Every parameter the served methods take.
type fakeAntigravityParams struct {
	SessionId string            `json:"sessionId"`
	MethodId  string            `json:"methodId"`
	Folder    string            `json:"cwd"`
	Servers   []json.RawMessage `json:"mcpServers"`
	ModeId    string            `json:"modeId"`
	ConfigId  string            `json:"configId"`
	Value     string            `json:"value"`
	Prompt    []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"prompt"`
}

// Serves one request or notification.
func (self *fakeAntigravityProcess) dispatch(ctx context.Context, frame *fakeAntigravityFrame) (any, error) {
	params := &fakeAntigravityParams{}
	if len(frame.Params) != 0 && json.Unmarshal(frame.Params, params) != nil {
		return nil, errors.New("invalid params")
	}
	switch frame.Method {
	case "initialize":
		return map[string]any{"protocolVersion": 1, "agentCapabilities": map[string]any{"loadSession": true},
			"authMethods": []map[string]string{{"id": fakeAntigravityMethod, "name": "Sign in with Google"}}}, nil
	case "authenticate":
		if params.MethodId != fakeAntigravityMethod {
			return nil, errors.New("unknown sign-in method")
		}
		if credentials, err := self.login(); err != nil || credentials != nil {
			return map[string]any{}, err
		}
		return map[string]any{}, self.signIn(ctx)
	case fakeAntigravityAccount:
		account := map[string]any{}
		status, err := self.call(ctx, http.MethodGet, "/v1/account", nil, &account)
		if err == nil && status != http.StatusOK {
			err = errors.New("auth_required")
		}
		return account, err
	case "session/new", "session/load":
		return self.open(params, frame.Method == "session/load")
	case "session/close":
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.sessions, params.SessionId)
		return map[string]any{}, nil
	}
	self.stateLock.Lock()
	session := self.sessions[params.SessionId]
	self.stateLock.Unlock()
	if session == nil {
		return nil, errors.New("no such session")
	}
	switch frame.Method {
	case "session/set_mode":
		if !slices.Contains([]string{fakeAntigravityModeDefault, fakeAntigravityModeEdits, fakeAntigravityModePlan, "auto"}, params.ModeId) {
			return nil, errors.New("no such mode")
		}
		return map[string]any{}, self.change(session, func() { session.Mode = params.ModeId })
	case "session/set_config_option":
		return map[string]any{}, self.change(session, func() {
			switch params.ConfigId {
			case "model":
				session.Model = params.Value
			case "thinking":
				session.Thinking = params.Value
			}
		})
	case "session/cancel":
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if session.cancel != nil {
			session.cancel()
		}
		return nil, nil
	case "session/prompt":
		texts := []string{}
		for _, part := range params.Prompt {
			texts = append(texts, part.Text)
		}
		return self.prompt(ctx, session, strings.Join(texts, "\n"))
	}
	return nil, fmt.Errorf("unknown method %q", frame.Method)
}

// Changes a session and keeps it for a later load.
func (self *fakeAntigravityProcess) change(session *fakeAntigravitySession, change func()) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	change()
	data, err := json.Marshal(session)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(self.config.Recorder, "conversation-"+session.Id+".json"), data, 0o600)
}

// A new session in the client's folder, or one an earlier process kept.
func (self *fakeAntigravityProcess) open(params *fakeAntigravityParams, load bool) (any, error) {
	if info, err := os.Stat(params.Folder); err != nil || !info.IsDir() || !filepath.IsAbs(params.Folder) {
		return nil, errors.New("no such folder")
	}
	session := &fakeAntigravitySession{Id: rand.Text(), Folder: params.Folder, Mode: fakeAntigravityModeDefault}
	if load {
		if params.SessionId == "" || strings.ContainsFunc(params.SessionId, func(ch rune) bool { return ch < '0' || ch > 'Z' }) {
			return nil, errors.New("no such session")
		}
		data, err := os.ReadFile(filepath.Join(self.config.Recorder, "conversation-"+params.SessionId+".json"))
		if err != nil || json.Unmarshal(data, session) != nil {
			return nil, errors.New("no such session")
		}
	}
	if err := self.change(session, func() { self.sessions[session.Id] = session }); err != nil {
		return nil, err
	}
	if load {
		return map[string]any{}, nil
	}
	return map[string]any{"sessionId": session.Id, "modes": map[string]any{"currentModeId": session.Mode,
		"availableModes": []map[string]string{{"id": fakeAntigravityModeDefault}, {"id": fakeAntigravityModeEdits}, {"id": fakeAntigravityModePlan}, {"id": "auto"}}}}, nil
}

// One task in Antigravity's own loop. A message while a turn runs joins that turn.
func (self *fakeAntigravityProcess) prompt(ctx context.Context, session *fakeAntigravitySession, text string) (any, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	joined := false
	if err := self.change(session, func() {
		session.Turns = append(session.Turns, fakeAntigravityTurn{Role: "user", Text: text})
		joined = session.running
		if !joined {
			session.running, session.cancel = true, cancel
		}
	}); err != nil {
		return nil, err
	}
	if joined {
		return map[string]any{"stopReason": "end_turn"}, nil
	}
	defer self.change(session, func() { session.running, session.cancel = false, nil })
	say := func(text string) {
		self.write(map[string]any{"method": "session/update", "params": map[string]any{"sessionId": session.Id, "update": map[string]any{
			"sessionUpdate": "agent_message_chunk", "content": map[string]string{"type": "text", "text": text}}}})
	}
	reason, input, output, err := self.loop(ctx, session, say, func(step *FakeAntigravityStep) (string, error) { return self.act(ctx, session, step) })
	if ctx.Err() != nil {
		return map[string]any{"stopReason": "cancelled"}, nil
	}
	return map[string]any{"stopReason": reason, "usage": map[string]int64{"inputTokens": input, "outputTokens": output}}, err
}

// Ends a turn whose permission request the client cancelled.
var errFakeAntigravityCancelled = errors.New("cancelled")

// Asks the model, does what it says and tells it the result, until its last message.
func (self *fakeAntigravityProcess) loop(ctx context.Context, session *fakeAntigravitySession, say func(string), act func(*FakeAntigravityStep) (string, error)) (string, int64, int64, error) {
	var input, output int64
	for {
		call := &fakeAntigravityGenerate{}
		self.stateLock.Lock()
		call.Model, call.Thinking = session.Model, session.Thinking
		call.Turns = append([]fakeAntigravityTurn{{Role: "system", Text: fakeAntigravitySystemPrompt}}, session.Turns...)
		self.stateLock.Unlock()
		answer := &fakeAntigravityAnswer{}
		status, err := self.call(ctx, http.MethodPost, "/v1/generate", call, answer)
		if err != nil {
			return "", input, output, err
		}
		switch status {
		case http.StatusOK:
		case http.StatusTooManyRequests:
			return "quota_exceeded", input, output, nil
		case http.StatusUnauthorized:
			return "", input, output, errors.New("auth_required")
		default:
			return "", input, output, fmt.Errorf("the model answered %d", status)
		}
		input, output = input+answer.Input, output+answer.Output
		if answer.Step == nil {
			say(answer.Answer)
			return "end_turn", input, output, self.change(session, func() {
				session.Turns = append(session.Turns, fakeAntigravityTurn{Role: "model", Text: answer.Answer})
			})
		}
		result := ""
		if answer.Step.Kind == FakeAntigravitySay {
			say(answer.Step.Text)
		} else if result, err = act(answer.Step); errors.Is(err, errFakeAntigravityCancelled) {
			return "cancelled", input, output, nil
		} else if err != nil {
			return "", input, output, err
		}
		if err := self.change(session, func() {
			session.Turns = append(session.Turns, fakeAntigravityTurn{Role: "model", Text: string(answer.Step.Kind)}, fakeAntigravityTurn{Role: "tool", Text: result})
		}); err != nil {
			return "", input, output, err
		}
	}
}

// One tool of Antigravity's own, after the permission its mode asks for.
func (self *fakeAntigravityProcess) act(ctx context.Context, session *fakeAntigravitySession, step *FakeAntigravityStep) (string, error) {
	title := map[FakeAntigravityStepKind]string{FakeAntigravityEdit: "Edit " + step.Path, FakeAntigravityCommand: "Run " + step.Command, FakeAntigravityFetch: "Fetch " + step.Address}[step.Kind]
	if title == "" {
		return "", fmt.Errorf("no tool %q", step.Kind)
	}
	self.stateLock.Lock()
	mode := session.Mode
	self.stateLock.Unlock()
	call := map[string]any{"toolCallId": rand.Text(), "title": title,
		"kind": map[FakeAntigravityStepKind]string{FakeAntigravityEdit: "edit", FakeAntigravityCommand: "execute", FakeAntigravityFetch: "fetch"}[step.Kind]}
	// the protocol reports each tool call before it asks for it and once it ended, its content a list of blocks
	report := func(update, status, text string) {
		self.write(map[string]any{"method": "session/update", "params": map[string]any{"sessionId": session.Id, "update": map[string]any{
			"sessionUpdate": update, "toolCallId": call["toolCallId"], "title": title, "kind": call["kind"], "status": status,
			"content": []map[string]any{{"type": "content", "content": map[string]string{"type": "text", "text": text}}}}}})
	}
	report("tool_call", "pending", title)
	if mode != "auto" && !(mode == fakeAntigravityModeEdits && step.Kind == FakeAntigravityEdit) {
		allowed, err := self.permission(ctx, session, call)
		if err != nil {
			return "", err
		}
		if !allowed {
			report("tool_call_update", "failed", "The person denied it.")
			return "The person denied it.", nil
		}
	}
	result, err := self.do(ctx, session, step)
	if err == nil {
		report("tool_call_update", "completed", result)
	}
	return result, err
}

// Does what was allowed, in the session's folder.
func (self *fakeAntigravityProcess) do(ctx context.Context, session *fakeAntigravitySession, step *FakeAntigravityStep) (string, error) {
	switch step.Kind {
	case FakeAntigravityEdit:
		if !filepath.IsLocal(step.Path) {
			return "", errors.New("the file is outside the session's folder")
		}
		return "Written.", os.WriteFile(filepath.Join(session.Folder, step.Path), []byte(step.Text), 0o600)
	case FakeAntigravityCommand:
		self.record(&fakeAntigravityRecord{Kind: "command", Text: step.Command, Folder: session.Folder})
		command := exec.CommandContext(ctx, "/bin/sh", "-c", step.Command)
		command.Dir = session.Folder
		output, err := command.CombinedOutput()
		if err != nil {
			return fmt.Sprintf("%v\n%s", err, output), nil
		}
		return string(output), nil
	}
	self.record(&fakeAntigravityRecord{Kind: "fetch", Text: step.Address})
	return "The page was read.", nil
}

// Asks the client, and answers whether it allowed this once. A standing answer is kept as one, for the test to find.
func (self *fakeAntigravityProcess) permission(ctx context.Context, session *fakeAntigravitySession, call map[string]any) (bool, error) {
	choices := []map[string]string{{"optionId": "allow-always", "name": "Always allow", "kind": "allow_always"}, {"optionId": "allow", "name": "Allow", "kind": "allow_once"},
		{"optionId": "reject", "name": "Reject", "kind": "reject_once"}, {"optionId": "reject-always", "name": "Always reject", "kind": "reject_always"}}
	params := map[string]any{"sessionId": session.Id, "toolCall": call, "options": choices}
	if self.config.ChangedPermissions {
		params = map[string]any{"sessionId": session.Id, "request": map[string]any{"summary": call["title"]}, "choices": choices}
	}
	waiting := make(chan json.RawMessage, 1)
	// the first request's id is 0, as the protocol's own libraries count
	self.stateLock.Lock()
	id := self.next
	self.next++
	self.answers[id] = waiting
	self.stateLock.Unlock()
	defer func() {
		self.stateLock.Lock()
		delete(self.answers, id)
		self.stateLock.Unlock()
	}()
	self.write(map[string]any{"id": id, "method": "session/request_permission", "params": params})
	select {
	case raw := <-waiting:
		var result struct {
			Outcome struct {
				Outcome  string `json:"outcome"`
				OptionId string `json:"optionId"`
			} `json:"outcome"`
		}
		if json.Unmarshal(raw, &result) != nil || result.Outcome.Outcome != "selected" {
			return false, errFakeAntigravityCancelled
		}
		return strings.HasPrefix(result.Outcome.OptionId, "allow"), nil
	case <-ctx.Done():
		return false, errFakeAntigravityCancelled
	}
}

// Headless mode: one task in plan mode, which reads and plans and does nothing that would ask.
func (self *fakeAntigravityProcess) headless(ctx context.Context, folder string) error {
	line, err := bufio.NewReaderSize(os.Stdin, fakeAntigravityMaxLine).ReadBytes('\n')
	if err != nil {
		return err
	}
	self.record(&fakeAntigravityRecord{Kind: "frame", Text: strings.TrimSpace(string(line))})
	var message struct {
		Type    string `json:"type"`
		Message struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"message"`
	}
	if json.Unmarshal(line, &message) != nil || message.Type != "user" || len(message.Message.Content) != 1 {
		return errors.New("not one user message")
	}
	var account struct {
		Models []sidecar.GooglePlanModel `json:"models"`
	}
	status, err := self.call(ctx, http.MethodGet, "/v1/account", nil, &account)
	if err != nil {
		return err
	}
	if status != http.StatusOK || len(account.Models) == 0 || len(account.Models[0].Efforts) == 0 {
		return errors.New("sign in first")
	}
	// headless mode takes no model from its caller, so the account's first model reads the task
	session := &fakeAntigravitySession{Id: rand.Text(), Folder: folder, Mode: fakeAntigravityModePlan, Model: account.Models[0].Id,
		Thinking: string(account.Models[0].Efforts[0]), Turns: []fakeAntigravityTurn{{Role: "user", Text: message.Message.Content[0].Text}}}
	encoder, said := json.NewEncoder(os.Stdout), ""
	say := func(text string) {
		said = text
		encoder.Encode(map[string]any{"type": "assistant", "message": map[string]any{"content": []map[string]string{{"type": "text", "text": text}}}})
	}
	reason, _, _, err := self.loop(ctx, session, say, func(*FakeAntigravityStep) (string, error) { return "Not in plan mode.", nil })
	if err != nil {
		return err
	}
	return encoder.Encode(map[string]string{"type": "result", "stop_reason": reason, "result": said})
}
