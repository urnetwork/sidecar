//go:build (linux || darwin) && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Google as GPLAN-1 to GPLAN-10 need it: the sign-in page, the token endpoint and the API a managed Antigravity calls,
// on one loopback listener under a P-384 test authority. It keeps every request with the program that sent it and the
// address it came from, so a case can say who called Google and what Google was given. Its model is a script: the first
// script whose words a task holds answers that task, one step a call. Nothing here reaches the internet, and no account
// or token is a real one.
//
// The sign-in host is the one name the product pins. The other two are synthetic.
//
// Safe for concurrent use.

package computetest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

const (
	FakeAntigravitySignInHost = "accounts.google.com"
	FakeAntigravityTokenHost  = "oauth.google.example"
	FakeAntigravityApiHost    = "antigravity-api.google.example"

	fakeAntigravityClientId = "antigravity-fixture-client"
	fakeAntigravityAgent    = "antigravity/"
	// The return address of a sign-in on a machine with no browser: the page shows its code to the person.
	fakeAntigravityShownCode = "https://" + FakeAntigravityApiHost + "/shown-code"
)

// What a script's step has Antigravity do.
type FakeAntigravityStepKind string

const (
	FakeAntigravitySay     FakeAntigravityStepKind = "say"
	FakeAntigravityEdit    FakeAntigravityStepKind = "edit"
	FakeAntigravityCommand FakeAntigravityStepKind = "command"
	FakeAntigravityFetch   FakeAntigravityStepKind = "fetch"
)

// One answer of the scripted model.
type FakeAntigravityStep struct {
	Kind FakeAntigravityStepKind `json:"kind"`
	// What it says, the file it writes, the command it runs or the page it reads.
	Text    string `json:"text,omitempty"`
	Path    string `json:"path,omitempty"`
	Command string `json:"command,omitempty"`
	Address string `json:"address,omitempty"`
	// The share of the model's five-hour window this answer uses.
	Spend float64 `json:"-"`
	// Holds the answer back until the test lets it go.
	Hold *FakeAntigravityHold `json:"-"`
}

// A held answer. Reached is closed once a call waits at it.
type FakeAntigravityHold struct {
	reachOnce   sync.Once
	releaseOnce sync.Once
	reached     chan struct{}
	released    chan struct{}
}

// A hold no call has reached.
func NewFakeAntigravityHold() *FakeAntigravityHold {
	return &FakeAntigravityHold{reached: make(chan struct{}), released: make(chan struct{})}
}

// Closed once a call waits here.
func (self *FakeAntigravityHold) Reached() <-chan struct{} { return self.reached }

// Lets the waiting call and every later one go on.
func (self *FakeAntigravityHold) Release() { self.releaseOnce.Do(func() { close(self.released) }) }

// The answers to every task that holds Task, in order, and the last message.
type FakeAntigravityScript struct {
	Task   string
	Steps  []*FakeAntigravityStep
	Answer string
}

// One person's plan with Google.
type FakeAntigravityAccount struct {
	Email     string
	Plan      string
	Workspace bool
	Models    []sidecar.GooglePlanModel
	Limits    []sidecar.GooglePlanLimit
}

// One request Google was sent. Agent is the program's own name for itself.
type FakeAntigravityRequest struct {
	Host     string
	Method   string
	Path     string
	Agent    string
	Peer     netip.AddrPort
	Email    string
	Model    string
	Thinking string
	Body     string
	Status   int
}

// Where a sign-in ended: at the program's own address, or with a code the page showed.
type FakeAntigravitySignIn struct {
	ReturnUrl string
	Code      string
}

// A consent waiting for its token request.
type fakeAntigravityConsent struct {
	email     string
	challenge string
	redirect  string
}

// See the file's header.
type FakeAntigravityGoogle struct {
	server *fakeHttpsServer
	seed   string

	stateLock sync.Mutex
	accounts  map[string]*FakeAntigravityAccount
	consents  map[string]*fakeAntigravityConsent
	tokens    map[string]string
	secrets   []string
	scripts   []*FakeAntigravityScript
	requests  []*FakeAntigravityRequest
	issued    int
}

// Serves the three hosts at once. Close ends them.
func NewFakeAntigravityGoogle(seed string) (*FakeAntigravityGoogle, error) {
	authority, err := newFakeTlsAuthorityP384(seed + " antigravity")
	if err != nil {
		return nil, err
	}
	server, err := newFakeHttpsServerWithAuthority(authority)
	if err != nil {
		return nil, err
	}
	self := &FakeAntigravityGoogle{server: server, seed: seed, accounts: map[string]*FakeAntigravityAccount{},
		consents: map[string]*fakeAntigravityConsent{}, tokens: map[string]string{}}
	signIn := http.NewServeMux()
	signIn.HandleFunc("GET /o/oauth2/v2/auth", self.servePage)
	signIn.HandleFunc("POST /o/oauth2/v2/auth", self.serveConsent)
	token := http.NewServeMux()
	token.HandleFunc("POST /token", self.serveToken)
	api := http.NewServeMux()
	api.HandleFunc("GET /v1/account", self.serveAccount)
	api.HandleFunc("GET /v1/usage", self.serveUsage)
	api.HandleFunc("POST /v1/generate", self.serveGenerate)
	for host, handler := range map[string]http.Handler{FakeAntigravitySignInHost: signIn, FakeAntigravityTokenHost: token, FakeAntigravityApiHost: api} {
		server.handle(host, self.keep(host, handler))
	}
	return self, nil
}

// Ends the listener.
func (self *FakeAntigravityGoogle) Close() { self.server.close() }

// Where each host listens, for a program outside this process.
func (self *FakeAntigravityGoogle) hosts() map[string]string {
	hosts := map[string]string{}
	for _, host := range self.server.hosts() {
		hosts[host] = self.server.server.Listener.Addr().String()
	}
	return hosts
}

// The authority's root, in PEM.
func (self *FakeAntigravityGoogle) rootPem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: self.server.authority.root.Raw})
}

// Opens or replaces an account.
func (self *FakeAntigravityGoogle) SetAccount(account *FakeAntigravityAccount) {
	kept := *account
	kept.Models, kept.Limits = slices.Clone(account.Models), slices.Clone(account.Limits)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.accounts[account.Email] = &kept
}

// Sets the shares an account has left.
func (self *FakeAntigravityGoogle) SetLimits(email string, limits ...sidecar.GooglePlanLimit) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	account := self.accounts[email]
	if account == nil {
		return fmt.Errorf("computetest: Google has no account %q", email)
	}
	account.Limits = slices.Clone(limits)
	return nil
}

// Signs an account out everywhere, as a person does on Google's own page.
func (self *FakeAntigravityGoogle) Revoke(email string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for token, holder := range self.tokens {
		if holder == email {
			delete(self.tokens, token)
		}
	}
}

// Adds the answers to a task. The first script that matches answers.
func (self *FakeAntigravityGoogle) Script(script *FakeAntigravityScript) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.scripts = append(self.scripts, script)
}

// Every request so far, oldest first.
func (self *FakeAntigravityGoogle) Requests() []FakeAntigravityRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	requests := make([]FakeAntigravityRequest, 0, len(self.requests))
	for _, request := range self.requests {
		requests = append(requests, *request)
	}
	return requests
}

// Every code and token Google issued. None may be anywhere but in Antigravity's own folder.
func (self *FakeAntigravityGoogle) Secrets() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.secrets)
}

// A person signs in as email on page, in the browser they named, and agrees.
func (self *FakeAntigravityGoogle) SignIn(ctx context.Context, browser, page, email string) (*FakeAntigravitySignIn, error) {
	address, err := url.Parse(page)
	if err != nil || address.Scheme != "https" || address.Host != FakeAntigravitySignInHost {
		return nil, fmt.Errorf("computetest: %q is not Google's sign-in page", page)
	}
	client := self.server.httpClient()
	defer client.CloseIdleConnections()
	ask := func(method string, body io.Reader) (*http.Response, []byte, error) {
		request, err := http.NewRequestWithContext(ctx, method, page, body)
		if err != nil {
			return nil, nil, err
		}
		request.Header.Set("User-Agent", browser)
		if body != nil {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response, err := client.Do(request)
		if err != nil {
			return nil, nil, err
		}
		defer response.Body.Close()
		text, err := io.ReadAll(response.Body)
		return response, text, err
	}
	response, text, err := ask(http.MethodGet, nil)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK || !bytes.Contains(text, []byte("Sign in to continue to Antigravity")) {
		return nil, fmt.Errorf("computetest: Google's sign-in page answered %d", response.StatusCode)
	}
	response, text, err = ask(http.MethodPost, strings.NewReader(url.Values{"email": {email}, "decision": {"allow"}}.Encode()))
	if err != nil {
		return nil, err
	}
	switch response.StatusCode {
	case http.StatusFound:
		return &FakeAntigravitySignIn{ReturnUrl: response.Header.Get("Location")}, nil
	case http.StatusOK:
		_, rest, found := bytes.Cut(text, []byte("<code>"))
		code, _, closed := bytes.Cut(rest, []byte("</code>"))
		if !found || !closed {
			return nil, errors.New("computetest: Google's page showed no code")
		}
		return &FakeAntigravitySignIn{Code: string(code)}, nil
	}
	return nil, fmt.Errorf("computetest: Google's consent answered %d", response.StatusCode)
}

// The status a handler answered.
type fakeAntigravityWriter struct {
	http.ResponseWriter
	status int
}

// See http.ResponseWriter.
func (self *fakeAntigravityWriter) WriteHeader(status int) {
	self.status = status
	self.ResponseWriter.WriteHeader(status)
}

// Keeps each request before it is served, and its status after.
func (self *FakeAntigravityGoogle) keep(host string, handler http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(io.LimitReader(request.Body, 8*1024*1024))
		if err != nil {
			http.Error(writer, "bad body", http.StatusBadRequest)
			return
		}
		request.Body = io.NopCloser(bytes.NewReader(body))
		peer, _ := netip.ParseAddrPort(request.RemoteAddr)
		kept := &FakeAntigravityRequest{Host: host, Method: request.Method, Path: request.URL.Path, Agent: request.UserAgent(), Peer: peer, Body: string(body)}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if token, bearer := strings.CutPrefix(request.Header.Get("Authorization"), "Bearer "); bearer {
				kept.Email = self.tokens[token]
			}
			self.requests = append(self.requests, kept)
		}()
		answer := &fakeAntigravityWriter{ResponseWriter: writer, status: http.StatusOK}
		handler.ServeHTTP(answer, request.WithContext(context.WithValue(request.Context(), fakeAntigravityRequestKey{}, kept)))
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		kept.Status = answer.status
	})
}

// The kept request of a request being served.
type fakeAntigravityRequestKey struct{}

// One value no earlier call was given, kept as a secret.
func (self *FakeAntigravityGoogle) issueWithLock(kind string) string {
	self.issued++
	sum := sha256.Sum256(fmt.Appendf(nil, "%s %s %d", self.seed, kind, self.issued))
	secret := kind + "-" + hex.EncodeToString(sum[:16])
	self.secrets = append(self.secrets, secret)
	return secret
}

// The sign-in address of one flow, or an error that names what is wrong with it.
func fakeAntigravityFlow(query url.Values) (*fakeAntigravityConsent, error) {
	redirect := query.Get("redirect_uri")
	address, err := url.Parse(redirect)
	loopback := err == nil && address.Scheme == "http" && address.Hostname() == "127.0.0.1"
	if query.Get("client_id") != fakeAntigravityClientId || query.Get("response_type") != "code" || query.Get("state") == "" ||
		query.Get("code_challenge") == "" || query.Get("code_challenge_method") != "S256" || !loopback && redirect != fakeAntigravityShownCode {
		return nil, errors.New("not an Antigravity sign-in")
	}
	return &fakeAntigravityConsent{challenge: query.Get("code_challenge"), redirect: redirect}, nil
}

// The page a person reads.
func (self *FakeAntigravityGoogle) servePage(writer http.ResponseWriter, request *http.Request) {
	if _, err := fakeAntigravityFlow(request.URL.Query()); err != nil {
		http.Error(writer, err.Error(), http.StatusBadRequest)
		return
	}
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(writer, "<!doctype html><title>Sign in</title><h1>Sign in to continue to Antigravity</h1>"+
		"<form method=post><input name=email><button name=decision value=allow>Allow</button></form>")
}

// The person's answer on the page.
func (self *FakeAntigravityGoogle) serveConsent(writer http.ResponseWriter, request *http.Request) {
	flow, err := fakeAntigravityFlow(request.URL.Query())
	if err != nil || request.ParseForm() != nil || request.PostForm.Get("decision") != "allow" {
		http.Error(writer, "refused", http.StatusBadRequest)
		return
	}
	flow.email = request.PostForm.Get("email")
	code := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.accounts[flow.email] == nil {
			return ""
		}
		code := self.issueWithLock("4-code")
		self.consents[code] = flow
		return code
	}()
	if code == "" {
		http.Error(writer, "no such account", http.StatusForbidden)
		return
	}
	if flow.redirect == fakeAntigravityShownCode {
		fmt.Fprintf(writer, "<!doctype html><p>Copy this code and paste it in Antigravity: <code>%s</code>", html.EscapeString(code))
		return
	}
	back := url.Values{"code": {code}, "state": {request.URL.Query().Get("state")}}
	http.Redirect(writer, request, flow.redirect+"?"+back.Encode(), http.StatusFound)
}

// Exchanges one code, once, for the program that started its flow.
func (self *FakeAntigravityGoogle) serveToken(writer http.ResponseWriter, request *http.Request) {
	if request.ParseForm() != nil || request.PostForm.Get("client_id") != fakeAntigravityClientId {
		http.Error(writer, "refused", http.StatusBadRequest)
		return
	}
	verifier := sha256.Sum256([]byte(request.PostForm.Get("code_verifier")))
	answer := func() map[string]string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		code := request.PostForm.Get("code")
		consent := self.consents[code]
		delete(self.consents, code)
		if consent == nil || consent.challenge != base64.RawURLEncoding.EncodeToString(verifier[:]) || consent.redirect != request.PostForm.Get("redirect_uri") {
			return nil
		}
		access, refresh := self.issueWithLock("ya29"), self.issueWithLock("1-refresh")
		self.tokens[access] = consent.email
		return map[string]string{"access_token": access, "refresh_token": refresh}
	}()
	if answer == nil {
		http.Error(writer, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	json.NewEncoder(writer).Encode(answer)
}

// A copy of the caller's account, or an answer that it is signed out.
func (self *FakeAntigravityGoogle) caller(writer http.ResponseWriter, request *http.Request) *FakeAntigravityAccount {
	kept, _ := request.Context().Value(fakeAntigravityRequestKey{}).(*FakeAntigravityRequest)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if kept == nil || self.accounts[kept.Email] == nil {
		http.Error(writer, `{"error":"UNAUTHENTICATED"}`, http.StatusUnauthorized)
		return nil
	}
	account := *self.accounts[kept.Email]
	account.Models, account.Limits = slices.Clone(account.Models), slices.Clone(account.Limits)
	return &account
}

// What Antigravity names as the signed-in account and its Model option.
func (self *FakeAntigravityGoogle) serveAccount(writer http.ResponseWriter, request *http.Request) {
	if account := self.caller(writer, request); account != nil {
		json.NewEncoder(writer).Encode(map[string]any{"email": account.Email, "plan": account.Plan, "workspace": account.Workspace, "models": account.Models})
	}
}

// The shares left.
func (self *FakeAntigravityGoogle) serveUsage(writer http.ResponseWriter, request *http.Request) {
	if account := self.caller(writer, request); account != nil {
		json.NewEncoder(writer).Encode(map[string]any{"limits": account.Limits})
	}
}

// What Antigravity's loop sends for each model call: its own prompt, the task and the results so far.
type fakeAntigravityGenerate struct {
	Model    string                `json:"model"`
	Thinking string                `json:"thinking"`
	Turns    []fakeAntigravityTurn `json:"turns"`
}

// One turn of the conversation: "system", "user", "model" or "tool".
type fakeAntigravityTurn struct {
	Role string `json:"role"`
	Text string `json:"text"`
}

// The model's next step, or its last message.
type fakeAntigravityAnswer struct {
	Step   *FakeAntigravityStep `json:"step,omitempty"`
	Answer string               `json:"answer,omitempty"`
	Input  int64                `json:"input"`
	Output int64                `json:"output"`
	Error  string               `json:"error,omitempty"`
}

// Answers one model call from the script its last task matches.
func (self *FakeAntigravityGoogle) serveGenerate(writer http.ResponseWriter, request *http.Request) {
	account := self.caller(writer, request)
	if account == nil {
		return
	}
	call := &fakeAntigravityGenerate{}
	if json.NewDecoder(request.Body).Decode(call) != nil || !slices.ContainsFunc(account.Models, func(model sidecar.GooglePlanModel) bool {
		return model.Id == call.Model && slices.Contains(model.Efforts, sidecar.InferEffort(call.Thinking))
	}) {
		http.Error(writer, `{"error":"INVALID_ARGUMENT"}`, http.StatusBadRequest)
		return
	}
	task, done := "", 0
	for _, turn := range call.Turns {
		switch turn.Role {
		case "user":
			task, done = turn.Text, 0
		case "model":
			done++
		}
	}
	kept := request.Context().Value(fakeAntigravityRequestKey{}).(*FakeAntigravityRequest)
	step, answer, spent := func() (*FakeAntigravityStep, string, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		kept.Model, kept.Thinking = call.Model, call.Thinking
		if slices.ContainsFunc(self.accounts[account.Email].Limits, func(limit sidecar.GooglePlanLimit) bool {
			return fakeAntigravityGroup(call.Model) == limit.Group && limit.Left <= 0
		}) {
			return nil, "", true
		}
		for _, script := range self.scripts {
			if !strings.Contains(task, script.Task) {
				continue
			}
			if done < len(script.Steps) {
				return script.Steps[done], "", false
			}
			return nil, script.Answer, false
		}
		return nil, "I have read the task.", false
	}()
	if spent {
		writer.WriteHeader(http.StatusTooManyRequests)
		json.NewEncoder(writer).Encode(&fakeAntigravityAnswer{Error: "RESOURCE_EXHAUSTED"})
		return
	}
	if step != nil && step.Hold != nil {
		step.Hold.reachOnce.Do(func() { close(step.Hold.reached) })
		select {
		case <-step.Hold.released:
		case <-request.Context().Done():
			return
		}
	}
	if step != nil && step.Spend != 0 {
		self.spend(account.Email, fakeAntigravityGroup(call.Model), step.Spend)
	}
	json.NewEncoder(writer).Encode(&fakeAntigravityAnswer{Step: step, Answer: answer, Input: int64(len(task)), Output: 5})
}

// Which of a plan's groups meters a model: Gemini's own, or the partners'.
func fakeAntigravityGroup(modelId string) string {
	if strings.HasPrefix(modelId, "gemini-") {
		return "gemini"
	}
	return "partners"
}

// Takes a share off each of the group's windows, the week's a tenth as fast.
func (self *FakeAntigravityGoogle) spend(email, group string, share float64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	account := self.accounts[email]
	for index, limit := range account.Limits {
		if limit.Group != group {
			continue
		}
		used := share
		if limit.Window == "weekly" {
			used /= 10
		}
		account.Limits[index].Left = max(0, limit.Left-used)
	}
}

// A window's share for a script or an account.
func FakeAntigravityLimit(group, window string, left float64, resets time.Time) sidecar.GooglePlanLimit {
	return sidecar.GooglePlanLimit{Group: group, Window: window, Left: left, Resets: resets}
}
