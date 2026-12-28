//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	cryptorand "crypto/rand"
)

const (
	testAssistantLabel    = "assistant-abcdefghijklmnop"
	testAssistantHost     = testAssistantLabel + ".net.example"
	testAssistantRedirect = "https://assistant.example/callback"
	testAssistantVerifier = "a-verifier-of-the-assistant-that-is-long-enough-0123456789"
)

// A person's computer that serves, with the person's answers in the test's hand.
type testAssistantComputer struct {
	t      *testing.T
	server *AssistantServer
	args   *assistantServerArgs
	clock  *testEnvelopeClock

	stateLock sync.Mutex
	refusal   AssistantServeRefusal
	// the person's answer to the next request: "" for none so far
	answer  ApprovalStatusState
	asked   []*AssistantUse
	pending Id
	update  ApprovalUpdateFunction
	// what the log says of a yes that was taken back, and of one that can't be read
	takenBack map[Id]bool
	unread    bool
	told      []Id
	ended     []Id
	calls     []*AssistantAccess
	announced []bool
	published int
	closed    int
	// how often the book took its store: once to read it, and at each write
	storeUses int
}

func (self *testAssistantComputer) bookUses() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.storeUses
}

func newTestAssistantComputer(t *testing.T) *testAssistantComputer {
	t.Helper()
	self := &testAssistantComputer{t: t, clock: newTestEnvelopeClock(), takenBack: map[Id]bool{}}
	store := newTestMemoryStore()
	self.args = &assistantServerArgs{
		NetworkId: NewId(), SidecarId: NewId(),
		Store: func() (SidecarStore, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.storeUses += 1
			return store, nil
		},
		Random: cryptorand.Reader,
		Tools:  self,
		Refusal: func() AssistantServeRefusal {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.refusal
		},
		Host: func(ctx context.Context) (string, []string, error) {
			return testAssistantLabel, []string{testAssistantHost}, nil
		},
		Publish: func(ctx context.Context, host string, handler http.Handler, held func(now time.Time) bool) (io.Closer, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.published += 1
			return testAssistantCloser(func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.closed += 1
			}), nil
		},
		Authorize: self.authorize,
		Approvals: func() (HarnessApprovals, error) { return &testAssistantApprovals{computer: self}, nil },
		Holds: func(ctx context.Context, approvalId Id) (bool, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.unread {
				return false, ErrSidecarStoreFailed
			}
			return !self.takenBack[approvalId], nil
		},
		Tell: func(approvalId Id) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.told = append(self.told, approvalId)
		},
		Announce: func(ctx context.Context, on bool, address string) error {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.announced = append(self.announced, on)
			return nil
		},
		Changed:  func() {},
		Settings: DefaultAssistantServerSettings(), Clock: self.clock, Log: loggerOrDefault(nil),
	}
	self.server = newAssistantServer(t.Context(), self.args)
	t.Cleanup(self.server.Close)
	return self
}

type testAssistantCloser func()

func (self testAssistantCloser) Close() error {
	self()
	return nil
}

func (self *testAssistantComputer) set(change func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	change()
}

// See AssistantTools.
func (self *testAssistantComputer) ServeAssistant(w http.ResponseWriter, r *http.Request, access *AssistantAccess) {
	self.set(func() { self.calls = append(self.calls, access) })
	w.WriteHeader(http.StatusOK)
}

// See AssistantTools.
func (self *testAssistantComputer) EndAssistant(approvalId Id) {
	self.set(func() { self.ended = append(self.ended, approvalId) })
}

// The gate as the server knows it: a request waits, and runs its effect once with the person's yes.
func (self *testAssistantComputer) authorize(ctx context.Context, action *SidecarAction) error {
	approvalId, answer, err := func() (Id, ApprovalStatusState, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.pending == (Id{}) {
			stored, err := ParseStoredCanonicalAction(action.Canonical)
			if err != nil {
				return Id{}, "", err
			}
			use, err := parseAssistantUse(stored.Action.GetDeviceAction())
			if err != nil {
				return Id{}, "", err
			}
			self.pending, self.asked = NewId(), append(self.asked, use)
		}
		return self.pending, self.answer, nil
	}()
	if err != nil {
		return err
	}
	if answer != ApprovalStatusApproved {
		return &ApprovalPendingError{ApprovalId: approvalId}
	}
	ref, err := action.Effect.Run(withApprovalSpend(ctx, &ApprovalSpend{ApprovalId: approvalId}), nil)
	if err != nil {
		return err
	}
	action.Outcome = &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: ref}
	return nil
}

type testAssistantApprovals struct {
	HarnessApprovals
	computer *testAssistantComputer
}

func (self *testAssistantApprovals) AddUpdateCallback(callback ApprovalUpdateFunction) func() {
	self.computer.set(func() { self.computer.update = callback })
	return func() {}
}

func (self *testAssistantApprovals) Status(approvalId Id) (*ApprovalStatus, error) {
	self.computer.stateLock.Lock()
	defer self.computer.stateLock.Unlock()
	if self.computer.answer == "" {
		return &ApprovalStatus{State: ApprovalStatusPending}, nil
	}
	return &ApprovalStatus{State: self.computer.answer}, nil
}

// The person answers what waits.
func (self *testAssistantComputer) say(answer ApprovalStatusState) (approvalId Id) {
	self.t.Helper()
	var update ApprovalUpdateFunction
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		self.set(func() { approvalId, update = self.pending, self.update })
		if approvalId != (Id{}) {
			break
		}
		if !time.Now().Before(end) {
			self.t.Fatal("no request reached the person")
		}
	}
	self.set(func() { self.answer = answer })
	update(approvalId)
	return approvalId
}

func (self *testAssistantComputer) request(method string, path string, form url.Values, change func(r *http.Request)) *httptest.ResponseRecorder {
	self.t.Helper()
	r := httptest.NewRequest(method, "https://"+testAssistantHost+path, strings.NewReader(form.Encode()))
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if change != nil {
		change(r)
	}
	w := httptest.NewRecorder()
	self.server.Handler([]string{testAssistantHost}).ServeHTTP(w, r)
	return w
}

// An assistant's own record at this computer.
func (self *testAssistantComputer) register() (clientId string, status int) {
	self.t.Helper()
	r := httptest.NewRequest("POST", "https://"+testAssistantHost+assistantPathRegister, strings.NewReader(`{"client_name":"Claude","redirect_uris":["`+testAssistantRedirect+`"]}`))
	w := httptest.NewRecorder()
	self.server.Handler([]string{testAssistantHost}).ServeHTTP(w, r)
	answer := struct {
		ClientId string `json:"client_id"`
	}{}
	_ = json.Unmarshal(w.Body.Bytes(), &answer)
	return answer.ClientId, w.Code
}

var testAssistantForm = regexp.MustCompile(`name="form" value="([^"]+)"`)

// The person's browser opens the assistant's page and asks for areas. The answer is the page that waits, with its cookie.
func (self *testAssistantComputer) ask(clientId string, areas ...string) (wait string, cookie *http.Cookie) {
	self.t.Helper()
	sum := sha256.Sum256([]byte(testAssistantVerifier))
	query := url.Values{"response_type": {"code"}, "client_id": {clientId}, "redirect_uri": {testAssistantRedirect}, "state": {"the-state"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}, "resource": {"https://" + testAssistantHost + AssistantMcpPath}}
	page := self.request("GET", assistantPathAuthorize+"?"+query.Encode(), nil, nil)
	form := testAssistantForm.FindStringSubmatch(page.Body.String())
	if page.Code != http.StatusOK || form == nil {
		self.t.Fatalf("the page answers %d: %s", page.Code, page.Body)
	}
	if strings.Contains(page.Body.String(), "<script") {
		self.t.Error("the page runs a script")
	}
	asked := self.request("POST", assistantPathAuthorize, url.Values{"form": {form[1]}, "act": {"ask"}, "area": areas, "days": {"7"}},
		func(r *http.Request) { r.Header.Set("Origin", "https://"+testAssistantHost) })
	if asked.Code != http.StatusSeeOther || len(asked.Result().Cookies()) != 1 {
		self.t.Fatalf("asking answers %d: %s", asked.Code, asked.Body)
	}
	return asked.Header().Get("Location"), asked.Result().Cookies()[0]
}

// Where the browser goes from the page that waits, once that is over.
func (self *testAssistantComputer) returned(wait string, cookie *http.Cookie) url.Values {
	self.t.Helper()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		page := self.request("GET", wait, nil, func(r *http.Request) { r.AddCookie(cookie) })
		if page.Code == http.StatusOK && page.Header().Get("Refresh") != "" && time.Now().Before(end) {
			continue
		}
		address, err := url.Parse(page.Header().Get("Location"))
		if err != nil || !strings.HasPrefix(address.String(), testAssistantRedirect+"?") {
			self.t.Fatalf("the page that waits answers %d %q: %s", page.Code, address, page.Body)
		}
		if address.Query().Get("state") != "the-state" || address.Query().Get("iss") != "https://"+testAssistantHost {
			self.t.Errorf("the browser goes back with %s", address)
		}
		return address.Query()
	}
}

func (self *testAssistantComputer) token(form url.Values) (tokens *assistantTokens, status int) {
	self.t.Helper()
	answer := self.request("POST", assistantPathToken, form, nil)
	tokens = &assistantTokens{}
	_ = json.Unmarshal(answer.Body.Bytes(), tokens)
	return tokens, answer.Code
}

func (self *testAssistantComputer) call(accessToken string) int {
	self.t.Helper()
	return self.request("POST", AssistantMcpPath, nil, func(r *http.Request) {
		if accessToken != "" {
			r.Header.Set("Authorization", "Bearer "+accessToken)
		}
	}).Code
}

// An assistant that the person let in, with its tokens.
func (self *testAssistantComputer) let(areas ...string) (clientId string, tokens *assistantTokens, approvalId Id) {
	self.t.Helper()
	self.set(func() { self.pending, self.answer = Id{}, "" })
	clientId, _ = self.register()
	wait, cookie := self.ask(clientId, areas...)
	approvalId = self.say(ApprovalStatusApproved)
	tokens, status := self.token(url.Values{"grant_type": {"authorization_code"}, "client_id": {clientId}, "code": {self.returned(wait, cookie).Get("code")},
		"redirect_uri": {testAssistantRedirect}, "code_verifier": {testAssistantVerifier}})
	if status != http.StatusOK || tokens.AccessToken == "" || tokens.RefreshToken == "" {
		self.t.Fatalf("the code answers %d", status)
	}
	return clientId, tokens, approvalId
}

// Off, the computer answers nothing and has no address. The person's switch, and nobody else's word, puts it up, and a
// computer that may not serve never does.
func TestAssistantsAreOffUntilTurnedOn(t *testing.T) {
	computer := newTestAssistantComputer(t)
	computer.server.pass(t.Context())
	if computer.server.Active() || computer.published != 0 || computer.request("GET", assistantPathResource, nil, nil).Code != http.StatusServiceUnavailable {
		t.Fatal("a computer serves that nobody turned on")
	}
	if err := computer.server.OpenWindow(); err != ErrAssistantOff {
		t.Errorf("assistants may ask at a computer that is off: %v", err)
	}
	computer.set(func() { computer.refusal = AssistantServeRefusedDevice })
	if err := computer.server.TurnOn(t.Context()); err != ErrAssistantServe {
		t.Errorf("a computer that may not serve was turned on: %v", err)
	}
	computer.set(func() { computer.refusal = AssistantServes })
	if err := computer.server.TurnOn(t.Context()); err != nil {
		t.Fatal(err)
	}
	status := computer.server.Status()
	if !status.On || !status.Reachable || status.Address != "https://"+testAssistantHost+AssistantMcpPath || status.WindowEndMs == 0 || computer.published != 1 {
		t.Fatalf("turned on, it stands as %+v", status)
	}
	metadata := computer.request("GET", assistantPathResource+AssistantMcpPath, nil, nil)
	if metadata.Code != http.StatusOK || !strings.Contains(metadata.Body.String(), `"authorization_servers":["https://`+testAssistantHost+`"]`) {
		t.Errorf("the computer doesn't name itself as the one that signs in: %s", metadata.Body)
	}
	if other := computer.request("GET", assistantPathResource, nil, func(r *http.Request) { r.Host = "mcp.bringyour.com" }); other.Code != http.StatusMisdirectedRequest {
		t.Errorf("it answers under another name: %d", other.Code)
	}
}

// An assistant gets in with the person's yes alone, which is asked with the code that the browser shows, and with the code
// that came of it once, under its own verifier.
func TestAssistantGetsInWithTheYesAlone(t *testing.T) {
	computer := newTestAssistantComputer(t)
	if err := computer.server.TurnOn(t.Context()); err != nil {
		t.Fatal(err)
	}
	if status := computer.call(""); status != http.StatusUnauthorized {
		t.Fatalf("the tools answer a stranger %d", status)
	}
	if status := computer.call(assistantAccessPrefix + "guess"); status != http.StatusUnauthorized {
		t.Fatalf("the tools answer a guess %d", status)
	}
	clientId, status := computer.register()
	if status != http.StatusCreated {
		t.Fatalf("an assistant can't register: %d", status)
	}
	wait, cookie := computer.ask(clientId, "files")
	computer.set(func() { computer.answer = "" })
	page := computer.request("GET", wait, nil, func(r *http.Request) { r.AddCookie(cookie) })
	if page.Code != http.StatusOK || page.Header().Get("Refresh") == "" {
		t.Fatalf("the browser doesn't wait: %d %s", page.Code, page.Body)
	}
	if other := computer.request("GET", wait, nil, nil); other.Code == http.StatusFound || other.Code == http.StatusSeeOther {
		t.Error("another browser gets the answer")
	}
	computer.say(ApprovalStatusApproved)
	use := computer.asked[0]
	if use.Name != "Claude" || use.Site != "assistant.example" || use.Change || use.Days != 7 || !use.Lets(AssistantAreaFiles, false) || use.Lets(AssistantAreaMail, false) {
		t.Errorf("the person was asked about %+v", use)
	}
	if !strings.Contains(page.Body.String(), use.Code) {
		t.Error("the page and the request show different codes")
	}
	code := computer.returned(wait, cookie).Get("code")
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {clientId}, "code": {code}, "redirect_uri": {testAssistantRedirect}, "code_verifier": {testAssistantVerifier}}
	tokens, status := computer.token(form)
	if status != http.StatusOK {
		t.Fatalf("the code answers %d", status)
	}
	if status := computer.call(tokens.AccessToken); status != http.StatusOK || len(computer.calls) != 1 || computer.calls[0].Use.RequestId != use.RequestId {
		t.Fatalf("the assistant that was let in gets %d", status)
	}
	if _, status := computer.token(form); status != http.StatusBadRequest {
		t.Errorf("a code is good twice: %d", status)
	}
	form.Set("resource", "https://mcp.bringyour.com/mcp")
	if _, status := computer.token(form); status != http.StatusBadRequest {
		t.Errorf("the computer gives a sign-in for another server: %d", status)
	}
}

// A code that somebody else caught is worth nothing, and its one try is spent.
func TestAssistantCodeNeedsItsVerifier(t *testing.T) {
	computer := newTestAssistantComputer(t)
	if err := computer.server.TurnOn(t.Context()); err != nil {
		t.Fatal(err)
	}
	clientId, _ := computer.register()
	wait, cookie := computer.ask(clientId, "files")
	computer.say(ApprovalStatusApproved)
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {clientId}, "code": {computer.returned(wait, cookie).Get("code")},
		"redirect_uri": {testAssistantRedirect}, "code_verifier": {"another"}}
	if _, status := computer.token(form); status != http.StatusBadRequest {
		t.Errorf("a wrong verifier answers %d", status)
	}
	form.Set("code_verifier", testAssistantVerifier)
	if _, status := computer.token(form); status != http.StatusBadRequest {
		t.Errorf("a code has a second try: %d", status)
	}
}

// A no leaves nobody in, and after some of them the computer takes no more until the person opens it again.
func TestAssistantRefusedStaysOut(t *testing.T) {
	computer := newTestAssistantComputer(t)
	if err := computer.server.TurnOn(t.Context()); err != nil {
		t.Fatal(err)
	}
	for range computer.args.Settings.DeniedCount {
		computer.set(func() { computer.pending, computer.answer = Id{}, "" })
		clientId, status := computer.register()
		if status != http.StatusCreated {
			t.Fatalf("an assistant can't ask: %d", status)
		}
		wait, cookie := computer.ask(clientId, "files", "mail")
		computer.say(ApprovalStatusDenied)
		if answer := computer.returned(wait, cookie); answer.Get("error") != "access_denied" || answer.Get("code") != "" {
			t.Fatalf("after a no the assistant hears %v", answer)
		}
	}
	if len(computer.server.book.file.Grants) != 0 {
		t.Error("an assistant is in after a no")
	}
	if _, status := computer.register(); status != http.StatusForbidden {
		t.Errorf("assistants may still ask: %d", status)
	}
	if err := computer.server.OpenWindow(); err != nil {
		t.Fatal(err)
	}
	if _, status := computer.register(); status != http.StatusCreated {
		t.Errorf("the person opened it again, and an assistant can't ask: %d", status)
	}
	computer.clock.Advance(computer.args.Settings.WindowTimeout)
	if _, status := computer.register(); status != http.StatusForbidden {
		t.Errorf("assistants may ask for ever: %d", status)
	}
}

// A sign-in goes on by its refresh token. One that comes back after it was used ends the assistant: two have it.
func TestAssistantRefreshTokenIsUsedOnce(t *testing.T) {
	computer := newTestAssistantComputer(t)
	if err := computer.server.TurnOn(t.Context()); err != nil {
		t.Fatal(err)
	}
	clientId, first, approvalId := computer.let("files")
	computer.clock.Advance(computer.args.Settings.AccessTokenTimeout)
	if status := computer.call(first.AccessToken); status != http.StatusUnauthorized {
		t.Fatalf("an access token is good for ever: %d", status)
	}
	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {clientId}, "refresh_token": {first.RefreshToken}}
	second, status := computer.token(refresh)
	if status != http.StatusOK || second.RefreshToken == first.RefreshToken {
		t.Fatalf("the refresh answers %d", status)
	}
	if status := computer.call(second.AccessToken); status != http.StatusOK {
		t.Fatalf("the next access token answers %d", status)
	}
	// its first use is kept, and no other one writes the file again
	writes := computer.bookUses()
	if status := computer.call(second.AccessToken); status != http.StatusOK || computer.bookUses() != writes {
		t.Errorf("a second call answers %d and writes the book %d times", status, computer.bookUses()-writes)
	}
	computer.clock.Advance(time.Second)
	if _, status := computer.token(refresh); status != http.StatusBadRequest {
		t.Fatalf("a refresh token is good twice: %d", status)
	}
	if status := computer.call(second.AccessToken); status != http.StatusUnauthorized {
		t.Errorf("two hold one sign-in, and it still stands: %d", status)
	}
	if len(computer.ended) != 1 || computer.ended[0] != approvalId || len(computer.told) != 1 {
		t.Errorf("its sessions and the person's devices don't hear of the end: %v %v", computer.ended, computer.told)
	}
}

// Taken back on any device, it is out at its next call. Where that can't be read now, it isn't served, and isn't removed.
func TestAssistantTakenBackIsOut(t *testing.T) {
	computer := newTestAssistantComputer(t)
	if err := computer.server.TurnOn(t.Context()); err != nil {
		t.Fatal(err)
	}
	_, tokens, approvalId := computer.let("files")
	_, other, _ := computer.let("mail")
	if computer.call(tokens.AccessToken) != http.StatusOK || computer.call(other.AccessToken) != http.StatusOK {
		t.Fatal("the assistants that were let in aren't served")
	}
	later := computer.args.Settings.HoldsTimeout
	computer.clock.Advance(later)
	computer.set(func() { computer.unread = true })
	if status := computer.call(tokens.AccessToken); status != http.StatusServiceUnavailable {
		t.Errorf("nobody can tell whether it is still let in, and it gets %d", status)
	}
	computer.clock.Advance(later)
	computer.set(func() { computer.unread, computer.takenBack[approvalId] = false, true })
	if status := computer.call(tokens.AccessToken); status != http.StatusUnauthorized {
		t.Errorf("it was taken back, and gets %d", status)
	}
	if status := computer.call(other.AccessToken); status != http.StatusOK {
		t.Errorf("another assistant went with it: %d", status)
	}
	if len(computer.ended) != 1 || computer.ended[0] != approvalId {
		t.Errorf("its sessions didn't end: %v", computer.ended)
	}
}

// Each ends with the days that the person allowed, whatever it refreshes.
func TestAssistantEndsWithItsDays(t *testing.T) {
	computer := newTestAssistantComputer(t)
	if err := computer.server.TurnOn(t.Context()); err != nil {
		t.Fatal(err)
	}
	clientId, tokens, _ := computer.let("files")
	computer.clock.Advance(7*24*time.Hour - time.Minute)
	next, status := computer.token(url.Values{"grant_type": {"refresh_token"}, "client_id": {clientId}, "refresh_token": {tokens.RefreshToken}})
	if status != http.StatusOK || 60 < next.ExpiresIn {
		t.Fatalf("a minute before the end the refresh answers %d with %d seconds", status, next.ExpiresIn)
	}
	computer.clock.Advance(time.Minute)
	if status := computer.call(next.AccessToken); status != http.StatusUnauthorized {
		t.Errorf("after its days it gets %d", status)
	}
	if _, status := computer.token(url.Values{"grant_type": {"refresh_token"}, "client_id": {clientId}, "refresh_token": {next.RefreshToken}}); status != http.StatusBadRequest {
		t.Errorf("after its days it refreshes: %d", status)
	}
	computer.server.pass(t.Context())
	if len(computer.server.book.file.Grants) != 0 {
		t.Error("what is over is still kept")
	}
}

// Turning it off, or losing the computer's place in the network, ends every assistant at once. On again, none is back, and
// none of their records counts.
func TestAssistantsEndWithTheSwitch(t *testing.T) {
	for name, off := range map[string]func(computer *testAssistantComputer){
		"the person turns it off": func(computer *testAssistantComputer) {
			if err := computer.server.TurnOff(t.Context()); err != nil {
				t.Fatal(err)
			}
		},
		"the network drops the computer": func(computer *testAssistantComputer) {
			computer.set(func() { computer.refusal = AssistantServeRefusedDevice })
			computer.server.pass(t.Context())
			computer.set(func() { computer.refusal = AssistantServes })
		},
	} {
		t.Run(name, func(t *testing.T) {
			computer := newTestAssistantComputer(t)
			if err := computer.server.TurnOn(t.Context()); err != nil {
				t.Fatal(err)
			}
			clientId, tokens, approvalId := computer.let("files")
			off(computer)
			if status := computer.call(tokens.AccessToken); status != http.StatusServiceUnavailable || computer.closed != 1 {
				t.Errorf("it is off, and answers %d", status)
			}
			if len(computer.ended) != 1 || computer.ended[0] != approvalId || len(computer.told) != 1 {
				t.Errorf("the end isn't told: %v %v", computer.ended, computer.told)
			}
			if err := computer.server.TurnOn(t.Context()); err != nil {
				t.Fatal(err)
			}
			if status := computer.call(tokens.AccessToken); status != http.StatusUnauthorized {
				t.Errorf("on again, the old assistant gets %d", status)
			}
			if _, status := computer.token(url.Values{"grant_type": {"refresh_token"}, "client_id": {clientId}, "refresh_token": {tokens.RefreshToken}}); status != http.StatusBadRequest {
				t.Errorf("on again, the old sign-in goes on: %d", status)
			}
		})
	}
}

// Another site's page can't press the button, and nobody without a sign-in can flood the computer.
func TestAssistantsPageIsItsOwn(t *testing.T) {
	computer := newTestAssistantComputer(t)
	if err := computer.server.TurnOn(t.Context()); err != nil {
		t.Fatal(err)
	}
	clientId, _ := computer.register()
	query := url.Values{"response_type": {"code"}, "client_id": {clientId}, "redirect_uri": {testAssistantRedirect}, "code_challenge": {base64.RawURLEncoding.EncodeToString(make([]byte, 32))}, "code_challenge_method": {"S256"}}
	form := testAssistantForm.FindStringSubmatch(computer.request("GET", assistantPathAuthorize+"?"+query.Encode(), nil, nil).Body.String())
	if form == nil {
		t.Fatal("no page")
	}
	for _, origin := range []string{"https://evil.example", "null", ""} {
		asked := computer.request("POST", assistantPathAuthorize, url.Values{"form": {form[1]}, "act": {"ask"}, "area": {"files"}}, func(r *http.Request) {
			if origin != "" {
				r.Header.Set("Origin", origin)
			}
		})
		if asked.Code != http.StatusForbidden {
			t.Errorf("a page of %q asks: %d", origin, asked.Code)
		}
	}
	query.Set("redirect_uri", "https://evil.example/callback")
	if page := computer.request("GET", assistantPathAuthorize+"?"+query.Encode(), nil, nil); page.Code != http.StatusBadRequest || page.Header().Get("Location") != "" {
		t.Errorf("an answer goes where the assistant didn't say: %d", page.Code)
	}
	if len(computer.asked) != 0 {
		t.Error("the person was asked")
	}
	refused := false
	for range computer.args.Settings.StrangeMinuteCount + 1 {
		refused = computer.request("GET", assistantPathResource, nil, nil).Code == http.StatusTooManyRequests
	}
	if !refused {
		t.Error("strangers may ask without an end")
	}
}
