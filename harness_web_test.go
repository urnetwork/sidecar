//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One request as it left, with its body.
type testWebSent struct {
	request WebRequest
	body    string
	robots  bool
}

// A fetcher that answers each request with answer, or fails it, and keeps what it sent.
type testWebExchanger struct {
	*testWebFetchFetcher

	stateLock sync.Mutex
	answer    string
	streamErr error
	err       error
	sent      []testWebSent
}

// An answer that ends in err.
type testBrokenWebStream struct {
	io.Reader
	err error
}

func (self *testBrokenWebStream) Read(buffer []byte) (int, error) {
	count, err := self.Reader.Read(buffer)
	if err == io.EOF && self.err != nil {
		err = self.err
	}
	return count, err
}

func (self *testBrokenWebStream) Close() error { return nil }

func (self *testWebExchanger) Exchange(ctx context.Context, request *WebRequest, route *ComputeRoutePolicy, robots bool, life context.Context) (*WebAnswer, error) {
	body := []byte{}
	if request.Body != nil {
		var err error
		if body, err = io.ReadAll(request.Body); err != nil {
			return nil, err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.err != nil {
		return nil, self.err
	}
	self.sent = append(self.sent, testWebSent{request: *request, body: string(body), robots: robots})
	return &WebAnswer{Stream: &testBrokenWebStream{Reader: strings.NewReader(self.answer), err: self.streamErr}}, nil
}

func (self *testWebExchanger) left() []testWebSent {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.sent)
}

// A gate that puts each action to a person who answers at once: decide says yes, no, or with an error that nobody is there.
// A yes releases its action one time.
type testWebGate struct {
	decide func(action *protocol.CanonicalAction) error

	stateLock sync.Mutex
	asked     []*protocol.CanonicalAction
	risks     []SidecarRisk
	used      map[[sha256.Size]byte][]byte
}

func (self *testWebGate) Authorize(ctx context.Context, action *SidecarAction, _ *bridge.Signed) error {
	hash, asked := sha256.Sum256(action.Canonical), &protocol.CanonicalAction{}
	if err := proto.Unmarshal(action.Canonical, asked); err != nil {
		return err
	}
	self.stateLock.Lock()
	ref, isUsed := self.used[hash]
	if !isUsed {
		self.asked, self.risks = append(self.asked, asked), append(self.risks, action.Risk)
	}
	self.stateLock.Unlock()
	if isUsed {
		action.Outcome = &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: ref}
		return nil
	}
	if self.decide != nil {
		if err := self.decide(asked); err != nil {
			return err
		}
	}
	ref, err := action.Effect.Run(ctx, hash[:])
	if errors.Is(err, ErrSidecarEffectNotDone) {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.used[hash] = ref
	action.Outcome = &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: ref}
	if err != nil {
		action.Outcome.State = ApprovalOutcomeUncertain
	}
	return err
}

func (self *testWebGate) cards() []*protocol.CanonicalAction {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.asked)
}

// One run's curl.
type testHarnessWebWorld struct {
	*testWebFetchWorld
	network   *harnessTestNetwork
	exchanger *testWebExchanger
	person    *testWebGate
	memory    *harnessRunMemory
}

func newTestHarnessWebWorld(t *testing.T, edit func(settings *FetchSettings)) *testHarnessWebWorld {
	t.Helper()
	fetch := newTestWebFetchWorld(t, edit)
	world := &testHarnessWebWorld{testWebFetchWorld: fetch, network: newHarnessTestNetwork(), memory: &harnessRunMemory{},
		exchanger: &testWebExchanger{testWebFetchFetcher: fetch.fetcher, answer: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"},
		person:    &testWebGate{used: map[[sha256.Size]byte][]byte{}}}
	world.network.credential = "device-credential-1"
	world.run = newHarnessTestRun(t, world.runs, &HarnessRunArgs{Gate: world.person, Approvals: world.approvals, Emit: world.emitter.emit})
	return world
}

func testWebAsk(method string, target string, headers ...string) *WebRequest {
	return &WebRequest{Method: method, IsSecure: true, Host: "api.example", Port: 443, Target: target, Version: "1.1",
		Headers: append([]string{"Host: api.example", "User-Agent: " + HarnessCurlUserAgent(), "Accept: */*"}, headers...)}
}

func testWebAskWith(method string, target string, body string, headers ...string) *WebRequest {
	request := testWebAsk(method, target, append(headers, fmt.Sprintf("Content-Length: %d", len(body)))...)
	request.BodyByteCount, request.Body = int64(len(body)), strings.NewReader(body)
	return request
}

func (self *testHarnessWebWorld) request(request *WebRequest) (*harnessWebTool, *HarnessCall, error) {
	tool := &harnessWebTool{harness: &Harness{network: self.network}, web: self.tool, exchanger: self.exchanger, memory: self.memory, request: *request, life: context.Background()}
	call := NewHarnessCall(&HarnessCallArgs{Run: self.run, AgentName: "builder", Profile: HarnessProfileLocal, ToolCallId: NewId().String(), ToolName: HarnessToolCurl})
	return tool, call, tool.hold(request.Body)
}

// Sends request as a script's curl does, but for what the loop does with a call that waits.
func (self *testHarnessWebWorld) send(request *WebRequest) (string, error) {
	tool, call, err := self.request(request)
	if err != nil {
		return "", err
	}
	args, err := json.Marshal(tool.said(self.run))
	if err != nil {
		return "", err
	}
	spec := &HarnessToolSpec{Name: HarnessToolCurl, Profiles: []HarnessProfile{HarnessProfileLocal}, BuiltIn: true}
	if _, err := harnessRunToolCall(context.Background(), call, spec, tool, args, nil); err != nil {
		return "", harnessWebRefusal(err)
	}
	content, err := io.ReadAll(tool.answer.Stream)
	return string(content), err
}

func (self *testHarnessWebWorld) taint() {
	self.t.Helper()
	if err := self.run.Taint(context.Background(), RunTaintUntrustedData); err != nil {
		self.t.Fatal(err)
	}
}

// Who is asked what: a request that sends always, and one that says something of the agent's own once the run has read what
// others wrote.
func TestHarnessCurlAsksForWhatItTells(t *testing.T) {
	world := newTestHarnessWebWorld(t, nil)
	world.personSays("look at https://api.example/told")
	redirect := func(request *WebRequest) *WebRequest {
		request.IsRedirect = true
		return request
	}
	tier := func(request *WebRequest) string {
		tool, call, err := world.request(request)
		if err != nil {
			t.Fatal(err)
		}
		return tool.RunTier(call, nil)
	}
	for _, isTainted := range []bool{false, true} {
		if isTainted {
			world.taint()
		}
		for name, test := range map[string]struct {
			request          *WebRequest
			tainted, trusted string
		}{
			"an address that the person gave":       {testWebAsk("GET", "/told"), HarnessToolTierRead, HarnessToolTierRead},
			"that one, packed":                      {testWebAsk("GET", "/told", "Accept-Encoding: deflate, gzip, br, zstd"), HarnessToolTierRead, HarnessToolTierRead},
			"that one with a header of its own":     {testWebAsk("GET", "/told", "X-Note: hello"), HarnessToolTierWrite, HarnessToolTierRead},
			"that one with a cookie":                {testWebAsk("GET", "/told", "Cookie: a=b"), HarnessToolTierWrite, HarnessToolTierRead},
			"that one with a range":                 {testWebAsk("GET", "/told", "Range: bytes=0-9"), HarnessToolTierWrite, HarnessToolTierRead},
			"an address of its own":                 {testWebAsk("HEAD", "/own?d=1"), HarnessToolTierWrite, HarnessToolTierRead},
			"where the site leads on":               {redirect(testWebAsk("GET", "/own?d=1")), HarnessToolTierRead, HarnessToolTierRead},
			"where it leads on, with a cookie":      {redirect(testWebAsk("GET", "/own", "Cookie: a=b")), HarnessToolTierWrite, HarnessToolTierRead},
			"a form":                                {testWebAskWith("POST", "/told", "a=1"), HarnessToolTierWrite, HarnessToolTierWrite},
			"a method that may change something":    {testWebAsk("DELETE", "/told"), HarnessToolTierWrite, HarnessToolTierWrite},
			"a read that brings a body":             {testWebAskWith("GET", "/told", "q"), HarnessToolTierWrite, HarnessToolTierWrite},
			"where a site leads on with a new form": {redirect(testWebAskWith("POST", "/told", "a=1")), HarnessToolTierWrite, HarnessToolTierWrite},
		} {
			want := test.trusted
			if isTainted {
				want = test.tainted
			}
			if got := tier(test.request); got != want {
				t.Errorf("%s, tainted %v: %s", name, isTainted, got)
			}
		}
	}
}

// A read goes at once, by robots.txt, is counted with fetch's, and taints the run before its answer is there.
func TestHarnessCurlReads(t *testing.T) {
	world := newTestHarnessWebWorld(t, func(settings *FetchSettings) { settings.RunFetchMaxCount = 2 })
	tool, call, err := world.request(testWebAsk("GET", "/a", "X-Page: 2"))
	if err != nil {
		t.Fatal(err)
	}
	ran, err := harnessRunToolCall(context.Background(), call, &HarnessToolSpec{Name: HarnessToolCurl, Profiles: []HarnessProfile{HarnessProfileLocal}, BuiltIn: true}, tool, []byte("{}"), nil)
	if err != nil || ran.result.Trust != HarnessToolUntrusted || !world.run.Tainted() {
		t.Fatalf("a read: %+v, %v, tainted %v", ran, err, world.run.Tainted())
	}
	if sent := world.exchanger.left(); len(sent) != 1 || !sent[0].robots || !slices.Contains(sent[0].request.Headers, "X-Page: 2") {
		t.Errorf("what left: %+v", sent)
	}
	onward := testWebAsk("GET", "/b")
	onward.IsRedirect = true
	if answer, err := world.send(onward); err != nil || !strings.HasSuffix(answer, "\r\n\r\nok") {
		t.Errorf("where the site leads on: %q, %v", answer, err)
	}
	world.personSays("https://api.example/c https://api.example/d")
	if _, err := world.send(testWebAsk("GET", "/c")); err != nil {
		t.Error(err)
	}
	if _, err := world.send(testWebAsk("GET", "/d")); err == nil || !strings.Contains(err.Error(), "as many requests as one may") {
		t.Errorf("more requests than a run has: %v", err)
	}
	if len(world.exchanger.left()) != 3 || len(world.person.cards()) != 0 {
		t.Errorf("%d left, and %d cards", len(world.exchanger.left()), len(world.person.cards()))
	}
	world.policy.err = fetchRefusal(FetchCodeOff, nil, "the network's policy turns web fetch off")
	if _, err := world.send(onward); FetchCodeOf(err) != FetchCodeOff {
		t.Errorf("with the web off: %v", err)
	}
}

// One yes sends the bytes that were asked about, once. The same request again is a question of its own, which says so.
func TestHarnessCurlSendsWhatWasAllowed(t *testing.T) {
	world := newTestHarnessWebWorld(t, nil)
	for i := range 2 {
		answer, err := world.send(testWebAskWith("POST", "/v1/items", `{"name":"tea"}`, "Content-Type: application/json"))
		if err != nil || answer != world.exchanger.answer {
			t.Fatalf("%q, %v", answer, err)
		}
		sent, cards := world.exchanger.left(), world.person.cards()
		if len(sent) != i+1 || len(cards) != i+1 || sent[i].body != `{"name":"tea"}` || sent[i].robots || world.person.risks[i] != SidecarRiskHigh {
			t.Fatalf("%d left, %d cards, the last %+v", len(sent), len(cards), sent[len(sent)-1])
		}
		send, err := parseWebSend(cards[i].GetDeviceAction())
		if err != nil || send.Method != "POST" || send.Address != "https://api.example/v1/items" || send.BodyText != `{"name":"tea"}` || send.IsBodyCut || send.IsRepeat != (i == 1) {
			t.Errorf("the card: %+v, %v", send, err)
		}
	}
	if !world.run.Tainted() {
		t.Error("an answer that came by a yes didn't taint the run")
	}
	// an address and nothing else is what fetch asks about, and once more it is a request like the others
	for _, want := range []SidecarActionKind{SidecarActionFetchUnlistedUrl, SidecarActionWebSend} {
		if _, err := world.send(testWebAsk("GET", "/composed")); err != nil {
			t.Fatal(err)
		}
		cards := world.person.cards()
		if got := SidecarActionKind(cards[len(cards)-1].GetKind()); got != want {
			t.Errorf("asked by kind %d", got)
		}
	}
	if sent := world.exchanger.left(); len(sent) != 4 || !sent[3].robots {
		t.Errorf("%d left", len(sent))
	}
}

// A no stands for the same request, nobody there means that nothing leaves, and what never left may be asked again.
func TestHarnessCurlIsNotSent(t *testing.T) {
	world := newTestHarnessWebWorld(t, nil)
	post := func() *WebRequest { return testWebAskWith("POST", "/v1/items", "a=1") }
	ids := func() []Id {
		all := []Id{}
		for _, card := range world.person.cards() {
			send, err := parseWebSend(card.GetDeviceAction())
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, send.RequestId)
		}
		return all
	}
	for want, refusal := range map[string]error{"your person didn't allow this request": ErrApprovalDenied, "nobody is here to allow this request": ErrSidecarGateDenied} {
		world.person.decide = func(*protocol.CanonicalAction) error { return refusal }
		for range 2 {
			if _, err := world.send(post()); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%v: %v", refusal, err)
			}
		}
	}
	if len(world.exchanger.left()) != 0 || len(slices.Compact(ids())) != 1 {
		t.Errorf("%d left, asked as %v", len(world.exchanger.left()), ids())
	}
	world.person.decide = nil
	world.exchanger.err = fetchRefusal(FetchCodeUnreachable, nil, "no way there")
	if _, err := world.send(post()); FetchCodeOf(err) != FetchCodeUnreachable {
		t.Errorf("no way there: %v", err)
	}
	world.exchanger.err = nil
	if _, err := world.send(post()); err != nil {
		t.Error(err)
	}
	if len(world.exchanger.left()) != 1 || len(slices.Compact(ids())) != 1 {
		t.Errorf("%d left, asked as %v", len(world.exchanger.left()), ids())
	}
}

// What came of an answer that broke off, or that was too long, is given, and then why there is no more.
func TestHarnessCurlAnswersThatEndEarly(t *testing.T) {
	world := newTestHarnessWebWorld(t, func(settings *FetchSettings) { settings.WebAnswerMaxByteCount = 1024 * 1024 })
	long := "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + strings.Repeat("a", 2*1024*1024)
	broken := errors.New("broken off")
	for _, test := range []struct {
		answer    string
		streamErr error
		byteCount int
		code      string
		err       error
	}{
		{"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort", nil, 43, "", nil},
		{"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok and the next", nil, 78, "", nil},
		{"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort", broken, 43, "", broken},
		{"no HTTP at all", nil, 14, "", nil},
		{long, nil, 1024 * 1024, FetchCodeTooLarge, nil},
	} {
		world.exchanger.answer, world.exchanger.streamErr = test.answer, test.streamErr
		answer, err := world.send(testWebAskWith("PUT", "/v1/items/1", "a=1"))
		if len(answer) != test.byteCount || FetchCodeOf(err) != test.code || test.err != nil && !errors.Is(err, test.err) || test.code == "" && test.err == nil && err != nil {
			t.Errorf("%.60q: %d bytes, %v", test.answer, len(answer), err)
		}
	}
}

// A card has no secret on it, and says that there is one.
func TestHarnessCurlCardHidesSecrets(t *testing.T) {
	world := newTestHarnessWebWorld(t, nil)
	form := "--b1\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nform-secret\r\n--b1\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\none\nfile: two\r\n--b1--\r\n"
	for _, test := range []struct {
		request       *WebRequest
		shown, hidden []string
	}{
		{testWebAskWith("POST", "/v1?apiKey=query-secret&page=2", `{"user":"plum","password":"json-\"secret","note":"tea"}`,
			"Authorization: Bearer bearer-secret", "Cookie: sid=cookie-secret; lang=en", "X-Api-Key: header-secret", "X-Author: Plum", "Content-Type: application/json"),
			[]string{"apiKey=[12 characters, not shown]&page=2", "Authorization: Bearer [13 characters, not shown]", "sid=[13 characters, not shown]", "X-Api-Key: [13 characters", "X-Author: Plum", `"note":"tea"`, `"user":"plum"`},
			[]string{"query-secret", "bearer-secret", "cookie-secret", "header-secret", "json-", "=en"}},
		{testWebAskWith("POST", "/v1", "user=plum&access_token=form-secret", "Content-Type: application/x-www-form-urlencoded"), []string{"user=plum&access_token=[11 characters"}, []string{"form-secret"}},
		{testWebAskWith("POST", "/v1", form, "Content-Type: multipart/form-data; boundary=b1"), []string{"password: [11 characters", `file: the file "a.txt", 13 bytes`, "\n  one\n  file: two"}, []string{"form-secret"}},
		{testWebAskWith("POST", "/v1", `{"token":"`+strings.Repeat("plum ", 1000)+`"}`, "Content-Type: application/json"), []string{`"token":"[5000 characters, not shown. That is more than a secret usually has]"`}, []string{"plum"}},
	} {
		tool, _, err := world.request(test.request)
		if err != nil {
			t.Fatal(err)
		}
		if err := tool.refusal(); err != nil {
			t.Errorf("refused: %v", err)
		}
		send, err := tool.card(world.run, harnessWebSend{id: NewId()})
		if err != nil {
			t.Fatal(err)
		}
		stored, err := NewWebSendAction(send)
		if err != nil {
			t.Fatalf("%v: %+v", err, send)
		}
		said, err := json.Marshal(tool.said(world.run))
		if err != nil {
			t.Fatal(err)
		}
		card := strings.Join(append([]string{send.Address, send.BodyText}, send.Headers...), "\n")
		for _, text := range test.shown {
			if !strings.Contains(card, text) {
				t.Errorf("the card has no %q: %s", text, card)
			}
		}
		for _, text := range test.hidden {
			if bytes.Contains(stored.Action.GetDeviceAction().GetBody(), []byte(text)) || bytes.Contains(said, []byte(text)) {
				t.Errorf("%q is on the card or in the call: %s %s", text, card, said)
			}
		}
	}
	// the largest that a person is asked about, in signs that take the most room, still makes a card
	large := testWebAskWith("POST", "/v1?q="+strings.Repeat("&", 7000), strings.Repeat("\x01", 9000), "X-Note: "+strings.Repeat("<", 900))
	if tool, _, err := world.request(large); err != nil {
		t.Error(err)
	} else if send, err := tool.card(world.run, harnessWebSend{id: NewId()}); err != nil || !send.IsBodyCut {
		t.Errorf("a large request: %v", err)
	} else if _, err := NewWebSendAction(send); err != nil {
		t.Errorf("a large request has no card: %v", err)
	}
	many := testWebAsk("GET", "/")
	for i := range 20 {
		many.Headers = append(many.Headers, fmt.Sprintf("X-%d: %s", i, strings.Repeat("a", 900)))
	}
	if tool, _, err := world.request(many); err != nil {
		t.Error(err)
	} else if _, err := tool.card(world.run, harnessWebSend{id: NewId()}); err == nil || !strings.Contains(err.Error(), "Leave out those") {
		t.Errorf("more headers than a person looks over: %v", err)
	}
	tool, _, err := world.request(testWebAskWith("PUT", "/v1", "\x00\x01\x02"))
	if err != nil {
		t.Fatal(err)
	}
	if send, err := tool.card(world.run, harnessWebSend{id: NewId()}); err != nil || send.BodyText != "" || !send.IsBodyCut || send.BodyByteCount != 3 {
		t.Errorf("bytes that are no text: %+v, %v", send, err)
	}
}

// What no card could say truly isn't asked about, and the refusal says what works.
func TestHarnessCurlRefuses(t *testing.T) {
	world := newTestHarnessWebWorld(t, nil)
	otherHost := testWebAsk("GET", "/")
	otherHost.Headers[0] = "Host: admin.example"
	for name, test := range map[string]struct {
		request *WebRequest
		want    string
	}{
		"another site's name": {otherHost, "Use the address of the site that you mean"},
		"two names":           {testWebAsk("GET", "/", "Host: api.example"), "more than one Host header"},
		"a proxy's target":    {testWebAsk("GET", "http://other.example/"), "takes a path here"},
		"a marker":            {testWebAsk("GET", "/", "Authorization: Bearer [REDACTED:token:1a2b]"), "Leave it out"},
		"a marker in a query": {testWebAsk("GET", "/?t=%5BREDACTED:token:1a2b%5D"), "Leave it out"},
		"a stand-in":          {testWebAskWith("POST", "/", "p="+humanOpen+"password"+humanClose), "only your person may type"},
		"the device's key":    {testWebAskWith("POST", "/", "k="+world.network.credential), "device's own keys"},
		"its key in a query":  {testWebAsk("GET", "/?k=device%2Dcredential-1"), "device's own keys"},
		"a line break":        {testWebAsk("GET", "/", "X-A: 1\r\nX-B: 2"), ""},
	} {
		if _, err := world.send(test.request); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(world.exchanger.left()) != 0 || len(world.person.cards()) != 0 {
		t.Errorf("%d left, and %d cards", len(world.exchanger.left()), len(world.person.cards()))
	}
	tool := &harnessWebTool{web: world.tool, request: WebRequest{BodyByteCount: 1}}
	if err := tool.hold(strings.NewReader("two")); err == nil {
		t.Error("a body of another size than its request says is held")
	}
}

// An answer that came after its script ended is the model's to read, between the marks and without its secrets.
func TestHarnessCurlAnswerAlone(t *testing.T) {
	world := newTestHarnessWebWorld(t, nil)
	for _, test := range []struct {
		answer string
		want   []string
	}{
		{"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nLocation: /v1/items/7\r\nContent-Length: 8\r\n\r\n" + `{"id":7}`, []string{"HTTP/1.1 201 Created", `{"id":7}`, "went into no file"}},
		{"HTTP/1.1 303 See Other\r\nLocation: /done\r\nContent-Length: 0\r\n\r\n", []string{"redirect, which wasn't followed"}},
		{"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n\x00\x01\x02", []string{"3 bytes that aren't text"}},
		{"HTTP/1.1 200", []string{"isn't a whole answer"}},
	} {
		tool, call, err := world.request(testWebAskWith("POST", "/v1/items", "a=1"))
		if err != nil {
			t.Fatal(err)
		}
		tool.answer = &WebAnswer{Stream: &heldWebStream{content: bytes.NewReader([]byte(test.answer))}}
		text := tool.aloneText(call)
		before, inside, isFenced := strings.Cut(text, HarnessUntrustedBegin)
		if !isFenced || !strings.HasSuffix(strings.TrimSpace(inside), HarnessUntrustedEnd) || strings.Contains(before, "HTTP/1.1") {
			t.Errorf("%q isn't between the marks: %s", test.answer, text)
		}
		for _, want := range test.want {
			if !strings.Contains(text, want) {
				t.Errorf("no %q: %s", want, text)
			}
		}
	}
}

// A script ends at a request that its person is asked about. Their yes sends it alone, once, and its answer is the
// model's: what the script did before isn't done again. An agent without web_fetch has no curl.
func TestHarnessCurlWaitsForThePersonAlone(t *testing.T) {
	approval := newHarnessApprovalWorld(t, nil)
	fetch := newTestWebFetchWorld(t, nil)
	exchanger := &testWebExchanger{testWebFetchFetcher: fetch.fetcher, answer: "HTTP/1.1 201 Created\r\nContent-Length: 8\r\n\r\n{\"id\":7}"}
	fetch.tool.fetcher = exchanger
	shell, network, repo := newTestHarnessShell()
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec(), WebFetchToolName: fetch.spec},
		&HarnessArgs{Gate: approval.gate, Approvals: approval.approvals, Network: network})
	approval.gate.runs = world.runs
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall(shellCall("s", "save notes.txt hello; curl /v1/items; save more.txt hello")), harnessTextCall("waiting"), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "note it, then send it")
	parked := log.until(t, HarnessEventCallParked)
	view := parked[len(parked)-1].ParkedCall()
	if view.ToolName != HarnessToolCurl || view.CallId != "s" || len(exchanger.left()) != 0 {
		t.Errorf("what waits is %s of the call %s, and %d left", view.ToolName, view.CallId, len(exchanger.left()))
	}
	harnessAwaitIdle(t, agent)
	approval.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	log.until(t, HarnessEventCallResumed)
	// its answer is a message of its own, which comes after that
	log.until(t, HarnessEventAgentSettled)
	if sent := exchanger.left(); len(sent) != 1 || sent[0].body != "a=1" || len(repo.written()) != 1 {
		t.Errorf("%d left, and the script wrote %d times", len(sent), len(repo.written()))
	}
	made := world.router.made()
	encoded, err := json.Marshal(made[len(made)-1])
	if err != nil {
		t.Fatal(err)
	}
	if said := string(encoded); !strings.Contains(said, "201 Created") || !strings.Contains(said, "went into no file") {
		t.Errorf("the model reads %s", said)
	}

	alone := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec()}, &HarnessArgs{Network: network})
	without := alone.agent(t, nil)
	alone.router.script(harnessToolsCall(shellCall("s", "curl /v1/items")), harnessTextCall("Done."))
	harnessPromptIdle(t, without, "send it")
	harnessAwaitIdle(t, without)
	if encoded, err := json.Marshal(alone.router.made()[1]); err != nil || !strings.Contains(string(encoded), "no curl") {
		t.Errorf("without web_fetch the model reads %s, %v", encoded, err)
	}
}
