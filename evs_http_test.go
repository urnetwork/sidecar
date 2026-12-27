// The lb's 502 and 504 (QD-758; §11.8's retry id row, §22.8's lb drain row): a 502 or 504 whose body is not an evs
// refusal is no answer from evs at all, so a segment upload and a push send the same bytes again after
// ReadRetryWait until evs answers, and an evs refusal a 502 or 504 carries keeps its meaning. Against the stand-in
// evs of the write tests (evs_plan_test.go), behind a stand-in lb that answers in its place.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// nginx's own pages for a 502 and a 504, as the lb answers when the block a request reached died or went silent.
const (
	evsTestLbBadGatewayPage     = "<html>\r\n<head><title>502 Bad Gateway</title></head>\r\n<body>\r\n<center><h1>502 Bad Gateway</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
	evsTestLbGatewayTimeoutPage = "<html>\r\n<head><title>504 Gateway Time-out</title></head>\r\n<body>\r\n<center><h1>504 Gateway Time-out</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
)

// What the stand-in lb answers one request in evs's place.
type evsTestLbAnswer struct {
	status     int
	body       []byte
	retryAfter *string
	// The request goes on to evs first and its answer is dropped: the lb's 502 after the block it reached committed.
	passFirst bool
}

// One request as it reached the lb.
type evsTestLbRequest struct {
	target string
	body   []byte
}

// A stand-in lb in front of a test evs: it answers each route's next requests from its queue, and passes the rest on.
// Routes distinguish the read, segment upload and push steps of a write.
type evsTestLb struct {
	evs http.Handler

	stateLock sync.Mutex
	answers   map[string][]*evsTestLbAnswer
	requests  map[string][]*evsTestLbRequest
}

func newEvsTestLb(evs http.Handler) *evsTestLb {
	return &evsTestLb{evs: evs, answers: map[string][]*evsTestLbAnswer{}, requests: map[string][]*evsTestLbRequest{}}
}

// The route a request names.
func evsTestLbRoute(request *http.Request) string {
	switch {
	case request.Method == http.MethodPut && strings.Contains(request.URL.Path, "/segments/"):
		return "segment"
	case request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/push"):
		return "push"
	case request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/read"):
		return "read"
	}
	return "other"
}

// Answers route's next requests with answers, in order, before passing any on.
func (self *evsTestLb) answer(route string, answers ...*evsTestLbAnswer) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.answers[route] = append(self.answers[route], answers...)
}

// The requests of route that reached the lb, in order.
func (self *evsTestLb) requestsOf(route string) []*evsTestLbRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*evsTestLbRequest{}, self.requests[route]...)
}

func (self *evsTestLb) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	route := evsTestLbRoute(request)
	body, err := io.ReadAll(request.Body)
	if err != nil {
		writer.WriteHeader(http.StatusBadRequest)
		return
	}
	var answer *evsTestLbAnswer
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.requests[route] = append(self.requests[route], &evsTestLbRequest{target: request.URL.RequestURI(), body: body})
		if answers := self.answers[route]; 0 < len(answers) {
			answer = answers[0]
			self.answers[route] = answers[1:]
		}
	}()
	request.Body = io.NopCloser(bytes.NewReader(body))
	if answer == nil {
		self.evs.ServeHTTP(writer, request)
		return
	}
	if answer.passFirst {
		self.evs.ServeHTTP(httptest.NewRecorder(), request)
	}
	if answer.retryAfter != nil {
		writer.Header().Set("Retry-After", *answer.retryAfter)
	}
	writer.WriteHeader(answer.status)
	writer.Write(answer.body)
}

// A test writer whose client reaches its evs through lb.
func newEvsTestWriterBehind(t *testing.T) (*evsTestWriter, *evsTestLb) {
	t.Helper()
	writer := newEvsTestWriter(t)
	lb := newEvsTestLb(writer.server)
	writer.test.client.args.Transport = &evsTestTransport{handler: lb}
	writer.test.client.http.transport = wrapSidecarApiTransport(writer.test.client.args.Transport)
	return writer, lb
}

// Whether every request holds the first's target and bytes.
func evsTestLbSameBytes(requests []*evsTestLbRequest) bool {
	for _, request := range requests[1:] {
		if request.target != requests[0].target || !bytes.Equal(request.body, requests[0].body) {
			return false
		}
	}
	return true
}

// A 502 or 504 whose body is no evs refusal, nginx's page, nothing, text, or a reply naming no code of §11.8's table,
// is no answer from evs: its outcome unknown, no code, nothing of its body read, and so never a refusal of nothing,
// which a read alone would retry here. A read takes it as it took one before, sent once.
func TestEvsTransportReadsALbBadGatewayAsNoAnswer(t *testing.T) {
	noCode, err := proto.Marshal(&protocol.EvsRefusalReply{PushId: evsTestId("push").Bytes(), Recorded: true, RetryAfterMs: 5000})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		status int
		body   []byte
	}{
		{name: "nginx 502", status: http.StatusBadGateway, body: []byte(evsTestLbBadGatewayPage)},
		{name: "nginx 504", status: http.StatusGatewayTimeout, body: []byte(evsTestLbGatewayTimeoutPage)},
		{name: "empty 502", status: http.StatusBadGateway},
		{name: "text 504", status: http.StatusGatewayTimeout, body: []byte("upstream timed out")},
		{name: "no code 502", status: http.StatusBadGateway, body: noCode},
	}
	for _, c := range cases {
		count := 0
		test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			count += 1
			writer.WriteHeader(c.status)
			writer.Write(c.body)
		}), newEvsTestStore(t))
		call := &evsCall{route: "GET /evs/v1/repos/{repo_id}/refs", method: http.MethodGet,
			path: "/evs/v1/repos/" + evsUrlId(evsTestId("repo")) + "/refs", repoId: evsTestId("repo"), role: evsScopeRead, retry: true}
		err := test.client.http.callMessage(context.Background(), call, nil)
		evsError, ok := EvsErrorOf(err)
		if !ok || evsError.Status != c.status || !evsError.OutcomeUnknown || evsError.RefusesNothing() {
			t.Errorf("%s: %#v", c.name, err)
			continue
		}
		if evsError.Code != protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED || evsError.PushId != nil || evsError.Recorded || evsError.RetryAfter != 0 {
			t.Errorf("%s: the lb's body was read: %#v", c.name, evsError)
		}
		if count != 1 || len(test.clock.waited()) != 0 {
			t.Errorf("%s: a read sent %d times, waiting %v", c.name, count, test.clock.waited())
		}
		if strings.Contains(err.Error(), evsTestServiceToken) {
			t.Errorf("%s: the error repeats the token", c.name)
		}
	}
}

// An evs refusal a 502 or 504 carries keeps its meaning: a final one is not retried, and one of unknown outcome is
// unknown by its own word.
func TestEvsTransportKeepsAnEvsRefusalInALbBadGateway(t *testing.T) {
	pushId := evsTestId("push")
	final, err := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE})
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := proto.Marshal(&protocol.EvsRefusalReply{
		PushId: pushId.Bytes(), Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE, Outcome: protocol.EvsPushOutcome_EVS_PUSH_OUTCOME_UNKNOWN,
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		status  int
		body    []byte
		unknown bool
		sent    int
	}{
		{name: "final 502", status: http.StatusBadGateway, body: final, unknown: false, sent: 1},
		{name: "unknown 504", status: http.StatusGatewayTimeout, body: unknown, unknown: true, sent: 2},
	}
	for _, c := range cases {
		count := 0
		test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			count += 1
			if 1 < count {
				writer.WriteHeader(http.StatusOK)
				return
			}
			writer.WriteHeader(c.status)
			writer.Write(c.body)
		}), newEvsTestStore(t))
		call := &evsCall{route: "POST /evs/v1/repos/{repo_id}/push", method: http.MethodPost,
			path: "/evs/v1/repos/" + evsUrlId(evsTestId("repo")) + "/push", repoId: evsTestId("repo"), role: evsScopeWrite,
			body: &protocol.EvsPushRequest{Statement: []byte("statement")}}
		var first error
		err := test.client.retryRefusingNothing(context.Background(), func() error {
			err := test.client.http.callMessage(context.Background(), call, nil)
			if first == nil {
				first = err
			}
			return err
		})
		evsError, ok := EvsErrorOf(first)
		if !ok || evsError.Status != c.status || evsError.OutcomeUnknown != c.unknown {
			t.Errorf("%s: %#v", c.name, first)
		}
		if c.unknown && (evsError == nil || evsError.PushId == nil || *evsError.PushId != pushId) {
			t.Errorf("%s: the refusal's push id was not read: %#v", c.name, first)
		}
		if count != c.sent || (c.unknown && err != nil) || (!c.unknown && err == nil) {
			t.Errorf("%s: sent %d times, ending %v", c.name, count, err)
		}
	}
}

// A segment PUT the lb answers 502, then 504, goes again with its same segment id, push id and bytes after
// ReadRetryWait each time, and lands once: the write commits under its one push id, and reads back.
func TestEvsUploadRetriesALbBadGatewayWithTheSameBytes(t *testing.T) {
	writer, lb := newEvsTestWriterBehind(t)
	lb.answer("segment",
		&evsTestLbAnswer{status: http.StatusBadGateway, body: []byte(evsTestLbBadGatewayPage)},
		&evsTestLbAnswer{status: http.StatusGatewayTimeout, body: []byte(evsTestLbGatewayTimeoutPage)},
	)
	content := evsTestContent("lb drain", 64*1024)
	result, err := writer.write(t, "big.txt", content)
	if err != nil {
		t.Fatal(err)
	}
	uploads := lb.requestsOf("segment")
	if len(uploads) != 3 || !evsTestLbSameBytes(uploads) {
		t.Fatalf("%d segment PUTs, each the first's target and bytes: %t", len(uploads), 0 < len(uploads) && evsTestLbSameBytes(uploads))
	}
	if len(writer.server.uploads) != 1 || !strings.Contains(uploads[0].target, writer.server.uploads[0]) {
		t.Errorf("the segment landed %d times", len(writer.server.uploads))
	}
	pushIds := writer.server.postedPushIds(t)
	if len(pushIds) != 1 || result.PushId != pushIds[0] || !strings.Contains(uploads[0].target, "push="+evsUrlId(pushIds[0])) {
		t.Errorf("push ids %v, the write's %s", pushIds, result.PushId)
	}
	if len(writer.world.commits) != 1 {
		t.Errorf("%d commits", len(writer.world.commits))
	}
	retryWait := writer.test.client.settings.ReadRetryWait
	if waits := writer.test.clock.waited(); len(waits) != 2 || waits[0] != retryWait || waits[1] != retryWait {
		t.Errorf("waits %v, not ReadRetryWait twice", waits)
	}
	if read, _, err := writer.read(t, "big.txt"); err != nil || !bytes.Equal(read, content) {
		t.Errorf("read back: %v", err)
	}
}

// A push the lb answers 502 after the block it reached committed it, then 504, goes again with its same statement,
// and the retry answers the original version: one commit (FS-1's client side, the lost answer the lb's).
func TestEvsPushRetriesALbBadGatewayWithTheSameStatement(t *testing.T) {
	writer, lb := newEvsTestWriterBehind(t)
	lb.answer("push",
		&evsTestLbAnswer{status: http.StatusBadGateway, body: []byte(evsTestLbBadGatewayPage), passFirst: true},
		&evsTestLbAnswer{status: http.StatusGatewayTimeout, body: []byte(evsTestLbGatewayTimeoutPage)},
	)
	result, err := writer.write(t, "a.txt", []byte("content a"))
	if err != nil {
		t.Fatal(err)
	}
	posts := lb.requestsOf("push")
	if len(posts) != 3 || !evsTestLbSameBytes(posts) {
		t.Fatalf("%d posts, each the first's bytes: %t", len(posts), 0 < len(posts) && evsTestLbSameBytes(posts))
	}
	if result.Version != 1 || len(writer.world.commits) != 1 {
		t.Errorf("version %d after %d commits", result.Version, len(writer.world.commits))
	}
	if pushIds := writer.server.postedPushIds(t); len(pushIds) != 2 || pushIds[0] != pushIds[1] || result.PushId != pushIds[0] {
		t.Errorf("evs took push ids %v, the write's %s", pushIds, result.PushId)
	}
	retryWait := writer.test.client.settings.ReadRetryWait
	if waits := writer.test.clock.waited(); len(waits) < 2 || waits[len(waits)-2] != retryWait || waits[len(waits)-1] != retryWait {
		t.Errorf("waits %v", waits)
	}
}

// A restart can span the standalone read's retry window. The write's first
// planning read survives that window and only one signed push reaches EVS.
func TestEvsWriteSurvivesUnavailablePlanningReads(t *testing.T) {
	writer, lb := newEvsTestWriterBehind(t)
	settings := writer.test.client.settings
	refusedCount := settings.ReadRetryCount + 1
	for range refusedCount {
		lb.answer("read", &evsTestLbAnswer{status: http.StatusServiceUnavailable, body: []byte("no upstream\n")})
	}
	content := []byte("a write across the EVS restart")
	result, err := writer.write(t, "restart.txt", content)
	if err != nil {
		t.Fatalf("write after %d unavailable planning reads, with %d submitted pushes: %v",
			len(lb.requestsOf("read")), len(lb.requestsOf("push")), err)
	}
	reads := lb.requestsOf("read")
	if len(reads) < refusedCount+1 || !evsTestLbSameBytes(reads[:refusedCount+1]) {
		t.Fatalf("%d planning reads did not show the unavailable attempts and their identical retry", len(reads))
	}
	if posts := lb.requestsOf("push"); len(posts) != 1 || len(writer.world.commits) != 1 || result.Version != 1 {
		t.Fatalf("%d push requests and %d commits for version %d", len(posts), len(writer.world.commits), result.Version)
	}
	read, info, err := writer.read(t, "restart.txt")
	if err != nil || info == nil || info.PushId != result.PushId || !bytes.Equal(read, content) {
		t.Fatalf("read back the acknowledged write: %+v, %v", info, err)
	}
}

// Standalone reads, other refusals and longer server-requested waits retain
// their original limits. A persistent 503 also exhausts the write's budget.
func TestEvsPlanningRetriesKeepTheReadRefusalLimits(t *testing.T) {
	for _, check := range []struct {
		name         string
		readOnly     bool
		status       int
		code         protocol.EvsRefusalCode
		longThrottle bool
		recorded     bool
	}{
		{name: "standalone read", readOnly: true, status: http.StatusServiceUnavailable, code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE},
		{name: "rate limit", status: http.StatusTooManyRequests, code: protocol.EvsRefusalCode_EVS_REFUSAL_WAIT},
		{name: "too long a wait", status: http.StatusServiceUnavailable, code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE, longThrottle: true},
		{name: "recorded refusal", status: http.StatusServiceUnavailable, code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE, recorded: true},
		{name: "scope refusal", status: http.StatusForbidden, code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE},
		{name: "persistent unavailable service", status: http.StatusServiceUnavailable, code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE},
	} {
		writer, lb := newEvsTestWriterBehind(t)
		settings := writer.test.client.settings
		settings.PushRetryCount = settings.ReadRetryCount + 2
		refusal := &protocol.EvsRefusalReply{Code: check.code, Recorded: check.recorded}
		wantCount := settings.ReadRetryCount + 1
		switch {
		case check.longThrottle:
			refusal.RetryAfterMs = uint32(settings.ReadRetryMaxWait.Milliseconds() + 1)
			wantCount = 1
		case check.status == http.StatusForbidden:
			wantCount = 1
		case check.status == http.StatusServiceUnavailable && !check.readOnly && !check.recorded:
			wantCount = settings.PushRetryCount + 1
		}
		body, err := proto.Marshal(refusal)
		if err != nil {
			t.Fatal(err)
		}
		for range settings.PushRetryCount + 1 {
			lb.answer("read", &evsTestLbAnswer{status: check.status, body: body})
		}
		if check.readOnly {
			_, err = writer.repo.ReadHead(t.Context(), &EvsReadArgs{Path: "restart.txt"}, io.Discard)
		} else {
			_, err = writer.write(t, "restart.txt", []byte("content"))
		}
		if readCount, pushCount := len(lb.requestsOf("read")), len(lb.requestsOf("push")); !IsEvsRefusal(err, check.code) || readCount != wantCount || pushCount != 0 {
			t.Errorf("%s made %d reads and %d pushes and answered %v, want %d reads and %s", check.name, readCount, pushCount, err, wantCount, check.code)
		}
	}
}

// A person's save of a file and its draft says at once that the store is away, so its planning reads keep a read's own
// limit, and the editor keeps the text.
func TestEvsKeptWriteAnswersAnUnavailableStoreAfterTheReadLimit(t *testing.T) {
	writer, lb := newEvsTestWriterBehind(t)
	settings := writer.test.client.settings
	for range settings.PushRetryCount + 1 {
		lb.answer("read", &evsTestLbAnswer{status: http.StatusServiceUnavailable, body: []byte("no upstream\n")})
	}
	version := uint64(0)
	_, err := writer.repo.WritePaths(withEvsWriteKept(t.Context()), &EvsWritePathsArgs{Writes: []*EvsPathWrite{
		{Path: "notes.txt", IfBaseVersion: &version, Content: strings.NewReader("content")},
	}})
	if reads, pushes := len(lb.requestsOf("read")), len(lb.requestsOf("push")); !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE) || reads != settings.ReadRetryCount+1 || pushes != 0 {
		t.Fatalf("the save made %d reads and %d pushes and answered %v, want %d reads and a store that is away", reads, pushes, err, settings.ReadRetryCount+1)
	}
}

// Waits for one value, failing the test after testScaled's 30 s. testAwait's file stays off the http leg, which
// builds this one.
func evsHttpTestAwait[T any](t *testing.T, values <-chan T, what string) T {
	t.Helper()
	select {
	case value := <-values:
		return value
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatalf("no %s", what)
		var zero T
		return zero
	}
}

type evsTestRetryClock struct {
	Clock
	waits chan chan time.Time
}

func (self *evsTestRetryClock) After(time.Duration) <-chan time.Time {
	fired := make(chan time.Time, 1)
	self.waits <- fired
	return fired
}

func TestEvsWritePlanningRetryStopsOnCancellation(t *testing.T) {
	writer, lb := newEvsTestWriterBehind(t)
	httpClient := writer.test.client.http
	clock := &evsTestRetryClock{Clock: httpClient.clock, waits: make(chan chan time.Time, 1)}
	httpClient.clock = clock
	for range httpClient.settings.ReadRetryCount + 1 {
		lb.answer("read", &evsTestLbAnswer{status: http.StatusServiceUnavailable, body: []byte("no upstream\n")})
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	written := make(chan error, 1)
	go func() {
		_, err := writer.repo.Write(ctx, &EvsWriteArgs{Path: "restart.txt", Content: strings.NewReader("content"), Size: 7})
		written <- err
	}()
	for range httpClient.settings.ReadRetryCount {
		wait := evsHttpTestAwait(t, clock.waits, "planning read retry")
		wait <- clock.Now()
	}
	evsHttpTestAwait(t, clock.waits, "planning read retry beyond the standalone read limit")
	cancel()
	err := evsHttpTestAwait(t, written, "the write's cancellation")
	if reads, pushes := len(lb.requestsOf("read")), len(lb.requestsOf("push")); !errors.Is(err, context.Canceled) || reads != httpClient.settings.ReadRetryCount+1 || pushes != 0 {
		t.Fatalf("canceled write made %d reads and %d pushes and answered %v", reads, pushes, err)
	}
}

// An evs refusal a 502 carries ends the push as evs's answer, sent once: nothing of it is the lb's.
func TestEvsPushReturnsAnEvsRefusalInALbBadGateway(t *testing.T) {
	writer, lb := newEvsTestWriterBehind(t)
	refusal, err := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE})
	if err != nil {
		t.Fatal(err)
	}
	lb.answer("push", &evsTestLbAnswer{status: http.StatusBadGateway, body: refusal})
	_, err = writer.write(t, "a.txt", []byte("content a"))
	evsError, ok := EvsErrorOf(err)
	if !ok || evsError.Status != http.StatusBadGateway || evsError.OutcomeUnknown {
		t.Fatalf("the write ended %#v", err)
	}
	if posts := lb.requestsOf("push"); len(posts) != 1 || len(writer.world.commits) != 0 {
		t.Errorf("%d posts, %d commits", len(posts), len(writer.world.commits))
	}
}

// Whoever keeps something open by the endpoint, as the store's hints stream, hears of the next swap alone. A swap under way
// as it reads never gives it the new endpoint with the channel that this same swap closes: it would close the stream that it
// just opened to that store, and open another.
func TestEvsEndpointIsNotToldOfTheSwapThatBroughtIt(t *testing.T) {
	endpointOf := func(url string) StorageEndpoint {
		return StorageEndpoint{Url: url, PeerAuthenticated: true, Transport: evsTestRoundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("nothing is asked")
		})}
	}
	const before, after = "http://before.example", "http://after.example"
	client := &evsHttp{}
	for round := range 5000 {
		client.setEndpoint(endpointOf(before))
		next := endpointOf(after)
		swapped := make(chan struct{})
		go func() {
			defer close(swapped)
			client.setEndpoint(next)
		}()
		endpoint, moved := client.endpointUntilSwapped()
		for endpoint.baseUrl != after {
			// js/wasm has one thread and no preemption: the swap runs only when this loop gives way
			runtime.Gosched()
			endpoint, moved = client.endpointUntilSwapped()
		}
		<-swapped
		select {
		case <-moved:
			t.Fatalf("round %d: told of the swap that brought the endpoint", round)
		default:
		}
		client.setEndpoint(endpointOf(before))
		select {
		case <-moved:
		default:
			t.Fatalf("round %d: not told of the swap after it", round)
		}
	}
}
