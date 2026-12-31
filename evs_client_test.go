// EVS1-M2-22's tests: the transport against a stub evs for every refusal class §11.20 names, the token's scope and
// header, the pin store across a restart and its refusals, the read records' bound, and the lifecycle's thin calls.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"weak"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A transport that serves each request from a handler in this process, so no socket opens.
type evsTestTransport struct {
	handler http.Handler
}

func (self *evsTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	recorder := httptest.NewRecorder()
	self.handler.ServeHTTP(recorder, request)
	return recorder.Result(), nil
}

// A clock whose waits end at once and whose deadlines never fire, recording each wait, so a retry needs no sleep.
type evsTestClock struct {
	// more waits than any test takes: past it a retry waits for a time that only advance brings, and would never end
	waitLimit int

	stateLock sync.Mutex
	now       time.Time
	waits     []time.Duration
}

func newEvsTestClock() *evsTestClock {
	return &evsTestClock{waitLimit: 100_000, now: time.Date(2026, time.November, 8, 9, 10, 11, 0, time.UTC)}
}

func (self *evsTestClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.now
}

func (self *evsTestClock) advance(by time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.now = self.now.Add(by)
}

func (self *evsTestClock) After(timeout time.Duration) <-chan time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.waitLimit <= len(self.waits) {
		panic(fmt.Sprintf("evs test clock: %d waits, and its time stands until advance moves it", len(self.waits)))
	}
	self.waits = append(self.waits, timeout)
	fired := make(chan time.Time, 1)
	fired <- self.now
	return fired
}

func (self *evsTestClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	return func() bool { return true }
}

func (self *evsTestClock) waited() []time.Duration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]time.Duration{}, self.waits...)
}

// The component of a client that has this clock, for a Sidecar that runs: without the loop that looks at the folder rules every
// minute. A minute is over at once here, so that loop would never stand still, and pass waitLimit where a test takes long.
func newEvsTestComponent(client *EvsClient) *EvsComponent {
	component := NewEvsComponent(client)
	client.prefixJudge().settings.RepairPassInterval = 0
	return component
}

// The token every test call presents, which must never show in an error.
const evsTestServiceToken = "synthetic-evs-token"

// What a test client's token function saw.
type evsTestTokens struct {
	stateLock sync.Mutex
	scopes    [][]string
	resources []string
}

func (self *evsTestTokens) token(ctx context.Context, resource string, scopes []string) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.resources = append(self.resources, resource)
	self.scopes = append(self.scopes, append([]string{}, scopes...))
	return evsTestServiceToken, nil
}

// A statement poster that records what it filed.
type evsTestPoster struct {
	stateLock sync.Mutex
	filed     []bridge.SignedType
	bodies    []proto.Message
}

func (self *evsTestPoster) file(ctx context.Context, signedType bridge.SignedType, body proto.Message) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.filed = append(self.filed, signedType)
	self.bodies = append(self.bodies, body)
	return nil
}

// A gkm client that records the groups it was asked for and refuses everything else.
type evsTestGkm struct {
	gkmRefusingClient
	stateLock sync.Mutex
	created   []*GkmCreateGroupArgs
	forgotten []Id
}

func (self *evsTestGkm) CreateGroup(ctx context.Context, args *GkmCreateGroupArgs) (*EvsRepoKey, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.created = append(self.created, args)
	return evsTestRepoKey(args.RepoId, 1), nil
}

func (self *evsTestGkm) ForgetRepo(ctx context.Context, repoId Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.forgotten = append(self.forgotten, repoId)
	return nil
}

// A test client on handler and store.
// A transport that loses its first answers with their connection, whose requests the store served all the same.
type evsTestLossyTransport struct {
	served http.RoundTripper
	losses []error
	count  int
}

// Serves the request, and loses the answer while losses are left.
func (self *evsTestLossyTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	self.count += 1
	response, err := self.served.RoundTrip(request)
	if err != nil || len(self.losses) < self.count {
		return response, err
	}
	response.Body.Close()
	return nil, self.losses[self.count-1]
}

// A read whose answer was lost with its connection asks again and answers, a few times at most. A push never does, and
// neither does a read of a store its dial did not reach, nor one of a store another device holds: what that device's
// link lost is the link's to tell.
func TestEvsTransportReadsAgainWhereTheConnectionDropped(t *testing.T) {
	served := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := proto.Marshal(&protocol.EvsRefsReply{Format: 1, PushSequence: 42})
		writer.WriteHeader(http.StatusOK)
		writer.Write(body)
	})
	reset := &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}
	unreached := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("no route to host")}
	tests := []struct {
		losses []error
		push   bool
		held   bool
		count  int
		lost   bool
	}{
		{losses: []error{io.EOF, reset, io.ErrUnexpectedEOF}, count: 4},
		{losses: []error{io.EOF, io.EOF, io.EOF, io.EOF}, count: 4, lost: true},
		{losses: []error{io.EOF}, push: true, count: 1, lost: true},
		{losses: []error{unreached}, count: 1, lost: true},
		{losses: []error{io.EOF}, held: true, count: 1, lost: true},
	}
	for index, test := range tests {
		client := newEvsTestClient(t, served, newEvsTestStore(t))
		transport := &evsTestLossyTransport{served: client.client.http.transport, losses: test.losses}
		// net/http's own errors, which no browser's fetch gives, also where the tests run in a Worker's shape
		client.client.http.transport, client.client.http.fetches = transport, false
		if test.held {
			if err := client.client.SetStoreEndpoint(StorageEndpoint{Url: "https://evs.example", Transport: transport, PeerAuthenticated: true}); err != nil {
				t.Fatal(err)
			}
		}
		reply := &protocol.EvsRefsReply{}
		err := client.client.http.callMessage(context.Background(), &evsCall{route: "GET /evs/v1/repos/{repo_id}/refs", method: http.MethodGet,
			path: "/evs/v1/repos/" + evsUrlId(evsTestId("repo")) + "/refs", repoId: evsTestId("repo"), role: evsScopeRead, retry: !test.push}, reply)
		if (err != nil) != test.lost || transport.count != test.count || (!test.lost && reply.GetPushSequence() != 42) {
			t.Errorf("case %d: %v after %d requests, %v", index, err, transport.count, reply)
		}
		if waits := client.clock.waited(); len(waits) != test.count-1 {
			t.Errorf("case %d waited %v", index, waits)
		}
	}
}

// A client reaches another store before it has read any repo: its pins are not open yet, so no answer of an import is
// there to forget, and the swap stands.
func TestEvsStoreSwapsBeforeTheFirstRead(t *testing.T) {
	client := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t))
	if client.client.pins.bound.Load() {
		t.Fatal("the pins of a client that read nothing are open")
	}
	transport := &evsTestTransport{handler: http.NotFoundHandler()}
	if err := client.client.SetStoreEndpoint(StorageEndpoint{Url: "https://evs.example", Transport: transport, PeerAuthenticated: true}); err != nil {
		t.Fatal(err)
	}
	if client.client.ReachesHostedStore() {
		t.Error("the client did not go over to the other device's store")
	}
}

type evsTestClient struct {
	client *EvsClient
	tokens *evsTestTokens
	poster *evsTestPoster
	gkm    *evsTestGkm
	clock  *evsTestClock
	events *[]SidecarEvent
}

func newEvsTestClient(t *testing.T, handler http.Handler, store SidecarStore) *evsTestClient {
	t.Helper()
	tokens := &evsTestTokens{}
	poster := &evsTestPoster{}
	gkm := &evsTestGkm{}
	clock := newEvsTestClock()
	events := &[]SidecarEvent{}
	eventsLock := &sync.Mutex{}
	identity := &SidecarIdentity{NetworkId: testNetworkId, SidecarId: evsTestId("sidecar"), ClientId: evsTestId("client")}
	client, err := NewEvsClient(&EvsClientArgs{
		NetworkId:    testNetworkId,
		EvsUrl:       "https://evs.example",
		Transport:    &evsTestTransport{handler: handler},
		ServiceToken: tokens.token,
		Sign: func(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
			return nil, errors.New("no signer in this test")
		},
		Identity:      func() *SidecarIdentity { return identity },
		Gkm:           gkm,
		Store:         store,
		FileStatement: poster.file,
		Emit: func(event SidecarEvent) {
			eventsLock.Lock()
			defer eventsLock.Unlock()
			*events = append(*events, event)
		},
		Clock:    clock,
		Log:      NewNoopLogger(),
		Settings: DefaultEvsSettings(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return &evsTestClient{client: client, tokens: tokens, poster: poster, gkm: gkm, clock: clock, events: events}
}

// A sealed store of an enrolled test network.
func newEvsTestStore(t *testing.T) SidecarStore {
	t.Helper()
	instance, _, _ := enrolledInstance(t)
	return storeOf(t, instance, testNetworkId, evsComponentName)
}

// A handler that answers every request with reply at status, after checking the token's header.
func evsRefusingHandler(t *testing.T, status int, reply *protocol.EvsRefusalReply, header map[string]string) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer "+evsTestServiceToken {
			t.Errorf("Authorization %q", request.Header.Get("Authorization"))
		}
		for name, value := range header {
			writer.Header().Set(name, value)
		}
		body, _ := proto.Marshal(reply)
		writer.WriteHeader(status)
		writer.Write(body)
	})
}

// Every refusal class §11.20 names maps to its typed error, with the fields its reply carries, and never repeats the
// token.
func TestEvsTransportMapsEveryRefusalClass(t *testing.T) {
	pushId := evsTestId("push")
	path := EvsTokenPath{evsTestToken("a"), evsTestToken("b")}
	cases := []struct {
		name   string
		status int
		reply  *protocol.EvsRefusalReply
		check  func(evsError *EvsError) bool
	}{
		{name: "scope", status: 403, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE},
			check: func(e *EvsError) bool { return e.Code == protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE }},
		{name: "quota payment", status: 402, reply: &protocol.EvsRefusalReply{
			Code:  protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT,
			Quota: &protocol.EvsQuotaRefusal{LimitKey: "storage_bytes", Limit: 10, Used: 11, Upgrade: true},
		}, check: func(e *EvsError) bool { return e.Quota.GetLimitKey() == "storage_bytes" && e.Quota.GetUpgrade() }},
		{name: "quota limit", status: 403, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT},
			check: func(e *EvsError) bool { return e.Code == protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT }},
		{name: "path conflict", status: 409, reply: &protocol.EvsRefusalReply{
			PushId: pushId.Bytes(), Code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT,
			Paths: []*protocol.EvsTokenPath{path.Proto()},
		}, check: func(e *EvsError) bool {
			return len(e.Paths) == 1 && e.Paths[0].Equal(path) && e.PushId != nil && *e.PushId == pushId && !e.Recorded
		}},
		{name: "recorded", status: 409, reply: &protocol.EvsRefusalReply{
			PushId: pushId.Bytes(), Code: protocol.EvsRefusalCode_EVS_REFUSAL_DIRECTORY_FULL, Recorded: true,
		}, check: func(e *EvsError) bool {
			return e.Recorded && e.Code == protocol.EvsRefusalCode_EVS_REFUSAL_DIRECTORY_FULL
		}},
		{name: "format", status: 409, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_FORMAT_UNSUPPORTED, NeedsFormat: 2},
			check: func(e *EvsError) bool { return e.NeedsFormat == 2 }},
		{name: "base stale", status: 409, reply: &protocol.EvsRefusalReply{
			Code: protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE, DepositHead: &protocol.EvsDepositHead{Version: 7},
		}, check: func(e *EvsError) bool { return e.DepositHead.GetVersion() == 7 }},
		{name: "gate", status: 412, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED},
			check: func(e *EvsError) bool {
				return e.Code == protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED && !e.RefusesNothing()
			}},
		{name: "path epoch due", status: 412, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_EPOCH_DUE},
			check: func(e *EvsError) bool { return e.Code == protocol.EvsRefusalCode_EVS_REFUSAL_PATH_EPOCH_DUE }},
		{name: "busy", status: 429, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_BUSY, RetryAfterMs: 1500},
			check: func(e *EvsError) bool { return e.RetryAfter == 1500*time.Millisecond && e.RefusesNothing() }},
		{name: "unknown", status: 503, reply: &protocol.EvsRefusalReply{
			PushId: pushId.Bytes(), Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE,
			Outcome: protocol.EvsPushOutcome_EVS_PUSH_OUTCOME_UNKNOWN,
		}, check: func(e *EvsError) bool { return e.OutcomeUnknown && !e.RefusesNothing() }},
		{name: "cluster full", status: 507, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_CLUSTER_FULL},
			check: func(e *EvsError) bool { return e.Code == protocol.EvsRefusalCode_EVS_REFUSAL_CLUSTER_FULL }},
		// QD-927: the placement's 409 is its own, never a lifecycle 409's
		{name: "repo placed", status: 409, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED},
			check: func(e *EvsError) bool {
				return e.Code == protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED && IsEvsRepoPlaced(e) && !e.RefusesNothing() &&
					!IsEvsRefusal(e, protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING)
			}},
		{name: "statement missing", status: 409, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING},
			check: func(e *EvsError) bool {
				return e.Code == protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING && !IsEvsRepoPlaced(e)
			}},
		// a code whose status is not its own is not believed
		{name: "mismatched code", status: 409, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_BUSY},
			check: func(e *EvsError) bool { return e.Code == protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED }},
		{name: "unauthenticated under 409", status: 409, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAUTHENTICATED},
			check: func(e *EvsError) bool { return e.Code == protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED }},
	}
	for _, c := range cases {
		test := newEvsTestClient(t, evsRefusingHandler(t, c.status, c.reply, nil), newEvsTestStore(t))
		err := test.client.http.callMessage(context.Background(), &evsCall{
			route: "POST /evs/v1/repos/{repo_id}/push", method: http.MethodPost,
			path: "/evs/v1/repos/" + evsUrlId(evsTestId("repo")) + "/push", repoId: evsTestId("repo"), role: evsScopeWrite,
		}, nil)
		evsError, ok := EvsErrorOf(err)
		if !ok || evsError.Status != c.status || !c.check(evsError) {
			t.Errorf("%s: %#v", c.name, err)
		}
		if err != nil && strings.Contains(err.Error(), evsTestServiceToken) {
			t.Errorf("%s: the error repeats the token", c.name)
		}
	}
}

// What a test's token function minted and forgot: each mint a new token, never the refused one again.
type evsTestRenewingTokens struct {
	stateLock sync.Mutex
	minted    int
	forgotten [][]string
	resources []string
	// the mint that fails, counting from 1, or 0 for none
	failMint int
}

func (self *evsTestRenewingTokens) token(ctx context.Context, resource string, scopes []string) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.minted += 1
	if self.minted == self.failMint {
		return "", errors.New("the exchange refused the client")
	}
	return fmt.Sprintf("%s-%d", evsTestServiceToken, self.minted), nil
}

func (self *evsTestRenewingTokens) forget(resource string, scopes []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.resources = append(self.resources, resource)
	self.forgotten = append(self.forgotten, append([]string{}, scopes...))
}

// A handler answering each request with the next of statuses, the last again past them, and recording the token
// each presented. A 401 carries UNAUTHENTICATED and a 403 SCOPE, as evs sends them.
func evsTestTokenHandler(statuses []int, presented *[]string) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		*presented = append(*presented, strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer "))
		status := statuses[min(len(*presented), len(statuses))-1]
		code := protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED
		switch status {
		case http.StatusOK:
			writer.WriteHeader(status)
			return
		case http.StatusUnauthorized:
			code = protocol.EvsRefusalCode_EVS_REFUSAL_UNAUTHENTICATED
		case http.StatusForbidden:
			code = protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE
		}
		body, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: code})
		writer.WriteHeader(status)
		writer.Write(body)
	})
}

// §11.20's 401 UNAUTHENTICATED refuses nothing (QD-927): a call drops the refused token, mints a new one and goes
// once more with the same request, a push's included, so a refused token costs one round trip; a second 401 in a row,
// or no new token, is ErrEvsUnauthorized and no *EvsError, after one renewal and never a third send. 403 SCOPE, the
// state no longer granting the right, is neither renewed nor sent again.
func TestEvsTransportRenewsARefusedTokenOnce(t *testing.T) {
	repoId := evsTestId("repo")
	push := func() *evsCall {
		return &evsCall{route: "POST /evs/v1/repos/{repo_id}/push", method: http.MethodPost,
			path: "/evs/v1/repos/" + evsUrlId(repoId) + "/push", repoId: repoId, role: evsScopeWrite,
			body: &protocol.EvsPushRequest{Statement: []byte("statement")}}
	}
	run := func(statuses []int, failMint int, call *evsCall) (error, []string, *evsTestRenewingTokens) {
		presented := []string{}
		test := newEvsTestClient(t, evsTestTokenHandler(statuses, &presented), newEvsTestStore(t))
		tokens := &evsTestRenewingTokens{failMint: failMint}
		test.client.http.serviceToken = tokens.token
		test.client.http.forgetServiceToken = tokens.forget
		ctx, _ := test.client.http.withQueueEndpoint(t.Context())
		return test.client.http.callMessage(ctx, call, nil), presented, tokens
	}
	wantScopes := []string{evsRepoScope(repoId, evsScopeWrite)}

	err, presented, tokens := run([]int{http.StatusUnauthorized, http.StatusOK}, 0, push())
	if err != nil || len(presented) != 2 || presented[0] == presented[1] || tokens.minted != 2 {
		t.Fatalf("a refused token renewed: %v, presented %v, minted %d", err, presented, tokens.minted)
	}
	if len(tokens.forgotten) != 1 || strings.Join(tokens.forgotten[0], " ") != strings.Join(wantScopes, " ") ||
		tokens.resources[0] != "https://evs.example" {
		t.Errorf("forgot %v of %v, want the call's own scopes at evs", tokens.forgotten, tokens.resources)
	}

	err, presented, tokens = run([]int{http.StatusUnauthorized}, 0, push())
	if !errors.Is(err, ErrEvsUnauthorized) || len(presented) != 2 || tokens.minted != 2 || len(tokens.forgotten) != 1 {
		t.Errorf("two 401s: %v, %d sent, %d minted, %d forgotten", err, len(presented), tokens.minted, len(tokens.forgotten))
	}
	if _, ok := EvsErrorOf(err); ok {
		t.Errorf("a 401 read as a refusal: %v", err)
	}
	if strings.Contains(err.Error(), evsTestServiceToken) {
		t.Error("the error repeats a token")
	}

	// a client whose subject a rev/ object voids gets no new token from the exchange: the 401 stands
	err, presented, tokens = run([]int{http.StatusUnauthorized, http.StatusOK}, 2, push())
	if !errors.Is(err, ErrEvsUnauthorized) || len(presented) != 1 || !strings.Contains(err.Error(), "the exchange refused the client") {
		t.Errorf("no new token: %v, %d sent", err, len(presented))
	}

	// a read that retries a 503 renews its token at most once all the same
	read := &evsCall{route: "GET /evs/v1/repos/{repo_id}/refs", method: http.MethodGet,
		path: "/evs/v1/repos/" + evsUrlId(repoId) + "/refs", repoId: repoId, role: evsScopeRead, retry: true}
	err, presented, tokens = run([]int{http.StatusUnauthorized, http.StatusServiceUnavailable, http.StatusUnauthorized}, 0, read)
	if !errors.Is(err, ErrEvsUnauthorized) || len(presented) != 3 || len(tokens.forgotten) != 1 {
		t.Errorf("a retried read: %v, %d sent, %d forgotten", err, len(presented), len(tokens.forgotten))
	}

	err, presented, tokens = run([]int{http.StatusForbidden, http.StatusOK}, 0, push())
	if !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE) || errors.Is(err, ErrEvsUnauthorized) || len(presented) != 1 ||
		len(tokens.forgotten) != 0 {
		t.Errorf("403 SCOPE: %v, %d sent, %d forgotten", err, len(presented), len(tokens.forgotten))
	}
}

// A 401 is ErrEvsUnauthorized, and a proxy's page under a 502 reads as no code at all, and as no answer from evs
// (QD-758; evs_http_test.go).
func TestEvsTransportUnauthorizedAndForeignBodies(t *testing.T) {
	test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusUnauthorized)
	}), newEvsTestStore(t))
	call := &evsCall{route: "GET /evs/v1/repos/{repo_id}/refs", method: http.MethodGet,
		path: "/evs/v1/repos/" + evsUrlId(evsTestId("repo")) + "/refs", repoId: evsTestId("repo"), role: evsScopeRead}
	if err := test.client.http.callMessage(context.Background(), call, nil); !errors.Is(err, ErrEvsUnauthorized) {
		t.Errorf("401: %v", err)
	}
	test = newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusBadGateway)
		writer.Write([]byte("<html>bad gateway</html>"))
	}), newEvsTestStore(t))
	err := test.client.http.callMessage(context.Background(), call, nil)
	evsError, ok := EvsErrorOf(err)
	if !ok || evsError.Status != http.StatusBadGateway || evsError.Code != protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED ||
		!evsError.OutcomeUnknown {
		t.Errorf("502: %#v", err)
	}
}

// A read retries a 429 after its retry_after_ms and a 503 after Retry-After, then succeeds; a push call never
// retries, and an unknown outcome is never retried even on a read.
func TestEvsTransportRetriesOnlyWhatRefusesNothing(t *testing.T) {
	answers := []func(writer http.ResponseWriter){
		func(writer http.ResponseWriter) {
			body, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_FOLD_BEHIND, RetryAfterMs: 2000})
			writer.WriteHeader(http.StatusTooManyRequests)
			writer.Write(body)
		},
		func(writer http.ResponseWriter) {
			writer.Header().Set("Retry-After", "3")
			writer.WriteHeader(http.StatusServiceUnavailable)
		},
		func(writer http.ResponseWriter) {
			body, _ := proto.Marshal(&protocol.EvsRefsReply{Format: 1, PushSequence: 42})
			writer.WriteHeader(http.StatusOK)
			writer.Write(body)
		},
	}
	count := 0
	test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		answers[min(count, len(answers)-1)](writer)
		count += 1
	}), newEvsTestStore(t))
	reply := &protocol.EvsRefsReply{}
	call := &evsCall{route: "GET /evs/v1/repos/{repo_id}/refs", method: http.MethodGet,
		path: "/evs/v1/repos/" + evsUrlId(evsTestId("repo")) + "/refs", repoId: evsTestId("repo"), role: evsScopeRead, retry: true}
	if err := test.client.http.callMessage(context.Background(), call, reply); err != nil || reply.GetPushSequence() != 42 {
		t.Fatalf("read: %v %v", err, reply)
	}
	if waits := test.clock.waited(); len(waits) != 2 || waits[0] != 2*time.Second || waits[1] != 3*time.Second {
		t.Errorf("waits %v", waits)
	}

	count = 0
	pushCall := *call
	pushCall.retry = false
	if err := test.client.http.callMessage(context.Background(), &pushCall, reply); !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_FOLD_BEHIND) || count != 1 {
		t.Errorf("a push call retried or answered %v after %d", err, count)
	}

	unknownCount := 0
	test = newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		unknownCount += 1
		body, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE, Outcome: protocol.EvsPushOutcome_EVS_PUSH_OUTCOME_UNKNOWN})
		writer.WriteHeader(http.StatusServiceUnavailable)
		writer.Write(body)
	}), newEvsTestStore(t))
	if err := test.client.http.callMessage(context.Background(), call, reply); err == nil || unknownCount != 1 {
		t.Errorf("an unknown outcome retried: %v after %d", err, unknownCount)
	}
}

// Each call presents one repo scope for the role its route takes, to the evs url alone, and its url holds only ids.
func TestEvsTransportScopesAndUrls(t *testing.T) {
	repoId := evsTestId("repo")
	var seenPath string
	test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		seenPath = request.URL.String()
		writer.WriteHeader(http.StatusOK)
	}), newEvsTestStore(t))
	call := &evsCall{route: "DELETE /evs/v1/repos/{repo_id}", method: http.MethodDelete,
		path: "/evs/v1/repos/" + evsUrlId(repoId) + "?now=1", repoId: repoId, role: evsScopeAdmin}
	if err := test.client.http.callMessage(context.Background(), call, nil); err != nil {
		t.Fatal(err)
	}
	if seenPath != "https://evs.example/evs/v1/repos/"+evsUrlId(repoId)+"?now=1" {
		t.Errorf("url %s", seenPath)
	}
	if len(test.tokens.scopes) != 1 || len(test.tokens.scopes[0]) != 1 ||
		test.tokens.scopes[0][0] != "repo:"+repoId.String()+":admin" || test.tokens.resources[0] != "https://evs.example" {
		t.Errorf("scopes %v resources %v", test.tokens.scopes, test.tokens.resources)
	}
}

// Under withEvsRestoreScope a call about that repo presents an admin's scope whatever its route takes, reads and pushes
// alike, since the exchange mints nothing else while a restore holds the network. A call about another repo is as ever.
func TestEvsTransportAsksForAnAdminScopeInARestore(t *testing.T) {
	configRepoId, otherRepoId := evsTestId("config"), evsTestId("other")
	test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusOK)
	}), newEvsTestStore(t))
	ctx := withEvsRestoreScope(t.Context(), configRepoId)
	for _, c := range []struct {
		repoId Id
		role   string
		want   string
	}{
		{repoId: configRepoId, role: evsScopeRead, want: evsScopeAdmin},
		{repoId: configRepoId, role: evsScopeWrite, want: evsScopeAdmin},
		{repoId: configRepoId, role: evsScopeAdmin, want: evsScopeAdmin},
		{repoId: otherRepoId, role: evsScopeWrite, want: evsScopeWrite},
	} {
		test.tokens.scopes = nil
		call := &evsCall{route: "DELETE /evs/v1/repos/{repo_id}", method: http.MethodDelete,
			path: "/evs/v1/repos/" + evsUrlId(c.repoId), repoId: c.repoId, role: c.role}
		if err := test.client.http.callMessage(ctx, call, nil); err != nil {
			t.Fatal(err)
		}
		if len(test.tokens.scopes) != 1 || !slices.Equal(test.tokens.scopes[0], []string{evsRepoScope(c.repoId, c.want)}) {
			t.Errorf("a route taking %s asked %v, wanted %s", c.role, test.tokens.scopes, c.want)
		}
	}
}

// A read reply's frames read one at a time, refusing a frame past its bound and a stream cut before its end.
func TestEvsReadFramesBoundAndEnd(t *testing.T) {
	first, err := EncodeEvsReadFrame(&protocol.EvsReadFrame{Head: &protocol.EvsHeadSummary{Version: 3}})
	if err != nil {
		t.Fatal(err)
	}
	last, err := EncodeEvsReadFrame(&protocol.EvsReadFrame{End: true})
	if err != nil {
		t.Fatal(err)
	}
	frames := NewEvsReadFrames(strings.NewReader(string(first) + string(last)))
	frame, err := frames.Next()
	if err != nil || frame.GetHead().GetVersion() != 3 {
		t.Fatalf("first %v %v", frame, err)
	}
	if frame, err := frames.Next(); err != nil || !frame.GetEnd() {
		t.Fatalf("last %v %v", frame, err)
	}
	if _, err := frames.Next(); err != io.EOF {
		t.Errorf("after the end: %v", err)
	}
	if _, err := NewEvsReadFrames(strings.NewReader(string(first))).Next(); err != nil {
		t.Fatal(err)
	}
	cut := NewEvsReadFrames(strings.NewReader(string(first)))
	cut.Next()
	if _, err := cut.Next(); !errors.Is(err, ErrEvsReplyInvalid) {
		t.Errorf("a cut stream: %v", err)
	}
	huge := []byte{0x7f, 0xff, 0xff, 0xff}
	if _, err := NewEvsReadFrames(strings.NewReader(string(huge))).Next(); !errors.Is(err, ErrEvsReplyInvalid) {
		t.Errorf("a frame past its bound: %v", err)
	}
}

// A pin survives the store's reopening, refuses a lower version and a fork, and falls only under a reseed, which
// it keeps as a loss.
func TestEvsPinStoreSurvivesRestartAndNeverFalls(t *testing.T) {
	instance, backend, keyStore := enrolledInstance(t)
	store := storeOf(t, instance, testNetworkId, evsComponentName)
	pins := NewEvsPinStore(store, DefaultEvsSettings())
	repoId, refId := evsTestId("repo"), evsTestId("ref")
	chain := [32]byte(evsTestBytes("chain 5", 32))
	pinnedAt := time.Date(2026, time.November, 8, 0, 0, 0, 0, time.UTC)
	if err := pins.Raise(&EvsPin{RepoId: repoId, RefId: refId, Version: 5, Chain: chain, PinnedAt: pinnedAt}); err != nil {
		t.Fatal(err)
	}
	instance.Close()

	again := newInstanceOn(t, backend, keyStore)
	if err := again.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	reopened := NewEvsPinStore(storeOf(t, again, testNetworkId, evsComponentName), DefaultEvsSettings())
	pin, ok, err := reopened.Pin(repoId, refId)
	if err != nil || !ok || pin.Version != 5 || pin.Chain != chain || !pin.PinnedAt.Equal(pinnedAt) {
		t.Fatalf("after a restart: %+v %v %v", pin, ok, err)
	}
	if err := reopened.Raise(&EvsPin{RepoId: repoId, RefId: refId, Version: 4, Chain: chain}); !errors.Is(err, ErrEvsPinLower) {
		t.Errorf("a lower version: %v", err)
	}
	if err := reopened.Raise(&EvsPin{RepoId: repoId, RefId: refId, Version: 5, Chain: [32]byte(evsTestBytes("other", 32))}); !errors.Is(err, ErrEvsPinFork) {
		t.Errorf("a fork: %v", err)
	}
	lowChain := [32]byte(evsTestBytes("chain 3", 32))
	if err := reopened.lowerByReseed(&EvsPin{RepoId: repoId, RefId: refId, Version: 3, Chain: lowChain}, []byte("incident"), pinnedAt, 1); err != nil {
		t.Fatal(err)
	}
	pin, _, _ = reopened.Pin(repoId, refId)
	if pin.Version != 3 || pin.Loss == nil || pin.Loss.FromVersion != 5 || string(pin.Loss.IncidentId) != "incident" {
		t.Errorf("after a reseed: %+v", pin)
	}
	if err := reopened.Forget(repoId); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := reopened.Pin(repoId, refId); ok {
		t.Errorf("a forgotten repo's pin")
	}
}

// Read records keep the newest of each path and the network's most recent HeadReadRecordCount.
func TestEvsReadRecordsBoundLeastRecentlyUsed(t *testing.T) {
	settings := DefaultEvsSettings()
	settings.HeadReadRecordCount = 2
	pins := NewEvsPinStore(newEvsTestStore(t), settings)
	repoId, otherRepoId, refId := evsTestId("repo"), evsTestId("other repo"), evsTestId("ref")
	at := time.Date(2026, time.November, 8, 0, 0, 0, 0, time.UTC)
	raise := func(repoId Id, path string, entryVersion uint64, pinVersion uint64, usedAt time.Time) {
		if err := pins.RaiseReadRecords(repoId, []*EvsReadRecord{{RefId: refId, Path: path, EntryVersion: entryVersion, PinVersion: pinVersion, UsedAt: usedAt}}); err != nil {
			t.Fatal(err)
		}
	}
	raise(repoId, "a", 3, 10, at)
	raise(repoId, "a", 2, 9, at.Add(time.Second))
	record, ok, _ := pins.ReadRecord(repoId, refId, "a")
	if !ok || record.EntryVersion != 3 || record.PinVersion != 10 {
		t.Errorf("a record fell: %+v", record)
	}
	raise(otherRepoId, "b", 1, 1, at.Add(2*time.Second))
	raise(repoId, "c", 1, 1, at.Add(3*time.Second))
	if _, ok, _ := pins.ReadRecord(repoId, refId, "a"); ok {
		t.Errorf("the least recently used record stayed")
	}
	for _, kept := range []struct {
		repoId Id
		path   string
	}{{repoId: otherRepoId, path: "b"}, {repoId: repoId, path: "c"}} {
		if _, ok, _ := pins.ReadRecord(kept.repoId, refId, kept.path); !ok {
			t.Errorf("%s was evicted", kept.path)
		}
	}
}

// A deletion whose statement evs has not read yet is asked again for the 5 seconds that may take, then ends with the refusal,
// so the person's call always comes back.
func TestEvsDeletionWaitsOutTheProjection(t *testing.T) {
	for name, refusals := range map[string]int{"read at once": 0, "read after five seconds": 5, "never read": -1} {
		t.Log(name)
		asked := 0
		test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			asked += 1
			if refusals < 0 || asked <= refusals {
				body, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING})
				writer.WriteHeader(http.StatusConflict)
				writer.Write(body)
			}
		}), newEvsTestStore(t))
		err := test.client.Repo(evsTestId("repo")).Delete(context.Background(), false)
		waited := time.Duration(0)
		for _, wait := range test.clock.waited() {
			waited += wait
		}
		if refusals < 0 {
			if !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING) || waited != 5*time.Second || asked != 6 {
				t.Fatalf("%v after %s and %d requests", err, waited, asked)
			}
		} else if err != nil || waited != time.Duration(refusals)*time.Second || asked != refusals+1 {
			t.Fatalf("%v after %s and %d requests", err, waited, asked)
		}
		if len(test.poster.filed) != 1 || test.poster.filed[0] != bridge.SignedType_SIGNED_REPO_DELETE {
			t.Errorf("filed %v", test.poster.filed)
		}
	}
}

// CreateRepo files RepoCreate, places the repo, runs KF1 and activates it, in that order, waiting out the projection's
// lag; without a statement poster it sends nothing.
func TestEvsCreateRepoFilesThenPlacesThenActivates(t *testing.T) {
	routes := []string{}
	statementMissing := true
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		routes = append(routes, request.Method+" "+request.URL.Path)
		if request.Method == http.MethodPut && statementMissing {
			statementMissing = false
			body, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING})
			writer.WriteHeader(http.StatusConflict)
			writer.Write(body)
			return
		}
		writer.WriteHeader(http.StatusOK)
	})
	test := newEvsTestClient(t, handler, newEvsTestStore(t))
	repo, err := test.client.CreateRepo(context.Background(), &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err != nil {
		t.Fatal(err)
	}
	repoPath := "/evs/v1/repos/" + evsUrlId(repo.RepoId())
	want := []string{"PUT " + repoPath, "PUT " + repoPath, "POST " + repoPath + "/activate"}
	if strings.Join(routes, ",") != strings.Join(want, ",") {
		t.Errorf("routes %v", routes)
	}
	if len(test.poster.filed) != 1 || test.poster.filed[0] != bridge.SignedType_SIGNED_REPO_CREATE {
		t.Errorf("filed %v", test.poster.filed)
	}
	created := test.poster.bodies[0].(*protocol.RepoCreate)
	if string(created.GetRepoId()) != string(repo.RepoId().Bytes()) || created.GetKind() != protocol.RepoKind_REPO_KIND_GENERAL {
		t.Errorf("RepoCreate %v", created)
	}
	if len(test.gkm.created) != 1 || test.gkm.created[0].RepoId != repo.RepoId() || test.gkm.created[0].NetworkId != testNetworkId {
		t.Errorf("groups %v", test.gkm.created)
	}

	routes = nil
	unwired := newEvsTestClient(t, handler, newEvsTestStore(t))
	unwired.client.args.FileStatement = nil
	if _, err := unwired.client.CreateRepo(context.Background(), &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL}); !errors.Is(err, ErrEvsNoStatementPoster) || len(routes) != 0 {
		t.Errorf("without a poster: %v, %v", err, routes)
	}
	if _, err := test.client.CreateRepo(context.Background(), &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_VAULT}); err == nil {
		t.Errorf("an owner-bound kind with no owner")
	}
}

// A daemon's client files nothing by itself, so what a person confirms there brings its own poster: a create and a
// delete file through it, and without it both still refuse.
func TestEvsConfirmedCommandFilesThroughItsOwnPoster(t *testing.T) {
	routes := []string{}
	test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		routes = append(routes, request.Method)
		writer.WriteHeader(http.StatusOK)
	}), newEvsTestStore(t))
	test.client.args.FileStatement = nil
	person := &evsTestPoster{}
	repo, err := test.client.CreateRepo(context.Background(), &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL, FileStatement: person.file})
	if err != nil {
		t.Fatal(err)
	}
	routes = nil
	if err := repo.Delete(context.Background(), false); !errors.Is(err, ErrEvsNoStatementPoster) || len(routes) != 0 {
		t.Fatalf("a delete with no poster: %v, sent %v", err, routes)
	}
	if err := repo.FiledBy(person.file).Delete(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if want := []bridge.SignedType{bridge.SignedType_SIGNED_REPO_CREATE, bridge.SignedType_SIGNED_REPO_DELETE}; !slices.Equal(person.filed, want) {
		t.Fatalf("the person's poster filed %v", person.filed)
	}
}

// A daemon's client files the RepoCreate of the member's agents repo and an agent's own by itself, as a registration there
// needs with nobody to ask (DESIGN-COMPUTE §20.5), and nothing else: a repo of another kind, a Team's inbox and a delete
// still refuse with nothing sent.
func TestEvsAgentReposFileUnasked(t *testing.T) {
	routes := []string{}
	test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		routes = append(routes, request.Method)
		writer.WriteHeader(http.StatusOK)
	}), newEvsTestStore(t))
	unasked := &evsTestPoster{}
	test.client.args.FileStatement, test.client.args.fileAgentRepo = nil, unasked.file
	memberId := NewId()
	agents := &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_AGENTS, OwnerMemberId: &memberId}
	agent := &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_AGENT, OwnerMemberId: &memberId, LabelMac: make([]byte, AgentRepoLabelMacByteCount)}
	for _, args := range []*EvsCreateRepoArgs{agents, agent} {
		// the test's network has not turned the kinds' feature on, which is asked after the poster is found
		if _, err := test.client.CreateRepo(t.Context(), args); errors.Is(err, ErrEvsNoStatementPoster) {
			t.Errorf("a repo of kind %s waits for a poster", args.Kind)
		}
		if err := args.statements(test.client)(t.Context(), bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Kind: args.Kind}); err != nil {
			t.Fatal(err)
		}
	}
	if want := []bridge.SignedType{bridge.SignedType_SIGNED_REPO_CREATE, bridge.SignedType_SIGNED_REPO_CREATE}; !slices.Equal(unasked.filed, want) {
		t.Fatalf("filed unasked: %v", unasked.filed)
	}
	routes = nil
	for _, args := range []*EvsCreateRepoArgs{
		{Kind: protocol.RepoKind_REPO_KIND_GENERAL},
		{Kind: protocol.RepoKind_REPO_KIND_GENERAL, Inbox: protocol.RepoInbox_REPO_INBOX_TEAM},
		{Kind: protocol.RepoKind_REPO_KIND_VAULT, OwnerMemberId: &memberId},
		{Kind: protocol.RepoKind_REPO_KIND_MAILBOX, OwnerMemberId: &memberId},
	} {
		if _, err := test.client.CreateRepo(t.Context(), args); !errors.Is(err, ErrEvsNoStatementPoster) {
			t.Errorf("a repo of kind %s, inbox %s, with nobody asked: %v", args.Kind, args.Inbox, err)
		}
	}
	if err := test.client.Repo(NewId()).Delete(t.Context(), false); !errors.Is(err, ErrEvsNoStatementPoster) {
		t.Errorf("a delete with nobody asked: %v", err)
	}
	if len(routes) != 0 || len(unasked.filed) != 2 {
		t.Errorf("refused, yet sent %v and filed %v", routes, unasked.filed)
	}
	// where a person confirmed the create, it files through theirs
	person := &evsTestPoster{}
	agents.FileStatement = person.file
	if err := agents.statements(test.client)(t.Context(), bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{}); err != nil ||
		len(person.filed) != 1 || len(unasked.filed) != 2 {
		t.Errorf("a confirmed create filed %v by the person and %v unasked: %v", person.filed, unasked.filed, err)
	}
}

// A repo whose creation never ended is deleted by its statement alone, since evs holds nothing of it: evs's refusal of a
// keying repo's delete, or of one it never placed, is no failure of the person's. Any other refusal is.
func TestEvsDeleteOfARepoNeverMade(t *testing.T) {
	for _, one := range []struct {
		code    protocol.EvsRefusalCode
		status  int
		deleted bool
	}{
		{code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING, status: http.StatusConflict, deleted: true},
		{code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND, status: http.StatusNotFound, deleted: true},
		{code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE, status: http.StatusForbidden},
	} {
		test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			evsTestRefuse(writer, &evsTestRefusal{status: one.status, reply: &protocol.EvsRefusalReply{Code: one.code}})
		}), newEvsTestStore(t))
		person := &evsTestPoster{}
		err := test.client.Repo(NewId()).FiledBy(person.file).Delete(t.Context(), false)
		if (err == nil) != one.deleted || !one.deleted && !IsEvsRefusal(err, one.code) {
			t.Errorf("evs answers %s: %v", one.code, err)
		}
		if want := []bridge.SignedType{bridge.SignedType_SIGNED_REPO_DELETE}; !slices.Equal(person.filed, want) {
			t.Errorf("evs answers %s: filed %v", one.code, person.filed)
		}
	}
}

// The same from another of the owner's devices, no admin of the repo yet: it joins the admins, waits out the gate that lags
// behind that entry, and the repo that was never made is deleted by the statement there too.
func TestEvsDeleteOwnedOfARepoNeverMade(t *testing.T) {
	for _, one := range []struct {
		code    protocol.EvsRefusalCode
		status  int
		deleted bool
	}{
		{code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING, status: http.StatusConflict, deleted: true},
		{code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND, status: http.StatusNotFound, deleted: true},
		{code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED, status: http.StatusConflict},
	} {
		sent := 0
		test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			sent += 1
			if sent == 1 {
				evsTestRefuse(writer, &evsTestRefusal{status: http.StatusForbidden, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE}})
				return
			}
			evsTestRefuse(writer, &evsTestRefusal{status: one.status, reply: &protocol.EvsRefusalReply{Code: one.code}})
		}), newEvsTestStore(t))
		view := &evsTestRepoView{row: &protocol.AclRepo{Admins: []*protocol.AclRepoAdminRow{{SidecarId: evsTestId("phone").Bytes()}}}}
		test.client.args.Config = func() GkmAuthView { return view }
		err := test.client.Repo(evsTestId("repo")).DeleteOwned(t.Context(), true)
		if (err == nil) != one.deleted || !one.deleted && !IsEvsRefusal(err, one.code) || sent != 2 {
			t.Errorf("evs answers %s: %v after %d requests", one.code, err, sent)
		}
		want := []bridge.SignedType{bridge.SignedType_SIGNED_REPO_ADMIN, bridge.SignedType_SIGNED_REPO_DELETE}
		if !slices.Equal(test.poster.filed, want) {
			t.Errorf("evs answers %s: filed %v", one.code, test.poster.filed)
		}
	}
}

// QD-927: a placement evs answers 409 REPO_PLACED, its id placed by another creator first, is filed and placed again
// under another random id, at most RepoPlacedRetryCount times, and the repo made is the one placed; a create resuming
// its id gets the refusal back with nothing filed; STATEMENT_MISSING keeps the id (the test above).
func TestEvsCreateRepoPicksAnotherIdWhenPlaced(t *testing.T) {
	newHandler := func(placedCount int, routes *[]string) http.Handler {
		puts := 0
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			*routes = append(*routes, request.Method+" "+request.URL.Path)
			if request.Method == http.MethodPut {
				puts += 1
				if puts <= placedCount {
					body, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED})
					writer.WriteHeader(http.StatusConflict)
					writer.Write(body)
					return
				}
			}
			writer.WriteHeader(http.StatusOK)
		})
	}
	filedIds := func(test *evsTestClient) []Id {
		ids := []Id{}
		for _, body := range test.poster.bodies {
			repoId, err := IdFromBytes(body.(*protocol.RepoCreate).GetRepoId())
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, repoId)
		}
		return ids
	}

	routes := []string{}
	test := newEvsTestClient(t, newHandler(1, &routes), newEvsTestStore(t))
	repo, err := test.client.CreateRepo(context.Background(), &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err != nil {
		t.Fatal(err)
	}
	filed := filedIds(test)
	if len(filed) != 2 || filed[0] == filed[1] || filed[1] != repo.RepoId() {
		t.Fatalf("filed %v for repo %v", filed, repo.RepoId())
	}
	want := []string{
		"PUT /evs/v1/repos/" + evsUrlId(filed[0]),
		"PUT /evs/v1/repos/" + evsUrlId(filed[1]),
		"POST /evs/v1/repos/" + evsUrlId(filed[1]) + "/activate",
	}
	if strings.Join(routes, ",") != strings.Join(want, ",") {
		t.Errorf("routes %v, want %v", routes, want)
	}
	if len(test.gkm.created) != 1 || test.gkm.created[0].RepoId != repo.RepoId() {
		t.Errorf("groups %v", test.gkm.created)
	}

	// every id placed by another: the first and RepoPlacedRetryCount more, then the refusal
	routes = nil
	test = newEvsTestClient(t, newHandler(100, &routes), newEvsTestStore(t))
	if _, err := test.client.CreateRepo(context.Background(), &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL}); !IsEvsRepoPlaced(err) {
		t.Fatalf("every id placed: %v", err)
	}
	if want := 1 + DefaultEvsSettings().RepoPlacedRetryCount; len(filedIds(test)) != want || len(routes) != want || len(test.gkm.created) != 0 {
		t.Errorf("%d filed and %d sent, want %d each; %d groups", len(filedIds(test)), len(routes), want, len(test.gkm.created))
	}

	// a resumed create places its own id alone
	routes = nil
	test = newEvsTestClient(t, newHandler(1, &routes), newEvsTestStore(t))
	resumed := evsTestId("resumed")
	if _, err := test.client.CreateRepo(context.Background(), &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL, ResumeRepoId: &resumed}); !IsEvsRepoPlaced(err) {
		t.Errorf("a resumed create: %v", err)
	}
	if len(test.poster.filed) != 0 || len(routes) != 1 || routes[0] != "PUT /evs/v1/repos/"+evsUrlId(resumed) {
		t.Errorf("a resumed create filed %v and sent %v", test.poster.filed, routes)
	}
}

// Delete files RepoDelete and calls the route, with now for a shred, which then drops the repo's keys and pins; a
// refused route is the caller's error.
func TestEvsDeleteAndShredStayThin(t *testing.T) {
	routes := []string{}
	test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		routes = append(routes, request.Method+" "+request.URL.String())
		writer.WriteHeader(http.StatusOK)
	}), newEvsTestStore(t))
	repo := test.client.Repo(evsTestId("repo"))
	if err := test.client.pins.Raise(&EvsPin{RepoId: repo.RepoId(), RefId: evsTestId("ref"), Version: 1}); err != nil {
		t.Fatal(err)
	}
	if err := repo.Shred(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(routes) != 1 || routes[0] != "DELETE https://evs.example/evs/v1/repos/"+evsUrlId(repo.RepoId())+"?now=1" {
		t.Errorf("routes %v", routes)
	}
	deletion := test.poster.bodies[0].(*protocol.RepoDelete)
	if !deletion.GetNow() || len(deletion.GetDeletionId()) != 16 {
		t.Errorf("RepoDelete %v", deletion)
	}
	if len(test.gkm.forgotten) != 1 {
		t.Errorf("keys kept")
	}
	if _, ok, _ := test.client.pins.Pin(repo.RepoId(), evsTestId("ref")); ok {
		t.Errorf("pins kept")
	}

	refusing := newEvsTestClient(t, evsRefusingHandler(t, 409, &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING}, nil), newEvsTestStore(t))
	if err := refusing.client.Repo(evsTestId("repo")).Delete(context.Background(), false); !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING) {
		t.Errorf("a refused delete: %v", err)
	}
}

// A delete or a restore whose statement was filed and whose call never reached evs is finished by asking again: the log
// refuses the statement a second time, so the route alone goes. A shred over a plain delete is a statement of its own,
// and so is a delete after a restore.
func TestEvsDeleteAndRestoreAskedAgainFileNothingTwice(t *testing.T) {
	restored := &protocol.AclRepoDeletionRow{DeletionId: evsTestId("deletion").Bytes(), DeletedAt: 3, RestoredAt: 4}
	deleted := &protocol.AclRepoDeletionRow{DeletionId: evsTestId("deletion").Bytes(), DeletedAt: 3}
	shred := &protocol.AclRepoDeletionRow{DeletionId: evsTestId("deletion").Bytes(), DeletedAt: 3, Now: true}
	remove := func(now bool) func(ctx context.Context, repo *EvsRepo) error {
		return func(ctx context.Context, repo *EvsRepo) error { return repo.Delete(ctx, now) }
	}
	restore := func(ctx context.Context, repo *EvsRepo) error { return repo.Restore(ctx) }
	path := "/evs/v1/repos/" + evsUrlId(evsTestId("repo"))
	for _, one := range []struct {
		name  string
		row   *protocol.AclRepoDeletionRow
		ask   func(ctx context.Context, repo *EvsRepo) error
		filed []bridge.SignedType
		route string
		// evs is asked before the statement and once more after it
		asksFirst bool
	}{
		{name: "a delete", ask: remove(false), filed: []bridge.SignedType{bridge.SignedType_SIGNED_REPO_DELETE}, route: "DELETE " + path},
		{name: "a delete again", row: deleted, ask: remove(false), route: "DELETE " + path},
		{name: "a delete after a restore", row: restored, ask: remove(false), filed: []bridge.SignedType{bridge.SignedType_SIGNED_REPO_DELETE}, route: "DELETE " + path},
		{name: "a shred of a deleted repo", row: deleted, ask: remove(true), filed: []bridge.SignedType{bridge.SignedType_SIGNED_REPO_DELETE}, route: "DELETE " + path + "?now=1"},
		{name: "a shred again", row: shred, ask: remove(true), route: "DELETE " + path + "?now=1"},
		{name: "a restore", row: deleted, ask: restore, filed: []bridge.SignedType{bridge.SignedType_SIGNED_REPO_RESTORE}, route: "POST " + path + "/restore",
			asksFirst: true},
		{name: "a restore again", row: restored, ask: restore, route: "POST " + path + "/restore"},
	} {
		routes := []string{}
		test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			routes = append(routes, request.Method+" "+request.URL.RequestURI())
			writer.WriteHeader(http.StatusOK)
		}), newEvsTestStore(t))
		view := &evsTestRepoView{row: &protocol.AclRepo{Deletion: one.row}}
		test.client.args.Config = func() GkmAuthView { return view }
		if err := one.ask(t.Context(), test.client.Repo(evsTestId("repo"))); err != nil {
			t.Errorf("%s: %v", one.name, err)
		}
		wantRoutes := []string{one.route}
		if one.asksFirst {
			wantRoutes = append(wantRoutes, one.route)
		}
		if !slices.Equal(test.poster.filed, one.filed) || !slices.Equal(routes, wantRoutes) {
			t.Errorf("%s: filed %v, sent %v", one.name, test.poster.filed, routes)
		}
	}
	for name, row := range map[string]*protocol.AclRepoDeletionRow{"never deleted": nil, "shredded": shred} {
		test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			t.Errorf("%s: sent %s", name, request.URL)
		}), newEvsTestStore(t))
		view := &evsTestRepoView{row: &protocol.AclRepo{Deletion: row}}
		test.client.args.Config = func() GkmAuthView { return view }
		if err := test.client.Repo(evsTestId("repo")).Restore(t.Context()); err == nil || len(test.poster.filed) != 0 {
			t.Errorf("a restore of a repo %s: %v, filed %v", name, err, test.poster.filed)
		}
	}
}

// A delete or restore that files nothing, since this device's state shows its statement filed before, though another
// device restored the repo since or deleted it again: evs misses the statement, the log is followed once, and it goes
// out under a statement of its own. Where the follow brings nothing new evs is what trails, and nothing is filed.
func TestEvsDeleteAndRestoreFollowAnotherDevicesStatement(t *testing.T) {
	deletion := func(name string, restoredAt uint64) *protocol.AclRepoDeletionRow {
		return &protocol.AclRepoDeletionRow{DeletionId: evsTestId(name).Bytes(), DeletedAt: 3, RestoredAt: restoredAt}
	}
	remove := func(ctx context.Context, repo *EvsRepo) error { return repo.Delete(ctx, false) }
	restore := func(ctx context.Context, repo *EvsRepo) error { return repo.Restore(ctx) }
	for _, one := range []struct {
		name     string
		held     *protocol.AclRepoDeletionRow
		followed *protocol.AclRepoDeletionRow
		ask      func(ctx context.Context, repo *EvsRepo) error
		filed    []bridge.SignedType
	}{
		{name: "a delete after another device's restore", held: deletion("first", 0), followed: deletion("first", 4), ask: remove,
			filed: []bridge.SignedType{bridge.SignedType_SIGNED_REPO_DELETE}},
		{name: "a restore after another device's delete", held: deletion("first", 4), followed: deletion("second", 0), ask: restore,
			filed: []bridge.SignedType{bridge.SignedType_SIGNED_REPO_RESTORE}},
		{name: "a delete evs has not heard of", held: deletion("first", 0), followed: deletion("first", 0), ask: remove},
		{name: "a restore evs has not heard of", held: deletion("first", 4), followed: deletion("first", 4), ask: restore},
	} {
		var test *evsTestClient
		test = newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if len(test.poster.filed) != 0 {
				writer.WriteHeader(http.StatusOK)
				return
			}
			body, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING})
			writer.WriteHeader(http.StatusConflict)
			writer.Write(body)
		}), newEvsTestStore(t))
		view := &evsTestRepoView{row: &protocol.AclRepo{Deletion: one.held}}
		test.client.args.Config = func() GkmAuthView { return view }
		follows := 0
		test.client.args.ConfigFollow = func(ctx context.Context) error {
			follows += 1
			view = &evsTestRepoView{row: &protocol.AclRepo{Deletion: one.followed}}
			return nil
		}
		err := one.ask(t.Context(), test.client.Repo(evsTestId("repo")))
		if missing := IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING); missing != (len(one.filed) == 0) || err != nil && !missing {
			t.Errorf("%s: %v", one.name, err)
		}
		if !slices.Equal(test.poster.filed, one.filed) || follows != 1 {
			t.Errorf("%s: filed %v after %d follows", one.name, test.poster.filed, follows)
			continue
		}
		for _, body := range test.poster.bodies {
			if restored, ok := body.(*protocol.RepoRestore); ok && !bytes.Equal(restored.GetDeletionId(), one.followed.GetDeletionId()) {
				t.Errorf("%s: a RepoRestore of deletion %x", one.name, restored.GetDeletionId())
			}
		}
	}
}

// The verified state's one repo row, for a client that reads who administers it.
type evsTestRepoView struct {
	GkmAuthView
	row *protocol.AclRepo
}

// The one row, whichever repo is asked for.
func (self *evsTestRepoView) Repo(repoId Id) *protocol.AclRepo { return self.row }

// A device that is no admin of its owner's repo makes itself one, then deletes it, waiting out a gate that does not
// hold the entry yet; an admin files the delete alone, and is not kept waiting by a scope evs refuses it.
func TestEvsDeleteOwnedJoinsTheAdmins(t *testing.T) {
	admin := func(name string, removedAt uint64) *protocol.AclRepoAdminRow {
		return &protocol.AclRepoAdminRow{SidecarId: evsTestId(name).Bytes(), RemovedAt: removedAt}
	}
	cases := []struct {
		name   string
		admins []*protocol.AclRepoAdminRow
		joins  bool
	}{
		{name: "made by another device", admins: []*protocol.AclRepoAdminRow{admin("phone", 0)}, joins: true},
		{name: "its admin row removed", admins: []*protocol.AclRepoAdminRow{admin("phone", 0), admin("sidecar", 9)}, joins: true},
		{name: "made here", admins: []*protocol.AclRepoAdminRow{admin("sidecar", 0)}},
	}
	for _, c := range cases {
		sent := 0
		test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			sent += 1
			if 1 < sent {
				writer.WriteHeader(http.StatusOK)
				return
			}
			body, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE})
			writer.WriteHeader(http.StatusForbidden)
			writer.Write(body)
		}), newEvsTestStore(t))
		view := &evsTestRepoView{row: &protocol.AclRepo{Admins: c.admins}}
		test.client.args.Config = func() GkmAuthView { return view }
		repo := test.client.Repo(evsTestId("repo"))
		err := repo.DeleteOwned(t.Context(), true)
		want := []bridge.SignedType{bridge.SignedType_SIGNED_REPO_DELETE}
		if c.joins {
			want = []bridge.SignedType{bridge.SignedType_SIGNED_REPO_ADMIN, bridge.SignedType_SIGNED_REPO_DELETE}
		}
		if !slices.Equal(test.poster.filed, want) {
			t.Fatalf("%s: filed %v", c.name, test.poster.filed)
		}
		if !c.joins {
			if !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE) || sent != 1 {
				t.Errorf("%s: %v after %d requests", c.name, err, sent)
			}
			continue
		}
		joined := test.poster.bodies[0].(*protocol.RepoAdmin)
		if err != nil || sent != 2 || !bytes.Equal(joined.GetRepoId(), repo.RepoId().Bytes()) || !bytes.Equal(joined.GetSidecarId(), evsTestId("sidecar").Bytes()) ||
			joined.GetChange() != protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD || !test.poster.bodies[1].(*protocol.RepoDelete).GetNow() {
			t.Errorf("%s: %v after %d requests, filed %v", c.name, err, sent, test.poster.bodies)
		}
	}
}

// A hint raises the version the next read must reach past evs's cache, and a lower or malformed one changes nothing.
func TestEvsHintRaisesOnlyTheHintedVersion(t *testing.T) {
	test := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t))
	repoId, refId := evsTestId("repo"), evsTestId("ref")
	hint := func(version uint64) []byte {
		delta, _ := proto.Marshal(&protocol.EvsHeadChanged{RefId: refId.Bytes(), Version: version})
		return delta
	}
	test.client.ReceiveHint(repoId, 100, hint(7))
	test.client.ReceiveHint(repoId, 101, hint(5))
	test.client.ReceiveHint(repoId, 102, []byte{0xff})
	if got := test.client.hintedVersion(repoId, refId); got != 7 {
		t.Errorf("hinted %d", got)
	}
}

// Every method this draft does not build answers ErrEvsNotBuilt and sends nothing, and Import with no mount registry,
// a head-mode client's, refuses the same way.
func TestEvsUnbuiltMethodsRefuse(t *testing.T) {
	sent := 0
	test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		sent += 1
	}), newEvsTestStore(t))
	repo := test.client.Repo(evsTestId("repo"))
	ctx := context.Background()
	// Deposit, Consume and Erasures are EVS1-M2-29's and -30's, built
	calls := []error{}
	_, err := repo.Import(ctx, &EvsImportArgs{})
	calls = append(calls, err)
	for i, err := range calls {
		if !errors.Is(err, ErrEvsNotBuilt) {
			t.Errorf("call %d: %v", i, err)
		}
	}
	if sent != 0 {
		t.Errorf("sent %d", sent)
	}
}

// A state that answers a sidecar's own row, as its verified state shows it; it answers nothing else.
type evsTestAgentView struct {
	GkmAuthView
	row *bridge.SidecarRow
}

func (self *evsTestAgentView) SidecarRow(sidecarId Id) *bridge.SidecarRow {
	return self.row
}

// An agents' enclave's gkm client: no generation of the repo until a member device has formed its group, which formedAt
// asks in shows, or never with a negative one.
type evsTestAgentGkm struct {
	evsTestGkm
	asks     int
	formedAt int
}

func (self *evsTestAgentGkm) CurrentRepoKey(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asks += 1
	if 0 <= self.formedAt && self.formedAt <= self.asks {
		return evsTestRepoKey(repoId, 1), nil
	}
	return nil, ErrGkmUnavailable
}

// QD-638 (KEYS-M2-32): an agents' enclave's CreateRepo files the RepoCreate and places the repo, creates no group of
// its own, and waits for generation 1, which a member device's group gives it: asked again after GroupFormWait until it
// holds it, then activated; with no member device acting it answers ErrEvsRepoKeying after GroupFormWaitCount waits,
// the repo made and not activated, and a CreateRepo resuming it activates once the group stands.
func TestEvsCreateRepoByAnEnclaveWaitsForAMemberDevicesGroup(t *testing.T) {
	routes := []string{}
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		routes = append(routes, request.Method+" "+request.URL.Path)
		writer.WriteHeader(http.StatusOK)
	})
	test := newEvsTestClient(t, handler, newEvsTestStore(t))
	identity := test.client.args.Identity()
	view := &evsTestAgentView{row: &bridge.SidecarRow{
		SidecarId: identity.SidecarId.Bytes(), Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE),
	}}
	test.client.args.Config = func() GkmAuthView { return view }
	agentGkm := &evsTestAgentGkm{formedAt: 3}
	test.client.args.Gkm = agentGkm
	repo, err := test.client.CreateRepo(context.Background(), &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err != nil {
		t.Fatalf("the enclave's CreateRepo: %v", err)
	}
	repoPath := "/evs/v1/repos/" + evsUrlId(repo.RepoId())
	if want := []string{"PUT " + repoPath, "POST " + repoPath + "/activate"}; strings.Join(routes, ",") != strings.Join(want, ",") {
		t.Errorf("routes %v", routes)
	}
	if len(agentGkm.created) != 0 {
		t.Errorf("an enclave created a group of its own: %v", agentGkm.created)
	}
	if waited := test.clock.waited(); len(waited) != 2 || waited[0] != test.client.settings.GroupFormWait {
		t.Errorf("the enclave's waits: %v", waited)
	}

	// no member device acts: the repo is made, keying, and the error says so
	routes = nil
	never := &evsTestAgentGkm{formedAt: -1}
	test.client.args.Gkm = never
	keying, err := test.client.CreateRepo(context.Background(), &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if !errors.Is(err, ErrEvsRepoKeying) || keying == nil {
		t.Fatalf("an enclave's CreateRepo with no member device acting: %v", err)
	}
	if never.asks != test.client.settings.GroupFormWaitCount+1 {
		t.Errorf("%d asks, want %d", never.asks, test.client.settings.GroupFormWaitCount+1)
	}
	for _, route := range routes {
		if strings.HasSuffix(route, "/activate") {
			t.Fatalf("a repo no member device formed was activated")
		}
	}
	// a member device returns and forms it: the resumed CreateRepo activates
	routes = nil
	test.client.args.Gkm = &evsTestAgentGkm{formedAt: 1}
	resumeRepoId := keying.RepoId()
	if _, err := test.client.CreateRepo(context.Background(), &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL, ResumeRepoId: &resumeRepoId}); err != nil {
		t.Fatalf("the resumed CreateRepo: %v", err)
	}
	if len(routes) == 0 || !strings.HasSuffix(routes[len(routes)-1], "/activate") {
		t.Errorf("the resumed CreateRepo did not activate: %v", routes)
	}
	if len(test.poster.filed) != 2 {
		t.Errorf("%d RepoCreates filed for two repos", len(test.poster.filed))
	}
}

// A clock whose waits never end: what goes on goes on for another reason.
type evsTestUntoldClock struct {
	*evsTestClock
}

func (self *evsTestUntoldClock) After(timeout time.Duration) <-chan time.Time {
	return nil
}

// An agents' enclave activates the repo it creates as it takes generation 1, which gkm's hint brings, and not at the
// next time it would have asked: no wait of its clock ends here. Its first agent stood 2 s for nothing (HIMP-7).
func TestEvsCreateRepoByAnEnclaveActivatesAsItTakesTheKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	routes := []string{}
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		routes = append(routes, request.Method+" "+request.URL.Path)
		writer.WriteHeader(http.StatusOK)
	})
	test := newEvsTestClient(t, handler, newEvsTestStore(t))
	identity := test.client.args.Identity()
	view := &evsTestAgentView{row: &bridge.SidecarRow{
		SidecarId: identity.SidecarId.Bytes(), Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE),
	}}
	test.client.args.Config = func() GkmAuthView { return view }
	keys := newEvsTestFirstKeyGkm()
	test.client.args.Gkm, test.client.clock = keys, &evsTestUntoldClock{evsTestClock: test.clock}
	created := make(chan error, 1)
	go func() {
		_, err := test.client.CreateRepo(ctx, &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL})
		created <- err
	}()
	select {
	case <-keys.asked:
	case err := <-created:
		t.Fatalf("the create ended before any device formed the group: %v", err)
	}
	keys.take()
	if err := <-created; err != nil {
		t.Fatalf("the create as the key came: %v", err)
	}
	if len(routes) != 2 || !strings.HasSuffix(routes[1], "/activate") {
		t.Errorf("routes %v", routes)
	}
}

// evsTestAgentView on a network whose agent_repos feature is on.
type evsTestAgentReposView struct {
	evsTestAgentView
}

// On for every feature.
func (self *evsTestAgentReposView) AuthFeatureOn(feature AuthFeature) bool { return true }

// An agents' enclave creates its agent's repo with its write right alone (DESIGN-COMPUTE §16.6): no call of it asks
// admin, it forms no group, and it waits for its sponsor's device as many times as the create says, then leaves the
// repo keying for a create that resumes it. A tagged sidecar forms its own.
func TestEvsCreateRepoByAnEnclave(t *testing.T) {
	routes := []string{}
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		routes = append(routes, request.Method+" "+request.URL.Path)
		writer.WriteHeader(http.StatusOK)
	})
	test := newEvsTestClient(t, handler, newEvsTestStore(t))
	identity := test.client.args.Identity()
	row := &bridge.SidecarRow{
		SidecarId: identity.SidecarId.Bytes(), MemberId: evsTestId("sponsor").Bytes(),
		TagIds:       [][]byte{EnclaveTagAtom().Bytes(), EnclaveIdTagAtom(evsTestId("enclave")).Bytes()},
		Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE),
	}
	view := &evsTestAgentReposView{evsTestAgentView: evsTestAgentView{row: row}}
	test.client.args.Config = func() GkmAuthView { return view }
	asleep := &evsTestAgentGkm{formedAt: -1}
	test.client.args.Gkm = asleep
	waitCount, sponsorId := 1, evsTestId("sponsor")
	args := &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_AGENT, OwnerMemberId: &sponsorId, LabelMac: bytes.Repeat([]byte{7}, AgentRepoLabelMacByteCount), FormWaitCount: &waitCount, FormWait: time.Second}
	keying, err := test.client.CreateRepo(t.Context(), args)
	if !errors.Is(err, ErrEvsRepoKeying) || keying == nil || asleep.asks != waitCount+1 || len(asleep.created) != 0 {
		t.Fatalf("with no device awake: %v, %d asks, %d groups", err, asleep.asks, len(asleep.created))
	}
	if waited := test.clock.waited(); !slices.Equal(waited, []time.Duration{time.Second}) {
		t.Errorf("the enclave waited %v", waited)
	}
	repoId, noWait := keying.RepoId(), 0
	awake := &evsTestAgentGkm{formedAt: 1}
	test.client.args.Gkm = awake
	args.ResumeRepoId, args.FormWaitCount = &repoId, &noWait
	if _, err := test.client.CreateRepo(t.Context(), args); err != nil || awake.asks != 1 || len(awake.created) != 0 {
		t.Fatalf("resuming the repo a device formed: %v, %d asks, %d groups", err, awake.asks, len(awake.created))
	}
	repoPath := "/evs/v1/repos/" + evsUrlId(repoId)
	if want := []string{"PUT " + repoPath, "PUT " + repoPath, "POST " + repoPath + "/activate"}; !slices.Equal(routes, want) {
		t.Errorf("routes %v, want %v", routes, want)
	}
	for _, scopes := range test.tokens.scopes {
		if !slices.Equal(scopes, []string{"repo:" + repoId.String() + ":rw"}) {
			t.Errorf("the enclave asked %v", scopes)
		}
	}
	if len(test.poster.filed) != 1 {
		t.Errorf("%d RepoCreates for one repo", len(test.poster.filed))
	}
	// a tagged sidecar of the network's is its repo's admin and forms the group
	view.row = &bridge.SidecarRow{SidecarId: identity.SidecarId.Bytes(), TagIds: [][]byte{evsTestId("tag").Bytes()}}
	test.tokens.scopes = nil
	if _, err := test.client.CreateRepo(t.Context(), &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL}); err != nil || len(awake.created) != 1 {
		t.Fatalf("a tagged sidecar's create: %v, %d groups", err, len(awake.created))
	}
	for _, scopes := range test.tokens.scopes {
		if len(scopes) != 1 || !strings.HasSuffix(scopes[0], ":admin") {
			t.Errorf("a tagged creator asked %v", scopes)
		}
	}
}

// A gkm client whose creations all come after a member device's: gkm's 409, the draft gone.
type evsTestLateGroupGkm struct {
	evsTestAgentGkm
}

// The creation another device won.
func (self *evsTestLateGroupGkm) CreateGroup(ctx context.Context, args *GkmCreateGroupArgs) (*EvsRepoKey, error) {
	if _, err := self.evsTestAgentGkm.CreateGroup(ctx, args); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("%w: repo %s", ErrGkmGroupFormed, args.RepoId)
}

// QD-638 (owner decision 365): gkm hints the network's member devices about the keying repo of a tagged or an ephemeral
// sidecar, and one that forms its group before the creator does wins: the creator waits for generation 1 by that
// device's wrap and activates the repo. A member device's own creation that another won ends with the error.
func TestEvsCreateRepoByATaggedSidecarTakesTheGroupADeviceFormedFirst(t *testing.T) {
	for _, creator := range []struct {
		name string
		row  *bridge.SidecarRow
		won  bool
	}{
		{name: "tagged", row: &bridge.SidecarRow{TagIds: [][]byte{evsTestId("tag").Bytes()}}, won: true},
		{name: "ephemeral", row: &bridge.SidecarRow{MemberId: evsTestId("member").Bytes(), Ephemeral: true}, won: true},
		{name: "member device", row: &bridge.SidecarRow{MemberId: evsTestId("member").Bytes()}},
	} {
		func() {
			routes := []string{}
			handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				routes = append(routes, request.Method+" "+request.URL.Path)
				writer.WriteHeader(http.StatusOK)
			})
			test := newEvsTestClient(t, handler, newEvsTestStore(t))
			identity := test.client.args.Identity()
			creator.row.SidecarId = identity.SidecarId.Bytes()
			view := &evsTestAgentView{row: creator.row}
			test.client.args.Config = func() GkmAuthView { return view }
			late := &evsTestLateGroupGkm{evsTestAgentGkm: evsTestAgentGkm{formedAt: 2}}
			test.client.args.Gkm = late
			_, err := test.client.CreateRepo(t.Context(), &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL})
			activated := slices.ContainsFunc(routes, func(route string) bool { return strings.HasSuffix(route, "/activate") })
			if len(late.created) != 1 {
				t.Fatalf("%s: %d groups tried", creator.name, len(late.created))
			}
			if !creator.won {
				if !errors.Is(err, ErrGkmGroupFormed) || activated || late.asks != 0 {
					t.Fatalf("%s: a member device's lost creation: %v, activated %t, %d asks", creator.name, err, activated, late.asks)
				}
				return
			}
			if err != nil || !activated {
				t.Fatalf("%s: the create a device came before: %v, activated %t", creator.name, err, activated)
			}
			if waited := test.clock.waited(); late.asks != 2 || len(waited) != 1 || waited[0] != test.client.settings.GroupFormWait {
				t.Errorf("%s: %d asks for generation 1, the waits %v", creator.name, late.asks, waited)
			}
		}()
	}
}

func TestEvsTransportRefusesAnEndpointBoundByAnotherClient(t *testing.T) {
	calls := 0
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusOK)
	})
	first := newEvsTestClient(t, handler, newEvsTestStore(t))
	second := newEvsTestClient(t, handler, newEvsTestStore(t))
	ctx, _ := first.client.http.withQueueEndpoint(t.Context())
	call := &evsCall{method: http.MethodPost, path: "/push", body: &protocol.EvsPushRequest{}}
	if err := second.client.http.callMessage(ctx, call, nil); !errors.Is(err, errEvsQueueStoreChanged) || calls != 0 {
		t.Fatalf("another client accepted a bound endpoint: %v, %d calls", err, calls)
	}
}

// A client that was closed and dropped is let go with its queue and its cache, both of which lead back to it: the queue
// holds it, and the cache asks its Sidecar, which holds it too, for the cap.
func TestEvsClosedClientIsLetGo(t *testing.T) {
	args := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client.args
	dropped := func() weak.Pointer[EvsClient] {
		own := *args
		owner := struct{ client *EvsClient }{}
		own.CacheCap = func() (int64, error) {
			if owner.client == nil {
				// it is asked while the client is made too
				return own.Settings.CacheByteCount, nil
			}
			return owner.client.settings.CacheByteCount, nil
		}
		client, err := NewEvsClient(&own)
		if err != nil {
			t.Fatal(err)
		}
		owner.client = client
		if queue, cache := client.writeQueue(), client.mirrorCache(); queue != client.writeQueue() || cache != client.mirrorCache() {
			t.Fatal("a client's queue or cache changed between two uses")
		}
		client.Close()
		return weak.Make(client)
	}()
	runtime.GC()
	runtime.GC()
	if dropped.Value() != nil {
		t.Error("a closed client stays for the rest of the process")
	}
}
