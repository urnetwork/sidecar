//go:build !ios_extension && !sidecar_http

// The device's x402 client for the engines' keyless gateways, Brave's and Parallel's (DESIGN-COMPUTE §21.3, §21.4, §21.5,
// §21.8, §21.9, CF-13's device half, R-SRCH-3, R-SRCH-4, R-SRCH-7, D-SRCH-2, D-SRCH-3, D-SRCH-9, IC-2, IC-15, compute-11,
// decision 1498; SRCH-M13-02). One search, WebSearchClient.Search, by the first engine of the signed line it may ask;
// where that one is passed over before anything was paid, steps 1's price and 3 and 5 on run again for the next
// (websearch_engine.go, which also says what each engine has of its own):
//
//  1. policy    the newest verified policy's search line under a current freshness ticket, and the catalog's
//     search/<engine>/<kind> at its price (WebSearchPolicy); else search_off, nothing sent
//  2. terms     our service asked, by GET /compute/terms, whether the network accepted the web search clause published now
//     and whether its searches are open (websearch_terms.go): terms_required with the terms, search_off, or
//     device_refused where it shows this device none; an answer that can't be had is unavailable. Then, once the budget
//     holds the price, GET compute/v1/search/admission says whether the broker takes this device's searches: its
//     search_off, naming the clause where that is missing, its pause, or capacity where it does not answer. Before both
//     pass nothing goes to the gateway, not even to ask the price, since the request for the price carries the question,
//     and what the broker can refuse without an offer it refuses before that. The broker's yes stands for
//     AdmissionCheckRetention, or until an authorization is refused paused, payee_refused or search_off for more than its
//     engine; what depends on the offer, the balance and the caps is step 8's, and a query refused there has reached the
//     gateway unpaid
//  3. budget    the device's own budget check holds the search's price first (WebSearchBudget, INFER's ledger):
//     insufficient_quota
//  4. pace      at most DevicePaceCount searches a DevicePaceWindow from this device, taken before the budget's hold: a
//     search past it waits its turn, at most half of AnswerTimeout, and is then refused rate_limited (device_limit.go;
//     DESIGN-THIRD-PASS §53.6). One refused here, at the budget, by the broker or for want of a window takes no place
//  5. egress    a session on auto egress whatever the network's egress mode (R-SRCH-4), on an exit other than the last
//     search's where the egress offers one (WebSearchDialer): DoH through it, the engine's host dialed pinned, TLS to
//     that host alone, so a query goes nowhere but there; no egress answers unavailable
//  6. request   the engine's (webSearchAdapter.Request), with Content-Type where it has a body, Accept-Encoding and a
//     User-Agent naming ur, its version and URnetwork, nothing else
//  7. offer     the 402's x402 v2 offer checked against the policy and the catalog (websearch_x402.go): bad_offer, unpaid
//  8. admission a 32-byte nonce and a 16-byte request id drawn; {pay_to, nonce} sealed to searchsigner
//     (websearch_seal.go) and POST compute/v1/search/authorize with this device's unreported outcomes; a lost answer
//     asked again with the same request id, attempt and sealed bytes, which the signer re-signs to the same bytes
//  9. check     the answer opened under the device's own request and held to the same payee and value, its own nonce,
//     the fixed window of a minute near this device's clock, and a signature recovering to the policy's payer;
//     else refused, counted, nothing paid
//  10. paid     before it leaves, the query's BeforePay is told the payment's nonce and minute (the tool journals them);
//     then the same request, on the same connection, with x402 v2's payload base64 in the settings' header
//  11. answer    read within AnswerTimeout of the paid retry leaving and AnswerMaxByteCount, its whitelist the engine's
//     (webSearchAdapter.Read), and PAYMENT-RESPONSE's transaction where sent
//  12. retries   a 402 after paying (Parallel lost its payee) takes the next attempt, a new nonce and its own hold
//     under the same request id, up to the engine's AttemptMaxCount; a 429 waits its Retry-After and goes again through
//     the same exit, never another (§21.9), at most RateLimitedRetryCount times, but one before paying isn't waited for
//     where another engine can take over
//  13. outcome   every search that reached its paid retry counts one class: ok, provider_error (an error or unreadable
//     answer after payment), timeout (no answer within AnswerTimeout) or refused (the paid retry refused: a second
//     402 past the last attempt, a payment error, a 429 past its retries); and so does an authorization refused at
//     the check
//  14. answer    WebSearchAnswer: the results, the raw answer's SHA-256, the nonce, the minute, the transaction and the
//     price, for the tool's stub
//
// The unpaid request and its paid retry share one connection, so both leave by one exit; one the gateway closes is
// dialed again through the same session. No other call and no other rail of an engine is used (R-SRCH-7). A
// payment that may have settled is never offered against a new 402, and an answer lost after it is paid for (CO-30).
// No query, objective or result reaches a log, a metric or an error.
//
// Safe for concurrent use: the last exit, the engines' rests and the broker's last yes sit under stateLock; each search
// keeps its own state.

package sidecar

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// The codes a search ends with after its payment: its outcome class, which the tool shows, and the one a search that
// never reached the gateway answers.
const (
	WebSearchCodeProviderError = WebSearchOutcomeProviderError
	WebSearchCodeTimeout       = WebSearchOutcomeTimeout
	WebSearchCodeUnavailable   = "unavailable"
)

// One search as the tool or `ur search` asks it.
type WebSearchQuery struct {
	// One sentence on what is wanted; empty leaves it out of the body.
	Objective string
	// One to QueryMaxCount keyword queries.
	Queries []string
	// One of WebSearchModes; empty is fast. Parallel's alone: Brave has none.
	Mode string
	// The engines the search may ask, each one its caller has a cover for, in any order; nil for every one.
	Engines []string
	// The engines that would take over but for their privacy tier, which is off: never asked, and named where nobody
	// answered.
	TierOff []string
	// Nil where an engine of tier may read the search, asked right before each engine gets anything, since the switches
	// may have changed while the search waited (§59.5); else the refusal. Nil itself allows every one.
	AllowsTier func(ctx context.Context, tier ModelTier) error
	// The agent the search is charged to (§21.9), nil for none: a terminal search naming no agent.
	AgentId *Id
	// The budgets of the run that asks and of those it was launched from, which a search spends beside its agent's and
	// its device's (R-SRCH-2, §21.9). None for a search no Harness run makes.
	RunBudgets []*ComputeBudget
	// Called once before each paid retry leaves, with the payment the search is about to make; an error stops the
	// search unpaid. Nil calls nothing.
	BeforePay func(payment *WebSearchPayment) error
}

// A payment a search is about to make: what the tool journals so the charge check counts a search whose answer is lost.
type WebSearchPayment struct {
	// The engine it pays.
	Engine    string
	RequestId []byte
	Attempt   uint32
	Nonce     []byte
	MinuteS   int64
}

// One result, from the engine's answer's whitelist.
type WebSearchResult struct {
	Url         string
	Title       string
	PublishDate string
	Excerpts    []string
}

// A served search.
type WebSearchAnswer struct {
	// The engine that read the question and answered it, and those passed over before it, which may have read it too.
	Engine     string
	PassedOver []*WebSearchPassedOver
	// That engine's pill, under the policy the search was made by; empty is Not private.
	Tier     ModelTier
	Results  []*WebSearchResult
	Warnings []string
	// SHA-256 of the gateway's answer as received.
	AnswerSha256 [sha256.Size]byte
	// The payment that bought it: its nonce, its minute, its request id and attempt, and its transaction where the
	// gateway named one.
	Nonce       []byte
	MinuteS     int64
	RequestId   []byte
	Attempt     uint32
	Transaction []byte
	// The authorization's value in the asset's units, and what the network is charged for it, in nano-USD.
	Amount       uint64
	PriceNanoUsd int64
	// What the catalog sold the search as: Parallel's mode, or WebSearchKindContext of Brave.
	Mode string
}

// What a session is asked for.
type WebSearchSessionArgs struct {
	// Always auto for a search (R-SRCH-4): an exit of the network's own would show the engine an address of theirs.
	Egress AclComputeEgress
	// The last search's exit, which this one leaves by only where the egress offers no other; empty for none.
	AvoidExit string
}

// The egress one search leaves through (FETCH-M13-01's SidecarEgress in production). Safe for concurrent use.
type WebSearchDialer interface {
	Session(ctx context.Context, args *WebSearchSessionArgs) (WebSearchSession, error)
}

// One search's way out: every dial leaves by one exit.
type WebSearchSession interface {
	// The exit's opaque id.
	Exit() string
	// Resolves address's host by the egress's DoH and dials it pinned through the session's exit.
	DialContext(ctx context.Context, network string, address string) (net.Conn, error)
	Close() error
}

// The device's budgets as a search spends them (§16.4, §21.9; INFER C§6.4's check). Safe for concurrent use.
type WebSearchBudget interface {
	// Holds priceNanoUsd against the budgets a search by agentId spends, runBudgets among them, all of them or none; an
	// error where one has no room.
	Hold(ctx context.Context, holdId Id, agentId *Id, runBudgets []*ComputeBudget, priceNanoUsd int64) error
	// The hold's payment may have settled: it is spent at priceNanoUsd.
	Settle(holdId Id, priceNanoUsd int64) error
	// Nothing was paid.
	Release(holdId Id) error
}

// What NewWebSearchClient builds on.
type WebSearchClientArgs struct {
	// Nil takes DefaultWebSearchSettings.
	Settings *WebSearchSettings
	// Required.
	Policy WebSearchPolicy
	Terms  WebSearchTerms
	Broker WebSearchBroker
	Dialer WebSearchDialer
	Budget WebSearchBudget
	// Where outcomes wait to be reported; nil keeps none.
	Outcomes *WebSearchOutcomeLog
	// Optional device event for an authorization refused for balance.
	ComputeNeeded func(action string)
	// Nil reads real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
	// The roots the gateway's certificate chains to; nil for the system's.
	RootCAs *x509.CertPool
	// What the User-Agent names after ur, empty for none.
	Version string
	// Where nonces and request ids are drawn from; nil for crypto/rand.
	Random io.Reader
}

// See the file header.
type WebSearchClient struct {
	settings      *WebSearchSettings
	policy        WebSearchPolicy
	terms         WebSearchTerms
	broker        WebSearchBroker
	dialer        WebSearchDialer
	budget        WebSearchBudget
	outcomes      *WebSearchOutcomeLog
	computeNeeded func(action string)
	clock         Clock
	log           Logger
	rootCAs       *x509.CertPool
	version       string
	random        io.Reader
	// this device's searches, DevicePaceCount a DevicePaceWindow
	pace *DeviceLimit

	stateLock sync.Mutex
	lastExit  string
	// by engine (websearch_engine.go)
	rests map[string]*webSearchEngineRest
	// when the broker last said that it takes this device's searches, zero for never or no longer
	admittedAt time.Time
	// how often that yes was dropped: one asked for before a drop and answered after it may be older than what dropped it
	admissionDropCount uint64
}

// A client over args.
func NewWebSearchClient(args *WebSearchClientArgs) (*WebSearchClient, error) {
	if args == nil || args.Policy == nil || args.Terms == nil || args.Broker == nil || args.Dialer == nil || args.Budget == nil {
		return nil, errors.New("web search client: a policy, the terms, a broker, a dialer and a budget")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultWebSearchSettings()
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	random := args.Random
	if random == nil {
		random = rand.Reader
	}
	return &WebSearchClient{
		settings:      settings,
		policy:        args.Policy,
		terms:         args.Terms,
		broker:        args.Broker,
		dialer:        args.Dialer,
		budget:        args.Budget,
		outcomes:      args.Outcomes,
		computeNeeded: args.ComputeNeeded,
		clock:         clock,
		log:           log,
		rootCAs:       args.RootCAs,
		version:       args.Version,
		random:        random,
		rests:         map[string]*webSearchEngineRest{},
		pace: NewDeviceLimit(&DeviceLimitArgs{On: fmt.Sprintf("%d web searches a %s", settings.DevicePaceCount, settings.DevicePaceWindow),
			MaxCount: settings.DevicePaceCount, Window: settings.DevicePaceWindow, Settings: settings.DeviceLimit, Clock: clock}),
	}, nil
}

// The settings the client reads.
func (self *WebSearchClient) Settings() *WebSearchSettings {
	return self.settings
}

// query's mode, and nil where its fields are within the gateway's documented limits; else invalid_arguments.
func (self *WebSearchClient) checkQuery(query *WebSearchQuery) (string, error) {
	if query == nil {
		return "", webSearchRefusal(WebSearchCodeInvalid, nil, "no query")
	}
	mode := query.Mode
	if mode == "" {
		mode = WebSearchModeFast
	}
	known := false
	for _, candidate := range WebSearchModes {
		known = known || candidate == mode
	}
	if !known {
		return "", webSearchRefusal(WebSearchCodeInvalid, nil, "mode is one of %s", strings.Join(WebSearchModes, ", "))
	}
	if len(query.Queries) < self.settings.QueryMinCount || self.settings.QueryMaxCount < len(query.Queries) {
		return "", webSearchRefusal(WebSearchCodeInvalid, nil, "%d to %d queries", self.settings.QueryMinCount, self.settings.QueryMaxCount)
	}
	for _, text := range query.Queries {
		if strings.TrimSpace(text) == "" || !utf8.ValidString(text) || self.settings.QueryMaxCharacterCount < utf8.RuneCountInString(text) {
			return "", webSearchRefusal(WebSearchCodeInvalid, nil, "each query 1 to %d characters", self.settings.QueryMaxCharacterCount)
		}
	}
	if !utf8.ValidString(query.Objective) || self.settings.ObjectiveMaxCharacterCount < utf8.RuneCountInString(query.Objective) {
		return "", webSearchRefusal(WebSearchCodeInvalid, nil, "an objective of at most %d characters", self.settings.ObjectiveMaxCharacterCount)
	}
	return mode, nil
}

// The call a search is part of, as the device's limits see it: ctx's, or a new one its caller ends, and whether ctx's.
func (self *WebSearchClient) deviceCall(ctx context.Context) (*DeviceCall, bool) {
	return deviceCallOf(ctx, &DeviceCallArgs{Timeout: self.settings.AnswerTimeout, Settings: self.settings.DeviceLimit, Clock: self.clock})
}

// Waits for a search's turn on this device, held by ctx's DeviceCall for the Search that follows, so that its caller
// reads what may have changed meanwhile, its run's taint and counts, after the wait and not before it.
func (self *WebSearchClient) Turn(ctx context.Context) error {
	call, carried := self.deviceCall(ctx)
	if !carried {
		return errors.New("web search: a turn with no call to hold it")
	}
	return self.turn(ctx, call)
}

// Takes call's place in the device's pace, where it holds none.
func (self *WebSearchClient) turn(ctx context.Context, call *DeviceCall) error {
	if call.holdsTurn() {
		return nil
	}
	place, err := self.pace.Take(ctx, call)
	if err != nil {
		return webSearchLimitRefusal(err)
	}
	call.tookTurn(place)
	return nil
}

// A device limit's err as what a search answers: rate_limited with when to retry, or timeout where the search ended as
// it waited; nil where err is of no limit.
func webSearchLimitRefusal(err error) error {
	limitErr, limited := deviceLimitErrorOf(err)
	switch {
	case !limited:
		return nil
	case limitErr.Err != nil:
		return webSearchRefusal(WebSearchCodeTimeout, err, "the search ended as it waited its turn")
	}
	refusal := webSearchRefusal(WebSearchCodeRateLimited, err, "%s", limitErr)
	refusal.RetryAfter = limitErr.RetryAfter
	return refusal
}

// The last search's exit, which the next avoids where it can.
func (self *WebSearchClient) avoidExit() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.lastExit
}

// Notes the exit a search left by.
func (self *WebSearchClient) setLastExit(exit string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lastExit = exit
}

// Whether the broker's last yes still stands, a sleep of the computer's counted, and how often one was dropped so far.
func (self *WebSearchClient) admission() (stands bool, dropCount uint64) {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stands = !self.admittedAt.IsZero() && clockBeforeEnd(now, self.admittedAt.Add(self.settings.AdmissionCheckRetention))
	return stands, self.admissionDropCount
}

// Keeps the broker's yes as of askedAt, when dropCount was read, unless a yes was dropped since.
func (self *WebSearchClient) keepAdmission(askedAt time.Time, dropCount uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.admissionDropCount == dropCount {
		self.admittedAt = askedAt
	}
}

// Drops the broker's yes, and any that is on its way.
func (self *WebSearchClient) dropAdmission() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.admittedAt = time.Time{}
	self.admissionDropCount += 1
}

// Whether the broker takes this device's searches, asked again as an authorization is where no answer comes. A refusal
// has ErrWebSearchNotSent beneath it.
func (self *WebSearchClient) checkAdmission(ctx context.Context) error {
	for retry := 0; ; retry += 1 {
		stands, dropCount := self.admission()
		if stands {
			// kept, or another search's asking brought it meanwhile
			return nil
		}
		// kept from before the asking, so a yes never stands past its time
		askedAt := self.clock.Now()
		err := self.broker.CheckAdmission(ctx)
		if err == nil {
			self.keepAdmission(askedAt, dropCount)
			return nil
		}
		if refusal, ok := webSearchBrokerRefusal(err); ok {
			refusal.cause = errors.Join(ErrWebSearchNotSent, err)
			return refusal
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if self.settings.BrokerRetryCount <= retry {
			return webSearchRefusal(WebSearchCodeCapacity, errors.Join(ErrWebSearchNotSent, err), "the broker did not answer")
		}
	}
}

// n bytes from the client's source.
func (self *WebSearchClient) draw(n int) ([]byte, error) {
	out := make([]byte, n)
	if _, err := io.ReadFull(self.random, out); err != nil {
		return nil, err
	}
	return out, nil
}

// Counts one outcome on engine, logging a count that could not be kept.
func (self *WebSearchClient) outcome(engine string, class string) {
	if self.outcomes == nil {
		return
	}
	if err := self.outcomes.Add(engine, class); err != nil {
		self.log.Warningf("[websearch]an outcome was not kept: %v", err)
	}
}

// Counts engine passed over for reason and says so in the log, never what was asked.
func (self *WebSearchClient) passedOver(engine string, reason string) {
	self.log.Infof("[websearch]%s was passed over: %s", engine, reason)
	if self.outcomes == nil {
		return
	}
	if err := self.outcomes.AddPassed(engine, reason); err != nil {
		self.log.Warningf("[websearch]an engine passed over was not counted: %v", err)
	}
}

// One search (see the file header). A refusal is a *WebSearchError, its code what the search came to.
func (self *WebSearchClient) Search(ctx context.Context, query *WebSearchQuery) (*WebSearchAnswer, error) {
	mode, err := self.checkQuery(query)
	if err != nil {
		return nil, err
	}
	call, carried := self.deviceCall(ctx)
	if !carried {
		ctx = call.context(ctx)
		defer call.end()
	}
	if err := self.turn(ctx, call); err != nil {
		return nil, err
	}
	line, err := self.policy.Line(ctx)
	if err != nil {
		call.giveBack()
		return nil, err
	}
	entries, passed, unasked, err := self.candidates(line, query.Engines)
	if err != nil {
		call.giveBack()
		return nil, webSearchTierOff(err, line, query.TierOff)
	}
	accepted, left := false, false
	for i, entry := range entries {
		// one that rested is asked after all, and what comes of it is told instead
		passed = slices.DeleteFunc(passed, func(one *WebSearchPassedOver) bool { return one.Engine == entry.Engine })
		run, err := (*webSearchRun)(nil), query.tierRefusal(ctx, entry)
		if err == nil {
			run, err = self.prepare(ctx, query, mode, line, entry, &accepted)
		}
		if err == nil {
			left = true
			run.more = i+1 < len(entries)
			var answer *WebSearchAnswer
			if answer, err = run.leave(ctx); err == nil {
				answer.PassedOver = passed
				return answer, nil
			}
		}
		reason, over := webSearchPassedReason(err)
		if over && reason != WebSearchPassedTier {
			self.passedOver(entry.Engine, reason)
		}
		if !over || len(entries) <= i+1 {
			if !left {
				// refused before anything left
				call.giveBack()
			}
			err = webSearchEnded(err, entry.Engine, append(passed, unasked...))
			if over {
				err = webSearchTierOff(err, line, query.TierOff)
			}
			return nil, err
		}
		passed = append(passed, &WebSearchPassedOver{Engine: entry.Engine, Reason: reason})
	}
	return nil, webSearchRefusal(WebSearchCodeSearchOff, nil, "no search engine")
}

// Why entry may not read the search now, by its privacy tier, so that the next engine may take over; nil where it may.
func (self *WebSearchQuery) tierRefusal(ctx context.Context, entry *WebSearchPolicyEngine) error {
	if self.AllowsTier == nil {
		return nil
	}
	if err := self.AllowsTier(ctx, entry.tier()); err != nil {
		return webSearchRefusal(WebSearchCodeSearchOff, err, "%s", WebSearchTierOffText(entry.Engine, entry.tier())).over(WebSearchPassedTier)
	}
	return nil
}

// query for entry under the policy and the network's terms, which accepted notes once held, at the catalog's price and
// held by the device's budget, ready to go but for its session.
func (self *WebSearchClient) prepare(ctx context.Context, query *WebSearchQuery, mode string, line *WebSearchPolicyLine, entry *WebSearchPolicyEngine, accepted *bool) (*webSearchRun, error) {
	adapter := webSearchAdapterOf(entry.Engine)
	price, err := self.policy.Price(ctx, entry.Engine, adapter.Kind(mode))
	if err != nil {
		var refusal *WebSearchError
		if errors.As(err, &refusal) && refusal.Code == WebSearchCodeSearchOff {
			// this engine isn't sold now; another may be
			held := *refusal
			return nil, held.over(WebSearchPassedClosed)
		}
		return nil, err
	}
	if !*accepted {
		if err := webSearchTermsHold(ctx, self.terms); err != nil {
			return nil, err
		}
		*accepted = true
	}
	request, err := adapter.Request(query, mode, self.settings)
	if err != nil {
		return nil, webSearchRefusal(WebSearchCodeInvalid, nil, "the request does not encode")
	}
	// the device's own budget check comes before a byte leaves. The first attempt spends this hold; the catalog's price
	// bounds what its offer may cost.
	holdId := NewId()
	if err := self.budget.Hold(ctx, holdId, query.AgentId, query.RunBudgets, price.NanoUsdPerSearch); err != nil {
		return nil, webSearchRefusal(WebSearchCodeInsufficientQuota, err, "%v", err)
	}
	run := &webSearchRun{client: self, query: query, mode: mode, line: line, entry: entry, adapter: adapter, price: price, request: request, firstHold: &holdId}
	// the unpaid request carries the query, so a clause nobody accepted stops it here
	if err := self.checkAdmission(ctx); err != nil {
		run.releaseFirstHold()
		return nil, err
	}
	return run, nil
}

// One search's state on one engine.
type webSearchRun struct {
	client  *WebSearchClient
	query   *WebSearchQuery
	mode    string
	line    *WebSearchPolicyLine
	entry   *WebSearchPolicyEngine
	adapter webSearchAdapter
	price   *WebSearchPrice
	request *webSearchEngineRequest
	session WebSearchSession
	// another engine can take over
	more bool

	conn   net.Conn
	reader *bufio.Reader
	// the hold Search took before the search's first byte left, which the first attempt spends; nil once taken
	firstHold *Id
}

// The search through a session of its own, its hold and connection ended with it.
func (self *webSearchRun) leave(ctx context.Context) (*WebSearchAnswer, error) {
	client := self.client
	defer self.releaseFirstHold()
	session, err := client.dialer.Session(ctx, &WebSearchSessionArgs{Egress: AclComputeEgressAuto, AvoidExit: client.avoidExit()})
	if err != nil {
		if refusal := webSearchLimitRefusal(err); refusal != nil {
			return nil, refusal
		}
		return nil, webSearchRefusal(WebSearchCodeUnavailable, err, "no egress for the search: %v", err)
	}
	defer session.Close()
	client.setLastExit(session.Exit())
	self.session = session
	defer self.closeConnection()
	return self.search(ctx)
}

// How long a request has for its answer: a first one's less where another engine can take over.
func (self *webSearchRun) timeout(payment string) time.Duration {
	if payment == "" && self.more {
		return min(self.client.settings.OfferTimeout, self.client.settings.AnswerTimeout)
	}
	return self.client.settings.AnswerTimeout
}

// Releases the first hold where no attempt took it: nothing was paid.
func (self *webSearchRun) releaseFirstHold() {
	if self.firstHold == nil {
		return
	}
	if err := self.client.budget.Release(*self.firstHold); err != nil {
		self.client.log.Warningf("[websearch]the device's budget hold did not end: %v", err)
	}
	self.firstHold = nil
}

// A gateway answer as read.
type webSearchReply struct {
	status int
	header http.Header
	body   []byte
}

// Why an exchange read no answer: the deadline, or anything else.
var (
	errWebSearchExchangeTimeout = errors.New("web search: no answer within the timeout")
	errWebSearchAnswerTooLarge  = errors.New("web search: an answer past its cap")
	errWebSearchRequest         = errors.New("web search: a request that does not encode")
)

// Closes the search's connection, where one is open.
func (self *webSearchRun) closeConnection() {
	if self.conn != nil {
		self.conn.Close()
		self.conn = nil
		self.reader = nil
	}
}

// A connection to the engine's host through the session within timeout, TLS to that host alone.
func (self *webSearchRun) connect(ctx context.Context, timeout time.Duration) error {
	dialCtx := ctx
	if self.more {
		// a dial the exit never ends would keep the next engine waiting
		var cancel context.CancelFunc
		dialCtx, cancel = context.WithCancel(ctx)
		defer cancel()
		stop := self.client.clock.AfterFunc(timeout, cancel)
		defer stop()
	}
	raw, err := self.session.DialContext(dialCtx, "tcp", net.JoinHostPort(self.entry.Host, "443"))
	if err != nil {
		return err
	}
	conn := tls.Client(raw, &tls.Config{
		ServerName: self.entry.Host,
		RootCAs:    self.client.rootCAs,
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	})
	_, err = waitForWork(ctx, self.client.clock, self.answerWait(timeout), func(ctx context.Context) (struct{}, error) {
		return struct{}{}, conn.HandshakeContext(ctx)
	})
	if err != nil {
		conn.Close()
		if errors.Is(err, ErrHarnessWaitDeadline) {
			return errWebSearchExchangeTimeout
		}
		return err
	}
	self.conn, self.reader = conn, bufio.NewReader(conn)
	return nil
}

// The search's wait for its gateway, at most timeout for each connection and each answer.
func (self *webSearchRun) answerWait(timeout time.Duration) *HarnessWait {
	return &HarnessWait{Row: "K-66", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall, On: "the web search's answer",
		Deadline: self.client.clock.Now().Add(timeout)}
}

// One request on the search's connection, a new one through the same session where there is none, payment carried
// where it is not empty; the answer read whole within the timeout and the cap.
func (self *webSearchRun) exchange(ctx context.Context, payment string) (*webSearchReply, error) {
	timeout := self.timeout(payment)
	if self.conn == nil {
		if err := self.connect(ctx, timeout); err != nil {
			return nil, err
		}
	}
	reply, err := waitForWork(ctx, self.client.clock, self.answerWait(timeout), func(answerCtx context.Context) (*webSearchReply, error) {
		return self.exchangeOnce(answerCtx, payment)
	})
	if err != nil && errors.Is(err, ErrHarnessWaitDeadline) {
		return nil, errWebSearchExchangeTimeout
	}
	return reply, err
}

// The request and its answer on the open connection, which ctx's end closes.
func (self *webSearchRun) exchangeOnce(ctx context.Context, payment string) (*webSearchReply, error) {
	settings := self.client.settings
	target := &url.URL{Scheme: "https", Host: self.entry.Host, Path: self.request.path, RawQuery: self.request.params.Encode()}
	request, err := http.NewRequestWithContext(ctx, self.request.method, target.String(), bytes.NewReader(self.request.body))
	if err != nil {
		// never err, which names the URL and with it the question
		return nil, errWebSearchRequest
	}
	request.Header = http.Header{}
	if 0 < len(self.request.body) {
		request.Header.Set("Content-Type", settings.ContentType)
	}
	request.Header.Set("Accept-Encoding", settings.AcceptEncoding)
	request.Header.Set("User-Agent", webSearchUserAgent(settings, self.client.version))
	if payment != "" {
		request.Header.Set(settings.PaymentHeader, payment)
	}
	conn := self.conn
	stopCancel := context.AfterFunc(ctx, func() {
		conn.Close()
	})
	defer stopCancel()
	failed := func(err error) (*webSearchReply, error) {
		self.closeConnection()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if err := request.Write(conn); err != nil {
		return failed(err)
	}
	response, err := http.ReadResponse(self.reader, request)
	if err != nil {
		return failed(err)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(settings.AnswerMaxByteCount)+1))
	response.Body.Close()
	if err != nil {
		return failed(err)
	}
	if settings.AnswerMaxByteCount < len(body) {
		return failed(errWebSearchAnswerTooLarge)
	}
	if strings.EqualFold(response.Header.Get("Content-Encoding"), "gzip") {
		decoded, err := webSearchGunzip(body, settings.AnswerMaxByteCount)
		if err != nil {
			return failed(err)
		}
		body = decoded
	}
	if response.Close {
		// the gateway closes this connection: the next request dials again through the same session
		self.closeConnection()
	}
	return &webSearchReply{status: response.StatusCode, header: response.Header, body: body}, nil
}

// A gzip body decoded within maxByteCount.
func webSearchGunzip(body []byte, maxByteCount int) ([]byte, error) {
	reader, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	decoded, err := io.ReadAll(io.LimitReader(reader, int64(maxByteCount)+1))
	if err != nil {
		return nil, err
	}
	if maxByteCount < len(decoded) {
		return nil, errWebSearchAnswerTooLarge
	}
	return decoded, nil
}

// How long a 429 asks to wait, within RateLimitedWaitMax: whole seconds, a second where it names none.
func (self *webSearchRun) retryAfter(reply *webSearchReply) time.Duration {
	seconds, err := strconv.Atoi(strings.TrimSpace(reply.header.Get("Retry-After")))
	wait := time.Second
	if err == nil && 0 < seconds {
		wait = time.Duration(seconds) * time.Second
	}
	return min(wait, self.client.settings.RateLimitedWaitMax)
}

// Waits out the gateway's Retry-After, or until ctx ends.
func (self *webSearchRun) wait(ctx context.Context, wait time.Duration) error {
	paced := &HarnessWait{Row: "K-67", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall, On: "the web search's rate limit",
		Deadline: self.client.clock.Now().Add(wait)}
	return WaitRegistered(ctx, self.client.clock, paced, nil, func() error { return nil })
}

// One request and the 429s it meets, each waited and asked again through the same exit, at most
// RateLimitedRetryCount times, and none of an unpaid one where another engine can take over; the last answer.
func (self *webSearchRun) exchangePaced(ctx context.Context, payment string) (*webSearchReply, error) {
	for retry := 0; ; retry += 1 {
		reply, err := self.exchange(ctx, payment)
		if err != nil || reply.status != http.StatusTooManyRequests || self.client.settings.RateLimitedRetryCount <= retry ||
			payment == "" && self.more {
			return reply, err
		}
		if err := self.wait(ctx, self.retryAfter(reply)); err != nil {
			return nil, err
		}
	}
}

// The unpaid request's answer, a 402, or why there is none, as a reason to pass the engine over.
func (self *webSearchRun) offered(ctx context.Context) (*webSearchReply, error) {
	client, settings := self.client, self.client.settings
	reply, err := self.exchangePaced(ctx, "")
	if err != nil {
		refusal := webSearchRefusal(WebSearchCodeUnavailable, err, "the gateway did not answer: %v", err)
		if ctx.Err() != nil {
			return nil, refusal
		}
		client.outage(self.entry)
		return nil, refusal.over(WebSearchPassedUnavailable)
	}
	if reply.status == http.StatusPaymentRequired {
		return reply, nil
	}
	reason := webSearchPassedStatus(reply.status)
	switch {
	case webSearchBlockedStatus(reply.status):
		client.rest(self.entry, reason, true, settings.EngineRefusedRest)
	case reason == WebSearchPassedRateLimited:
		client.rest(self.entry, reason, false, self.retryAfter(reply))
		return nil, webSearchRefusal(WebSearchCodeRateLimited, nil, "the gateway's rate, past %d retries", settings.RateLimitedRetryCount).over(reason)
	case reason == WebSearchPassedUnavailable:
		client.outage(self.entry)
	}
	return nil, webSearchRefusal(WebSearchCodeUnavailable, nil, "the gateway answered %d unpaid", reply.status).over(reason)
}

// The search (see the file header).
func (self *webSearchRun) search(ctx context.Context) (*WebSearchAnswer, error) {
	settings := self.client.settings
	reply, err := self.offered(ctx)
	if err != nil {
		return nil, err
	}
	requestId, err := self.client.draw(settings.RequestIdByteCount)
	if err != nil {
		return nil, err
	}
	for attempt := uint32(1); ; attempt += 1 {
		challenge, err := webSearchReadChallenge(reply.header.Get(webSearchPaymentRequiredHeader), reply.body, settings)
		var offer *webSearchOffer
		if err == nil {
			offer, err = webSearchTakeOffer(challenge, self.line, self.entry, self.request.path, self.price, settings)
		} else {
			err = webSearchRefusal(WebSearchCodeBadOffer, err, "the challenge does not read").over(WebSearchPassedOffer)
		}
		if err != nil {
			reason, _ := webSearchPassedReason(err)
			self.client.offerRefused(self.entry, reason)
			if 1 < attempt {
				// the paid retry was answered by a 402 the search cannot take
				self.client.outcome(self.entry.Engine, WebSearchOutcomeRefused)
				return nil, webSearchRefusal(WebSearchCodeRefused, err, "the paid retry was refused, and its next offer was not taken")
			}
			return nil, err
		}
		answer, next, err := self.attempt(ctx, requestId, attempt, offer)
		if err != nil || answer != nil {
			return answer, err
		}
		if self.adapter.AttemptMaxCount(settings) <= int(attempt) {
			self.client.outcome(self.entry.Engine, WebSearchOutcomeRefused)
			self.client.rest(self.entry, WebSearchPassedRefused, false, settings.EngineOutageRest)
			return nil, webSearchRefusal(WebSearchCodeRefused, nil, "the paid retry was refused %d times", attempt)
		}
		reply = next
	}
}

// One attempt: its hold, its authorization and its paid retry. The answer where it was served; else the 402 that asks
// for the next attempt; else the error the search ends with.
func (self *webSearchRun) attempt(ctx context.Context, requestId []byte, attempt uint32, offer *webSearchOffer) (*WebSearchAnswer, *webSearchReply, error) {
	client, settings := self.client, self.client.settings
	retail, ok := webSearchRetailNanoUsd(offer.amount, settings)
	if !ok {
		return nil, nil, webSearchRefusal(WebSearchCodeBadOffer, nil, "the offer's price does not read")
	}
	var holdId Id
	if self.firstHold != nil {
		holdId, self.firstHold = *self.firstHold, nil
	} else {
		holdId = NewId()
		if err := client.budget.Hold(ctx, holdId, self.query.AgentId, self.query.RunBudgets, retail); err != nil {
			// the paid retry before this attempt was refused, and this one cannot pay
			client.outcome(self.entry.Engine, WebSearchOutcomeRefused)
			return nil, nil, webSearchRefusal(WebSearchCodeInsufficientQuota, err, "%v", err)
		}
	}
	paid := false
	defer func() {
		var err error
		if paid {
			err = client.budget.Settle(holdId, retail)
		} else {
			err = client.budget.Release(holdId)
		}
		if err != nil {
			client.log.Warningf("[websearch]the device's budget hold did not end: %v", err)
		}
	}()
	authorization, nonce, minuteS, err := self.authorize(ctx, requestId, attempt, offer)
	if err != nil {
		return nil, nil, err
	}
	if self.query.BeforePay != nil {
		payment := &WebSearchPayment{Engine: self.entry.Engine, RequestId: requestId, Attempt: attempt, Nonce: nonce, MinuteS: minuteS}
		if err := self.query.BeforePay(payment); err != nil {
			return nil, nil, webSearchRefusal(WebSearchCodeRefused, err, "the payment was not journaled, so it did not leave")
		}
	}
	payment, err := webSearchPaymentHeaderValue(offer, authorization)
	if err != nil {
		return nil, nil, err
	}
	paid = true
	reply, err := self.exchangePaced(ctx, payment)
	switch {
	case errors.Is(err, errWebSearchExchangeTimeout):
		client.outage(self.entry)
		client.outcome(self.entry.Engine, WebSearchOutcomeTimeout)
		return nil, nil, webSearchRefusal(WebSearchCodeTimeout, nil, "no answer within %s of paying", settings.AnswerTimeout)
	case err != nil:
		if ctx.Err() == nil {
			client.outage(self.entry)
		}
		client.outcome(self.entry.Engine, WebSearchOutcomeProviderError)
		return nil, nil, webSearchRefusal(WebSearchCodeProviderError, nil, "the answer was lost after paying")
	case reply.status == http.StatusPaymentRequired:
		return nil, reply, nil
	case reply.status == http.StatusTooManyRequests:
		client.rest(self.entry, WebSearchPassedRateLimited, false, self.retryAfter(reply))
		client.outcome(self.entry.Engine, WebSearchOutcomeRefused)
		return nil, nil, webSearchRefusal(WebSearchCodeRefused, nil, "the paid retry was rate limited past %d retries", settings.RateLimitedRetryCount)
	case reply.status != http.StatusOK:
		if webSearchBlockedStatus(reply.status) {
			client.rest(self.entry, WebSearchPassedRefused, true, settings.EngineRefusedRest)
		} else {
			client.outage(self.entry)
		}
		client.outcome(self.entry.Engine, WebSearchOutcomeProviderError)
		return nil, nil, webSearchRefusal(WebSearchCodeProviderError, nil, "the gateway answered %d after paying", reply.status)
	}
	answer, err := self.adapter.Read(reply.body)
	if err != nil {
		client.outage(self.entry)
		client.outcome(self.entry.Engine, WebSearchOutcomeProviderError)
		return nil, nil, webSearchRefusal(WebSearchCodeProviderError, nil, "the answer does not read")
	}
	client.outcome(self.entry.Engine, WebSearchOutcomeOk)
	client.reached(self.entry)
	answer.Tier = self.entry.tier()
	answer.Engine, answer.Warnings = self.entry.Engine, append(answer.Warnings, self.request.warnings...)
	answer.AnswerSha256 = sha256.Sum256(reply.body)
	answer.Nonce, answer.MinuteS, answer.RequestId, answer.Attempt = nonce, minuteS, requestId, attempt
	answer.Amount, answer.PriceNanoUsd, answer.Mode = offer.amount, retail, self.adapter.Kind(self.mode)
	if transaction, ok := webSearchReadPaymentResponse(reply.header.Get(webSearchPaymentResponseHeader), settings); ok {
		answer.Transaction = transaction
	}
	return answer, nil, nil
}

// The attempt's authorization from the broker and the signer, checked: the authorization, its nonce and its minute.
func (self *webSearchRun) authorize(ctx context.Context, requestId []byte, attempt uint32, offer *webSearchOffer) (*protocol.ComputeSearchAuthorization, []byte, int64, error) {
	client, settings := self.client, self.client.settings
	nonce, err := client.draw(settings.NonceByteCount)
	if err != nil {
		return nil, nil, 0, err
	}
	payee := &protocol.SearchPayee{PayTo: offer.payTo[:], Nonce: nonce}
	binding := &WebSearchSealBinding{Engine: self.entry.Engine, Amount: offer.amount, Asset: self.line.Asset, Network: self.line.Network}
	sealed, answerKey, err := WebSearchSealPayee(self.line.SignerKey, payee, binding, settings)
	if err != nil {
		return nil, nil, 0, webSearchRefusal(WebSearchCodeSearchOff, err, "the payee does not seal to the policy's signer key")
	}
	var outcomes *protocol.SearchOutcomes
	if client.outcomes != nil {
		if outcomes, err = client.outcomes.Unreported(); err != nil {
			client.log.Warningf("[websearch]the unreported outcomes do not read: %v", err)
			outcomes = nil
		}
	}
	request := &protocol.ComputeSearchAuthorizeRequest{
		CatalogVersion: self.price.CatalogVersion,
		RequestId:      requestId,
		Attempt:        attempt,
		SealedPayee:    sealed,
		Amount:         offer.amount,
		Asset:          self.line.Asset[:],
		Network:        self.line.Network,
		Outcomes:       outcomes,
		Engine:         self.entry.Engine,
	}
	if self.query.AgentId != nil {
		request.AgentId = self.query.AgentId.Bytes()
	}
	var response *protocol.ComputeSearchAuthorizeResponse
	staleAsked := false
	for retry := 0; ; retry += 1 {
		response, err = client.broker.Authorize(ctx, request)
		if err == nil {
			break
		}
		if refusal, ok := webSearchBrokerRefusal(err); ok {
			var serviceError *ComputeServiceError
			if errors.As(err, &serviceError) && refusal.Code == WebSearchCodeSearchOff && serviceError.Reason == WebSearchReasonEngine {
				// this engine alone is closed at the broker or the signer, which still takes the device's searches
				client.rest(self.entry, WebSearchPassedClosed, false, settings.EngineOutageRest)
				if attempt == 1 {
					refusal.over(WebSearchPassedClosed)
				}
				return nil, nil, 0, refusal
			}
			switch refusal.Code {
			case WebSearchCodeSearchOff, WebSearchCodePayeeRefused, WebSearchCodePaused:
				// the broker takes this device's searches no longer, so the next asks again before its query leaves
				client.dropAdmission()
				return nil, nil, 0, refusal
			}
			if client.computeNeeded != nil && ctx.Err() == nil && refusal.Code == WebSearchCodeInsufficientQuota &&
				errors.As(err, &serviceError) && serviceError.Reason == InferQuotaReasonBalance {
				client.computeNeeded(ComputeActionSearch)
			}
			if refusal.Code != WebSearchCodeCatalogStale || staleAsked {
				return nil, nil, 0, refusal
			}
			// a catalog the broker no longer takes: fetched again, the offer held to its price, and asked once more
			staleAsked = true
			if err := client.policy.RefreshCatalog(ctx); err != nil {
				return nil, nil, 0, refusal
			}
			price, err := client.policy.Price(ctx, self.entry.Engine, self.adapter.Kind(self.mode))
			if err != nil {
				return nil, nil, 0, err
			}
			if retail, ok := webSearchRetailNanoUsd(offer.amount, settings); !ok || price.NanoUsdPerSearch < retail {
				refusal := webSearchRefusal(WebSearchCodeBadOffer, nil, "the offer passes the catalog's new price")
				if attempt == 1 {
					client.offerRefused(self.entry, WebSearchPassedPrice)
					refusal.over(WebSearchPassedPrice)
				}
				return nil, nil, 0, refusal
			}
			self.price = price
			request.CatalogVersion = price.CatalogVersion
			continue
		}
		if ctx.Err() != nil {
			return nil, nil, 0, ctx.Err()
		}
		if settings.BrokerRetryCount <= retry {
			return nil, nil, 0, webSearchRefusal(WebSearchCodeCapacity, err, "the broker did not answer")
		}
	}
	if outcomes != nil {
		if err := client.outcomes.Reported(outcomes); err != nil {
			client.log.Warningf("[websearch]the reported outcomes were not dropped: %v", err)
		}
	}
	authorization, err := WebSearchOpenAuthorization(answerKey, response.GetSealedAuthorization())
	if err != nil {
		client.outcome(self.entry.Engine, WebSearchOutcomeRefused)
		return nil, nil, 0, webSearchRefusal(WebSearchCodeRefused, nil, "the authorization does not open under this request")
	}
	minuteS, err := self.checkAuthorization(authorization, offer, nonce)
	if err != nil {
		client.outcome(self.entry.Engine, WebSearchOutcomeRefused)
		return nil, nil, 0, err
	}
	return authorization, nonce, minuteS, nil
}

// Whether the signer's authorization is the one this attempt asked for (see the file header's check row): its minute,
// or refused.
func (self *webSearchRun) checkAuthorization(authorization *protocol.ComputeSearchAuthorization, offer *webSearchOffer, nonce []byte) (int64, error) {
	settings := self.client.settings
	refuse := func(why string) (int64, error) {
		return 0, webSearchRefusal(WebSearchCodeRefused, nil, "the authorization names %s", why)
	}
	if !bytes.Equal(authorization.GetTo(), offer.payTo[:]) {
		return refuse("another payee")
	}
	if authorization.GetValue() != offer.amount {
		return refuse("another value")
	}
	if !bytes.Equal(authorization.GetNonce(), nonce) {
		return refuse("another nonce")
	}
	if !bytes.Equal(authorization.GetFrom(), self.line.Payer[:]) {
		return refuse("another payer")
	}
	minuteS, ok := WebSearchWindowMinute(settings, authorization.GetValidAfterS(), authorization.GetValidBeforeS())
	if !ok {
		return refuse("no minute's window")
	}
	now := self.client.clock.Now()
	minute := time.Unix(minuteS, 0)
	if minute.Before(now.Add(-settings.WindowSkew)) || now.Add(settings.WindowSkew).Before(minute) ||
		!now.Before(time.Unix(authorization.GetValidBeforeS(), 0)) {
		return refuse("a window away from now")
	}
	digest, err := WebSearchTransferDigest(self.line.Domain(), authorization)
	if err != nil {
		return refuse("a transfer that does not hash")
	}
	signer, err := WebSearchRecoverSigner(digest, authorization.GetSignature())
	if err != nil || signer != self.line.Payer {
		return refuse("a signature that does not recover to the payer")
	}
	return minuteS, nil
}

// Sends this device's outcomes once a day where it searched no more (§21.8): nil once nothing is due or the broker
// took them.
func (self *WebSearchClient) ReportOutcomes(ctx context.Context) error {
	if self.outcomes == nil {
		return nil
	}
	due, err := self.outcomes.ReportDue()
	if err != nil || due == nil {
		return err
	}
	if err := self.broker.ReportOutcomes(ctx, &protocol.ComputeSearchOutcomesRequest{Outcomes: due}); err != nil {
		return err
	}
	return self.outcomes.Reported(due)
}

// The daily report's schedule, until ctx ends: each OutcomesReportInterval, a failure tried again after
// OutcomesReportRetryInterval.
func (self *WebSearchClient) run(ctx context.Context) {
	wait := self.settings.OutcomesReportInterval
	for {
		select {
		case <-ctx.Done():
			return
		case <-self.clock.After(wait):
		}
		wait = self.settings.OutcomesReportInterval
		if err := self.ReportOutcomes(ctx); err != nil {
			self.log.Warningf("[websearch]the day's outcomes were not reported: %v", err)
			wait = self.settings.OutcomesReportRetryInterval
		}
	}
}
