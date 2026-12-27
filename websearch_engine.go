//go:build !ios_extension && !sidecar_http

// The engines a search may ask (DESIGN-COMPUTE §21.3, §21.12, decision 1498): Brave Search, the default, and Parallel,
// each behind webSearchAdapter, so that everything a payment passes through is one code for both: the policy's line, the
// terms, the budget, the exit, the offer's check, the seal, the authorization's check and the outcome. An adapter says
// what differs:
//
//	             Brave (websearch_brave.go)                Parallel (websearch_parallel.go)
//	request      GET /res/v1/llm/context, one query        POST /api/search, one to five queries,
//	                                                       an objective and a mode
//	payee        its own, which the signed line pins       an address of its own for each search
//	kind         search/brave/context                      search/parallel/<mode>
//	payments     one a search                              up to AttemptMaxCount: a 402 after paying is
//	                                                       a payee it lost
//	charge       settles once the search ran, so a failed  settles as it verifies: a search that fails
//	             search isn't charged                      after that is charged
//
// The first engine of the signed line a search may ask is asked. The next takes over only where nothing was paid: the
// engine isn't reached, refuses, asks another price or another payee than the line's, isn't sold now, or is closed at
// the broker. Once a payment has left, no other engine is asked in that search, so none is ever paid for twice, and
// the search ends as it ends. Every answer names the engine that gave it and each one passed over with its reason, and so does
// every refusal: an engine is never changed silently.
//
//	rest      an engine that refused this device (401, 403, 451) rests EngineRefusedRest and is not asked at all
//	          meanwhile, by any exit: a block is never gone round. One that names another payee than the line rests the
//	          same way for EngineOfferRest, or until the line's entry changes. One out of reach EngineOutageCount times in
//	          a row, over its rate, closed, or refusing an offer's terms or a payment goes last for EngineOutageRest, and is
//	          asked where nothing else can be
//	tier      an engine is asked only where its own privacy tier is on for the person and their network (§59.5): with Not
//	          private off a search ends where Brave can't answer it, and Parallel gets nothing
//	identity  every request names the product, its version and URnetwork in its User-Agent (webSearchUserAgent)
//
// Adapters are immutable, and safe for concurrent use.

package sidecar

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// The engines: identifiers of the signed line, the catalog, the broker and the record.
const (
	WebSearchEngineBrave    = "brave"
	WebSearchEngineParallel = "parallel"
)

// Every engine this build knows, the default first.
var WebSearchEngines = []string{WebSearchEngineBrave, WebSearchEngineParallel}

// The person's choice that leaves the engine to the signed line's order, and the only rail this build pays on:
// identifiers.
const (
	WebSearchEngineAuto = "auto"
	webSearchRailX402   = "x402"
)

// Why an engine was passed over: identifiers the record and the apps read.
const (
	// It wasn't reached, or answered an error.
	WebSearchPassedUnavailable = "unavailable"
	// It refused the request, or this device.
	WebSearchPassedRefused = "refused"
	// It takes no more searches for now.
	WebSearchPassedRateLimited = "rate_limited"
	// It asks more than the signed ceiling or the catalog's price.
	WebSearchPassedPrice = "price"
	// It asks to be paid at an address the signed line doesn't name.
	WebSearchPassedPayee = "payee"
	// Its offer isn't one a search takes for any other reason.
	WebSearchPassedOffer = "offer"
	// The catalog doesn't sell it now, or the compute service has it closed.
	WebSearchPassedClosed = "closed"
	// Its privacy tier is off, for the person or their network. Named only where nobody answered.
	WebSearchPassedTier = "tier"
)

// An engine a search passed over before the one it ended at.
type WebSearchPassedOver struct {
	// One of WebSearchEngines.
	Engine string `json:"engine"`
	// One of the WebSearchPassed reasons.
	Reason string `json:"reason"`
}

// What one engine's requests, offers and answers have of their own (see the file header).
type webSearchAdapter interface {
	// One of WebSearchEngines.
	Engine() string
	// The company's bare name, as a person reads it.
	Name() string
	// Whether it is paid at addresses of its own, which the signed line then has to name.
	PinsPayee() bool
	// The catalog's kind of a search in mode, one of WebSearchModes.
	Kind(mode string) string
	// The payments one search may try.
	AttemptMaxCount(settings *WebSearchSettings) int
	// The request of query, the same unpaid and paid.
	Request(query *WebSearchQuery, mode string, settings *WebSearchSettings) (*webSearchEngineRequest, error)
	// The whitelist of a served answer's body.
	Read(body []byte) (*WebSearchAnswer, error)
}

// One engine's request, but for its payment.
type webSearchEngineRequest struct {
	method string
	// The path an offer for it names.
	path   string
	params url.Values
	// None for a GET.
	body []byte
	// What of the query the engine takes no place for, told with its answer.
	warnings []string
}

// Every adapter, by its engine.
var webSearchAdapters = map[string]webSearchAdapter{
	WebSearchEngineBrave:    &webSearchBrave{},
	WebSearchEngineParallel: &webSearchParallel{},
}

// engine's adapter, nil for one this build doesn't know.
func webSearchAdapterOf(engine string) webSearchAdapter {
	return webSearchAdapters[engine]
}

// engine's name as a person reads it; an engine this build doesn't know as it is written.
func WebSearchEngineName(engine string) string {
	if adapter := webSearchAdapterOf(engine); adapter != nil {
		return adapter.Name()
	}
	return engine
}

// The disclosure a search on engine waits for, such as search:brave.
func WebSearchDisclosureId(engine string) string {
	return string(ComputeDisclosureFamilySearch) + ":" + engine
}

// reason as a person reads it.
func webSearchPassedText(reason string) string {
	switch reason {
	case WebSearchPassedRefused:
		return "it refused this search"
	case WebSearchPassedRateLimited:
		return "it takes no more searches for now"
	case WebSearchPassedPrice:
		return "it asks a higher price than we agreed to"
	case WebSearchPassedPayee:
		return "it asks to be paid at an address we don't know"
	case WebSearchPassedOffer:
		return "its offer can't be paid"
	case WebSearchPassedClosed:
		return "it is switched off for now"
	case WebSearchPassedTier:
		return "its privacy tier is off"
	}
	return "it didn't answer"
}

// Why engine, of tier, gets no search while that privacy tier is off, in the words the apps' settings use.
func WebSearchTierOffText(engine string, tier ModelTier) string {
	return WebSearchEngineName(engine) + " is off while " + tier.Words() + " is off"
}

// The line that says which engine answered and which were passed over, for a model and a terminal.
func WebSearchEngineText(answer *WebSearchAnswer) string {
	if answer.Engine == "" {
		return ""
	}
	text := "Searched with " + WebSearchEngineName(answer.Engine) + "."
	for _, passed := range answer.PassedOver {
		text += " " + WebSearchEngineName(passed.Engine) + " wasn't used: " + webSearchPassedText(passed.Reason) + "."
	}
	return text
}

// The engines a refusal passed over, as its message ends.
func webSearchPassedOverText(passed []*WebSearchPassedOver) string {
	parts := []string{}
	for _, one := range passed {
		parts = append(parts, WebSearchEngineName(one.Engine)+" wasn't used: "+webSearchPassedText(one.Reason))
	}
	return strings.Join(parts, "; ")
}

// Who asks, on every request to either engine: the product and version, and URnetwork by name.
func webSearchUserAgent(settings *WebSearchSettings, version string) string {
	product := settings.UserAgent
	if version != "" {
		product += "/" + version
	}
	return product + " " + settings.UserAgentComment
}

// Why an unpaid request answered with status is passed over: anything but a 402.
func webSearchPassedStatus(status int) string {
	switch {
	case status == http.StatusTooManyRequests:
		return WebSearchPassedRateLimited
	case 400 <= status && status < 500:
		return WebSearchPassedRefused
	}
	return WebSearchPassedUnavailable
}

// Whether status turns this device or us away, rather than one search.
func webSearchBlockedStatus(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusUnavailableForLegalReasons
}

// An engine's rest on this device (see the file header).
type webSearchEngineRest struct {
	until  time.Time
	reason string
	// Not asked at all meanwhile, rather than asked last.
	strict bool
	// The line's entry it rests under: another ends the rest.
	entry string
	// Times out of reach in a row, which rest it from EngineOutageCount.
	outages int
}

// An entry's values, by which a rest knows whether the list changed.
func (self *WebSearchPolicyEngine) values() string {
	return fmt.Sprintf("%s %d %v %t", self.Host, self.CeilingAmount, self.Payees, self.PayeeFresh)
}

// entry's rest now, nil for none; one of another entry's values is dropped.
func (self *WebSearchClient) resting(entry *WebSearchPolicyEngine) *webSearchEngineRest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	rest := self.rests[entry.Engine]
	if rest == nil {
		return nil
	}
	if rest.entry != entry.values() {
		delete(self.rests, entry.Engine)
		return nil
	}
	if !self.clock.Now().Before(rest.until) {
		return nil
	}
	held := *rest
	return &held
}

// Rests entry for wait because of reason.
func (self *WebSearchClient) rest(entry *WebSearchPolicyEngine, reason string, strict bool, wait time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.rests[entry.Engine] = &webSearchEngineRest{until: self.clock.Now().Add(wait), reason: reason, strict: strict, entry: entry.values()}
}

// Notes that entry wasn't reached, and rests it from the EngineOutageCount-th time in a row.
func (self *WebSearchClient) outage(entry *WebSearchPolicyEngine) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	rest := self.rests[entry.Engine]
	if rest == nil || rest.entry != entry.values() {
		rest = &webSearchEngineRest{entry: entry.values()}
		self.rests[entry.Engine] = rest
	}
	rest.outages += 1
	if self.settings.EngineOutageCount <= rest.outages {
		rest.reason, rest.strict, rest.until = WebSearchPassedUnavailable, false, self.clock.Now().Add(self.settings.EngineOutageRest)
	}
}

// Rests entry whose offer wasn't taken for reason: one that names another payee isn't asked till the line changes or the
// rest ends, since each question would reach an engine this device can't pay.
func (self *WebSearchClient) offerRefused(entry *WebSearchPolicyEngine, reason string) {
	if reason == WebSearchPassedPayee {
		self.rest(entry, reason, true, self.settings.EngineOfferRest)
		return
	}
	self.rest(entry, reason, false, self.settings.EngineOutageRest)
}

// Notes that entry answered as it should: nothing it did before counts any more.
func (self *WebSearchClient) reached(entry *WebSearchPolicyEngine) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.rests, entry.Engine)
}

// The entries of line a search held to engines (nil for any) asks, in its order, those that rest only last; the resting
// ones passed over at once, which come before the first asked; and those not asked at all that come after it, which only
// a search nobody answered names. Where every one is passed over, why, with when to ask again.
func (self *WebSearchClient) candidates(line *WebSearchPolicyLine, engines []string) (asked []*WebSearchPolicyEngine, passed []*WebSearchPassedOver, unasked []*WebSearchPassedOver, err error) {
	first, last := []*WebSearchPolicyEngine{}, []*WebSearchPolicyEngine{}
	named, wait := []*WebSearchPolicyEngine{}, time.Duration(0)
	rests := map[string]*webSearchEngineRest{}
	for _, entry := range line.Engines {
		if engines != nil && !slices.Contains(engines, entry.Engine) {
			continue
		}
		named = append(named, entry)
		rest := self.resting(entry)
		if rest != nil {
			rests[entry.Engine] = rest
		}
		switch {
		case rest == nil:
			first = append(first, entry)
		case !rest.strict:
			last = append(last, entry)
		default:
			if left := rest.until.Sub(self.clock.Now()); wait == 0 || left < wait {
				wait = left
			}
		}
	}
	if len(named) == 0 {
		return nil, nil, nil, webSearchRefusal(WebSearchCodeSearchOff, nil, "no search engine this search may use is offered now")
	}
	asked = append(first, last...)
	before := true
	for _, entry := range named {
		if 0 < len(asked) && entry == asked[0] {
			before = false
			continue
		}
		rest := rests[entry.Engine]
		if rest == nil {
			continue
		}
		one := &WebSearchPassedOver{Engine: entry.Engine, Reason: rest.reason}
		if before {
			passed = append(passed, one)
		} else if rest.strict {
			unasked = append(unasked, one)
		}
	}
	if len(asked) == 0 {
		refusal := webSearchRefusal(WebSearchCodeUnavailable, nil, "%s", webSearchPassedOverText(passed))
		refusal.RetryAfter, refusal.PassedOver = wait, passed
		return nil, nil, nil, refusal
	}
	return asked, passed, unasked, nil
}

// self as an engine's refusal of an unpaid search, for reason, so that the next engine may take over.
func (self *WebSearchError) over(reason string) *WebSearchError {
	self.passed = reason
	return self
}

// Why err lets the next engine take over, false where it doesn't: the search was paid for, or it isn't the engine's.
func webSearchPassedReason(err error) (string, bool) {
	var refusal *WebSearchError
	if !errors.As(err, &refusal) || refusal.passed == "" {
		return "", false
	}
	return refusal.passed, true
}

// err as a search that asked engine last answers it, with the engines it passed over before.
func webSearchEnded(err error, engine string, passed []*WebSearchPassedOver) error {
	var refusal *WebSearchError
	if !errors.As(err, &refusal) || refusal != err {
		return err
	}
	ended := *refusal
	ended.Engine, ended.PassedOver = engine, passed
	if 0 < len(passed) {
		ended.Message = strings.TrimPrefix(ended.Message+"; ", "; ") + webSearchPassedOverText(passed)
	}
	return &ended
}

// err, a search's that nobody answered, with those of engines, of line, that weren't asked because their privacy tier is
// off.
func webSearchTierOff(err error, line *WebSearchPolicyLine, engines []string) error {
	var refusal *WebSearchError
	if !errors.As(err, &refusal) || refusal != err || len(engines) == 0 {
		return err
	}
	ended := *refusal
	ended.PassedOver = slices.Clone(ended.PassedOver)
	for _, entry := range line.Engines {
		if slices.Contains(engines, entry.Engine) {
			ended.PassedOver = append(ended.PassedOver, &WebSearchPassedOver{Engine: entry.Engine, Reason: WebSearchPassedTier})
			ended.Message = strings.TrimPrefix(ended.Message+"; ", "; ") + WebSearchTierOffText(entry.Engine, entry.tier())
		}
	}
	return &ended
}
