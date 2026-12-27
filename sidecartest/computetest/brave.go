// computetest.FakeBrave (decision 1498; DESIGN-COMPUTE §18's web search row, with §21.3 and §21.5): Brave Search's
// gateway for agents as the device reaches it, GET /res/v1/llm/context on loopback HTTPS (FakeBraveHost), for SRCH's
// x402 client, built from the gateway's live 402 of 2026-12-26 and the documents §21.3 cites, never a recorded answer
// (§21.11):
//
//	unpaid   402 with an empty body and an x402 v2 offer in a base64 PAYMENT-REQUIRED header: one accepts entry, scheme
//	         exact, network the chain's, the search's amount, the chain's USDC (EIP-55), the gateway's own payTo, the
//	         same on every 402 until SetPayee, maxTimeoutSeconds, extra {assetTransferMethod, name, version}
//	paid     PAYMENT-SIGNATURE, base64 of x402 v2's PaymentPayload, the offer it names held to the one made now and the
//	         authorization verified as FakeParallel's facilitator does, with the signature recovered for real; a refused
//	         one is a new 402 naming x402's reason, nothing settled. An Authorization header beside a payment is a 400
//	search   q of 1 to QueryMaxCharacterCount characters and QueryMaxWordCount words, count and maximum_number_of_urls 1
//	         to UrlMaxCount, maximum_number_of_tokens within its bounds, any other parameter a 400, nothing settled; then
//	         synthetic passages in the documented schema (grounding.generic, sources)
//	settle   after the search ran, from the facilitator's address (Facilitator), so a search that fails costs nothing;
//	         PAYMENT-RESPONSE names the transaction where PaymentResponse says so
//	script   Script queues steps, each taken by the first request of its kind, unpaid or paid (FakeBraveStep.Paid)
//
// Every request is logged as received (Requests), its payment decoded, its offer and its outcome; every settlement too
// (Settlements). What the live gateway answers a paid request is unverified until the trial. Safe for concurrent use.

package computetest

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The gateway's host, and its search path (identifiers).
const (
	FakeBraveHost       = "search.agent.brave.example"
	FakeBraveSearchPath = "/res/v1/llm/context"
)

// Args the fake cannot serve.
var ErrFakeBraveArgs = errors.New("computetest: args the fake Brave gateway cannot serve")

// The gateway's settings.
type FakeBraveSettings struct {
	// A search's price in USDC's 6 decimals: 5,000, $0.005, as the live 402 offered.
	SearchAmount uint64
	// An offer's maxTimeoutSeconds: 300 s, as the live 402 offered.
	MaxTimeout time.Duration
	// How far ahead validBefore must be at verification: 6 s, x402's reference verifier's buffer for block time.
	ValidBeforeBuffer time.Duration
	// The documented limits of a search's parameters.
	QueryMaxCharacterCount int
	QueryMaxWordCount      int
	UrlMaxCount            int
	TokenMinCount          int
	TokenMaxCount          int
	// Whether a paid answer carries PAYMENT-RESPONSE with the settlement's transaction.
	PaymentResponse bool
	// The results a served search answers when a step chooses none: 3.
	DefaultResultCount int
}

// The gateway's defaults, the only place one is set.
func DefaultFakeBraveSettings() *FakeBraveSettings {
	return &FakeBraveSettings{
		SearchAmount:           5000,
		MaxTimeout:             300 * time.Second,
		ValidBeforeBuffer:      6 * time.Second,
		QueryMaxCharacterCount: 600,
		QueryMaxWordCount:      75,
		UrlMaxCount:            50,
		TokenMinCount:          1024,
		TokenMaxCount:          32768,
		PaymentResponse:        true,
		DefaultResultCount:     3,
	}
}

// What NewFakeBrave builds on.
type FakeBraveArgs struct {
	// Nil takes DefaultFakeBraveSettings.
	Settings *FakeBraveSettings
	// Nil takes a FakeClock at sidecartest.DefaultClockStart; the chain's clock should be the same.
	Clock sidecar.Clock
	// What the payee and the facilitator's key are drawn from; empty takes "computetest".
	Seed string
	// The chain the facilitator settles on. Required.
	Base *FakeBase
}

// What a scripted request comes to (identifiers).
type FakeBraveOutcome string

const (
	// The protocol as documented.
	FakeBraveServe FakeBraveOutcome = "serve"
	// Status alone, with RetryAfter where it is set: 403 for a client turned away, 429, 503. Nothing settled.
	FakeBraveStatus FakeBraveOutcome = "status"
	// The connection closed with nothing written, nothing settled.
	FakeBraveGone FakeBraveOutcome = "gone"
	// Settled, then the connection closed with nothing written.
	FakeBraveLostAnswer FakeBraveOutcome = "lost_answer"
	// Held at Stall until released, or till the client gives up; then served.
	FakeBraveStalled FakeBraveOutcome = "stall"
)

// One scripted step, taken by the first request of its kind.
type FakeBraveStep struct {
	Outcome FakeBraveOutcome
	// Taken by a request that carries a payment, once it verified; otherwise by one that carries none.
	Paid bool
	// status: what it answers, and its Retry-After, whole seconds, 0 for none.
	Status     int
	RetryAfter time.Duration
	// serve: the results, nil drawing DefaultResultCount synthetic ones.
	Results []*FakeBraveResult
	// stall: the barrier; nil holds until the client gives up.
	Stall *FakeParallelStall
}

// One result as Brave's schema writes it, with its page's date in sources.
type FakeBraveResult struct {
	Url      string
	Title    string
	Snippets []string
	// Of the form 2026-01-02, empty for none.
	Date string
}

// One request, as received.
type FakeBraveRequest struct {
	At           time.Time
	ConnectionId uint64
	Method       string
	Path         string
	Header       http.Header
	Params       url.Values
	// Its payment, decoded; nil unpaid or unreadable.
	Payment *FakeParallelPayment
	// The offer a 402 made it, if one did.
	Offer *FakeParallelOffer
	// The status answered, 0 for a connection closed; x402's reason or the parameter where it was refused.
	Status  int
	Refusal string
	// The settlement it made, if any.
	Settlement *FakeBaseReceipt
}

// See the file header.
type FakeBrave struct {
	settings    *FakeBraveSettings
	clock       sidecar.Clock
	base        *FakeBase
	facilitator *FakeEvmKey
	https       *fakeHttpsServer

	stateLock   sync.Mutex
	payee       FakeEvmAddress
	amount      uint64
	steps       []*FakeBraveStep
	stalls      []*FakeParallelStall
	requests    []*FakeBraveRequest
	settlements []*FakeParallelSettlement
}

// A gateway listening on loopback at once; Close ends it.
func NewFakeBrave(args *FakeBraveArgs) (*FakeBrave, error) {
	if args == nil || args.Base == nil {
		return nil, fmt.Errorf("%w: no FakeBase", ErrFakeBraveArgs)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultFakeBraveSettings()
	}
	clock := args.Clock
	if clock == nil {
		clock = sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	}
	seed := args.Seed
	if seed == "" {
		seed = "computetest"
	}
	https, err := newFakeHttpsServer(seed + " brave")
	if err != nil {
		return nil, err
	}
	self := &FakeBrave{
		settings:    settings,
		clock:       clock,
		base:        args.Base,
		facilitator: NewFakeEvmKey(seed, "brave facilitator"),
		https:       https,
		payee:       NewFakeEvmKey(seed, "brave payee").Address(),
		amount:      settings.SearchAmount,
	}
	https.handle(FakeBraveHost, http.HandlerFunc(self.serveHttp))
	return self, nil
}

// Releases every stall still holding, then stops the listener.
func (self *FakeBrave) Close() {
	stalls := func() []*FakeParallelStall {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.stalls)
	}()
	for _, stall := range stalls {
		stall.Release()
	}
	self.https.close()
}

// Dials the listener for FakeBraveHost, on any port; ErrFakeHostUnserved otherwise.
func (self *FakeBrave) DialContext(ctx context.Context, network string, address string) (net.Conn, error) {
	return self.https.dialContext(ctx, network, address)
}

func (self *FakeBrave) RootCAs() *x509.CertPool {
	return self.https.authority.rootPool
}

// The roots of both gateways, for a client that may ask either.
func FakeWebSearchRootCAs(brave *FakeBrave, parallel *FakeParallel) *x509.CertPool {
	roots := x509.NewCertPool()
	roots.AddCert(brave.https.authority.root)
	roots.AddCert(parallel.https.authority.root)
	return roots
}

// The facilitator's settlement address, the sender of every settlement it makes.
func (self *FakeBrave) Facilitator() FakeEvmAddress {
	return self.facilitator.Address()
}

// The address every offer names now, which the policy's line pins.
func (self *FakeBrave) Payee() FakeEvmAddress {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.payee
}

// Every offer from now names payee.
func (self *FakeBrave) SetPayee(payee FakeEvmAddress) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.payee = payee
}

// Every offer from now asks amount.
func (self *FakeBrave) SetSearchAmount(amount uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.amount = amount
}

// Queues steps the requests take in order (FakeBraveStep's Paid says which).
func (self *FakeBrave) Script(steps ...*FakeBraveStep) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, step := range steps {
		self.steps = append(self.steps, step)
		if step.Stall != nil {
			self.stalls = append(self.stalls, step.Stall)
		}
	}
}

// Every request received, in order.
func (self *FakeBrave) Requests() []*FakeBraveRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	requests := []*FakeBraveRequest{}
	for _, request := range self.requests {
		clone := *request
		clone.Header = request.Header.Clone()
		requests = append(requests, &clone)
	}
	return requests
}

// Every settlement made, in order.
func (self *FakeBrave) Settlements() []*FakeParallelSettlement {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.settlements)
}

// The first queued step for a request of its kind, taken; nil for none, which serves.
func (self *FakeBrave) takeStep(paid bool) *FakeBraveStep {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for i, step := range self.steps {
		if step.Paid == paid {
			self.steps = slices.Delete(self.steps, i, i+1)
			return step
		}
	}
	return nil
}

// The offer every 402 makes now.
func (self *FakeBrave) offer() *FakeParallelOffer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return &FakeParallelOffer{
		Scheme:            fakeX402SchemeExact,
		Network:           self.base.Network(),
		Amount:            strconv.FormatUint(self.amount, 10),
		Asset:             self.base.Usdc().ChecksumHex(),
		PayTo:             self.payee.ChecksumHex(),
		MaxTimeoutSeconds: int64(self.settings.MaxTimeout / time.Second),
		Extra:             map[string]string{"assetTransferMethod": "eip3009", "name": FakeBaseUsdcName, "version": FakeBaseUsdcVersion},
	}
}

// The facilitator's checks of payment against offer; empty when it verifies, else x402's reason.
func (self *FakeBrave) verify(offer *FakeParallelOffer, version int, payment *FakeParallelPayment) string {
	accepted, auth := payment.Accepted, payment.Authorization
	switch {
	case version != fakeX402Version:
		return FakeX402InvalidVersion
	case accepted.Scheme != offer.Scheme:
		return FakeX402UnsupportedScheme
	case accepted.Network != offer.Network:
		return FakeX402InvalidNetwork
	case !strings.EqualFold(accepted.Asset, offer.Asset) || accepted.Amount != offer.Amount || !strings.EqualFold(accepted.PayTo, offer.PayTo) ||
		accepted.MaxTimeoutSeconds != offer.MaxTimeoutSeconds || accepted.Extra["name"] != offer.Extra["name"] ||
		accepted.Extra["version"] != offer.Extra["version"] || accepted.Extra["assetTransferMethod"] != offer.Extra["assetTransferMethod"]:
		return FakeX402InvalidRequirements
	}
	if payTo, err := ParseFakeEvmAddress(offer.PayTo); err != nil || auth.To != payTo {
		return FakeX402RecipientMismatch
	}
	if amount, _ := new(big.Int).SetString(offer.Amount, 10); auth.Value.Cmp(amount) != 0 {
		return FakeX402InvalidValue
	}
	now := uint64(self.clock.Now().Unix())
	if now < auth.ValidAfter {
		return FakeX402InvalidValidAfter
	}
	if auth.ValidBefore < now+uint64(self.settings.ValidBeforeBuffer/time.Second) {
		return FakeX402InvalidValidBefore
	}
	signer, err := FakeRecoverEvmSigner(FakeTransferWithAuthorizationDigest(self.base.UsdcDomain(), auth), payment.Signature)
	if err != nil || signer != auth.From {
		return FakeX402InvalidSignature
	}
	if self.base.UsdcBalance(auth.From).Cmp(auth.Value) < 0 {
		return FakeX402InsufficientFunds
	}
	if self.base.AuthorizationUsed(auth.From, auth.Nonce) {
		return FakeX402InvalidTransactionState
	}
	return ""
}

// The parameter a search refuses, empty for none.
func (self *FakeBrave) searchRefusal(params url.Values) string {
	settings := self.settings
	for name, values := range params {
		if len(values) != 1 {
			return name + ": once"
		}
		count, err := strconv.Atoi(values[0])
		switch name {
		case "q":
			if values[0] == "" || settings.QueryMaxCharacterCount < len([]rune(values[0])) || settings.QueryMaxWordCount < len(strings.Fields(values[0])) {
				return "q: a query past its limits"
			}
		case "count", "maximum_number_of_urls":
			if err != nil || count < 1 || settings.UrlMaxCount < count {
				return name + ": out of range"
			}
		case "maximum_number_of_tokens":
			if err != nil || count < settings.TokenMinCount || settings.TokenMaxCount < count {
				return name + ": out of range"
			}
		default:
			return name + ": unknown"
		}
	}
	if !params.Has("q") {
		return "q: required"
	}
	return ""
}

func (self *FakeBrave) serveHttp(w http.ResponseWriter, r *http.Request) {
	request := &FakeBraveRequest{
		At:           self.clock.Now(),
		ConnectionId: fakeConnectionId(r.Context()),
		Method:       r.Method,
		Path:         r.URL.Path,
		Header:       r.Header.Clone(),
		Params:       r.URL.Query(),
	}
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.requests = append(self.requests, request)
	}()
	fail := func(status int, refusal string) {
		request.Status, request.Refusal = status, refusal
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]string{"error": refusal})
	}
	if r.URL.Path != FakeBraveSearchPath || r.Method != http.MethodGet {
		fail(http.StatusNotFound, "not found")
		return
	}
	challenge := func(reason string) {
		offer := self.offer()
		text := "Payment required"
		if reason != "" {
			text = reason
		}
		raw, _ := json.Marshal(map[string]any{
			"x402Version": fakeX402Version,
			"error":       text,
			"resource": map[string]any{
				"url":         "https://" + FakeBraveHost + r.URL.RequestURI(),
				"description": "Synthetic search",
				"mimeType":    "application/json",
				"serviceName": "Synthetic Search",
				"tags":        []string{"search"},
			},
			"accepts":    []*FakeParallelOffer{offer},
			"extensions": map[string]any{"mppx": map[string]any{"info": map[string]string{"method": "GET"}}},
		})
		request.Offer, request.Refusal, request.Status = offer, reason, http.StatusPaymentRequired
		w.Header().Set("PAYMENT-REQUIRED", base64.StdEncoding.EncodeToString(raw))
		w.WriteHeader(http.StatusPaymentRequired)
	}
	value := r.Header.Get("PAYMENT-SIGNATURE")
	if value != "" {
		if r.Header.Get("Authorization") != "" {
			fail(http.StatusBadRequest, "a payment beside an Authorization header")
			return
		}
		payment, payload, reason := fakeParallelDecodePayment("PAYMENT-SIGNATURE", value)
		if reason == "" {
			request.Payment = payment
			reason = self.verify(self.offer(), payload.X402Version, payment)
		}
		if reason != "" {
			challenge(reason)
			return
		}
	}
	step := self.takeStep(value != "")
	if step == nil {
		step = &FakeBraveStep{}
	}
	switch step.Outcome {
	case FakeBraveStatus:
		if 0 < step.RetryAfter {
			w.Header().Set("Retry-After", strconv.FormatInt(int64(step.RetryAfter/time.Second), 10))
		}
		fail(step.Status, "scripted")
		return
	case FakeBraveGone:
		panic(http.ErrAbortHandler)
	case FakeBraveStalled:
		if step.Stall == nil {
			<-r.Context().Done()
			panic(http.ErrAbortHandler)
		}
		step.Stall.reachedOnce.Do(func() { close(step.Stall.reached) })
		select {
		case <-step.Stall.released:
		case <-r.Context().Done():
			panic(http.ErrAbortHandler)
		}
	}
	if value == "" {
		challenge("")
		return
	}
	if refusal := self.searchRefusal(request.Params); refusal != "" {
		fail(http.StatusBadRequest, refusal)
		return
	}
	receipt, err := self.base.TransferWithAuthorization(self.facilitator.Address(), request.Payment.Authorization, request.Payment.Signature)
	if err != nil {
		challenge(FakeX402UnexpectedSettleError)
		return
	}
	request.Settlement = receipt
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.settlements = append(self.settlements, &FakeParallelSettlement{At: self.clock.Now(), Receipt: receipt, Payment: request.Payment})
	}()
	if step.Outcome == FakeBraveLostAnswer {
		panic(http.ErrAbortHandler)
	}
	self.serveResults(w, request, step)
}

// A served search's answer in the documented schema, its PAYMENT-RESPONSE where the settings send one.
func (self *FakeBrave) serveResults(w http.ResponseWriter, request *FakeBraveRequest, step *FakeBraveStep) {
	results := step.Results
	if results == nil {
		hash := fakeKeccak([]byte(request.Params.Get("q")))
		digest := hex.EncodeToString(hash[:6])
		for i := 1; i <= self.settings.DefaultResultCount; i += 1 {
			results = append(results, &FakeBraveResult{Url: fmt.Sprintf("https://page-%d.search.example/%s", i, digest),
				Title: fmt.Sprintf("Synthetic page %d", i), Snippets: []string{fmt.Sprintf("Synthetic passage %d for the search's query.", i)}, Date: "2026-01-0" + strconv.Itoa(i%9+1)})
		}
	}
	generic, sources := []map[string]any{}, map[string]any{}
	for _, result := range results {
		generic = append(generic, map[string]any{"url": result.Url, "title": result.Title, "snippets": result.Snippets})
		source := map[string]any{"title": result.Title}
		if parsed, err := url.Parse(result.Url); err == nil {
			source["hostname"] = parsed.Hostname()
		}
		if result.Date != "" {
			source["age"] = []string{"a synthetic day", result.Date, "some time ago"}
		}
		sources[result.Url] = source
	}
	if self.settings.PaymentResponse {
		receipt, _ := json.Marshal(map[string]any{
			"success":     true,
			"transaction": fakeRpcHex(request.Settlement.TxHash[:]),
			"network":     self.base.Network(),
			"payer":       request.Payment.Authorization.From.Hex(),
		})
		w.Header().Set("PAYMENT-RESPONSE", base64.StdEncoding.EncodeToString(receipt))
	}
	request.Status = http.StatusOK
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]any{"grounding": map[string]any{"generic": generic, "map": []any{}}, "sources": sources})
}
