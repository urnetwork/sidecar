// computetest.FakeInferenceProvider (CTEST-M12-06; DESIGN-COMPUTE §18's names-and-direct-path and ledger rows, §6.6's
// direct path, §4.6, §10.4): engy- and SayGM-like providers without a TEE, for INFER, PROV, BAL and GW, each one
// OpenAI-compatible host over TLS under the computetest test authority (fake_https.go), on loopback, on the test's
// clock. This file holds the provider, its models, its script and what it recorded; provider_direct.go serves the
// direct path's routes, and provider_tee.go the TEE half's (ServeTee, CTEST-M15-01).
//
//	auth       btauth/1 on every paid route (the Subtensor guide's signed requests, as the research notes quote it):
//	           the six X-Bittensor-* headers over the eight lines, from a sender the fake trusts with its scheme fixed
//	           by configuration, never by the header, to the receiver hotkey it answers as, on a target the policy
//	           pins, within the nonce window, each (hotkey, nonce) once; the signature is verified for real (ed25519),
//	           and a scheme the fake cannot check (sr25519) is refused, never accepted (FakeBtauthSigner signs as the
//	           broker's K_P would)
//	models     each with its provider id, aliases, prices and whether its workers keep no data; a request names one
//	           by its id, an alias or engy's leading vendor segment
//	script     each accepted call takes the next FakeInferenceTurn: the model served (the declared one, an alias of
//	           it, or another), the deltas and usage, a cut, a stall a barrier releases, a receipt twice or none, a
//	           costlier receipt, served.zdr false, a lookup state or failure, or an error answer; a call with no turn
//	           left answers 500 with ErrFakeProviderUnscripted's words, never a default answer
//	account    a balance per hotkey in micro-USD: a call whose worst case (the prompt, read as one token a body byte,
//	           plus max_tokens at the model's prices) the balance cannot cover answers 402 insufficient_balance with
//	           nothing run or charged, as engy's does, and a finished call debits its charge
//	receipts   engy-like: an Ed25519 receipt under the fake's own receipt key over the request body's SHA-256, the
//	           response's, the usage, the charge and served.zdr, as base64url(JSON).hex(signature), the last SSE comment
//	           of a stream or a body's last field (x_engy_receipt); SayGM-like providers sign none
//	lookups    the usage of a call by its btauth/1 nonce or its body's hash, in three states, unknown, in progress and
//	           finished (N2), each scriptable, and a lookup that fails
//
// The receipt, lookup and balance formats are engy's and SayGM's documented APIs as the research notes read them on
// 2026-11-23, and the lookup by nonce or hash is what G-PROV-engy asks engy for: none is verified against a live
// provider (QD-1233, D-CPHASE-2), and PROV's adapters build to them until the providers commit.
//
// Safe for concurrent use. Close ends the listener.

package computetest

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/blake2b"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

var (
	// An accepted call found no scripted turn left.
	ErrFakeProviderUnscripted = errors.New("computetest: the fake provider has no scripted turn for this call")
	// A request whose btauth/1 did not verify: its headers, its receiver, its window, its signature or a replayed nonce.
	ErrFakeProviderBtauth = errors.New("computetest: the request's btauth/1 does not verify")
	// A sender whose scheme the fake cannot check: it refuses, never accepts, what it cannot verify.
	ErrFakeProviderUncheckable = errors.New("computetest: the fake provider cannot check this sender's scheme")
	// A provider or argument the fake cannot build.
	ErrFakeProviderInvalid = errors.New("computetest: the fake provider cannot be built that way")
)

// What a fake provider is like (§4.4): identifiers.
type FakeInferenceProviderKind string

const (
	// engy (SN53): btauth/1 or a key, signed receipts, a public balance, the lookups G-PROV-engy asks for.
	FakeInferenceProviderEngy FakeInferenceProviderKind = "engy"
	// SayGM (SN28): btauth/1, a signed balance read, no receipt and no lookup until it documents one (PROV-M12-03).
	FakeInferenceProviderSaygm FakeInferenceProviderKind = "saygm"
	// Chutes (SN64): TEE instances behind its E2E API (ServeTee).
	FakeInferenceProviderChutes FakeInferenceProviderKind = "chutes"
	// A TEE provider without a subnet, paid directly (§4.7's Partner P); ServeTee gives it its slug.
	FakeInferenceProviderTee FakeInferenceProviderKind = "tee"
)

// btauth/1's schemes as the eight lines name them: identifiers of the format.
const (
	FakeBtauthSchemeEd25519 = "ed25519"
	FakeBtauthSchemeSr25519 = "sr25519"
)

// btauth/1's identifiers: its protocol line, its version and its headers.
const (
	fakeBtauthProtocol        = "btauth/1"
	fakeBtauthVersion         = "1"
	fakeBtauthHeaderVersion   = "X-Bittensor-Version"
	fakeBtauthHeaderHotkey    = "X-Bittensor-Hotkey"
	fakeBtauthHeaderReceiver  = "X-Bittensor-Receiver"
	fakeBtauthHeaderNonce     = "X-Bittensor-Nonce"
	fakeBtauthHeaderCrypto    = "X-Bittensor-Crypto"
	fakeBtauthHeaderSignature = "X-Bittensor-Signature"
	// a receiver unbound, which the fake refuses
	fakeBtauthReceiverUnbound = "-"
)

// The generic Substrate address format Bittensor's hotkeys take (SS58, prefix 42): identifiers of the format.
const (
	fakeSs58Prefix   byte = 42
	fakeSs58Context       = "SS58PRE"
	fakeBase58Digits      = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)

// The settings (QD-702).
type FakeInferenceProviderSettings struct {
	// btauth/1's window: a nonce at most 10 s old when the body has arrived and at most 2 s ahead, the guide's
	// defaults and engy's nonce_window_s. Positive.
	BtauthMaxAge      time.Duration
	BtauthAllowedSkew time.Duration
	// How long an accepted (hotkey, nonce) is kept to refuse its replay: 60 s, the guide's SDK's store, which may be
	// no shorter than the window. Positive.
	NonceRetention time.Duration
	// The largest request body: 64 MiB, past which engy answers 413. Positive.
	RequestMaxByteCount int64
	// How long a call's usage answers a lookup: 24 hours, as engy's request log keeps the last 24 hours. Positive.
	UsageRetention time.Duration
}

// The defaults, the only place one is set.
func DefaultFakeInferenceProviderSettings() *FakeInferenceProviderSettings {
	return &FakeInferenceProviderSettings{
		BtauthMaxAge:        10 * time.Second,
		BtauthAllowedSkew:   2 * time.Second,
		NonceRetention:      60 * time.Second,
		RequestMaxByteCount: 64 * 1024 * 1024,
		UsageRetention:      24 * time.Hour,
	}
}

// One model a fake provider serves. Prices are micro-USD per million tokens, engy's charged_micro unit.
type FakeInferenceModel struct {
	// The id the provider knows it by.
	ModelId string
	// The model part of its canonical names in the policy's direct line (§6.3); empty takes ModelId.
	CanonicalModel string
	// The ids the provider also maps to it (engy's -1017 suffix), which settlement takes as the same model.
	Aliases []string
	// Its context window and the most tokens one answer holds.
	ContextWindow int64
	MaxOutput     int64
	// Prices per million tokens.
	InputMicroUsdPerMillion       int64
	OutputMicroUsdPerMillion      int64
	CachedInputMicroUsdPerMillion int64
	// A cache write's price at the short lifetime and at the long one (entry 25 §50.11); 0 bills a write as plain
	// input, as an automatic cache and Chutes do.
	CacheWriteMicroUsdPerMillion     int64
	CacheLongWriteMicroUsdPerMillion int64
	// Whether its workers keep no data, so a call asking provider.zdr is served (engy's ZDR workers column).
	ZeroRetention bool
	// The upstreams a routing provider may send it to (SayGM's), as the policy pins them.
	Upstreams []string
}

// The canonical model part.
func (self *FakeInferenceModel) canonical() string {
	if self.CanonicalModel != "" {
		return self.CanonicalModel
	}
	return self.ModelId
}

// The charge for usage at the model's prices, in micro-USD, rounded up.
func (self *FakeInferenceModel) chargeMicro(usage *FakeInferenceUsage) int64 {
	cost := new(big.Int)
	add := func(tokens uint64, perMillion int64) {
		cost.Add(cost, new(big.Int).Mul(new(big.Int).SetUint64(tokens), big.NewInt(perMillion)))
	}
	uncached := usage.InputTokens - min(usage.CachedInputTokens, usage.InputTokens)
	written := min(usage.CacheWriteTokens+usage.CacheLongWriteTokens, uncached)
	add(uncached-written, self.InputMicroUsdPerMillion)
	add(usage.CachedInputTokens, self.CachedInputMicroUsdPerMillion)
	writePrice := func(perMillion int64) int64 {
		if perMillion == 0 {
			return self.InputMicroUsdPerMillion
		}
		return perMillion
	}
	longWritten := min(usage.CacheLongWriteTokens, written)
	add(written-longWritten, writePrice(self.CacheWriteMicroUsdPerMillion))
	add(longWritten, writePrice(self.CacheLongWriteMicroUsdPerMillion))
	// reasoning tokens are billed as output (engy), and OutputTokens counts them
	add(usage.OutputTokens, self.OutputMicroUsdPerMillion)
	million := big.NewInt(1000000)
	quotient, remainder := new(big.Int).QuoRem(cost, million, new(big.Int))
	if remainder.Sign() != 0 {
		quotient.Add(quotient, big.NewInt(1))
	}
	return quotient.Int64()
}

// Tokens of one call, as a provider counts them.
type FakeInferenceUsage struct {
	InputTokens       uint64
	OutputTokens      uint64
	CachedInputTokens uint64
	// Of InputTokens, what the call wrote to the provider's cache at the short lifetime and at the long one.
	CacheWriteTokens     uint64
	CacheLongWriteTokens uint64
	// Of OutputTokens.
	ReasoningTokens uint64
}

// What a usage lookup answers for a call: identifiers, as N2's three states and a failure.
type FakeInferenceLookup string

const (
	// The call's own state: in progress while its stream runs, finished once it ended, unknown for none.
	FakeInferenceLookupNatural FakeInferenceLookup = ""
	FakeInferenceLookupUnknown FakeInferenceLookup = "unknown"
	// The lookup answers in progress though the call ended.
	FakeInferenceLookupInProgress FakeInferenceLookup = "in_progress"
	FakeInferenceLookupFinished   FakeInferenceLookup = "finished"
	// The lookup answers 503.
	FakeInferenceLookupFailing FakeInferenceLookup = "failing"
)

// One scripted answer to one accepted call.
type FakeInferenceTurn struct {
	// Text the request's body holds, so calls made at once each take their own turn: the first turn left whose text
	// the body holds answers it. Empty answers any call.
	Match string
	// The model id the provider serves and reports: empty serves the declared one; an alias of it, or another
	// model's id, for the mismatch cases (§6.6).
	ServedModel string
	// The answer's reasoning deltas, streamed before its text as reasoning_content, on Chat Completions alone: the other
	// APIs seal theirs, which no route here reads.
	Reasoning []string
	// The answer's text deltas, in order; a non-streaming answer joins them.
	Deltas []string
	// The tools a streamed answer calls after its text, each whole; an empty id takes one of the call's own.
	ToolCalls []*ScriptedToolCall
	// The usage the provider counts and bills.
	Usage *FakeInferenceUsage
	// An error answer in place of a call: 400, 402, 429, 500 or 503 with ErrorBody, nothing billed. 0: an answer.
	ErrorStatus int
	ErrorBody   string
	// A stream holds after its AfterDeltas deltas until the test releases it, or the client closes; a client's close
	// bills nothing, as engy's, and leaves no receipt.
	Stall *ScriptedStall
	// The stream ends after this many deltas, with no usage chunk and no receipt, as a broken stream does (engy:
	// "If a stream breaks or ends with an error event, there is no receipt"). 0: no cut.
	CutAfterDeltas int
	// The receipt delivered twice, the same bytes each time; or none at all.
	ReceiptTwice bool
	ReceiptNone  bool
	// The receipt names this charge in place of the served model's, a costlier one for R2-10's cases; 0: the served
	// model's prices.
	ReceiptChargeMicro int64
	// served.zdr false though the call asked provider.zdr and the model's workers keep no data.
	ZeroRetentionBroken bool
	// What the usage lookup answers for this call (FakeInferenceLookupNatural: its own state).
	Lookup FakeInferenceLookup
	// Observes the socket peer and body of this accepted synthetic request.
	OnAccept func(peer string, body []byte)
	// The instance that serves the call, which a cache scoped per instance keys by; empty for the provider's one.
	Instance string
}

// A call's state as the provider holds it.
type FakeInferenceCallState string

const (
	FakeInferenceCallInProgress FakeInferenceCallState = "in_progress"
	FakeInferenceCallFinished   FakeInferenceCallState = "finished"
	// The client closed the stream before it ended: nothing billed (engy).
	FakeInferenceCallClosed FakeInferenceCallState = "closed"
	// The stream broke after CutAfterDeltas: nothing billed, no receipt.
	FakeInferenceCallCut FakeInferenceCallState = "cut"
	// The scripted error answer.
	FakeInferenceCallFailed FakeInferenceCallState = "failed"
)

// One call the fake accepted: its btauth/1 inputs, what it served and billed, and what it signed.
type FakeInferenceCall struct {
	RequestId string
	Hotkey    string
	// btauth/1's nonce, Unix nanoseconds.
	Nonce int64
	// SHA-256 of the raw body, as btauth/1 signs it.
	BodySha256 []byte
	Method     string
	Target     string
	// The API its path speaks.
	Api sidecar.InferApiForm
	// The model the request declared, and the one that served.
	DeclaredModel string
	ServedModel   string
	Stream        bool
	MaxTokens     int64
	// Whether the request asked provider.zdr, and what the provider says it did.
	ZeroRetentionAsked  bool
	ZeroRetentionServed bool
	// The request's user field, which the device fills with 16 random bytes (§6.6).
	User string
	// The deltas the client was sent.
	DeltaCount int
	State      FakeInferenceCallState
	Usage      *FakeInferenceUsage
	// What the account was debited.
	ChargeMicro int64
	// The request's bytes as sent (entry 25's CACHE tests compare these, never a parse of them).
	Body []byte
	// The instance that served it (FakeInferenceTurn.Instance).
	Instance string
	// Each receipt sent, in order.
	Receipts []string
	Started  time.Time
	Ended    time.Time
	// the scripted turn
	turn *FakeInferenceTurn
}

// One refused request: what it was and why.
type FakeInferenceRefusal struct {
	Method string
	Target string
	Status int
	Reason string
	Err    error
}

// What NewFakeInferenceProvider builds on. Every field may be left empty but Senders, which a provider that answers
// any call needs.
type FakeInferenceProviderArgs struct {
	// Nil takes DefaultFakeInferenceProviderSettings.
	Settings *FakeInferenceProviderSettings
	// Empty takes engy's.
	Kind FakeInferenceProviderKind
	// Where its keys and ids come from; empty takes the kind.
	Seed string
	// The provider's clock, which btauth/1's window and the receipts read. Nil takes a FakeClock at
	// sidecartest.DefaultClockStart.
	Clock sidecar.Clock
	// Its API host, a synthetic .example name; empty takes api.<kind>.example.
	Host string
	// Its gamma netuid as the policy records it; 0 takes the kind's (engy's 53, SayGM's 28).
	Netuid uint32
	// The APIs it speaks, each on its own path (provider_forms.go); empty takes Chat Completions.
	Apis []sidecar.InferApiForm
	// The method and path pairs the policy pins and the fake serves its calls on; empty takes POST on each of its
	// APIs' paths, /v1/chat/completions for Chat Completions. A path that is no API's speaks Chat Completions.
	Targets []*sidecar.ComputePolicyDirectTarget
	// Its models; empty takes one synthetic model.
	Models []*FakeInferenceModel
	// The senders it trusts, each with its scheme fixed here, never by a request's header.
	Senders []*FakeBtauthSigner
	// A prompt cache of the provider's own (provider_cache.go): where set, each call's input, cache reads and writes
	// come from it, read from the request's bytes, and the scripted turn gives only the output. Nil for none.
	Cache *FakePrefixCache
	// The cache of each API of a provider that speaks several, before Cache: each keeps its entries per model.
	Caches map[sidecar.InferApiForm]*FakePrefixCache
	// Answers a call the script holds no turn for, by the request it made; nil, or a nil turn, leaves it unscripted.
	// Called outside the provider's lock.
	Respond func(call *FakeInferenceCall) *FakeInferenceTurn
}

// See the file header.
type FakeInferenceProvider struct {
	settings       *FakeInferenceProviderSettings
	kind           FakeInferenceProviderKind
	seed           string
	clock          sidecar.Clock
	host           string
	netuid         uint32
	targets        []*sidecar.ComputePolicyDirectTarget
	receiverHotkey string
	receiptKey     ed25519.PrivateKey
	https          *fakeHttpsServer
	cache          *FakePrefixCache
	caches         map[sidecar.InferApiForm]*FakePrefixCache
	respond        func(call *FakeInferenceCall) *FakeInferenceTurn

	stateLock sync.Mutex
	models    []*FakeInferenceModel
	senders   map[string]*FakeBtauthSigner
	turns     []*FakeInferenceTurn
	calls     []*FakeInferenceCall
	refusals  []*FakeInferenceRefusal
	// hotkey to micro-USD
	balances map[string]int64
	stopped  map[string]bool
	// (hotkey, nonce) accepted, to the time it was
	nonces         map[string]time.Time
	lookupsFailing bool
	requestCount   uint64
	// closed at the next end of any call, then replaced
	callEnded chan struct{}
	// told of each charge, in the order added
	chargeListeners []func(hotkey string, chargeMicro int64)
}

// Starts a provider over args (see the file header), serving at once; Close ends it.
func NewFakeInferenceProvider(args *FakeInferenceProviderArgs) (*FakeInferenceProvider, error) {
	if args == nil {
		args = &FakeInferenceProviderArgs{}
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultFakeInferenceProviderSettings()
	}
	if settings.NonceRetention < settings.BtauthMaxAge+settings.BtauthAllowedSkew {
		return nil, fmt.Errorf("%w: a nonce store kept %s, shorter than the window it guards", ErrFakeProviderInvalid, settings.NonceRetention)
	}
	kind := args.Kind
	if kind == "" {
		kind = FakeInferenceProviderEngy
	}
	netuid := args.Netuid
	switch kind {
	case FakeInferenceProviderEngy:
		if netuid == 0 {
			netuid = 53
		}
	case FakeInferenceProviderSaygm:
		if netuid == 0 {
			netuid = 28
		}
	case FakeInferenceProviderChutes:
		if netuid == 0 {
			netuid = 64
		}
	case FakeInferenceProviderTee:
		// paid directly, with no subnet
	default:
		return nil, fmt.Errorf("%w: kind %q", ErrFakeProviderInvalid, kind)
	}
	seed := args.Seed
	if seed == "" {
		seed = string(kind)
	}
	clock := args.Clock
	if clock == nil {
		clock = sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	}
	host := args.Host
	if host == "" {
		host = "api." + string(kind) + ".example"
	}
	targets := args.Targets
	if len(targets) == 0 {
		apis := args.Apis
		if len(apis) == 0 {
			apis = []sidecar.InferApiForm{sidecar.InferApiChatCompletions}
		}
		for _, api := range apis {
			path, err := FakeInferenceApiPath(api)
			if err != nil {
				return nil, err
			}
			targets = append(targets, &sidecar.ComputePolicyDirectTarget{Method: http.MethodPost, Path: path})
		}
	}
	models := args.Models
	if len(models) == 0 {
		models = []*FakeInferenceModel{{
			ModelId:                       "fake-model-flash",
			Aliases:                       []string{"fake-model-flash-1017"},
			ContextWindow:                 131072,
			MaxOutput:                     8192,
			InputMicroUsdPerMillion:       60000,
			OutputMicroUsdPerMillion:      240000,
			CachedInputMicroUsdPerMillion: 6000,
			ZeroRetention:                 true,
		}}
	}
	// a device's own TLS meets this chain
	authority, err := newFakeTlsAuthorityP384(seed + " provider")
	if err != nil {
		return nil, err
	}
	https, err := newFakeHttpsServerWithAuthority(authority)
	if err != nil {
		return nil, err
	}
	receiver := ed25519.NewKeyFromSeed(fakeBytes(seed, "provider receiver hotkey", ed25519.SeedSize))
	self := &FakeInferenceProvider{
		settings:       settings,
		kind:           kind,
		seed:           seed,
		clock:          clock,
		host:           strings.ToLower(host),
		netuid:         netuid,
		targets:        slices.Clone(targets),
		receiverHotkey: FakeSs58(receiver.Public().(ed25519.PublicKey)),
		receiptKey:     ed25519.NewKeyFromSeed(fakeBytes(seed, "provider receipt key", ed25519.SeedSize)),
		https:          https,
		cache:          args.Cache,
		caches:         maps.Clone(args.Caches),
		respond:        args.Respond,
		models:         slices.Clone(models),
		senders:        map[string]*FakeBtauthSigner{},
		balances:       map[string]int64{},
		stopped:        map[string]bool{},
		nonces:         map[string]time.Time{},
		callEnded:      make(chan struct{}),
	}
	for _, signer := range args.Senders {
		self.senders[signer.Hotkey()] = signer
	}
	https.handle(self.host, http.HandlerFunc(self.serveHttp))
	return self, nil
}

// Ends the listener and every connection.
func (self *FakeInferenceProvider) Close() {
	self.https.close()
}

// Its kind.
func (self *FakeInferenceProvider) Kind() FakeInferenceProviderKind {
	return self.kind
}

// Its API host.
func (self *FakeInferenceProvider) Host() string {
	return self.host
}

// https://<host>, which its calls go to on port 443 through its dialer.
func (self *FakeInferenceProvider) Url() string {
	return "https://" + self.host
}

// Dials the provider's listener for its host on any port; any other host fails with ErrFakeHostUnserved.
func (self *FakeInferenceProvider) DialContext(ctx context.Context, network string, address string) (net.Conn, error) {
	return self.https.dialContext(ctx, network, address)
}

// The test authority's pool, the only one that trusts the provider's certificate.
func (self *FakeInferenceProvider) RootCAs() *x509.CertPool {
	return self.https.authority.rootPool
}

// A client that reaches the provider through its dialer and trusts the test authority alone, following no redirect.
func (self *FakeInferenceProvider) HttpClient() *http.Client {
	return self.https.httpClient()
}

// The receiver hotkey it answers btauth/1 as, SS58, which the policy pins.
func (self *FakeInferenceProvider) ReceiverHotkey() string {
	return self.receiverHotkey
}

// The key its receipts verify under, as GET /v1/receipts/key publishes it.
func (self *FakeInferenceProvider) ReceiptKey() ed25519.PublicKey {
	return self.receiptKey.Public().(ed25519.PublicKey)
}

// The policy's direct line entry for the provider (§5.4): its host, receiver, netuid, targets and models, which a
// FakeComputePolicy carries so the broker signs for this provider alone.
func (self *FakeInferenceProvider) PolicyDirect() *sidecar.ComputePolicyDirect {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	direct := &sidecar.ComputePolicyDirect{
		Slug:           string(self.kind),
		ApiHost:        self.host,
		ReceiverHotkey: self.receiverHotkey,
		Netuid:         self.netuid,
	}
	for _, target := range self.targets {
		copied := *target
		direct.Targets = append(direct.Targets, &copied)
	}
	for _, model := range self.models {
		direct.Models = append(direct.Models, &sidecar.ComputePolicyDirectModel{
			Model:           model.canonical(),
			ProviderModelId: model.ModelId,
			Aliases:         slices.Clone(model.Aliases),
			ZeroRetention:   model.ZeroRetention,
			Upstreams:       slices.Clone(model.Upstreams),
		})
	}
	return direct
}

// Adds a model the provider serves from now on, as a provider's new costliest model does.
func (self *FakeInferenceProvider) AddModel(model *FakeInferenceModel) {
	copied := *model
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.models = append(self.models, &copied)
}

// The model id names, by its id, an alias or engy's leading vendor segment ("engy/glm-5.2"); nil for none.
func (self *FakeInferenceProvider) modelWithLock(modelId string) *FakeInferenceModel {
	if _, rest, found := strings.Cut(modelId, "/"); found && self.kind == FakeInferenceProviderEngy {
		modelId = rest
	}
	for _, model := range self.models {
		if model.ModelId == modelId || slices.Contains(model.Aliases, modelId) {
			return model
		}
	}
	return nil
}

// Appends turns to the script, each answering one accepted call in order.
func (self *FakeInferenceProvider) Script(turns ...*FakeInferenceTurn) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.turns = append(self.turns, turns...)
}

// The scripted turns no call has taken yet.
func (self *FakeInferenceProvider) Remaining() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.turns)
}

// Sets hotkey's balance, in micro-USD.
func (self *FakeInferenceProvider) SetBalance(hotkey string, microUsd int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.balances[hotkey] = microUsd
}

// Adds microUsd to hotkey's balance, as a payment credited to its account does.
func (self *FakeInferenceProvider) AddBalance(hotkey string, microUsd int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.balances[hotkey] += microUsd
}

// Calls listener with the hotkey and micro-USD of each call debited from now on, the TEE half's (ServeTee) among them,
// before its answer is whole, on the goroutine that served it and with no lock held. A call that cost nothing is not told.
func (self *FakeInferenceProvider) OnCharged(listener func(hotkey string, chargeMicro int64)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.chargeListeners = append(self.chargeListeners, listener)
}

// hotkey's balance, in micro-USD.
func (self *FakeInferenceProvider) Balance(hotkey string) int64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.balances[hotkey]
}

// Trusts signer from now on, its scheme fixed as the signer's.
func (self *FakeInferenceProvider) Trust(signer *FakeBtauthSigner) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.senders[signer.Hotkey()] = signer
}

// A channel that closes at the next end of any call: a test subscribes, then reads Calls, then waits on it.
func (self *FakeInferenceProvider) CallEnded() <-chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.callEnded
}

// Stops hotkey: each request it signs answers 403, as engy's stopped hotkey does.
func (self *FakeInferenceProvider) StopHotkey(hotkey string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stopped[hotkey] = true
}

// Makes every usage lookup answer 503, or answer again.
func (self *FakeInferenceProvider) SetLookupsFailing(failing bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lookupsFailing = failing
}

// Every call accepted, in order, copies.
func (self *FakeInferenceProvider) Calls() []*FakeInferenceCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls := make([]*FakeInferenceCall, 0, len(self.calls))
	for _, call := range self.calls {
		calls = append(calls, call.copyWithLock())
	}
	return calls
}

func (self *FakeInferenceCall) copyWithLock() *FakeInferenceCall {
	copied := *self
	copied.BodySha256 = slices.Clone(self.BodySha256)
	copied.Body = slices.Clone(self.Body)
	copied.Receipts = slices.Clone(self.Receipts)
	if self.Usage != nil {
		usage := *self.Usage
		copied.Usage = &usage
	}
	copied.turn = nil
	return &copied
}

// Its prompt cache, nil for none.
func (self *FakeInferenceProvider) Cache() *FakePrefixCache {
	return self.cache
}

// The cache its calls on api use: that API's own where it has one, else Cache.
func (self *FakeInferenceProvider) CacheOf(api sidecar.InferApiForm) *FakePrefixCache {
	if cache, ok := self.caches[api]; ok {
		return cache
	}
	return self.cache
}

// Every request refused, in order.
func (self *FakeInferenceProvider) Refusals() []*FakeInferenceRefusal {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	refusals := make([]*FakeInferenceRefusal, 0, len(self.refusals))
	for _, refusal := range self.refusals {
		copied := *refusal
		refusals = append(refusals, &copied)
	}
	return refusals
}

// A btauth/1 signer: what the broker's spending hotkey K_P signs a direct call's headers with (§6.6), here an
// Ed25519 key drawn from a seed, or a sender the fake knows only as sr25519 and cannot check.
type FakeBtauthSigner struct {
	scheme string
	key    ed25519.PrivateKey
	hotkey string
}

// An Ed25519 signer drawn from seed and label.
func NewFakeBtauthSigner(seed string, label string) *FakeBtauthSigner {
	key := ed25519.NewKeyFromSeed(fakeBytes(seed, "btauth signer "+label, ed25519.SeedSize))
	return &FakeBtauthSigner{scheme: FakeBtauthSchemeEd25519, key: key, hotkey: FakeSs58(key.Public().(ed25519.PublicKey))}
}

// A sender known only by its SS58 hotkey and the sr25519 scheme, whose signatures the fake cannot check: a provider
// trusting it refuses its every request (ErrFakeProviderUncheckable).
func NewFakeSr25519Sender(seed string, label string) *FakeBtauthSigner {
	return &FakeBtauthSigner{scheme: FakeBtauthSchemeSr25519, hotkey: FakeSs58(fakeBytes(seed, "sr25519 sender "+label, ed25519.PublicKeySize))}
}

// Its SS58 hotkey.
func (self *FakeBtauthSigner) Hotkey() string {
	return self.hotkey
}

// Its scheme.
func (self *FakeBtauthSigner) Scheme() string {
	return self.scheme
}

// The public key for a test broker's spending hotkey.
func (self *FakeBtauthSigner) PublicKey() ed25519.PublicKey {
	if self.key == nil {
		return nil
	}
	return self.key.Public().(ed25519.PublicKey)
}

// The seed its key is made from, for a test that gives it to a signer of the product's. nil for a sender with no key.
func (self *FakeBtauthSigner) Seed() []byte {
	if self.key == nil {
		return nil
	}
	return self.key.Seed()
}

// Signs the bytes a test broker constructs for a provider request.
func (self *FakeBtauthSigner) SignMessage(message []byte) ([]byte, error) {
	if self.key == nil {
		return nil, fmt.Errorf("%w: %s signs nothing here", ErrFakeProviderUncheckable, self.scheme)
	}
	return ed25519.Sign(self.key, message), nil
}

// The six headers for method and target (the path and query as sent) over body's SHA-256, nonce in Unix nanoseconds
// and receiver, signed. An sr25519 sender cannot sign here and answers an error.
func (self *FakeBtauthSigner) Sign(method string, target string, bodySha256 []byte, nonce int64, receiver string) (http.Header, error) {
	message := FakeBtauthMessage(self.scheme, method, target, bodySha256, nonce, self.hotkey, receiver)
	signature, err := self.SignMessage(message)
	if err != nil {
		return nil, err
	}
	header := http.Header{}
	header.Set(fakeBtauthHeaderVersion, fakeBtauthVersion)
	header.Set(fakeBtauthHeaderHotkey, self.hotkey)
	header.Set(fakeBtauthHeaderReceiver, receiver)
	header.Set(fakeBtauthHeaderNonce, strconv.FormatInt(nonce, 10))
	header.Set(fakeBtauthHeaderCrypto, self.scheme)
	header.Set(fakeBtauthHeaderSignature, "0x"+hex.EncodeToString(signature))
	return header, nil
}

// btauth/1's eight lines joined by "\n", no trailing newline: the protocol, the scheme, the method in upper case, the
// target exactly as sent, the body's SHA-256 in lower-case hex, the nonce in decimal, the sender and the receiver ("-"
// for none). The guide's format, which INFER's computeBtauthMessage builds too; this copy is the fake's verifier's.
func FakeBtauthMessage(scheme string, method string, target string, bodySha256 []byte, nonce int64, sender string, receiver string) []byte {
	if receiver == "" {
		receiver = fakeBtauthReceiverUnbound
	}
	return []byte(strings.Join([]string{
		fakeBtauthProtocol,
		scheme,
		strings.ToUpper(method),
		target,
		hex.EncodeToString(bodySha256),
		strconv.FormatInt(nonce, 10),
		sender,
		receiver,
	}, "\n"))
}

// SHA-256 of body, as btauth/1 hashes it.
func FakeBtauthBodySha256(body []byte) []byte {
	hash := sha256.Sum256(body)
	return hash[:]
}

// publicKey's SS58 address under the generic Substrate prefix, 42, as a Bittensor hotkey is written: base58 of the
// prefix, the key and the first two bytes of BLAKE2b-512 over "SS58PRE", the prefix and the key.
func FakeSs58(publicKey []byte) string {
	payload := append([]byte{fakeSs58Prefix}, publicKey...)
	checksum := blake2b.Sum512(append([]byte(fakeSs58Context), payload...))
	return fakeBase58(append(payload, checksum[:2]...))
}

// Bitcoin's base58 of data, each leading zero byte a leading '1'.
func fakeBase58(data []byte) string {
	number := new(big.Int).SetBytes(data)
	base := big.NewInt(int64(len(fakeBase58Digits)))
	digits := []byte{}
	remainder := new(big.Int)
	for number.Sign() > 0 {
		number.QuoRem(number, base, remainder)
		digits = append(digits, fakeBase58Digits[remainder.Int64()])
	}
	for _, b := range data {
		if b != 0 {
			break
		}
		digits = append(digits, fakeBase58Digits[0])
	}
	slices.Reverse(digits)
	return string(digits)
}
