package searchsigner

// The signer's test world (SRCH-M13-03, SRCH-M13-04): a payer key and an X-Wing signer key drawn from labels, written
// to the keys' vault file as a block would hold it; a policy whose search line names a synthetic asset on a test chain
// (or FakeBase's, from an external test); FakeRedis as the signer's own instance, persistence off; MG-S1 in memory; a
// screen the test sets; FakeMetrics, a log that keeps its lines, and a FakeClock at a minute's start. The device's side
// seals each payee and opens each answer with the root's real seal, so the signer is held to the device's checks.

import (
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A log that keeps every line, for the tests that scan it.
type testSearchSignerLog struct {
	stateLock sync.Mutex
	lines     []string
}

func (self *testSearchSignerLog) add(line string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lines = append(self.lines, line)
}

func (self *testSearchSignerLog) Info(args ...any) { self.add(fmt.Sprint(args...)) }
func (self *testSearchSignerLog) Infof(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}
func (self *testSearchSignerLog) Warningf(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}
func (self *testSearchSignerLog) Errorf(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}
func (self *testSearchSignerLog) V(level int32) sidecar.Verbose {
	return testSearchSignerVerbose{log: self}
}

type testSearchSignerVerbose struct {
	log *testSearchSignerLog
}

func (self testSearchSignerVerbose) Enabled() bool    { return true }
func (self testSearchSignerVerbose) Info(args ...any) { self.log.add(fmt.Sprint(args...)) }
func (self testSearchSignerVerbose) Infof(format string, args ...any) {
	self.log.add(fmt.Sprintf(format, args...))
}

// Every line, a copy.
func (self *testSearchSignerLog) Lines() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]string{}, self.lines...)
}

// A screen the test sets: what it answers, and the payees it was asked about.
type testSearchSignerScreen struct {
	stateLock sync.Mutex
	answer    SearchSignerScreenAnswer
	err       error
	asked     []sidecar.WebSearchAddress
	fresh     []bool
}

func (self *testSearchSignerScreen) Check(ctx context.Context, payee sidecar.WebSearchAddress, fresh bool) (SearchSignerScreenAnswer, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked = append(self.asked, payee)
	self.fresh = append(self.fresh, fresh)
	return self.answer, self.err
}

// Sets what the screen answers.
func (self *testSearchSignerScreen) Set(answer SearchSignerScreenAnswer, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.answer, self.err = answer, err
}

// What a world is built with beyond its defaults.
type testSearchSignerWorldOptions struct {
	// nil: the defaults, signing on
	settings *SearchSignerSettings
	// the line's asset, network and chain; zero: a synthetic asset on eip155:84532
	asset   sidecar.WebSearchAddress
	network string
	chainId uint64
	sources []SearchBaseSource
	clock   *sidecartest.FakeClock
	// leave the finality cursor unset (else it stands at block 0)
	noCursor bool
	// record no facilitator (else one that sends nothing, so an engine that makes an address for each search is open)
	noFacilitator bool
	// none of the world's settable screen: the signer's own, SearchScreen, over listSources (SRCH-M13-05)
	noScreen bool
	// the screen's lists; nil: the settings' over no egress, which never fetch
	listSources []SearchListSource
	// the float's funder (SRCH-M13-06); nil: none
	funder SearchFloatFunder
	// the Redis's persistence as the host reports it; nil: off
	persistence *SearchSignerRedisPersistence
	// a second host on this world's database, Redis and keys
	sharedWith *testSearchSignerWorld
}

// One signer and its world. See the file header.
type testSearchSignerWorld struct {
	t         testing.TB
	ctx       context.Context
	clock     *sidecartest.FakeClock
	redis     *sidecartest.FakeRedis
	metrics   *sidecartest.FakeMetrics
	log       *testSearchSignerLog
	store     *memorySearchSignerStore
	screen    *testSearchSignerScreen
	settings  *SearchSignerSettings
	payerKey  *secp256k1.PrivateKey
	payer     sidecar.WebSearchAddress
	signerKey hpke.PrivateKey
	line      *sidecar.WebSearchPolicyLine
	keysFile  []byte
	signer    *SearchSigner

	stateLock sync.Mutex
	policy    *sidecar.ComputePolicy
}

// Bytes drawn from a label.
func testSearchSignerBytes(label string, count int) []byte {
	out := []byte{}
	for i := 0; len(out) < count; i++ {
		hash := sha256.Sum256([]byte(fmt.Sprintf("searchsigner test %s %d", label, i)))
		out = append(out, hash[:]...)
	}
	return out[:count]
}

// An address drawn from a label.
func testSearchSignerAddress(label string) sidecar.WebSearchAddress {
	var address sidecar.WebSearchAddress
	copy(address[:], testSearchSignerBytes("address "+label, 20))
	return address
}

// The keys' vault file for the two keys.
func testSearchSignerKeysFile(t testing.TB, payerKey *secp256k1.PrivateKey, signerKey hpke.PrivateKey) []byte {
	t.Helper()
	signerBytes, err := signerKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return []byte("payer_key: " + hex.EncodeToString(payerKey.Serialize()) + "\nsigner_key: " + hex.EncodeToString(signerBytes) + "\n")
}

func newTestSearchSignerWorld(t testing.TB, options *testSearchSignerWorldOptions) *testSearchSignerWorld {
	t.Helper()
	if options == nil {
		options = &testSearchSignerWorldOptions{}
	}
	settings := options.settings
	if settings == nil {
		settings = DefaultSearchSignerSettings()
		settings.Enabled = true
	}
	self := &testSearchSignerWorld{t: t, ctx: context.Background(), settings: settings, metrics: sidecartest.NewFakeMetrics(nil), log: &testSearchSignerLog{}}
	if shared := options.sharedWith; shared != nil {
		self.clock, self.redis, self.store, self.screen = shared.clock, shared.redis, shared.store, shared.screen
		self.payerKey, self.payer, self.signerKey, self.line, self.keysFile = shared.payerKey, shared.payer, shared.signerKey, shared.line, shared.keysFile
		self.policy = shared.policy
	} else {
		self.clock = options.clock
		if self.clock == nil {
			self.clock = sidecartest.NewFakeClock(time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC))
		}
		self.redis = sidecartest.NewFakeRedis(self.ctx, self.clock, nil, nil, nil)
		t.Cleanup(self.redis.Close)
		self.store = newMemorySearchSignerStore()
		self.screen = &testSearchSignerScreen{}
		self.payerKey = secp256k1.PrivKeyFromBytes(testSearchSignerBytes("payer key", 32))
		self.payer = sidecar.WebSearchAddressOfKey(self.payerKey.PubKey())
		signerKey, err := hpke.MLKEM768X25519().DeriveKeyPair(testSearchSignerBytes("signer key", 32))
		if err != nil {
			t.Fatal(err)
		}
		self.signerKey = signerKey
		self.keysFile = testSearchSignerKeysFile(t, self.payerKey, self.signerKey)
		network, chainId, asset := "eip155:84532", uint64(84532), testSearchSignerAddress("asset")
		if options.network != "" {
			network, chainId, asset = options.network, options.chainId, options.asset
		}
		self.line = &sidecar.WebSearchPolicyLine{
			Network:      network,
			ChainId:      chainId,
			Asset:        asset,
			AssetName:    "USD Coin",
			AssetVersion: "2",
			Payer:        self.payer,
			SignerKey:    self.signerKey.PublicKey(),
			Engines: []*sidecar.WebSearchPolicyEngine{
				{Engine: sidecar.WebSearchEngineBrave, Host: "brave.example", CeilingAmount: 7_500, Payees: []sidecar.WebSearchAddress{testSearchSignerAddress("brave payee")}},
				{Engine: sidecar.WebSearchEngineParallel, Host: "gateway.example", CeilingAmount: 15_000},
			},
		}
		self.setLine(self.line)
		if !options.noFacilitator {
			self.store.facilitatorTimes[testSearchSignerAddress("a facilitator that sends nothing")] = self.clock.Now()
		}
		if !options.noCursor {
			self.store.cursors[searchSignerCursorFinalized] = &searchSignerPosition{blockTime: self.clock.Now().Add(-time.Hour)}
		}
	}
	persistence := options.persistence
	if persistence == nil {
		persistence = &SearchSignerRedisPersistence{}
	}
	host := &SearchSignerHost{
		SecretFile: func(name string) ([]byte, error) {
			if name != SearchSignerKeysFileName {
				return nil, errors.New("no such file")
			}
			return append([]byte{}, self.keysFile...), nil
		},
		Policy: func() *sidecar.ComputePolicy {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.policy
		},
		Redis: self.redis,
		RedisPersistence: func(ctx context.Context) (*SearchSignerRedisPersistence, error) {
			copied := *persistence
			return &copied, nil
		},
		BaseSources: options.sources,
		ListSources: options.listSources,
		FloatFunder: options.funder,
		Clock:       self.clock,
		Metrics:     self.metrics,
		Log:         self.log,
		testStore:   self.store,
	}
	if !options.noScreen {
		host.Screen = self.screen
	}
	signer, err := NewSearchSigner(self.ctx, host, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Close)
	self.signer = signer
	return self
}

// Sets the policy's search line, nil for none.
func (self *testSearchSignerWorld) setLine(line *sidecar.WebSearchPolicyLine) {
	self.t.Helper()
	policy := &sidecar.ComputePolicy{}
	if line != nil {
		raw, err := sidecar.WebSearchPolicyLineJson(line)
		if err != nil {
			self.t.Fatal(err)
		}
		policy.Search = raw
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.policy = policy
}

// The admission's minute now, its start in Unix seconds.
func (self *testSearchSignerWorld) minuteS() int64 {
	return self.clock.Now().UTC().Truncate(time.Minute).Unix()
}

// A ticket drawn from a label.
func testSearchSignerTicket(label string) []byte {
	return testSearchSignerBytes("ticket "+label, 32)
}

// A nonce drawn from a label.
func testSearchSignerNonce(label string) []byte {
	return testSearchSignerBytes("nonce "+label, 32)
}

// The device's seal of payTo and nonce for amount on Parallel under the world's line: the bytes and the key its answer
// opens under.
func (self *testSearchSignerWorld) seal(payTo sidecar.WebSearchAddress, nonce []byte, amount uint64) ([]byte, *sidecar.WebSearchAnswerKey) {
	self.t.Helper()
	return self.sealOn(sidecar.WebSearchEngineParallel, payTo, nonce, amount)
}

// As seal, on engine.
func (self *testSearchSignerWorld) sealOn(engine string, payTo sidecar.WebSearchAddress, nonce []byte, amount uint64) ([]byte, *sidecar.WebSearchAnswerKey) {
	self.t.Helper()
	sealed, key, err := sidecar.WebSearchSealPayee(self.line.SignerKey, &protocol.SearchPayee{PayTo: payTo[:], Nonce: nonce}, &sidecar.WebSearchSealBinding{
		Engine:  engine,
		Amount:  amount,
		Asset:   self.line.Asset,
		Network: self.line.Network,
	}, self.settings.webSearch())
	if err != nil {
		self.t.Fatal(err)
	}
	return sealed, key
}

// One sign request for ticket on Parallel at the minute now.
func (self *testSearchSignerWorld) sign(ticket []byte, amount uint64, sealed []byte) (*protocol.SearchSignResponse, error) {
	return self.signOn(sidecar.WebSearchEngineParallel, ticket, amount, sealed)
}

// As sign, on engine.
func (self *testSearchSignerWorld) signOn(engine string, ticket []byte, amount uint64, sealed []byte) (*protocol.SearchSignResponse, error) {
	return self.signer.Sign(self.ctx, &protocol.SearchSignRequest{Ticket: ticket, Amount: amount, MinuteS: self.minuteS(), SealedPayee: sealed, Engine: engine})
}

// A sign that must sign: the authorization, opened under key.
func (self *testSearchSignerWorld) mustSign(ticket []byte, amount uint64, sealed []byte, key *sidecar.WebSearchAnswerKey) (*protocol.SearchSignResponse, *protocol.ComputeSearchAuthorization) {
	self.t.Helper()
	response, err := self.sign(ticket, amount, sealed)
	if err != nil {
		self.t.Fatalf("sign: %v", err)
	}
	if response.GetRefusal() != protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_UNSPECIFIED || len(response.GetSealedAuthorization()) == 0 {
		self.t.Fatalf("sign refused %s", response.GetRefusal())
	}
	authorization, err := sidecar.WebSearchOpenAuthorization(key, response.GetSealedAuthorization())
	if err != nil {
		self.t.Fatalf("the answer does not open: %v", err)
	}
	return response, authorization
}

// Fails unless response refused with refusal.
func requireSearchSignRefusal(t testing.TB, response *protocol.SearchSignResponse, err error, refusal protocol.SearchSignRefusal) {
	t.Helper()
	if err != nil {
		t.Fatalf("sign: %v, want %s", err, refusal)
	}
	if response.GetRefusal() != refusal || len(response.GetSealedAuthorization()) != 0 {
		t.Fatalf("sign answered %s with %d bytes, want %s", response.GetRefusal(), len(response.GetSealedAuthorization()), refusal)
	}
}

// Whether any log line or metric series holds needle's hex, in either case.
func (self *testSearchSignerWorld) leaks(needle []byte) bool {
	text := strings.ToLower(hex.EncodeToString(needle))
	for _, line := range append(self.log.Lines(), self.metrics.Dump()...) {
		if strings.Contains(strings.ToLower(line), text) {
			return true
		}
	}
	return false
}
