// searchsigner: the search payer key's engine (DESIGN-COMPUTE §21.5's The payer key, No shared key, Retries and Base
// read twice, §14.2's Search signer, §14.4's MG-S1, D-SRCH-2, D-SRCH-12, D-CSRV-1, IC-10, IC-15, compute-10;
// SRCH-M13-03), a server engine apart from computeservice, which server/cli/searchsigner hosts on hosts of its own,
// with its own Postgres, Redis and credentials, through SearchSignerEngine (engine_serve.go; CSRV-M13-01), behind an
// mTLS listener only the broker's client certificate reaches. It never learns a network, a sidecar or an agent: the
// broker relays each payee and nonce sealed by the device, unread, and the signer answers the authorization sealed
// back.
//
//	keys      the payer key, secp256k1, and the HPKE private key whose public half the policy's search line carries,
//	          read once from the block's vault file searchsigner-keys.yml through the host (payer_key: the scalar,
//	          signer_key: the X-Wing private key as RFC 9180 serializes it, each lowercase hex). Neither is logged,
//	          and nothing but Sign touches the payer key, whose bytes never leave this process
//	policy    the newest verified compute policy (ATTEST's verifier on the host), read for the asset, its network and
//	          EIP-712 domain, each search engine's ceiling and addresses, and the payer address. A policy with no search
//	          line, or one naming another payer or signer key, answers every sign stopped
//	redis     its own instance, persistence off and outside every backup: the signer does not start unless the host
//	          reports CONFIG GET save empty and appendonly no, the check the broker's {cmpa} instance also takes
//	db        MG-S1 in its own database (schema.go, store.go)
//	screen    the payee screen (SearchScreen, screen.go; SRCH-M13-05) over its lists (lists.go), which Sign runs before
//	          it signs; a host may give its own (SearchSignerHost.Screen), as a test does
//	float     the payer's float, refilled from the treasury through a SearchFloatFunder (float.go; SRCH-M13-06)
//	egress    the host's HTTPS client, through which the lists and the funder are reached: with Base's sources, the
//	          signer's only outbound calls. With none, no list fetches and no refill is made, both failing closed
//	jobs      compute_search_settle and compute_search_watch (SRCH-M13-04), registered below as passes the engine's
//	          runner schedules on the one host that holds the jobs' lock (engine_jobs.go); compute_sanctions_list and
//	          compute_search_float, SRCH-M13-05's and -06's, register from lists.go and float.go
//	api       SearchSigner.Handler, POST /v1/sign, /v1/reports, /v1/reports/answers and /v1/day (api.go), registered
//	          below on the engine's routes (engine_routes.go)
//
// D-CPHASE-9 keeps signing off in production until the block's config turns it on (SearchSignerSettings.Enabled), every sign
// answering stopped; this is a draft against fakes, Base's documented JSON-RPC, OFAC's published SDN XML and Coinbase
// Prime's documented withdrawal API, unverified against the live gateway, Base, OFAC and Coinbase
// (compute-plan-adapters-before-commitment, QD-1233).
//
// Metrics, none naming a network, a nonce or a payee (§14.7): urnetwork_compute_signer_signs_total{outcome},
// urnetwork_compute_signer_final_total{kind, engine}, urnetwork_compute_signer_answers_total{answer},
// urnetwork_compute_signer_unsettled_nano_usd and urnetwork_compute_signer_max_unsettled_nano_usd, and
// urnetwork_compute_alarms_total{kind} with the kinds the monitor's compute-search pages read. No line is logged per
// authorization (§14.2's Logs): counts only.
//
// Safe for concurrent use.

package searchsigner

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"gopkg.in/yaml.v3"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
)

// The block's vault file the keys are read from, and the kinds the privacy harness scans the keys under: identifiers.
const (
	SearchSignerKeysFileName       = "searchsigner-keys.yml"
	searchSignerPayerKeySecretKind = "searchsigner_payer_key"
	searchSignerHpkeKeySecretKind  = "searchsigner_hpke_key"
)

// The alarms the signer raises, by kind: those the monitor's compute-search pages read (§14.7), and its own.
const (
	// compute_search_watch: a USDC transfer from the payer that settles no authorization the signer issued.
	SearchSignerAlarmPayerTransfer = "search_payer_transfer"
	// A used nonce the signer did not issue.
	SearchSignerAlarmNonceUnknown = "search_nonce_unknown"
	// Base's sources disagreeing.
	SearchSignerAlarmBaseDisagree = "search_base_disagree"
	// The signer's own database did not take a stop, which holds in memory alone until the next pass writes it.
	SearchSignerAlarmStore = "search_signer_store"
	// The signer's own Redis did not drop the map of a ticket that was refused or answered, which ends at its ttl.
	SearchSignerAlarmTicket = "search_signer_ticket"
	// A policy whose search line names another payer or signer key than the signer holds.
	SearchSignerAlarmPolicy = "search_signer_policy"
	// An answer the broker gave that its authorization's outcome does not allow.
	SearchSignerAlarmReport = "search_signer_report"
	// A sanctions list names the address the policy pays a search engine at: that engine is closed.
	SearchSignerAlarmEnginePayee = "search_engine_payee"
	// A search engine's own daily cap reached: closed until the next UTC day.
	SearchSignerAlarmEngineDayCap = "search_engine_day_cap"
	// An out-of-band settlement whose ticket the signer lost, so no sanctions record can name its network: the broker's
	// kind for one whose ticket it lost itself, since the signer cannot report such a settlement to it.
	SearchSignerAlarmOutOfBandUnknown = "search_out_of_band_unknown"
)

// The signer's Redis's persistence, as its host reads it (CONFIG GET save and appendonly).
type SearchSignerRedisPersistence struct {
	// Any RDB save rule set.
	Snapshots bool
	// The append-only file on.
	AppendOnly bool
}

// Whether the instance keeps nothing.
func (self *SearchSignerRedisPersistence) Off() bool {
	return !self.Snapshots && !self.AppendOnly
}

// The payee screen, which Sign runs before signing: the signer's own SearchScreen (SRCH-M13-05), or a host's.
type SearchSignerScreen interface {
	// Whether payee is refused (listed, or, with fresh, not fresh), or lists_stale where the screen cannot say.
	Check(ctx context.Context, payee sidecar.WebSearchAddress, fresh bool) (SearchSignerScreenAnswer, error)
}

// What the screen answers.
type SearchSignerScreenAnswer int

const (
	// The payee passes: sign.
	SearchSignerScreenPass SearchSignerScreenAnswer = iota
	// The payee is listed, or has a past while the policy sets payee_fresh: payee_refused, nothing signed.
	SearchSignerScreenRefused
	// The lists have not fetched for 72 hours, or a freshness read failed: lists_stale, nothing signed.
	SearchSignerScreenStale
)

// What a hosting process gives the signer. A nil seam fails closed.
type SearchSignerHost struct {
	// One of the block's own vault files, by name: the keys' file, and the float's credentials (float_coinbase.go).
	// nil, or a keys' file that does not read, and the signer does not start; a credentials' file that does not read
	// and no refill is made.
	SecretFile func(name string) ([]byte, error)
	// The newest verified compute policy (§5.4): ATTEST's fetcher on the block. nil, or one with no search line, and
	// every sign answers stopped.
	Policy func() *sidecar.ComputePolicy
	// The signer's own database, which holds MG-S1.
	Db operator.Db
	// The signer's own Redis.
	Redis sidecar.Redis
	// That Redis's persistence, as the host reads it. nil, or an answer that is not sure, and the signer does not
	// start.
	RedisPersistence func(ctx context.Context) (*SearchSignerRedisPersistence, error)
	// The Base sources the signer reads, Coinbase's CDP Node and Alchemy in production (SRCH-M13-04), each its own
	// infrastructure. Fewer than the settings' AgreeingSourceCount and no block is ever final.
	BaseSources []SearchBaseSource
	// The payee screen Sign runs. nil: the signer's own, SearchScreen over its lists (SRCH-M13-05), which answers
	// lists_stale until each list has fetched; a test gives its own.
	Screen SearchSignerScreen
	// The screen's lists (SRCH-M13-05). nil: the settings' ListSources, each fetched through Egress.
	ListSources []SearchListSource
	// The float's funder (SRCH-M13-06). nil: Coinbase's (float_coinbase.go), its credentials from the block's vault
	// file searchsigner-refill.yml, reached through Egress; with no Egress, or a file that does not read, none, and
	// every refill fails closed.
	FloatFunder SearchFloatFunder
	// The host's HTTPS client for the lists and the funder, which with Base's sources are the signer's only outbound
	// calls (§21.5). nil: none, so no list fetches, every sign answering lists_stale once the lists age past their
	// stop, and no refill is made.
	Egress *http.Client
	// nil: real time.
	Clock sidecar.Clock
	// nil: none.
	Metrics sidecar.Metrics
	// nil discards.
	Log sidecar.Logger

	// A test's store, in place of MG-S1 over Db.
	testStore searchSignerStore
}

// The keys' vault file.
type searchSignerKeysFile struct {
	PayerKey  string `yaml:"payer_key"`
	SignerKey string `yaml:"signer_key"`
}

// The engine. See the file header.
type SearchSigner struct {
	ctx      context.Context
	cancel   context.CancelFunc
	settings *SearchSignerSettings
	clock    sidecar.Clock
	log      sidecar.Logger
	policy   func() *sidecar.ComputePolicy
	store    searchSignerStore
	tickets  *searchSignerTickets
	// the screen Sign runs: the host's, else searchScreen
	screen SearchSignerScreen
	// the signer's own screen over its lists, which compute_sanctions_list fetches (SRCH-M13-05)
	searchScreen *SearchScreen
	lists        []SearchListSource
	// the float's refills and the day's check (SRCH-M13-06)
	float            *searchSignerFloat
	base             *SearchBaseReader
	halt             *searchSignerHalt
	operatorRevision atomic.Int64
	rate             *searchSignerRate
	watch            searchSignerWatchPositions
	// Whether the finality cursor stands: no authorization is signed before it does, so none can settle in a block the
	// cursor started past (settle.go).
	cursorReady atomic.Bool

	// The payer key and its address; nothing but Sign reads the key.
	payerKey     *secp256k1.PrivateKey
	payerAddress sidecar.WebSearchAddress
	// The HPKE key devices seal payees to.
	signerKey hpke.PrivateKey

	signs     sidecar.MetricsCounter
	finals    sidecar.MetricsCounter
	answers   sidecar.MetricsCounter
	alarms    sidecar.MetricsCounter
	unsettled sidecar.MetricsGauge

	lineLock sync.Mutex
	// the raw search line last read, and what it came to: the line where it read and named this signer's payer and
	// key, nil where it did not, which alarmed once for those bytes
	lineRaw  []byte
	lineRead bool
	line     *sidecar.WebSearchPolicyLine
	// the last line that read and named this signer's keys, which settlement reads on across a policy that drops it
	lastLine *sidecar.WebSearchPolicyLine
}

// A metrics host that keeps nothing, where the host gives none.
type searchSignerNoMetrics struct{}

func (self searchSignerNoMetrics) Counter(name string, help string, labelNames ...string) sidecar.MetricsCounter {
	return searchSignerNoMetric{}
}

func (self searchSignerNoMetrics) Gauge(name string, help string, labelNames ...string) sidecar.MetricsGauge {
	return searchSignerNoMetric{}
}

func (self searchSignerNoMetrics) Histogram(name string, help string, bucketUpperBounds []float64, labelNames ...string) sidecar.MetricsHistogram {
	return searchSignerNoMetric{}
}

type searchSignerNoMetric struct{}

func (self searchSignerNoMetric) Add(value float64, labelValues ...string)     {}
func (self searchSignerNoMetric) Set(value float64, labelValues ...string)     {}
func (self searchSignerNoMetric) Observe(value float64, labelValues ...string) {}

// The signer over host, under settings (nil: the defaults, signing off). It refuses to start where the settings do
// not validate, the keys' file does not read, the host gives no database or Redis, or that Redis keeps snapshots or an
// append-only file or cannot say. A durable stop written before a restart holds from the start.
func NewSearchSigner(ctx context.Context, host *SearchSignerHost, settings *SearchSignerSettings) (*SearchSigner, error) {
	if host == nil {
		return nil, errors.New("searchsigner: no host")
	}
	if settings == nil {
		settings = DefaultSearchSignerSettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	clock := host.Clock
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	log := host.Log
	if log == nil {
		log = sidecar.NewNoopLogger()
	}
	var metrics sidecar.Metrics = searchSignerNoMetrics{}
	if host.Metrics != nil {
		metrics = host.Metrics
	}
	store := host.testStore
	if store == nil {
		if host.Db == nil {
			return nil, errors.New("searchsigner: the host gives no database")
		}
		store = &pgSearchSignerStore{db: host.Db}
	}
	if host.Redis == nil {
		return nil, errors.New("searchsigner: the host gives no Redis")
	}
	if host.RedisPersistence == nil {
		return nil, errors.New("searchsigner: the host cannot say whether its Redis keeps anything")
	}
	checkCtx, checkCancel := context.WithTimeout(ctx, settings.PersistenceCheckTimeout)
	persistence, err := host.RedisPersistence(checkCtx)
	checkCancel()
	if err != nil || persistence == nil {
		return nil, errors.New("searchsigner: the host could not say whether its Redis keeps anything")
	}
	if !persistence.Off() {
		return nil, errors.New("searchsigner: its Redis keeps snapshots or an append-only file, and the ticket map must keep nothing")
	}
	payerKey, signerKey, err := readSearchSignerKeys(host.SecretFile, settings)
	if err != nil {
		return nil, err
	}
	base, err := NewSearchBaseReader(host.BaseSources, settings)
	if err != nil {
		return nil, err
	}
	lists, err := searchSignerListSources(host, settings)
	if err != nil {
		return nil, err
	}

	signerCtx, cancel := context.WithCancel(ctx)
	self := &SearchSigner{
		ctx:          signerCtx,
		cancel:       cancel,
		settings:     settings,
		clock:        clock,
		log:          log,
		policy:       host.Policy,
		store:        store,
		tickets:      &searchSignerTickets{redis: host.Redis, settings: settings},
		screen:       host.Screen,
		lists:        lists,
		base:         base,
		halt:         &searchSignerHalt{},
		rate:         &searchSignerRate{window: settings.RateWindow, count: settings.RateWindowCount},
		payerKey:     payerKey,
		payerAddress: sidecar.WebSearchAddressOfKey(payerKey.PubKey()),
		signerKey:    signerKey,
		signs:        metrics.Counter("urnetwork_compute_signer_signs_total", "the search signer's sign requests by outcome", "outcome"),
		finals:       metrics.Counter("urnetwork_compute_signer_final_total", "search authorizations final at the signer's cursor, by kind and search engine", "kind", "engine"),
		answers:      metrics.Counter("urnetwork_compute_signer_answers_total", "the broker's answers to the signer's reports, as counted", "answer"),
		alarms:       metrics.Counter("urnetwork_compute_alarms_total", "compute faults that alarm, by kind", "kind"),
		unsettled:    metrics.Gauge("urnetwork_compute_signer_unsettled_nano_usd", "the search signer's value issued and not yet final, in nano-USD"),
	}
	maxUnsettled := metrics.Gauge("urnetwork_compute_signer_max_unsettled_nano_usd", "the search signer's max_unsettled, in nano-USD")
	maxUnsettled.Set(float64(settings.MaxUnsettledValue) * float64(settings.webSearch().AssetUnitNanoUsd))
	self.searchScreen = newSearchScreen(self, metrics)
	if self.screen == nil {
		self.screen = self.searchScreen
	}
	self.float = newSearchSignerFloat(self, host, metrics)

	if _, _, err := self.readOperatorRevision(ctx, nil); err != nil {
		cancel()
		return nil, fmt.Errorf("searchsigner: operator stop unavailable: %w", err)
	}
	stop, err := store.position(ctx, searchSignerCursorStop)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("searchsigner: its database did not answer: %w", err)
	}
	if stop != nil {
		self.halt.setStop(stop.reason)
	}
	cursor, err := store.position(ctx, searchSignerCursorFinalized)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("searchsigner: its database did not answer: %w", err)
	}
	self.cursorReady.Store(cursor != nil)
	if unsettled, err := store.unsettledValue(ctx); err == nil {
		self.setUnsettled(unsettled)
	}
	// the screen starts from the lists the database holds; one that does not load answers lists_stale until a later
	// check or fetch loads it
	_ = self.searchScreen.reload(ctx)
	return self, nil
}

// The keys from the vault file, each checked and hooked, the file's bytes cleared once read.
func readSearchSignerKeys(secretFile func(name string) ([]byte, error), settings *SearchSignerSettings) (*secp256k1.PrivateKey, hpke.PrivateKey, error) {
	if secretFile == nil {
		return nil, nil, errors.New("searchsigner: this block reads no secret files")
	}
	data, err := secretFile(SearchSignerKeysFileName)
	if err != nil {
		return nil, nil, fmt.Errorf("searchsigner: %s does not read", SearchSignerKeysFileName)
	}
	defer clear(data)
	if settings.KeysFileMaxByteCount < len(data) {
		return nil, nil, fmt.Errorf("searchsigner: %s is longer than %d bytes", SearchSignerKeysFileName, settings.KeysFileMaxByteCount)
	}
	file := &searchSignerKeysFile{}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(file); err != nil {
		// never the error's text, which may quote the file
		return nil, nil, fmt.Errorf("searchsigner: %s is not the keys' mapping", SearchSignerKeysFileName)
	}
	decodeHex := func(value string, what string) ([]byte, error) {
		if value == "" || strings.ToLower(value) != value {
			return nil, fmt.Errorf("searchsigner: %s's %s is not lowercase hex", SearchSignerKeysFileName, what)
		}
		decoded, err := hex.DecodeString(value)
		if err != nil {
			return nil, fmt.Errorf("searchsigner: %s's %s is not hex", SearchSignerKeysFileName, what)
		}
		return decoded, nil
	}
	payerBytes, err := decodeHex(file.PayerKey, "payer_key")
	if err != nil {
		return nil, nil, err
	}
	defer clear(payerBytes)
	testHookSecret(searchSignerPayerKeySecretKind, payerBytes)
	var scalar secp256k1.ModNScalar
	if len(payerBytes) != 32 {
		return nil, nil, fmt.Errorf("searchsigner: %s's payer_key is not a 32-byte scalar", SearchSignerKeysFileName)
	}
	if overflow := scalar.SetByteSlice(payerBytes); overflow || scalar.IsZero() {
		return nil, nil, fmt.Errorf("searchsigner: %s's payer_key is no secp256k1 key", SearchSignerKeysFileName)
	}
	payerKey := secp256k1.NewPrivateKey(&scalar)
	signerBytes, err := decodeHex(file.SignerKey, "signer_key")
	if err != nil {
		return nil, nil, err
	}
	defer clear(signerBytes)
	testHookSecret(searchSignerHpkeKeySecretKind, signerBytes)
	signerKey, err := hpke.MLKEM768X25519().NewPrivateKey(signerBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("searchsigner: %s's signer_key is no X-Wing private key", SearchSignerKeysFileName)
	}
	return payerKey, signerKey, nil
}

// The payer address this key signs as, which the policy's search line must name.
func (self *SearchSigner) PayerAddress() sidecar.WebSearchAddress {
	return self.payerAddress
}

// The public half of the key devices seal payees to, which the policy's search line must carry.
func (self *SearchSigner) SignerPublicKey() hpke.PublicKey {
	return self.signerKey.PublicKey()
}

// The settings it runs under.
func (self *SearchSigner) Settings() *SearchSignerSettings {
	return self.settings
}

// Ends the signer's context. Safe more than once.
func (self *SearchSigner) Close() {
	self.cancel()
}

// The newest policy's search line, held to this signer's keys: nil where there is none, or where it does not read or
// names another payer or signer key, which alarms once for those bytes, never once a request.
func (self *SearchSigner) policyLine() *sidecar.WebSearchPolicyLine {
	if self.policy == nil {
		return nil
	}
	policy := self.policy()
	if policy == nil || len(policy.Search) == 0 {
		return nil
	}
	line, cached := func() (*sidecar.WebSearchPolicyLine, bool) {
		self.lineLock.Lock()
		defer self.lineLock.Unlock()
		if self.lineRead && bytes.Equal(self.lineRaw, policy.Search) {
			return self.line, true
		}
		return nil, false
	}()
	if cached {
		return line
	}
	parsed, err := sidecar.ParseWebSearchPolicyLine(policy.Search, self.settings.webSearch())
	switch {
	case err != nil:
		self.alarm(SearchSignerAlarmPolicy, "the policy's search line does not read")
		parsed = nil
	case parsed.Payer != self.payerAddress || !bytes.Equal(parsed.SignerKey.Bytes(), self.signerKey.PublicKey().Bytes()):
		self.alarm(SearchSignerAlarmPolicy, "the policy's search line names another payer or signer key")
		parsed = nil
	}
	self.lineLock.Lock()
	defer self.lineLock.Unlock()
	self.lineRaw, self.lineRead, self.line = bytes.Clone(policy.Search), true, parsed
	if parsed != nil {
		self.lastLine = parsed
	}
	return parsed
}

// Raises kind's alarm, with a line naming no network, nonce, payee or ticket.
func (self *SearchSigner) alarm(kind string, message string) {
	self.alarms.Add(1, kind)
	self.log.Errorf("[searchsigner] %s: %s", kind, message)
}

// Sets the value not yet final, in nano-USD, which the monitor pages from at 80% of max_unsettled.
func (self *SearchSigner) setUnsettled(value uint64) {
	self.unsettled.Set(float64(value) * float64(self.settings.webSearch().AssetUnitNanoUsd))
}

// §14.5's job names SRCH-M13-04 builds: identifiers. compute_sanctions_list and compute_search_float are
// engine_jobs.go's.
const (
	SearchSignerJobSettle = "compute_search_settle"
	SearchSignerJobWatch  = "compute_search_watch"
)

// SRCH-M13-03's and -04's API on the engine's routes, and SRCH-M13-04's two jobs in its runner, registered here,
// where the signer is built; SRCH-M13-05 and -06 register their jobs from their own files.
func init() {
	registerSearchSignerRoutes(func(signer *SearchSigner) http.Handler { return signer.Handler() },
		SearchSignerSignPath, SearchSignerReportsPath, SearchSignerAnswersPath, SearchSignerDayPath, SearchSignerOperatorStopPath)
	registerSearchSignerJob(SearchSignerJobSettle, func(ctx context.Context, signer *SearchSigner) error {
		_, err := signer.Settle(ctx)
		return err
	})
	registerSearchSignerJob(SearchSignerJobWatch, func(ctx context.Context, signer *SearchSigner) error {
		_, err := signer.Watch(ctx)
		return err
	})
}

// The signer's own rate, on one host: at most count each window.
type searchSignerRate struct {
	window time.Duration
	count  int

	stateLock   sync.Mutex
	windowStart time.Time
	taken       int
}

// Takes one at now, false where the window is full.
func (self *searchSignerRate) take(now time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	start := now.Truncate(self.window)
	if !start.Equal(self.windowStart) {
		self.windowStart, self.taken = start, 0
	}
	if self.count <= self.taken {
		return false
	}
	self.taken += 1
	return true
}
