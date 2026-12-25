// The broker's beacon window (DESIGN-COMPUTE §5.6, Q-ATTEST-1 (c); R-ATTEST-2, D-ATTEST-3; ATTEST-M15-03): per-device
// nonces cost one evidence fetch per device per instance per ten minutes, which a provider's per-caller limit and quote
// generation will not carry at scale, so from M15 the broker fetches, per instance per BeaconWindow, evidence bound to
// the window's beacon nonce, SHA-256("urnetwork-sidecar-v1/beacon" ‖ round ‖ signature) of a drand quicknet round, and
// serves that one fetch to every device.
//
//	round     one per window: the newest round drand's relays answer (BeaconDrandUrls, each in turn until one's
//	          verifies), verified here under the root's pinned chain and age as a device verifies it
//	          (sidecar.AttestBeacon), so no relay can pass the broker a round a device would refuse, and one that
//	          answers such a round leaves the next to be asked
//	evidence  one per instance and window, through the provider adapter's Evidence with the window's nonce, or one per
//	          model and window where the adapter reads every instance's at once (computeModelEvidenceProvider), as
//	          Chutes' endpoint answers them, so a model of many instances costs its provider one read; the cache is
//	          keyed by the provider's instance or model and the window only, never by a device, network or caller, so
//	          every device asking in the window gets the one fetch
//
// The broker verifies none of the evidence: the device does (§5), and takes beacon evidence only for instances its own
// read of the provider's list names, since Chutes' evidence names no chute and the broker could otherwise hand over
// its own chute's instance. A beacon is never used for an enclave, which keeps its own nonces; this file serves
// inference instances alone.
//
// Each fetch runs once, on its own goroutine bounded by BeaconFetchTimeout, whoever asked first, and every caller in the
// window waits on it with its own context, so a caller that gives up takes no one's fetch with it. A failed fetch is
// answered for BeaconFailureHold before it is asked again. Entries of past windows are dropped at each request, and a
// window holds at most BeaconEntryMaxCount instances.
//
// The TEE path's prepare serves it (broker_tee_routes.go): a device whose own read the provider refused for its rate
// asks for it, and the answer carries each prepared instance's document with the round. Off by default (BeaconEnabled),
// as the Chutes path waits for G-PROV-chutes: an engine then builds none of this, reads no relay and refuses such a
// prepare before it grants anything. Nothing here has met drand's relays or a provider's live evidence endpoint
// (QD-1233).
//
// computeBeaconEvidence is safe for concurrent use: its windows live under stateLock, which no I/O holds.

package computeservice

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
)

// What a beacon request refuses with: off, past the window's bound, or a fetch that failed.
var (
	ErrComputeBeaconDisabled    = errors.New("beacon evidence is off on this broker")
	ErrComputeBeaconUnavailable = errors.New("beacon evidence unavailable")
)

// Where the broker reads drand's rounds: the chain's newest round as a relay answered it, unverified. Implementations
// are safe for concurrent use.
type ComputeBeaconRoundSource interface {
	Latest(ctx context.Context) (*sidecar.AttestBeaconRound, error)
}

// One instance's beacon evidence for a window: the round its nonce came from, which each device verifies itself, and
// the provider's document for that nonce, relayed as fetched.
type ComputeBeaconFetch struct {
	Round    *sidecar.AttestBeaconRound
	Evidence *ComputeEvidence
	// The start of the window it serves.
	WindowStart time.Time
}

// An adapter whose provider answers all of a model's instances in one evidence read, by instance id.
type computeModelEvidenceProvider interface {
	ModelEvidence(ctx context.Context, modelId string, nonce []byte) (map[string]*ComputeEvidence, error)
}

// A model's beacon evidence for a window: the round, and each instance's document for its nonce, relayed as fetched. An
// instance the read did not answer, or answered past BeaconEvidenceMaxByteCount, is in none of it.
type computeBeaconModelFetch struct {
	round    *sidecar.AttestBeaconRound
	evidence map[string]*ComputeEvidence
}

// A window's round, fetched once.
type computeBeaconRoundEntry struct {
	done     chan struct{}
	round    *sidecar.AttestBeaconRound
	nonce    []byte
	err      error
	failedAt time.Time
}

// One instance's fetch in a window, or one model's: the one its key names is set.
type computeBeaconEvidenceEntry struct {
	done     chan struct{}
	fetch    *ComputeBeaconFetch
	model    *computeBeaconModelFetch
	err      error
	failedAt time.Time
}

// What the cache keys a fetch by: the provider's instance, or its model for a read of every instance, and the window,
// nothing of who asked.
type computeBeaconKey struct {
	provider ComputeProviderId
	instance string
	model    string
	window   int64
}

// What newComputeBeaconEvidence builds on.
type computeBeaconEvidenceArgs struct {
	// nil: DefaultComputeBrokerSettings.
	Settings *ComputeBrokerSettings
	// nil: drand's relays over HTTP, from the settings.
	Source ComputeBeaconRoundSource
	// nil reads real time.
	Clock sidecar.Clock
}

// See the file header.
type computeBeaconEvidence struct {
	settings *ComputeBrokerSettings
	beacon   *sidecar.AttestBeacon
	source   ComputeBeaconRoundSource
	clock    sidecar.Clock

	stateLock sync.Mutex
	rounds    map[int64]*computeBeaconRoundEntry
	fetches   map[computeBeaconKey]*computeBeaconEvidenceEntry
}

// A beacon window over args: refused where its settings bound nothing or pin no chain.
func newComputeBeaconEvidence(args *computeBeaconEvidenceArgs) (*computeBeaconEvidence, error) {
	settings := args.Settings
	if settings == nil {
		settings = DefaultComputeBrokerSettings()
	}
	if settings.BeaconWindow <= 0 || settings.BeaconFetchTimeout <= 0 || settings.BeaconFailureHold <= 0 ||
		settings.BeaconEntryMaxCount <= 0 || settings.BeaconRoundMaxByteCount <= 0 || settings.BeaconEvidenceMaxByteCount <= 0 {
		return nil, errors.New("compute broker: the beacon's window, timeout, hold and bounds are positive")
	}
	beacon, err := sidecar.NewAttestBeacon(settings.attest())
	if err != nil {
		return nil, err
	}
	clock := args.Clock
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	source := args.Source
	if source == nil {
		source = newComputeBeaconHttpSource(settings, &http.Client{}, func(round *sidecar.AttestBeaconRound) error {
			_, err := beacon.Verify(round, clock.Now())
			return err
		})
	}
	return &computeBeaconEvidence{
		settings: settings,
		beacon:   beacon,
		source:   source,
		clock:    clock,
		rounds:   map[int64]*computeBeaconRoundEntry{},
		fetches:  map[computeBeaconKey]*computeBeaconEvidenceEntry{},
	}, nil
}

// The beacon evidence of provider's instance for the current window, fetched once in the window whoever asks (the
// file header). modelId is the provider's own id for the model, which the adapter's Evidence takes.
func (self *computeBeaconEvidence) Evidence(ctx context.Context, provider ComputeProvider, modelId string, instanceId string) (*ComputeBeaconFetch, error) {
	if !self.settings.BeaconEnabled {
		return nil, ErrComputeBeaconDisabled
	}
	if provider == nil || instanceId == "" {
		return nil, fmt.Errorf("%w: no provider or instance", ErrComputeBeaconUnavailable)
	}
	window, now, roundEntry, err := self.round(ctx)
	if err != nil {
		return nil, err
	}
	windowStart := time.Unix(0, window*int64(self.settings.BeaconWindow))
	entry, err := self.fetched(ctx, computeBeaconKey{provider: provider.Id(), instance: instanceId, window: window}, now,
		func(entry *computeBeaconEvidenceEntry) {
			self.fetchEvidence(entry, provider, modelId, instanceId, roundEntry, windowStart)
		})
	if err != nil {
		return nil, err
	}
	return entry.fetch, nil
}

// The beacon evidence of every instance of provider's model for the current window, read once in the window whoever
// asks. instanceIds, the instances the caller prepared, are fetched one by one where the adapter reads no model whole,
// those that fail left out; an error where no instance has evidence.
func (self *computeBeaconEvidence) ModelEvidence(ctx context.Context, provider ComputeProvider, modelId string, instanceIds []string) (*computeBeaconModelFetch, error) {
	if !self.settings.BeaconEnabled {
		return nil, ErrComputeBeaconDisabled
	}
	if provider == nil || modelId == "" {
		return nil, fmt.Errorf("%w: no provider or model", ErrComputeBeaconUnavailable)
	}
	whole, ok := provider.(computeModelEvidenceProvider)
	if !ok {
		return self.eachEvidence(ctx, provider, modelId, instanceIds)
	}
	window, now, roundEntry, err := self.round(ctx)
	if err != nil {
		return nil, err
	}
	entry, err := self.fetched(ctx, computeBeaconKey{provider: provider.Id(), model: modelId, window: window}, now,
		func(entry *computeBeaconEvidenceEntry) {
			self.fetchModelEvidence(entry, whole, modelId, roundEntry)
		})
	if err != nil {
		return nil, err
	}
	return entry.model, nil
}

// ModelEvidence through an adapter that reads one instance at a time, all of them at once, each its own entry.
func (self *computeBeaconEvidence) eachEvidence(ctx context.Context, provider ComputeProvider, modelId string, instanceIds []string) (*computeBeaconModelFetch, error) {
	type answer struct {
		instanceId string
		fetch      *ComputeBeaconFetch
		err        error
	}
	answers := make(chan answer, len(instanceIds))
	for _, instanceId := range instanceIds {
		go func() {
			fetch, err := self.Evidence(ctx, provider, modelId, instanceId)
			answers <- answer{instanceId: instanceId, fetch: fetch, err: err}
		}()
	}
	model := &computeBeaconModelFetch{evidence: map[string]*ComputeEvidence{}}
	err := fmt.Errorf("%w: no instance", ErrComputeBeaconUnavailable)
	for range instanceIds {
		answer := <-answers
		switch {
		case answer.err != nil:
			err = answer.err
		case model.round == nil || model.round.Round < answer.fetch.Round.Round:
			// the window turned while they ran: the newer round's alone, since an answer names one
			model.round, model.evidence = answer.fetch.Round, map[string]*ComputeEvidence{answer.instanceId: answer.fetch.Evidence}
		case model.round.Round == answer.fetch.Round.Round:
			model.evidence[answer.instanceId] = answer.fetch.Evidence
		}
	}
	if model.round == nil {
		return nil, err
	}
	return model, nil
}

// The current window, the time it was read at and its verified round, fetched once.
func (self *computeBeaconEvidence) round(ctx context.Context) (int64, time.Time, *computeBeaconRoundEntry, error) {
	now := self.clock.Now()
	window := now.UnixNano() / int64(self.settings.BeaconWindow)
	entry, first := self.roundEntry(window, now)
	if first {
		go self.fetchRound(entry)
	}
	if err := self.wait(ctx, entry.done); err != nil {
		return 0, time.Time{}, nil, err
	}
	if entry.err != nil {
		return 0, time.Time{}, nil, entry.err
	}
	return window, now, entry, nil
}

// key's finished fetch, started here on its own goroutine where this caller is the first to ask.
func (self *computeBeaconEvidence) fetched(ctx context.Context, key computeBeaconKey, now time.Time, fetch func(entry *computeBeaconEvidenceEntry)) (*computeBeaconEvidenceEntry, error) {
	entry, first, err := self.evidenceEntry(key, now)
	if err != nil {
		return nil, err
	}
	if first {
		go fetch(entry)
	}
	if err := self.wait(ctx, entry.done); err != nil {
		return nil, err
	}
	if entry.err != nil {
		return nil, entry.err
	}
	return entry, nil
}

// The window's round entry, and whether the caller starts its fetch: a new one, or one whose failure is past its hold.
// Drops past windows' entries.
func (self *computeBeaconEvidence) roundEntry(window int64, now time.Time) (*computeBeaconRoundEntry, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for past := range self.rounds {
		if past < window {
			delete(self.rounds, past)
		}
	}
	for key := range self.fetches {
		if key.window < window {
			delete(self.fetches, key)
		}
	}
	entry := self.rounds[window]
	if entry != nil && !self.retryable(entry.done, entry.err, entry.failedAt, now) {
		return entry, false
	}
	entry = &computeBeaconRoundEntry{done: make(chan struct{})}
	self.rounds[window] = entry
	return entry, true
}

// The instance's entry in its window, and whether the caller starts its fetch; refused past BeaconEntryMaxCount.
func (self *computeBeaconEvidence) evidenceEntry(key computeBeaconKey, now time.Time) (*computeBeaconEvidenceEntry, bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entry := self.fetches[key]
	if entry != nil && !self.retryable(entry.done, entry.err, entry.failedAt, now) {
		return entry, false, nil
	}
	if entry == nil {
		count := 0
		for other := range self.fetches {
			if other.window == key.window {
				count += 1
			}
		}
		if self.settings.BeaconEntryMaxCount <= count {
			return nil, false, fmt.Errorf("%w: the window holds %d instances already", ErrComputeBeaconUnavailable, count)
		}
	}
	entry = &computeBeaconEvidenceEntry{done: make(chan struct{})}
	self.fetches[key] = entry
	return entry, true, nil
}

// Whether a finished entry failed longer ago than its hold. An entry still running is never retried.
func (self *computeBeaconEvidence) retryable(done chan struct{}, err error, failedAt time.Time, now time.Time) bool {
	select {
	case <-done:
	default:
		return false
	}
	return err != nil && self.settings.BeaconFailureHold <= now.Sub(failedAt)
}

// Waits for done or ctx.
func (self *computeBeaconEvidence) wait(ctx context.Context, done chan struct{}) error {
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Runs read, which takes in what a relay or a provider sent, and answers its panic as its error: a fetch is on its own
// goroutine, where a panic would end the broker for every network, and its entry's askers wait for it to end.
func computeBeaconRead(read func() error) (err error) {
	connect.HandleError(func() {
		err = read()
	}, func(panicked error) {
		err = fmt.Errorf("the read panicked: %w", panicked)
	})
	return err
}

// Fetches the window's round and verifies it, then closes the entry's done.
func (self *computeBeaconEvidence) fetchRound(entry *computeBeaconRoundEntry) {
	ctx, cancel := context.WithTimeout(context.Background(), self.settings.BeaconFetchTimeout)
	defer cancel()
	var round *sidecar.AttestBeaconRound
	var nonce [32]byte
	err := computeBeaconRead(func() (err error) {
		if round, err = self.source.Latest(ctx); err == nil {
			nonce, err = self.beacon.Verify(round, self.clock.Now())
		}
		return err
	})
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err != nil {
		entry.err, entry.failedAt = fmt.Errorf("%w: the window's round: %w", ErrComputeBeaconUnavailable, err), self.clock.Now()
	} else {
		entry.round, entry.nonce = round, nonce[:]
	}
	close(entry.done)
}

// Fetches the instance's evidence for the window's nonce through the adapter, then closes the entry's done.
func (self *computeBeaconEvidence) fetchEvidence(entry *computeBeaconEvidenceEntry, provider ComputeProvider, modelId string, instanceId string, round *computeBeaconRoundEntry, windowStart time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), self.settings.BeaconFetchTimeout)
	defer cancel()
	var evidence *ComputeEvidence
	err := computeBeaconRead(func() (err error) {
		if evidence, err = provider.Evidence(ctx, modelId, instanceId, round.nonce); err == nil {
			err = self.check(evidence)
		}
		return err
	})
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err != nil {
		entry.err, entry.failedAt = fmt.Errorf("%w: instance %s: %w", ErrComputeBeaconUnavailable, instanceId, err), self.clock.Now()
	} else {
		entry.fetch = &ComputeBeaconFetch{Round: round.round, Evidence: evidence, WindowStart: windowStart}
	}
	close(entry.done)
}

// Fetches the model's evidence, every instance's, for the window's nonce through the adapter, then closes the entry's
// done. An instance whose document does not pass check is left out: the others serve without it.
func (self *computeBeaconEvidence) fetchModelEvidence(entry *computeBeaconEvidenceEntry, provider computeModelEvidenceProvider, modelId string, round *computeBeaconRoundEntry) {
	ctx, cancel := context.WithTimeout(context.Background(), self.settings.BeaconFetchTimeout)
	defer cancel()
	var evidence map[string]*ComputeEvidence
	err := computeBeaconRead(func() (err error) {
		evidence, err = provider.ModelEvidence(ctx, modelId, round.nonce)
		return err
	})
	kept := map[string]*ComputeEvidence{}
	for instanceId, instanceEvidence := range evidence {
		if instanceId != "" && self.check(instanceEvidence) == nil {
			kept[instanceId] = instanceEvidence
		}
	}
	if err == nil && len(kept) == 0 {
		err = errors.New("no instance's evidence")
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err != nil {
		entry.err, entry.failedAt = fmt.Errorf("%w: model %s: %w", ErrComputeBeaconUnavailable, modelId, err), self.clock.Now()
	} else {
		entry.model = &computeBeaconModelFetch{round: round.round, evidence: kept}
	}
	close(entry.done)
}

// An error for a document no beacon relays: none, one past its bound, or one of a scheme with nonces of its own.
func (self *computeBeaconEvidence) check(evidence *ComputeEvidence) error {
	if evidence == nil || len(evidence.Document) == 0 || self.settings.BeaconEvidenceMaxByteCount < len(evidence.Document) {
		return fmt.Errorf("an evidence document empty or past %d bytes", self.settings.BeaconEvidenceMaxByteCount)
	}
	if evidence.Scheme != sidecar.ComputePolicySchemeChutesE2e {
		// a beacon serves an inference instance's evidence alone; an enclave keeps its own nonces (Q-ATTEST-1 (c))
		return fmt.Errorf("evidence under %q, where a beacon serves %s alone", evidence.Scheme, sidecar.ComputePolicySchemeChutesE2e)
	}
	return nil
}

// drand's relays over HTTP: GET <url>/<chain hash>/public/latest, each relay in turn until one answers a round verify
// takes. No redirect is followed.
type computeBeaconHttpSource struct {
	settings *ComputeBrokerSettings
	client   *http.Client
	verify   func(round *sidecar.AttestBeaconRound) error
}

func newComputeBeaconHttpSource(settings *ComputeBrokerSettings, client *http.Client, verify func(round *sidecar.AttestBeaconRound) error) *computeBeaconHttpSource {
	direct := *client
	direct.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &computeBeaconHttpSource{settings: settings, client: &direct, verify: verify}
}

// A relay's round, as drand's HTTP API writes one.
type computeBeaconRoundJson struct {
	Round     uint64 `json:"round"`
	Signature string `json:"signature"`
}

// See ComputeBeaconRoundSource. The first relay's round that verifies is taken; the caller verifies it again.
func (self *computeBeaconHttpSource) Latest(ctx context.Context) (*sidecar.AttestBeaconRound, error) {
	chainHash := self.settings.attest().BeaconChainHash
	if _, err := hex.DecodeString(chainHash); err != nil || chainHash == "" {
		return nil, errors.New("no beacon chain hash in the settings")
	}
	failures := []string{}
	for _, base := range self.settings.BeaconDrandUrls {
		round, err := self.latestFrom(ctx, base, chainHash)
		if err == nil {
			if err = self.verify(round); err == nil {
				return round, nil
			}
			err = fmt.Errorf("a relay's round %d: %w", round.Round, err)
		}
		failures = append(failures, err.Error())
		if ctx.Err() != nil {
			break
		}
	}
	return nil, fmt.Errorf("no relay answered a round: %s", strings.Join(failures, "; "))
}

// One relay's newest round.
func (self *computeBeaconHttpSource) latestFrom(ctx context.Context, base string, chainHash string) (*sidecar.AttestBeaconRound, error) {
	parsed, err := url.Parse(base)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return nil, fmt.Errorf("a relay url that is not https")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.JoinPath(chainHash, "public", "latest").String(), nil)
	if err != nil {
		return nil, err
	}
	response, err := self.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", parsed.Host, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %d", parsed.Host, response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(self.settings.BeaconRoundMaxByteCount)+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", parsed.Host, err)
	}
	if self.settings.BeaconRoundMaxByteCount < len(body) {
		return nil, fmt.Errorf("%s answered past %d bytes", parsed.Host, self.settings.BeaconRoundMaxByteCount)
	}
	answer := &computeBeaconRoundJson{}
	if err := json.Unmarshal(body, answer); err != nil || answer.Round == 0 {
		return nil, fmt.Errorf("%s answered no round", parsed.Host)
	}
	signature, err := hex.DecodeString(answer.Signature)
	if err != nil {
		return nil, fmt.Errorf("%s answered a signature that is not hex", parsed.Host)
	}
	return &sidecar.AttestBeaconRound{Round: answer.Round, Signature: signature}, nil
}
