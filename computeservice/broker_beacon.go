// The broker's beacon window (DESIGN-COMPUTE §5.6, Q-ATTEST-1 (c); R-ATTEST-2, D-ATTEST-3; ATTEST-M15-03): per-device
// nonces cost one evidence fetch per device per instance per ten minutes, which a provider's per-caller limit and quote
// generation will not carry at scale, so from M15 the broker fetches, per instance per BeaconWindow, evidence bound to
// the window's beacon nonce, SHA-256("urnetwork-sidecar-v1/beacon" ‖ round ‖ signature) of a drand quicknet round, and
// serves that one fetch to every device.
//
//	round     one per window: the newest round drand's relays answer (BeaconDrandUrls, each in turn), verified here
//	          under the root's pinned chain and age as a device verifies it (sidecar.AttestBeacon), so no relay can pass
//	          the broker a round a device would refuse
//	evidence  one per instance and window, through the provider adapter's Evidence with the window's nonce; the cache is
//	          keyed by the provider's instance and the window only, never by a device, network or caller, so every
//	          device asking in the window gets the one fetch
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
// No route serves this yet: §14.3 names none, and the TEE path's prepare (INFER-M15-02's POST compute/v1/infer/prepare)
// is where the design has the broker hand devices their instances. Off by default (BeaconEnabled), as the Chutes path
// waits for G-PROV-chutes. Nothing here has met drand's relays or a provider's live evidence endpoint (QD-1233).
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

	"github.com/urnetwork/sidecar"
)

// What a beacon request refuses with: off, past the window's bound, or a fetch that failed.
var (
	ErrComputeBeaconDisabled    = errors.New("beacon evidence is off on this broker")
	ErrComputeBeaconUnavailable = errors.New("beacon evidence unavailable")
)

// Where the broker reads drand's rounds: the chain's newest round as a relay answered it, unverified. Implementations
// are safe for concurrent use.
type computeBeaconRoundSource interface {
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

// A window's round, fetched once.
type computeBeaconRoundEntry struct {
	done     chan struct{}
	round    *sidecar.AttestBeaconRound
	nonce    []byte
	err      error
	failedAt time.Time
}

// One instance's fetch in a window.
type computeBeaconEvidenceEntry struct {
	done     chan struct{}
	fetch    *ComputeBeaconFetch
	err      error
	failedAt time.Time
}

// What the cache keys a fetch by: the provider's instance and the window, nothing of who asked.
type computeBeaconKey struct {
	provider ComputeProviderId
	instance string
	window   int64
}

// What newComputeBeaconEvidence builds on.
type computeBeaconEvidenceArgs struct {
	// nil: DefaultComputeBrokerSettings.
	Settings *ComputeBrokerSettings
	// nil: drand's relays over HTTP, from the settings.
	Source computeBeaconRoundSource
	// nil reads real time.
	Clock sidecar.Clock
}

// See the file header.
type computeBeaconEvidence struct {
	settings *ComputeBrokerSettings
	beacon   *sidecar.AttestBeacon
	source   computeBeaconRoundSource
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
	source := args.Source
	if source == nil {
		source = &computeBeaconHttpSource{settings: settings, client: &http.Client{}}
	}
	clock := args.Clock
	if clock == nil {
		clock = sidecar.RealClock{}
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
	now := self.clock.Now()
	window := now.UnixNano() / int64(self.settings.BeaconWindow)
	windowStart := time.Unix(0, window*int64(self.settings.BeaconWindow))

	roundEntry, first := self.roundEntry(window, now)
	if first {
		go self.fetchRound(roundEntry)
	}
	if err := self.wait(ctx, roundEntry.done); err != nil {
		return nil, err
	}
	if roundEntry.err != nil {
		return nil, roundEntry.err
	}

	key := computeBeaconKey{provider: provider.Id(), instance: instanceId, window: window}
	entry, first, err := self.evidenceEntry(key, now)
	if err != nil {
		return nil, err
	}
	if first {
		go self.fetchEvidence(entry, provider, modelId, instanceId, roundEntry, windowStart)
	}
	if err := self.wait(ctx, entry.done); err != nil {
		return nil, err
	}
	if entry.err != nil {
		return nil, entry.err
	}
	return entry.fetch, nil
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

// Fetches the window's round and verifies it, then closes the entry's done.
func (self *computeBeaconEvidence) fetchRound(entry *computeBeaconRoundEntry) {
	ctx, cancel := context.WithTimeout(context.Background(), self.settings.BeaconFetchTimeout)
	defer cancel()
	round, err := self.source.Latest(ctx)
	var nonce [32]byte
	if err == nil {
		nonce, err = self.beacon.Verify(round, self.clock.Now())
	}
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
	evidence, err := provider.Evidence(ctx, modelId, instanceId, round.nonce)
	switch {
	case err != nil:
	case evidence == nil || len(evidence.Document) == 0 || self.settings.BeaconEvidenceMaxByteCount < len(evidence.Document):
		err = fmt.Errorf("an evidence document empty or past %d bytes", self.settings.BeaconEvidenceMaxByteCount)
	case evidence.Scheme != sidecar.ComputePolicySchemeChutesE2e:
		// a beacon serves an inference instance's evidence alone; an enclave keeps its own nonces (Q-ATTEST-1 (c))
		err = fmt.Errorf("evidence under %q, where a beacon serves %s alone", evidence.Scheme, sidecar.ComputePolicySchemeChutesE2e)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err != nil {
		entry.err, entry.failedAt = fmt.Errorf("%w: instance %s: %w", ErrComputeBeaconUnavailable, instanceId, err), self.clock.Now()
	} else {
		entry.fetch = &ComputeBeaconFetch{Round: round.round, Evidence: evidence, WindowStart: windowStart}
	}
	close(entry.done)
}

// drand's relays over HTTP: GET <url>/<chain hash>/public/latest, each relay in turn until one answers.
type computeBeaconHttpSource struct {
	settings *ComputeBrokerSettings
	client   *http.Client
}

// A relay's round, as drand's HTTP API writes one.
type computeBeaconRoundJson struct {
	Round     uint64 `json:"round"`
	Signature string `json:"signature"`
}

// See computeBeaconRoundSource. The first relay that answers a round that parses is taken; the caller verifies it.
func (self *computeBeaconHttpSource) Latest(ctx context.Context) (*sidecar.AttestBeaconRound, error) {
	chainHash := self.settings.attest().BeaconChainHash
	if _, err := hex.DecodeString(chainHash); err != nil || chainHash == "" {
		return nil, errors.New("no beacon chain hash in the settings")
	}
	failures := []string{}
	for _, base := range self.settings.BeaconDrandUrls {
		round, err := self.latestFrom(ctx, base, chainHash)
		if err == nil {
			return round, nil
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
