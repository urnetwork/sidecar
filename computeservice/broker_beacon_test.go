// ATTEST-M15-03's beacon window at the broker (DESIGN-COMPUTE §5.6) on a fake clock: a fake provider that counts its
// evidence fetches, and a test drand chain, a BLS12-381 key from a fixed seed signing rounds as quicknet does, its
// rounds served by a fake source or a test relay over TLS. Hosts are .example names.

package computeservice

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/bls"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The test chain's key, from a fixed seed so its signatures repeat: a test's key, which no build pins.
func testBeaconKey(t testing.TB) *bls.PrivateKey[bls.KeyG2SigG1] {
	t.Helper()
	seed := sha256.Sum256([]byte("urnetwork-sidecar test beacon chain for the broker, not drand's"))
	key, err := bls.KeyGen[bls.KeyG2SigG1](append(seed[:], seed[:]...), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// A test chain whose genesis is the clock's start, its period 3 s, and the clock.
type testBeaconChain struct {
	t       *testing.T
	key     *bls.PrivateKey[bls.KeyG2SigG1]
	genesis time.Time
	clock   *sidecartest.FakeClock
}

func newTestBeaconChain(t *testing.T) *testBeaconChain {
	t.Helper()
	start := sidecartest.DefaultClockStart()
	return &testBeaconChain{t: t, key: testBeaconKey(t), genesis: start.Add(-time.Hour), clock: sidecartest.NewFakeClock(start)}
}

// The chain's round, signed: its newest at the clock's now unless round is given.
func (self *testBeaconChain) round(round uint64) *sidecar.AttestBeaconRound {
	if round == 0 {
		round = uint64(self.clock.Now().Sub(self.genesis)/(3*time.Second)) + 1
	}
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], round)
	digest := sha256.Sum256(message[:])
	return &sidecar.AttestBeaconRound{Round: round, Signature: bls.Sign(self.key, digest[:])}
}

// Broker settings with the beacon on, pinning the chain.
func (self *testBeaconChain) settings() *ComputeBrokerSettings {
	self.t.Helper()
	publicKey, err := self.key.PublicKey().MarshalBinary()
	if err != nil {
		self.t.Fatal(err)
	}
	settings := DefaultComputeBrokerSettings()
	settings.BeaconEnabled = true
	settings.Attest.BeaconPublicKey = hex.EncodeToString(publicKey)
	settings.Attest.BeaconGenesisUnixSeconds = self.genesis.Unix()
	settings.BeaconDrandUrls = []string{"https://drand.relay.example"}
	return settings
}

// A source answering the chain's newest round, counting its reads.
type testBeaconSource struct {
	chain *testBeaconChain
	reads atomic.Int32

	stateLock sync.Mutex
	// answers this round in place of the newest, when set
	fixed *sidecar.AttestBeaconRound
}

func (self *testBeaconSource) Latest(ctx context.Context) (*sidecar.AttestBeaconRound, error) {
	self.reads.Add(1)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.fixed != nil {
		return self.fixed, nil
	}
	return self.chain.round(0), nil
}

// Answers round from now on, or the newest again with nil.
func (self *testBeaconSource) answer(round *sidecar.AttestBeaconRound) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.fixed = round
}

// A provider whose evidence fetches are counted per instance, each nonce kept; release, where set, holds every fetch
// until it closes.
type testBeaconProvider struct {
	ComputeProviderBase
	release chan struct{}

	stateLock sync.Mutex
	fetches   map[string]int
	nonces    map[string][][]byte
	fail      bool
}

func newTestBeaconProvider() *testBeaconProvider {
	return &testBeaconProvider{ComputeProviderBase: ComputeProviderBase{ProviderId: ComputeProviderIdChutes}, fetches: map[string]int{}, nonces: map[string][][]byte{}}
}

func (self *testBeaconProvider) Evidence(ctx context.Context, modelId string, instanceId string, nonce []byte) (*ComputeEvidence, error) {
	if self.release != nil {
		select {
		case <-self.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.fetches[instanceId] += 1
	self.nonces[instanceId] = append(self.nonces[instanceId], slices.Clone(nonce))
	if self.fail {
		return nil, errors.New("the provider's evidence endpoint failed")
	}
	return &ComputeEvidence{Scheme: sidecar.ComputePolicySchemeChutesE2e, Document: []byte(fmt.Sprintf(`{"instance_id":%q,"nonce":"%x"}`, instanceId, nonce))}, nil
}

// Fails every fetch from now on, or none.
func (self *testBeaconProvider) failing(fail bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.fail = fail
}

func (self *testBeaconProvider) counts(instanceId string) (int, [][]byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.fetches[instanceId], slices.Clone(self.nonces[instanceId])
}

// Every device asking in a window gets one fetch per instance, bound to the window's verified round's nonce; the next
// window reads a new round and fetches each instance once more.
func TestBrokerBeaconOneFetchPerWindow(t *testing.T) {
	chain := newTestBeaconChain(t)
	source := &testBeaconSource{chain: chain}
	provider := newTestBeaconProvider()
	provider.release = make(chan struct{})
	beacon, err := newComputeBeaconEvidence(&computeBeaconEvidenceArgs{Settings: chain.settings(), Source: source, Clock: chain.clock})
	if err != nil {
		t.Fatal(err)
	}

	// twenty devices ask for two instances at once, the fetches held until all have asked
	type answer struct {
		fetch *ComputeBeaconFetch
		err   error
	}
	answers := make(chan answer, 20)
	for i := range 20 {
		go func() {
			fetch, err := beacon.Evidence(context.Background(), provider, "chute-0001", fmt.Sprintf("instance-%d", i%2))
			answers <- answer{fetch: fetch, err: err}
		}()
	}
	close(provider.release)
	fetched := map[string]*ComputeBeaconFetch{}
	for range 20 {
		got := <-answers
		if got.err != nil {
			t.Fatal(got.err)
		}
		id := string(got.fetch.Evidence.Document)
		if earlier, seen := fetched[id]; seen && earlier != got.fetch {
			t.Fatal("two fetches of one instance in one window")
		}
		fetched[id] = got.fetch
	}
	verifier, err := sidecar.NewAttestBeacon(chain.settings().Attest)
	if err != nil {
		t.Fatal(err)
	}
	for _, instance := range []string{"instance-0", "instance-1"} {
		count, nonces := provider.counts(instance)
		if count != 1 {
			t.Fatalf("%s fetched %d times in one window", instance, count)
		}
		var round *sidecar.AttestBeaconRound
		for _, fetch := range fetched {
			round = fetch.Round
		}
		nonce, err := verifier.Verify(round, chain.clock.Now())
		if err != nil || !slices.Equal(nonces[0], nonce[:]) {
			t.Fatalf("%s fetched with nonce %x, the round's is %x (%v)", instance, nonces[0], nonce, err)
		}
	}
	if source.reads.Load() != 1 {
		t.Fatalf("%d reads of the round in one window", source.reads.Load())
	}

	// later in the same window: the same fetch, nothing read
	chain.clock.Advance(time.Minute)
	if _, err := beacon.Evidence(context.Background(), provider, "chute-0001", "instance-0"); err != nil {
		t.Fatal(err)
	}
	if count, _ := provider.counts("instance-0"); count != 1 || source.reads.Load() != 1 {
		t.Fatalf("a second fetch in the window: %d fetches, %d reads", count, source.reads.Load())
	}
	// the next window: a new round, a new fetch
	chain.clock.Advance(chain.settings().BeaconWindow)
	fetch, err := beacon.Evidence(context.Background(), provider, "chute-0001", "instance-0")
	if err != nil {
		t.Fatal(err)
	}
	count, nonces := provider.counts("instance-0")
	if count != 2 || source.reads.Load() != 2 || slices.Equal(nonces[0], nonces[1]) {
		t.Fatalf("the next window: %d fetches, %d reads", count, source.reads.Load())
	}
	if !fetch.WindowStart.Equal(time.Unix(0, chain.clock.Now().UnixNano()/int64(chain.settings().BeaconWindow)*int64(chain.settings().BeaconWindow))) {
		t.Fatalf("the window starts %s", fetch.WindowStart)
	}
}

// A provider that answers every instance of a model in one read, some documents past the bound or of another scheme.
type testBeaconModelProvider struct {
	*testBeaconProvider
	reads atomic.Int32
}

func (self *testBeaconModelProvider) ModelEvidence(ctx context.Context, modelId string, nonce []byte) (map[string]*ComputeEvidence, error) {
	self.reads.Add(1)
	evidence := map[string]*ComputeEvidence{}
	for _, instanceId := range []string{"instance-0", "instance-1"} {
		instanceEvidence, err := self.Evidence(ctx, modelId, instanceId, nonce)
		if err != nil {
			return nil, err
		}
		evidence[instanceId] = instanceEvidence
	}
	evidence["instance-large"] = &ComputeEvidence{Scheme: sidecar.ComputePolicySchemeChutesE2e, Document: make([]byte, 1024*1024+1)}
	evidence["instance-other"] = &ComputeEvidence{Scheme: "ur-enclave", Document: []byte("{}")}
	return evidence, nil
}

// A model read whole costs its provider one read a window whoever asks and however many instances it has, an instance
// whose document no beacon relays left out; a provider that answers one instance at a time is asked once for each, one
// that fails left out, and refuses where none has evidence.
func TestBrokerBeaconReadsAModelOncePerWindow(t *testing.T) {
	chain := newTestBeaconChain(t)
	source := &testBeaconSource{chain: chain}
	beacon, err := newComputeBeaconEvidence(&computeBeaconEvidenceArgs{Settings: chain.settings(), Source: source, Clock: chain.clock})
	if err != nil {
		t.Fatal(err)
	}
	whole := &testBeaconModelProvider{testBeaconProvider: newTestBeaconProvider()}
	fetches := make(chan *computeBeaconModelFetch, 20)
	for range cap(fetches) {
		go func() {
			fetch, err := beacon.ModelEvidence(context.Background(), whole, "chute-0001", []string{"instance-0"})
			if err != nil {
				t.Error(err)
			}
			fetches <- fetch
		}()
	}
	first := <-fetches
	for range cap(fetches) - 1 {
		if fetch := <-fetches; fetch != first {
			t.Fatal("two reads of one model in one window")
		}
	}
	if first == nil || len(first.evidence) != 2 || first.evidence["instance-0"] == nil || first.evidence["instance-1"] == nil ||
		whole.reads.Load() != 1 || source.reads.Load() != 1 {
		t.Fatalf("the window holds %+v after %d reads", first, whole.reads.Load())
	}
	chain.clock.Advance(chain.settings().BeaconWindow)
	next, err := beacon.ModelEvidence(context.Background(), whole, "chute-0001", nil)
	if err != nil || next.round.Round == first.round.Round || whole.reads.Load() != 2 {
		t.Fatalf("the next window: %v after %d reads", err, whole.reads.Load())
	}
	whole.failing(true)
	if _, err := beacon.ModelEvidence(context.Background(), whole, "chute-0002", nil); !errors.Is(err, ErrComputeBeaconUnavailable) {
		t.Fatalf("a failed read answered %v", err)
	}

	each := newTestBeaconProvider()
	fetch, err := beacon.ModelEvidence(context.Background(), each, "chute-0003", []string{"instance-8", "instance-9"})
	if err != nil || len(fetch.evidence) != 2 || fetch.round.Round != next.round.Round {
		t.Fatalf("one instance at a time: %+v, %v", fetch, err)
	}
	if count, _ := each.counts("instance-8"); count != 1 {
		t.Fatalf("instance-8 was fetched %d times", count)
	}
	each.failing(true)
	fetch, err = beacon.ModelEvidence(context.Background(), each, "chute-0003", []string{"instance-8", "instance-10"})
	if err != nil || len(fetch.evidence) != 1 || fetch.evidence["instance-8"] == nil {
		t.Fatalf("with one instance failing: %+v, %v", fetch, err)
	}
	if _, err := beacon.ModelEvidence(context.Background(), each, "chute-0003", []string{"instance-10"}); !errors.Is(err, ErrComputeBeaconUnavailable) {
		t.Fatalf("with every instance failing: %v", err)
	}
	off := chain.settings()
	off.BeaconEnabled = false
	disabled, err := newComputeBeaconEvidence(&computeBeaconEvidenceArgs{Settings: off, Source: source, Clock: chain.clock})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := disabled.ModelEvidence(context.Background(), whole, "chute-0001", nil); !errors.Is(err, ErrComputeBeaconDisabled) {
		t.Fatalf("a beacon that is off answered %v", err)
	}
}

// Off by default: every request refused, nothing read or fetched.
func TestBrokerBeaconOffByDefault(t *testing.T) {
	chain := newTestBeaconChain(t)
	source := &testBeaconSource{chain: chain}
	settings := chain.settings()
	settings.BeaconEnabled = DefaultComputeBrokerSettings().BeaconEnabled
	provider := newTestBeaconProvider()
	beacon, err := newComputeBeaconEvidence(&computeBeaconEvidenceArgs{Settings: settings, Source: source, Clock: chain.clock})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := beacon.Evidence(context.Background(), provider, "chute-0001", "instance-0"); !errors.Is(err, ErrComputeBeaconDisabled) {
		t.Fatalf("a broker with the beacon off: %v", err)
	}
	if count, _ := provider.counts("instance-0"); count != 0 || source.reads.Load() != 0 {
		t.Fatal("a broker with the beacon off read or fetched")
	}
}

// A round that does not verify under the pinned chain, or is too old, fetches no evidence, and its failure is held so a
// burst of devices reads the relay once; past the hold it is read again. A provider's failure is held the same way.
func TestBrokerBeaconRefusedRoundFetchesNothing(t *testing.T) {
	chain := newTestBeaconChain(t)
	other := newTestBeaconChain(t)
	seed := sha256.Sum256([]byte("another chain"))
	otherKey, err := bls.KeyGen[bls.KeyG2SigG1](append(seed[:], seed[:]...), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	other.key = otherKey
	source := &testBeaconSource{chain: chain}
	source.answer(other.round(uint64(chain.clock.Now().Sub(chain.genesis)/(3*time.Second)) + 1))
	provider := newTestBeaconProvider()
	settings := chain.settings()
	beacon, err := newComputeBeaconEvidence(&computeBeaconEvidenceArgs{Settings: settings, Source: source, Clock: chain.clock})
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := beacon.Evidence(context.Background(), provider, "chute-0001", "instance-0"); !errors.Is(err, ErrComputeBeaconUnavailable) {
			t.Fatalf("a round under another key: %v", err)
		}
	}
	if count, _ := provider.counts("instance-0"); count != 0 || source.reads.Load() != 1 {
		t.Fatalf("a refused round: %d fetches, %d reads", count, source.reads.Load())
	}
	// a round older than five minutes
	chain.clock.Advance(settings.BeaconFailureHold)
	source.answer(chain.round(uint64(chain.clock.Now().Add(-settings.Attest.BeaconMaxAge-time.Minute).Sub(chain.genesis)/(3*time.Second)) + 1))
	if _, err := beacon.Evidence(context.Background(), provider, "chute-0001", "instance-0"); !errors.Is(err, ErrComputeBeaconUnavailable) || source.reads.Load() != 2 {
		t.Fatalf("an old round: %v, %d reads", err, source.reads.Load())
	}

	// the provider fails: held, then asked again
	chain.clock.Advance(settings.BeaconWindow)
	source.answer(nil)
	provider.failing(true)
	for range 3 {
		if _, err := beacon.Evidence(context.Background(), provider, "chute-0001", "instance-0"); !errors.Is(err, ErrComputeBeaconUnavailable) {
			t.Fatalf("a failing provider: %v", err)
		}
	}
	if count, _ := provider.counts("instance-0"); count != 1 {
		t.Fatalf("a failing provider asked %d times within its hold", count)
	}
	provider.failing(false)
	chain.clock.Advance(settings.BeaconFailureHold)
	if _, err := beacon.Evidence(context.Background(), provider, "chute-0001", "instance-0"); err != nil {
		t.Fatal(err)
	}
	if count, _ := provider.counts("instance-0"); count != 2 {
		t.Fatalf("a provider past its hold asked %d times", count)
	}
}

// A round source and a provider, by instance and by model, whose next read panics where a test says so.
type testBeaconPanics struct {
	*testBeaconSource
	*testBeaconModelProvider
	round, evidence atomic.Bool
}

func (self *testBeaconPanics) Latest(ctx context.Context) (*sidecar.AttestBeaconRound, error) {
	if self.round.Swap(false) {
		panic("a relay's answer the source did not expect")
	}
	return self.testBeaconSource.Latest(ctx)
}

func (self *testBeaconPanics) Evidence(ctx context.Context, modelId string, instanceId string, nonce []byte) (*ComputeEvidence, error) {
	if self.evidence.Swap(false) {
		panic("a provider's answer the adapter did not expect")
	}
	return self.testBeaconModelProvider.Evidence(ctx, modelId, instanceId, nonce)
}

func (self *testBeaconPanics) ModelEvidence(ctx context.Context, modelId string, nonce []byte) (map[string]*ComputeEvidence, error) {
	if self.evidence.Swap(false) {
		panic("a provider's answer the adapter did not expect")
	}
	return self.testBeaconModelProvider.ModelEvidence(ctx, modelId, nonce)
}

// A fetch that panics fails as any other: its askers are answered, the failure is held, and past the hold the next
// fetch serves. The broker, whose other networks the same process serves, goes on.
func TestBrokerBeaconFetchThatPanicsFailsAlone(t *testing.T) {
	chain := newTestBeaconChain(t)
	settings := chain.settings()
	world := &testBeaconPanics{testBeaconSource: &testBeaconSource{chain: chain}, testBeaconModelProvider: &testBeaconModelProvider{testBeaconProvider: newTestBeaconProvider()}}
	beacon, err := newComputeBeaconEvidence(&computeBeaconEvidenceArgs{Settings: settings, Source: world, Clock: chain.clock})
	if err != nil {
		t.Fatal(err)
	}
	instance := func() error {
		_, err := beacon.Evidence(t.Context(), world, "chute-0001", "instance-0")
		return err
	}
	model := func() error {
		_, err := beacon.ModelEvidence(t.Context(), world, "chute-0001", nil)
		return err
	}
	for _, c := range []struct {
		name   string
		panics *atomic.Bool
		fetch  func() error
	}{
		{name: "the window's round", panics: &world.round, fetch: instance},
		{name: "an instance's evidence", panics: &world.evidence, fetch: instance},
		{name: "a model's evidence", panics: &world.evidence, fetch: model},
	} {
		chain.clock.Advance(settings.BeaconWindow)
		c.panics.Store(true)
		for range 2 {
			if err := c.fetch(); !errors.Is(err, ErrComputeBeaconUnavailable) {
				t.Fatalf("%s: a fetch that panicked answered %v", c.name, err)
			}
		}
		chain.clock.Advance(settings.BeaconFailureHold)
		if err := c.fetch(); err != nil {
			t.Fatalf("%s: the fetch past the hold: %v", c.name, err)
		}
	}
}

// A window holds at most BeaconEntryMaxCount instances, a caller's context bounds its own wait alone, and a document
// past its bound is refused.
func TestBrokerBeaconBounds(t *testing.T) {
	chain := newTestBeaconChain(t)
	settings := chain.settings()
	settings.BeaconEntryMaxCount = 1
	provider := newTestBeaconProvider()
	beacon, err := newComputeBeaconEvidence(&computeBeaconEvidenceArgs{Settings: settings, Source: &testBeaconSource{chain: chain}, Clock: chain.clock})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := beacon.Evidence(context.Background(), provider, "chute-0001", "instance-0"); err != nil {
		t.Fatal(err)
	}
	if _, err := beacon.Evidence(context.Background(), provider, "chute-0001", "instance-1"); !errors.Is(err, ErrComputeBeaconUnavailable) {
		t.Fatalf("a second instance past the window's bound: %v", err)
	}

	// a caller that gives up leaves the fetch to the rest
	held := newTestBeaconProvider()
	held.release = make(chan struct{})
	settings = chain.settings()
	beacon, err = newComputeBeaconEvidence(&computeBeaconEvidenceArgs{Settings: settings, Source: &testBeaconSource{chain: chain}, Clock: chain.clock})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := beacon.Evidence(ctx, held, "chute-0001", "instance-0"); !errors.Is(err, context.Canceled) {
		t.Fatalf("a caller that gave up: %v", err)
	}
	close(held.release)
	if _, err := beacon.Evidence(context.Background(), held, "chute-0001", "instance-0"); err != nil {
		t.Fatal(err)
	}
	if count, _ := held.counts("instance-0"); count != 1 {
		t.Fatalf("the fetch ran %d times", count)
	}

	settings = chain.settings()
	settings.BeaconEvidenceMaxByteCount = 8
	beacon, err = newComputeBeaconEvidence(&computeBeaconEvidenceArgs{Settings: settings, Source: &testBeaconSource{chain: chain}, Clock: chain.clock})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := beacon.Evidence(context.Background(), newTestBeaconProvider(), "chute-0001", "instance-0"); !errors.Is(err, ErrComputeBeaconUnavailable) {
		t.Fatalf("a document past its bound: %v", err)
	}

	// settings that bound nothing, or pin no chain
	unbounded := chain.settings()
	unbounded.BeaconWindow = 0
	if _, err := newComputeBeaconEvidence(&computeBeaconEvidenceArgs{Settings: unbounded}); err == nil {
		t.Fatal("a beacon with no window")
	}
	unpinned := chain.settings()
	unpinned.Attest.BeaconPublicKey = ""
	if _, err := newComputeBeaconEvidence(&computeBeaconEvidenceArgs{Settings: unpinned}); err == nil {
		t.Fatal("a beacon pinning no chain")
	}
}

// drand's relays over HTTP: the chain's latest round at <relay>/<chain hash>/public/latest, the next relay asked where
// one fails, sends the reader elsewhere, or answers a round the pinned chain does not verify.
func TestBrokerBeaconHttpSource(t *testing.T) {
	chain := newTestBeaconChain(t)
	settings := chain.settings()
	round := chain.round(0)
	var paths []string
	var pathsLock sync.Mutex
	relay := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		pathsLock.Lock()
		paths = append(paths, request.URL.Path)
		pathsLock.Unlock()
		fmt.Fprintf(writer, `{"round":%d,"randomness":"00","signature":"%x"}`, round.Round, round.Signature)
	}))
	t.Cleanup(relay.Close)
	down := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Error(writer, "down", http.StatusServiceUnavailable)
	}))
	t.Cleanup(down.Close)
	// answers a round that parses, under another round's signature
	forged := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		fmt.Fprintf(writer, `{"round":%d,"randomness":"00","signature":"%x"}`, round.Round, chain.round(1).Signature)
	}))
	t.Cleanup(forged.Close)
	var redirected atomic.Bool
	elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/elsewhere" {
			redirected.Store(true)
		}
		http.Redirect(writer, request, "/elsewhere", http.StatusFound)
	}))
	t.Cleanup(elsewhere.Close)
	settings.BeaconDrandUrls = []string{down.URL, elsewhere.URL, forged.URL, relay.URL}
	client := relay.Client()
	for _, other := range []*httptest.Server{down, elsewhere, forged} {
		client.Transport.(*http.Transport).TLSClientConfig.RootCAs.AddCert(other.Certificate())
	}
	beacon, err := sidecar.NewAttestBeacon(settings.attest())
	if err != nil {
		t.Fatal(err)
	}
	source := newComputeBeaconHttpSource(settings, client, func(round *sidecar.AttestBeaconRound) error {
		_, err := beacon.Verify(round, chain.clock.Now())
		return err
	})
	got, err := source.Latest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Round != round.Round || !slices.Equal(got.Signature, round.Signature) {
		t.Fatalf("round %d", got.Round)
	}
	if want := "/" + settings.Attest.BeaconChainHash + "/public/latest"; len(paths) != 1 || paths[0] != want {
		t.Fatalf("asked %v", paths)
	}
	if redirected.Load() {
		t.Fatal("a relay's redirect was followed")
	}
	settings.BeaconDrandUrls = []string{down.URL, forged.URL}
	if _, err := source.Latest(context.Background()); err == nil {
		t.Fatal("a round from no relay whose round verifies")
	}
}
