//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The provider the pin's tests run on, and its four instances.
const (
	testTeePinProvider = "teeone"
	testTeePinModelId  = "synth-0001"
)

// The lifetime the pin's broker gives the provider's one-use nonces: about a minute, as Chutes' (entry 25 §50.6).
const testTeePinNoncesLifetime = time.Minute

// A TEE world of one provider with four verified instances, each fetch ahead run in place before the call's stream
// ends, and the provider's nonces living a minute.
func newTestTeePinWorld(t *testing.T) *testTeePathWorld {
	t.Helper()
	world := newTestTeePathWorld(t, func(world *testTeePathWorld) {
		world.providers = []*testTeeProvider{
			newTestTeeProvider(t, testTeePinProvider, testTeePinModelId, "instance-1", "instance-2", "instance-3", "instance-4"),
		}
		world.ahead = func(fetch func()) {
			fetch()
		}
	})
	world.broker.noncesLifetime = testTeePinNoncesLifetime
	return world
}

// What one call of the pin's tests saw at the broker.
type testTeePinCall struct {
	// the instance the call was sealed to and served by, its last invoke's
	instanceId string
	// the prepares the broker was asked between the call's start and its first invoke, the call's own admission
	prepared int
	// the prepares asked from its first invoke to its end, the admission fetched ahead of the next call
	preparedAhead int
	// whether the invoke named the request id of a prepare asked before the call began
	sealedAhead  bool
	cachedTokens uint64
	err          error
}

// One call of run on the world's provider, keeping its instance by the run's affinity.
func (self *testTeePathWorld) pinCall(t *testing.T, runId Id) *testTeePinCall {
	t.Helper()
	request := self.request(testTeePinProvider)
	request.RunId = &runId
	request.affinity = &InferAffinity{RunId: runId}
	return self.pinCallOf(t, request)
}

// One call of request on the world's provider, with what the broker saw of it.
func (self *testTeePathWorld) pinCallOf(t *testing.T, request *InferRequest) *testTeePinCall {
	t.Helper()
	preparesBefore, invokesBefore := self.broker.asked()
	stateLock := sync.Mutex{}
	preparedAtInvoke := -1
	self.broker.onInvoke = func() {
		prepares, _ := self.broker.asked()
		stateLock.Lock()
		defer stateLock.Unlock()
		if preparedAtInvoke < 0 {
			preparedAtInvoke = len(prepares)
		}
	}
	defer func() { self.broker.onInvoke = nil }()
	call := &testTeePinCall{}
	events, err := self.router.Infer(context.Background(), request)
	if err != nil {
		call.err = err
		return call
	}
	all := testInferDrain(t, events)
	if usages := testTeeEventsOf(all, InferEventUsage); len(usages) == 1 {
		call.cachedTokens = usages[0].Usage.CachedTokens
	}
	if last := all[len(all)-1]; last.Kind == InferEventError {
		call.err = last.Error
	}
	prepares, invokes := self.broker.asked()
	invokes = invokes[len(invokesBefore):]
	stateLock.Lock()
	defer stateLock.Unlock()
	if len(invokes) == 0 {
		call.prepared = len(prepares) - len(preparesBefore)
		return call
	}
	call.instanceId = invokes[len(invokes)-1].InstanceId
	call.prepared = preparedAtInvoke - len(preparesBefore)
	call.preparedAhead = len(prepares) - preparedAtInvoke
	call.sealedAhead = slices.ContainsFunc(preparesBefore, func(prepare *inferTeePrepareRequest) bool {
		return prepare.RequestId == invokes[0].RequestId
	})
	return call
}

// Moves the world's clock by step.
func (self *testTeePathWorld) pinWait(step time.Duration) {
	clock := self.chutes.tdx.clock
	clock.Set(clock.Now().Add(step))
}

// The instance the path keeps for run on the world's provider, empty for none.
func (self *testTeePathWorld) pinKept(runId Id) string {
	instanceId, _, _ := self.path.pins.kept(inferTeePinKey{runId: runId, provider: testTeePinProvider, providerModelId: testTeePinModelId})
	return instanceId
}

// Fails unless call succeeded on instanceId, empty for any instance.
func testTeePinServed(t *testing.T, label string, call *testTeePinCall, instanceId string) {
	t.Helper()
	if call.err != nil {
		t.Fatalf("%s failed: %s", label, call.err)
	}
	if call.instanceId == "" || (instanceId != "" && call.instanceId != instanceId) {
		t.Fatalf("%s went to %q, not the run's %q", label, call.instanceId, instanceId)
	}
}

// Entry 25 §50.6, D-CACHE-20, CACHE-17's first step: a TEE run's calls stay on the instance its first call took
// through 90-second gaps and a 25-minute wait for the person, and the provider's cache, which keeps a prefix on the
// instance that computed it, serves each call's whole prefix from the second call on; each response ends with the kept
// instance's nonces fetched ahead, and a call that came after those expired fetches its own, once.
func TestTeePathKeepsTheRunsInstanceThroughIdleGaps(t *testing.T) {
	world := newTestTeePinWorld(t)
	provider := world.provider(testTeePinProvider)
	provider.prefixes = map[string]string{}
	runId := NewId()
	first := world.pinCall(t, runId)
	testTeePinServed(t, "the run's first call", first, "")
	if first.prepared != 1 || first.preparedAhead != 1 || first.sealedAhead {
		t.Fatalf("the first call prepared %d on its way and %d ahead (sealed ahead %t), not one each", first.prepared, first.preparedAhead, first.sealedAhead)
	}
	if first.cachedTokens != 0 {
		t.Fatal("the first call was served from an empty cache")
	}
	kept := first.instanceId
	for i := 2; i <= 10; i += 1 {
		world.pinWait(90 * time.Second)
		call := world.pinCall(t, runId)
		if call.cachedTokens == 0 {
			t.Fatalf("call %d lost the prefix", i)
		}
		testTeePinServed(t, "a call after 90 seconds", call, kept)
		// the minute-long nonces fetched ahead expired in the gap: the call fetches its own, once, and fetches ahead again
		if call.prepared != 1 || call.preparedAhead != 1 || call.sealedAhead {
			t.Fatalf("call %d prepared %d on its way and %d ahead (sealed ahead %t)", i, call.prepared, call.preparedAhead, call.sealedAhead)
		}
	}
	world.pinWait(25 * time.Minute)
	for i := 11; i <= 15; i += 1 {
		call := world.pinCall(t, runId)
		if call.cachedTokens == 0 {
			t.Fatalf("call %d lost the prefix", i)
		}
		testTeePinServed(t, "a call after the 25-minute wait", call, kept)
		world.pinWait(90 * time.Second)
	}
	// one instance opened every call of the run, each under the run's one salt, so its cache holds the run's prefix
	opened := world.provider(testTeePinProvider).openedBodies()
	if len(opened) != 15 {
		t.Fatalf("the instances opened %d bodies, not the run's 15", len(opened))
	}
	for _, body := range opened[1:] {
		if body != opened[0] {
			t.Fatal("a call of the run sent another head than its first")
		}
	}
	_, invokes := world.broker.asked()
	for _, invoke := range invokes {
		if invoke.InstanceId != kept {
			t.Fatalf("an invoke went to %s, not the run's %s", invoke.InstanceId, kept)
		}
	}

	// Load evicts the prefix. It does not change placement, and the next turn reuses the new write.
	provider.stateLock.Lock()
	delete(provider.prefixes, kept)
	provider.stateLock.Unlock()
	cold := world.pinCall(t, runId)
	testTeePinServed(t, "after eviction", cold, kept)
	warm := world.pinCall(t, runId)
	testTeePinServed(t, "after rewriting the prefix", warm, kept)
	if cold.cachedTokens != 0 || warm.cachedTokens == 0 {
		t.Fatalf("cached tokens after eviction and after the rewrite: %d, %d", cold.cachedTokens, warm.cachedTokens)
	}
}

// D-CACHE-21, CACHE-17's nonces: as each response ends the device fetches the kept instance's one-use nonces, so the
// next call within their lifetime is sealed at once, with no evidence read or prepare before its invoke, under the
// request id the ahead prepare was asked under; the broker sees one prepare a call.
func TestTeePathSealsTheNextCallWithNoncesFetchedAhead(t *testing.T) {
	world := newTestTeePinWorld(t)
	runId := NewId()
	first := world.pinCall(t, runId)
	testTeePinServed(t, "the run's first call", first, "")
	evidenceReads := func() int {
		count := 0
		for _, endpoint := range world.endpointsOf(testTeePinProvider) {
			if endpoint == "evidence" {
				count += 1
			}
		}
		return count
	}
	for i := 2; i <= 6; i += 1 {
		world.pinWait(30 * time.Second)
		readsBefore := evidenceReads()
		call := world.pinCall(t, runId)
		testTeePinServed(t, "a call 30 seconds on", call, first.instanceId)
		if call.prepared != 0 || !call.sealedAhead {
			t.Fatalf("call %d prepared %d on its way (sealed ahead %t), not the nonces fetched ahead", i, call.prepared, call.sealedAhead)
		}
		if call.preparedAhead != 1 || evidenceReads()-readsBefore != 1 {
			t.Fatalf("call %d fetched %d prepares and %d evidence reads ahead, not one each", i, call.preparedAhead, evidenceReads()-readsBefore)
		}
	}
	prepares, invokes := world.broker.asked()
	// the first call's own, and one ahead of each call, the last one's held for a call that has not come
	if len(prepares) != len(invokes)+1 {
		t.Fatalf("the broker saw %d prepares for %d calls", len(prepares), len(invokes))
	}
}

// D-CACHE-20, CACHE-17's second step: the run moves when the kept instance's evidence stops verifying, then when the
// instance it moved to leaves the provider's list, then when its key changes, each time to another verified instance it
// then keeps; its evidence verifying again does not move it back, and nothing else moves it.
func TestTeePathMovesTheRunOnlyForCause(t *testing.T) {
	world := newTestTeePinWorld(t)
	provider := world.provider(testTeePinProvider)
	broken := map[string]bool{}
	brokenLock := sync.Mutex{}
	world.evidenceEntry = func(provider *testTeeProvider, instance *testTeeInstance, nonce []byte) map[string]any {
		response := *world.chutes
		tdx := *world.chutes.tdx
		response.tdx = &tdx
		response.chuteId = provider.modelId
		response.nonce = nonce
		response.bodyNonce = hex.EncodeToString(nonce)
		brokenLock.Lock()
		response.breakSignature = broken[instance.id]
		brokenLock.Unlock()
		response.instanceId = instance.id
		response.e2eKey = instance.publicKey()
		response.reportE2eKey = response.e2eKey
		return response.entry()
	}
	runId := NewId()
	first := world.pinCall(t, runId)
	testTeePinServed(t, "the run's first call", first, "")

	// a failed check: past the nonces fetched ahead, the call's own admission no longer verifies the kept instance
	brokenLock.Lock()
	broken[first.instanceId] = true
	brokenLock.Unlock()
	world.pinWait(90 * time.Second)
	moved := world.pinCall(t, runId)
	testTeePinServed(t, "the call after the failed check", moved, "")
	if moved.instanceId == first.instanceId {
		t.Fatal("the run stayed on an instance whose evidence failed its check")
	}
	world.pinWait(25 * time.Minute)
	brokenLock.Lock()
	broken[first.instanceId] = false
	brokenLock.Unlock()
	testTeePinServed(t, "a call after its evidence verifies again", world.pinCall(t, runId), moved.instanceId)

	// a delisting: the instance leaves the device's own list and prepare's answer
	provider.instances = slices.DeleteFunc(provider.instances, func(instance *testTeeInstance) bool {
		return instance.id == moved.instanceId
	})
	world.pinWait(90 * time.Second)
	delisted := world.pinCall(t, runId)
	testTeePinServed(t, "the call after the delisting", delisted, "")
	if delisted.instanceId == moved.instanceId {
		t.Fatal("the run reached an instance that left the provider's list")
	}
	world.pinWait(90 * time.Second)
	testTeePinServed(t, "a later call", world.pinCall(t, runId), delisted.instanceId)

	// a changed key: the instance's evidence and prepare give a key of its own other than the one it was kept with
	key, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	rekeyed := provider.instance(delisted.instanceId)
	rekeyed.key = key
	world.pinWait(90 * time.Second)
	changed := world.pinCall(t, runId)
	testTeePinServed(t, "the call after the key changed", changed, "")
	if world.pinKept(runId) != changed.instanceId {
		t.Fatalf("the run keeps %q after it moved to %s", world.pinKept(runId), changed.instanceId)
	}
	instanceId, keySha256, _ := world.path.pins.kept(inferTeePinKey{runId: runId, provider: testTeePinProvider, providerModelId: testTeePinModelId})
	if instanceId == rekeyed.id && keySha256 != sha256.Sum256(key.EncapsulationKey().Bytes()) {
		t.Fatal("the run kept its instance under the key it had before it changed")
	}
	for i := 0; i < 3; i += 1 {
		world.pinWait(90 * time.Second)
		testTeePinServed(t, "a call with nothing changed", world.pinCall(t, runId), changed.instanceId)
	}
}

// D-CACHE-20's refusals: an instance at capacity moves the call, and the run with it, to the instance that served it,
// and so does one the provider took down; an instance that refuses the call drops the pin, so the run's next call draws anew and keeps what it draws.
func TestTeePathMovesTheRunOnARefusal(t *testing.T) {
	world := newTestTeePinWorld(t)
	provider := world.provider(testTeePinProvider)
	runId := NewId()
	first := world.pinCall(t, runId)
	testTeePinServed(t, "the run's first call", first, "")

	provider.busy = map[string]bool{first.instanceId: true}
	busy := world.pinCall(t, runId)
	testTeePinServed(t, "the call its instance turned away at capacity", busy, "")
	if busy.instanceId == first.instanceId || world.pinKept(runId) != busy.instanceId {
		t.Fatalf("at capacity the call went to %s and the run keeps %q", busy.instanceId, world.pinKept(runId))
	}
	provider.busy = nil
	world.pinWait(25 * time.Minute)
	testTeePinServed(t, "a call once the first instance has room", world.pinCall(t, runId), busy.instanceId)

	// taken down while the nonces fetched ahead for the run's next call live: that call draws a fresh pair
	provider.gone = map[string]bool{busy.instanceId: true}
	fresh := world.pinCall(t, runId)
	testTeePinServed(t, "the call whose instance was taken down", fresh, "")
	if !fresh.sealedAhead || fresh.instanceId == busy.instanceId || world.pinKept(runId) != fresh.instanceId {
		t.Fatalf("sealed ahead %t, the call went to %s and the run keeps %q", fresh.sealedAhead, fresh.instanceId, world.pinKept(runId))
	}
	provider.gone = nil
	world.pinWait(25 * time.Minute)
	testTeePinServed(t, "a call once the instance is back", world.pinCall(t, runId), fresh.instanceId)

	provider.status = 500
	world.pinWait(90 * time.Second)
	if refused := world.pinCall(t, runId); refused.err == nil || refused.instanceId != fresh.instanceId {
		t.Fatalf("the refused call went to %s with %v", refused.instanceId, refused.err)
	}
	if kept := world.pinKept(runId); kept != "" {
		t.Fatalf("the run keeps %s after it refused the call", kept)
	}
	provider.status = 0
	world.pinWait(90 * time.Second)
	drawn := world.pinCall(t, runId)
	testTeePinServed(t, "the call after the refusal", drawn, "")
	if world.pinKept(runId) != drawn.instanceId {
		t.Fatalf("the run keeps %q, not the instance it drew, %s", world.pinKept(runId), drawn.instanceId)
	}
}

// A broker that refuses an invoke is no refusal of the instance's: the run keeps its instance.
func TestTeePathKeepsTheRunsInstanceWhenTheBrokerRefuses(t *testing.T) {
	world := newTestTeePinWorld(t)
	runId := NewId()
	first := world.pinCall(t, runId)
	testTeePinServed(t, "the run's first call", first, "")
	world.broker.invokeErr = &ComputeServiceError{Route: "POST /v1/infer", Status: 503, Code: "capacity"}
	if refused := world.pinCall(t, runId); refused.err == nil {
		t.Fatal("a call the broker refused succeeded")
	}
	world.broker.invokeErr = nil
	if world.pinKept(runId) != first.instanceId {
		t.Fatalf("the broker's refusal moved the run to %q", world.pinKept(runId))
	}
	world.pinWait(90 * time.Second)
	testTeePinServed(t, "the call after the broker's refusal", world.pinCall(t, runId), first.instanceId)
}

// A call that names no affinity draws per call as §6.6's step 3 does today: one admission a call, none fetched ahead,
// and nothing kept.
func TestTeePathDrawsPerCallWithoutAnAffinity(t *testing.T) {
	world := newTestTeePinWorld(t)
	for i := 0; i < 3; i += 1 {
		call := world.pinCallOf(t, world.request(testTeePinProvider))
		testTeePinServed(t, "a call of no run", call, "")
		if call.prepared != 1 || call.preparedAhead != 0 || call.sealedAhead {
			t.Fatalf("a call of no run prepared %d on its way and %d ahead", call.prepared, call.preparedAhead)
		}
	}
	world.path.pins.stateLock.Lock()
	defer world.path.pins.stateLock.Unlock()
	if len(world.path.pins.pins) != 0 {
		t.Fatalf("the path keeps %d pins for calls of no run", len(world.path.pins.pins))
	}
}

// A run's children take its root's affinity, so a child on the same model keeps the root's instance; another
// conversation in the run, a mentor's, and the run on another model each keep their own.
func TestTeePinKeyFollowsTheRootRunAndTheModel(t *testing.T) {
	rootRunId, otherRunId := NewId(), NewId()
	scope := &inferTeeScope{provider: "teeone", providerModelId: "synth-0001"}
	keyOf := func(affinity *InferAffinity, scope *inferTeeScope) (inferTeePinKey, bool) {
		return inferTeePinKeyOf(&InferCall{Request: &InferRequest{affinity: affinity}}, scope)
	}
	root, ok := keyOf(&InferAffinity{RunId: rootRunId}, scope)
	if !ok {
		t.Fatal("a run's call keeps no instance")
	}
	if child, _ := keyOf(&InferAffinity{RunId: rootRunId}, scope); child != root {
		t.Fatal("a child on its root's model keeps another instance")
	}
	if mentor, _ := keyOf(&InferAffinity{RunId: rootRunId, Conversation: "mentor"}, scope); mentor == root {
		t.Fatal("a mentor's consults share the agents' instance")
	}
	if other, _ := keyOf(&InferAffinity{RunId: otherRunId}, scope); other == root {
		t.Fatal("two runs share an instance")
	}
	if model, _ := keyOf(&InferAffinity{RunId: rootRunId}, &inferTeeScope{provider: "teeone", providerModelId: "synth-0009"}); model == root {
		t.Fatal("a child on another model keeps the root's instance there")
	}
	if _, ok := keyOf(nil, scope); ok {
		t.Fatal("a call of no affinity keeps an instance")
	}
	if _, ok := keyOf(&InferAffinity{}, scope); ok {
		t.Fatal("an affinity of no run keeps an instance")
	}
}

// PinMaxCount bounds the runs kept, forgetting the one used longest ago; 0 keeps none. AheadTimeout 0 fetches nothing
// ahead.
func TestTeePinsKeepAtMostTheirCount(t *testing.T) {
	settings := DefaultInferTeeSettings()
	settings.PinMaxCount = 2
	pins := newInferTeePins(settings)
	keys := []inferTeePinKey{{runId: NewId()}, {runId: NewId()}, {runId: NewId()}}
	invocation := &inferTeeVerifiedInvocation{instanceId: "instance-1", publicKey: []byte("key")}
	pins.keep(keys[0], invocation)
	pins.keep(keys[1], invocation)
	pins.kept(keys[0])
	pins.keep(keys[2], invocation)
	if _, _, ok := pins.kept(keys[1]); ok {
		t.Fatal("the run used longest ago is still kept past the count")
	}
	if _, _, ok := pins.kept(keys[0]); !ok {
		t.Fatal("a run used since was forgotten")
	}
	settings.PinMaxCount = 0
	none := newInferTeePins(settings)
	none.keep(keys[0], invocation)
	if _, _, ok := none.kept(keys[0]); ok {
		t.Fatal("a table of no count keeps a run")
	}
	if none.startAhead(keys[0]) != nil {
		t.Fatal("a fetch ahead starts for a run kept nowhere")
	}
}

// An admission fetched ahead serves only the next call under the same signed selection, while its nonces live, once.
func TestTeePinTakesAheadOnlyUnderTheSameSelection(t *testing.T) {
	policy := &ComputePolicy{Version: 3, document: []byte("signed")}
	scope := &inferTeeScope{policy: policy, provider: "teeone", providerModelId: "synth-0001", name: "teeone-synth-27b-off"}
	now := testAttestNow
	ahead := func() *inferTeeAhead {
		return &inferTeeAhead{scope: scope, requestId: NewId(), invocation: &inferTeeVerifiedInvocation{
			instanceId: "instance-1", expires: now.Add(time.Minute),
			selection: &inferTeeSelection{required: 1, expires: []time.Time{now.Add(time.Minute)}},
		}}
	}
	pins := newInferTeePins(DefaultInferTeeSettings())
	key := inferTeePinKey{runId: NewId()}
	pins.keep(key, &inferTeeVerifiedInvocation{instanceId: "instance-1", publicKey: []byte("key")})
	hold := func(held *inferTeeAhead) {
		ticket := pins.startAhead(key)
		if ticket == nil {
			t.Fatal("no fetch ahead started")
		}
		pins.finishAhead(key, ticket, held)
	}
	held := ahead()
	hold(held)
	if pins.startAhead(key) != nil {
		t.Fatal("a second fetch started while one is held")
	}
	if taken := pins.takeAhead(key, scope, now); taken != held {
		t.Fatal("the held admission was not taken")
	}
	if pins.takeAhead(key, scope, now) != nil {
		t.Fatal("an admission fetched ahead was taken twice")
	}
	hold(ahead())
	if pins.takeAhead(key, scope, now.Add(time.Minute)) != nil {
		t.Fatal("an admission whose nonces expired was taken")
	}
	hold(ahead())
	newer := *scope
	newer.policy = &ComputePolicy{Version: 4, document: []byte("signed again")}
	if pins.takeAhead(key, &newer, now) != nil {
		t.Fatal("an admission under another policy was taken")
	}
	hold(ahead())
	effort := *scope
	effort.name = "teeone-synth-27b-high"
	if pins.takeAhead(key, &effort, now) != nil {
		t.Fatal("an admission under another name was taken")
	}
}

// The TEE world's synthetic half, keeping each routing key the path gives it.
type testTeeKeyHalf struct {
	*testTeeHalf
	stateLock *sync.Mutex
	keys      *[]string
}

// See InferProviderHalf.
func (self *testTeeKeyHalf) BuildRequest(args *InferProviderRequestArgs) (*InferProviderRequest, error) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		*self.keys = append(*self.keys, args.CacheRoutingKey+" "+args.CacheSaltLine)
	}()
	return self.testTeeHalf.BuildRequest(args)
}

// A TEE world whose catalog lists cache for each model and whose half keeps the routing key and salt line of each
// request it writes, as "key line".
func newTestTeeKeyWorld(t *testing.T, cache *InferRemoteCache) (*testTeePathWorld, func() []string) {
	t.Helper()
	stateLock := &sync.Mutex{}
	keys := []string{}
	world := newTestTeePathWorld(t, func(world *testTeePathWorld) {
		world.providers = []*testTeeProvider{
			newTestTeeProvider(t, testTeePinProvider, testTeePinModelId, "instance-1", "instance-2", "instance-3", "instance-4"),
		}
		world.ahead = func(fetch func()) {
			fetch()
		}
		world.cache = cache
		world.halves = func(provider string, settings *InferSettings) (InferProviderHalf, error) {
			half := &testTeeHalf{provider: provider, envelope: &testTeeEnvelope{id: world.envelopeId}}
			return &testTeeKeyHalf{testTeeHalf: half, stateLock: stateLock, keys: &keys}, nil
		}
	})
	return world, func() []string {
		stateLock.Lock()
		defer stateLock.Unlock()
		return slices.Clone(keys)
	}
}

// §50.6 on the TEE path: a model whose catalog names prompt_cache_key is sent the run's key, the one its salt derives,
// one per run whatever instance serves it; a model whose catalog lists no cache, or a cache that names no key, is sent
// none (a word this build does not know reads as none, infer_catalog_cache.go).
func TestTeePathSendsTheRunsRoutingKeyWhereTheModelTakesOne(t *testing.T) {
	world, built := newTestTeeKeyWorld(t, &InferRemoteCache{Mode: InferCacheModeAutomatic, RoutingKey: InferCacheRoutingKeyPromptCacheKey})
	runIds := []Id{NewId(), NewId()}
	for _, runId := range []Id{runIds[0], runIds[0], runIds[1]} {
		testTeePinServed(t, "a call of a model that takes a key", world.pinCall(t, runId), "")
		world.pinWait(90 * time.Second)
	}
	sent := built()
	if len(sent) != 3 {
		t.Fatalf("the half wrote %d requests", len(sent))
	}
	keys := []string{}
	for _, keyLine := range sent {
		key, line, _ := strings.Cut(keyLine, " ")
		if derived, err := InferCacheSaltRoutingKey(line); err != nil || key != derived {
			t.Fatalf("the path sent the key %q under the salt line %q", key, line)
		}
		keys = append(keys, key)
	}
	if keys[0] != keys[1] || keys[0] == keys[2] {
		t.Fatalf("the runs were sent the keys %q", keys)
	}

	for _, cache := range []*InferRemoteCache{nil, {Mode: InferCacheModeAutomatic}, {Mode: InferCacheModeMarked, MinPrefixTokens: 1024}} {
		world, built := newTestTeeKeyWorld(t, cache)
		testTeePinServed(t, "a call of a model that takes no key", world.pinCall(t, NewId()), "")
		if sent := built(); len(sent) != 1 || !strings.HasPrefix(sent[0], " ") {
			t.Fatalf("a model whose catalog lists %+v was sent %q", cache, sent)
		}
	}
}

// §50.6: a gateway call kept by its head keeps an instance only where its head reaches the shortest prefix the catalog
// says the model caches; one under it draws per call, as does any call where the catalog names no minimum.
func TestTeePathKeepsNoInstanceForAHeadUnderTheModelsMinimum(t *testing.T) {
	world, _ := newTestTeeKeyWorld(t, &InferRemoteCache{Mode: InferCacheModeAutomatic, MinPrefixTokens: 1024})
	call := func(runId Id, headTokenCount int64) *testTeePinCall {
		request := world.request(testTeePinProvider)
		request.affinity = &InferAffinity{RunId: runId, Conversation: "head:" + strings.Repeat("ab", 32), HeadTokenCount: headTokenCount}
		return world.pinCallOf(t, request)
	}
	kept := func(runId Id) bool {
		_, _, ok := world.path.pins.kept(inferTeePinKey{runId: runId, conversation: "head:" + strings.Repeat("ab", 32), provider: testTeePinProvider, providerModelId: testTeePinModelId})
		return ok
	}
	short, long := NewId(), NewId()
	for i := 0; i < 2; i += 1 {
		if served := call(short, 1023); served.err != nil || served.preparedAhead != 0 || kept(short) {
			t.Fatalf("a head of 1023 tokens kept an instance or fetched ahead (%v)", served.err)
		}
		world.pinWait(30 * time.Second)
	}
	first := call(long, 1024)
	testTeePinServed(t, "a head at the minimum", first, "")
	if !kept(long) || first.preparedAhead != 1 {
		t.Fatal("a head at the model's minimum kept no instance")
	}
	world.pinWait(30 * time.Second)
	if next := call(long, 1024); next.instanceId != first.instanceId || !next.sealedAhead {
		t.Fatalf("the head's next call went to %s (sealed ahead %t)", next.instanceId, next.sealedAhead)
	}

	open, _ := newTestTeeKeyWorld(t, &InferRemoteCache{Mode: InferCacheModeAutomatic})
	request := open.request(testTeePinProvider)
	request.affinity = &InferAffinity{RunId: NewId(), Conversation: "head:x", HeadTokenCount: 3}
	testTeePinServed(t, "a short head where the catalog names no minimum", open.pinCallOf(t, request), "")
	open.path.pins.stateLock.Lock()
	defer open.path.pins.stateLock.Unlock()
	if len(open.path.pins.pins) != 1 {
		t.Fatal("a head where the catalog names no minimum kept no instance")
	}
}

// A late prepare must never displace the next instance's own fetch. A cancelled sibling does
// not consume or abandon the live turn's prepare.
func TestTeePinWaitsForItsOwnPrepareOnly(t *testing.T) {
	pins := newInferTeePins(DefaultInferTeeSettings())
	key := inferTeePinKey{runId: NewId()}
	pins.keep(key, &inferTeeVerifiedInvocation{instanceId: "first"})
	first := pins.startAhead(key)
	pins.keep(key, &inferTeeVerifiedInvocation{instanceId: "second"})
	second := pins.startAhead(key)
	if second == nil || first == nil || first == second {
		t.Fatal("a replacement kept the old instance's pending prepare")
	}
	pins.finishAhead(key, first, &inferTeeAhead{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := pins.waitAhead(ctx, key); err != context.Canceled {
		t.Fatalf("cancelled waiter returned %v", err)
	}
	if pins.startAhead(key) != nil {
		t.Fatal("late result opened another prepare")
	}
	pins.finishAhead(key, second, nil)
	if err := pins.waitAhead(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	if pins.startAhead(key) == nil {
		t.Fatal("late result occupied the replacement's slot")
	}
}

// Completes one prefetch exactly as the next turn starts to wait on it.
type testTeePendingPrepare struct {
	context.Context
	onWait func()
}

// Signals the test at the wait's select, before it can block.
func (self *testTeePendingPrepare) Done() <-chan struct{} {
	self.onWait()
	return self.Context.Done()
}

// A call arriving before the prepare finishes receives that very admission,
// and a sibling can never take it again.
func TestTeePinJoinsPrepareInFlight(t *testing.T) {
	pins := newInferTeePins(DefaultInferTeeSettings())
	key := inferTeePinKey{runId: NewId()}
	scope := &inferTeeScope{policy: &ComputePolicy{Version: 1, document: []byte("synthetic policy")}}
	expiry := testAttestNow.Add(time.Minute)
	invocation := &inferTeeVerifiedInvocation{instanceId: "synthetic", expires: expiry,
		selection: &inferTeeSelection{required: 1, expires: []time.Time{expiry}}}
	pins.keep(key, invocation)
	ticket := pins.startAhead(key)
	if ticket == nil {
		t.Fatal("prepare did not start")
	}
	held := &inferTeeAhead{scope: scope, requestId: NewId(), invocation: invocation}
	ctx := &testTeePendingPrepare{Context: context.Background(), onWait: func() {
		pins.finishAhead(key, ticket, held)
	}}
	if err := pins.waitAhead(ctx, key); err != nil {
		t.Fatal(err)
	}
	if got := pins.takeAhead(key, scope, testAttestNow); got != held {
		t.Fatal("the next turn missed its pending prepare")
	}
	if got := pins.takeAhead(key, scope, testAttestNow); got != nil {
		t.Fatal("a sibling reused a one-use admission")
	}
}
