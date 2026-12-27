//go:build !sidecar_http && !js

// §6.6's idempotency for mutating handlers: a retry runs nothing twice and gets the kept bytes; a
// response past 16 KiB is not kept, and its retry gets ALREADY_EXISTS with the handler's result_ref; a
// retry while the first run is live joins it, within its peer's bound on runs; a call refused before it ran is
// not remembered; expiry and the byte caps evict, after which a retry runs again; and a handler that is not
// mutating runs for each retry.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// A retry of a mutating call runs the handler once and returns the kept bytes; a non-mutating
// handler's retry runs it again.
func TestMutatingRetryRunsOnce(t *testing.T) {
	for _, mutating := range []bool{true, false} {
		pair := newTestRpcPair(t)
		a := pair.add(nil, nil)
		b := pair.add(nil, nil)
		var runCount atomic.Int64
		remove, err := b.subprotocol.Handle(testCallType, func(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
			return []byte{byte(runCount.Add(1))}, nil
		}, &HandleOptions{Mutating: mutating})
		if err != nil {
			t.Fatal(err)
		}
		requestId := newRequestId()
		first, err := a.subprotocol.Call(t.Context(), Id(b.clientId), testCallType, nil, &CallOptions{RequestId: requestId})
		if err != nil {
			t.Fatal(err)
		}
		second, err := a.subprotocol.Call(t.Context(), Id(b.clientId), testCallType, nil, &CallOptions{RequestId: requestId})
		if err != nil {
			t.Fatal(err)
		}
		if mutating && (runCount.Load() != 1 || !bytes.Equal(first, second)) {
			t.Errorf("mutating: %d runs, %v then %v", runCount.Load(), first, second)
		}
		if !mutating && runCount.Load() != 2 {
			t.Errorf("not mutating: %d runs", runCount.Load())
		}
		remove()
	}
}

// A response past IdempotencyMaxResponseByteCount reaches its first caller whole and is not kept: a
// retry gets ALREADY_EXISTS with the result_ref the handler set, and the handler ran once.
func TestLargeResponseRetryGetsAlreadyExists(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, nil)
	var runCount atomic.Int64
	large := bytes.Repeat([]byte{0x5a}, 16*1024+1)
	remove, err := b.subprotocol.Handle(testCallType, func(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
		runCount.Add(1)
		request.ResultRef = []byte("synthetic-ref")
		return large, nil
	}, &HandleOptions{Mutating: true})
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	requestId := newRequestId()
	first, err := a.subprotocol.Call(t.Context(), Id(b.clientId), testCallType, nil, &CallOptions{RequestId: requestId})
	if err != nil || !bytes.Equal(first, large) {
		t.Fatalf("%d B, %v", len(first), err)
	}
	_, err = a.subprotocol.Call(t.Context(), Id(b.clientId), testCallType, nil, &CallOptions{RequestId: requestId})
	var exists *SubprotocolError
	if !errors.As(err, &exists) || exists.Code != protocol.ErrorCode_ERR_ALREADY_EXISTS || string(exists.ResultRef) != "synthetic-ref" {
		t.Fatalf("err %v", err)
	}
	if runCount.Load() != 1 {
		t.Errorf("%d runs", runCount.Load())
	}
	// what the cache holds for it is the entry, not the response
	if held := b.subprotocol.idempotency.peerByteCount(a.clientId); held <= 0 || 1024 < held {
		t.Errorf("held %d B", held)
	}
}

// A retry that arrives while the first run is live joins it: one run, and both requests answered.
func TestConcurrentRetryJoinsTheLiveRun(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, nil)
	release := make(chan struct{})
	started := make(chan struct{}, 2)
	var runCount atomic.Int64
	remove, err := b.subprotocol.Handle(testCallBlockType, func(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
		runCount.Add(1)
		started <- struct{}{}
		<-release
		return []byte("once"), nil
	}, &HandleOptions{Mutating: true})
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	requestId := newRequestId()
	results := testStartCall(a, context.Background(), b, testCallBlockType, nil, &CallOptions{RequestId: requestId})
	testAwait(t, started, "handler")
	// the retry, as a's dispatcher sent the first: the same envelope again, then a marker behind it on
	// the same worker, whose run means the retry was dispatched
	markers := make(chan struct{}, 1)
	removeMarker, err := b.subprotocol.Handle(testMarkerMessageType, func(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
		markers <- struct{}{}
		return nil, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer removeMarker()
	retry := testSentOfType(a, testCallBlockType)[0]
	b.subprotocol.receive(connect.SourceId(a.clientId), retry, a.peerTo(b))
	b.subprotocol.receive(connect.SourceId(a.clientId), testRequest(testMarkerMessageType, nil), a.peerTo(b))
	testAwait(t, markers, "marker")
	if count := b.subprotocol.stats.idempotentJoinCount.Load(); count != 1 {
		t.Fatalf("%d joins", count)
	}
	select {
	case <-started:
		t.Fatal("a second run started")
	default:
	}
	close(release)
	result := testAwait(t, results, "call")
	if result.err != nil || string(result.body) != "once" {
		t.Fatalf("%q, %v", result.body, result.err)
	}
	// the joined retry's answer can go out after the first one reaches a, so wait for both before Close
	for {
		_, sent := b.sentCount.Get()
		if len(testSentOfType(b, testCallBlockType+1)) == 2 {
			break
		}
		select {
		case <-sent:
		case <-time.After(testSubprotocolAwaitTimeout):
			t.Fatalf("%d answers", len(testSentOfType(b, testCallBlockType+1)))
		}
	}
	b.subprotocol.Close()
	if runCount.Load() != 1 {
		t.Errorf("%d runs", runCount.Load())
	}
	if responses := testSentOfType(b, testCallBlockType+1); len(responses) != 2 {
		t.Errorf("%d answers", len(responses))
	}
}

// A mutating call refused RESOURCE_EXHAUSTED for its peer's bound ran nothing, so its retry under the same request_id
// runs once there is room, and only then is its answer kept. A refusal kept for IdempotencyTimeout would answer each
// retry of a charge or a proof that never happened.
func TestRefusedMutatingCallRunsOnItsRetry(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, nil)
	var runCount atomic.Int64
	remove, err := b.subprotocol.Handle(testCallType, func(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
		return []byte{byte(runCount.Add(1))}, nil
	}, &HandleOptions{Mutating: true})
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	// the peer's every run in flight, held by hand
	runKeys := []rpcCallKey{}
	for range b.settings.PeerQueueMessageCount {
		key := rpcCallKey{sourceId: a.clientId, requestId: newRequestId()}
		if !b.subprotocol.startRun(key, func(cause error) {}) {
			t.Fatal("a run within the bound was refused")
		}
		runKeys = append(runKeys, key)
	}
	requestId := newRequestId()
	for range 2 {
		_, err = a.subprotocol.Call(t.Context(), Id(b.clientId), testCallType, nil, &CallOptions{RequestId: requestId})
		if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_RESOURCE_EXHAUSTED || runCount.Load() != 0 {
			t.Fatalf("past the bound: %v after %d runs", err, runCount.Load())
		}
	}
	for _, key := range runKeys {
		b.subprotocol.endRun(key)
	}
	for attempt := range 2 {
		body, err := a.subprotocol.Call(t.Context(), Id(b.clientId), testCallType, nil, &CallOptions{RequestId: requestId})
		if err != nil || !bytes.Equal(body, []byte{1}) || runCount.Load() != 1 {
			t.Fatalf("retry %d with room again: %v, %v after %d runs", attempt, body, err, runCount.Load())
		}
	}
}

// Retries that wait on a live run count among their peer's runs: past PeerQueueMessageCount they are refused
// RESOURCE_EXHAUSTED rather than each holding a goroutine. The run they name goes on, a later retry gets its answer, and
// every place comes back.
func TestJoinedRetriesAreBoundedPerPeer(t *testing.T) {
	const bound = 4
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, func(settings *SidecarProtocolSettings) {
		settings.PeerQueueMessageCount = bound
	})
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	var runCount atomic.Int64
	options := &HandleOptions{Mutating: true}
	handler := func(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
		runCount.Add(1)
		started <- struct{}{}
		<-release
		return []byte("once"), nil
	}
	remove, err := b.subprotocol.Handle(testCallBlockType, handler, options)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	requestId := newRequestId()
	results := testStartCall(a, context.Background(), b, testCallBlockType, nil, &CallOptions{RequestId: requestId})
	testAwait(t, started, "handler")
	// each retry as its source's worker dispatches it, on this goroutine, so none waits in the queue
	const retryCount = 3 * bound
	for range retryCount {
		b.subprotocol.dispatchRequest(handler, options, &subprotocolMessage{
			sourceId:    a.clientId,
			envelope:    testSentOfType(a, testCallBlockType)[0],
			arrivalTime: b.clock.Now(),
		})
	}
	if joinCount := b.subprotocol.stats.idempotentJoinCount.Load(); joinCount != bound-1 {
		t.Errorf("%d retries wait on the run, past the peer's bound of %d with the run itself", joinCount, bound)
	}
	if refusals := testSentOfType(b, protocol.MessageType_ERROR); len(refusals) != retryCount-(bound-1) {
		t.Errorf("%d retries refused", len(refusals))
	}
	// the first call's answer: a refusal, since the retries went under its request_id
	if code, _ := SubprotocolErrorCode(testAwait(t, results, "call").err); code != protocol.ErrorCode_ERR_RESOURCE_EXHAUSTED {
		t.Errorf("the refused retries answered %s", code)
	}
	close(release)
	// the run's own answer and each joined retry's, after which the entry holds the answer
	for {
		_, sent := b.sentCount.Get()
		if bound <= len(testSentOfType(b, testCallBlockType+1)) {
			break
		}
		testAwait(t, sent, "the answers to the run and the retries that joined it")
	}
	body, err := a.subprotocol.Call(t.Context(), Id(b.clientId), testCallBlockType, nil, &CallOptions{RequestId: requestId})
	if err != nil || string(body) != "once" || runCount.Load() != 1 {
		t.Errorf("a later retry: %q, %v after %d runs", body, err, runCount.Load())
	}
	b.subprotocol.Close()
	b.subprotocol.stateLock.Lock()
	defer b.subprotocol.stateLock.Unlock()
	if held := b.subprotocol.sourceIdRunCounts[a.clientId]; held != 0 {
		t.Errorf("%d places still held", held)
	}
}

// A kept answer expires IdempotencyTimeout after its run, and a retry after that runs again.
func TestIdempotencyExpires(t *testing.T) {
	settings := DefaultSidecarProtocolSettings()
	clock := newTestEnvelopeClock()
	cache := newIdempotencyCache(settings, NewSubprotocolBudget(settings, 128*1024*1024), clock)
	key := rpcCallKey{sourceId: connect.NewId(), requestId: 1}
	begin, entry := cache.begin(key)
	if begin != idempotencyRun {
		t.Fatalf("begin %d", begin)
	}
	cache.finish(entry, cache.outcomeOf([]byte("kept"), nil, nil))
	clock.Advance(settings.IdempotencyTimeout - time.Nanosecond)
	if begin, entry := cache.begin(key); begin != idempotencyAnswered || string(entry.outcome.body) != "kept" {
		t.Fatalf("before expiry: %d", begin)
	}
	clock.Advance(time.Nanosecond)
	if begin, _ := cache.begin(key); begin != idempotencyRun {
		t.Errorf("after expiry: %d", begin)
	}
	if held := cache.peerByteCount(key.sourceId); held != 0 {
		t.Errorf("expired, and %d B held", held)
	}
}

// The per-peer cap evicts that peer's oldest answers first and leaves another peer's alone; the
// process cap refuses to keep what would pass it.
func TestIdempotencyCapsEvict(t *testing.T) {
	settings := DefaultSidecarProtocolSettings()
	settings.IdempotencyPeerByteCount = 3 * (idempotencyEntryOverheadByteCount + 100)
	clock := newTestEnvelopeClock()
	budget := NewSubprotocolBudget(settings, 128*1024*1024)
	cache := newIdempotencyCache(settings, budget, clock)
	peerId := connect.NewId()
	otherId := connect.NewId()
	keep := func(sourceId connect.Id, requestId uint64) {
		begin, entry := cache.begin(rpcCallKey{sourceId: sourceId, requestId: requestId})
		if begin != idempotencyRun {
			t.Fatalf("%d: begin %d", requestId, begin)
		}
		cache.finish(entry, cache.outcomeOf(make([]byte, 100), nil, nil))
	}
	keep(otherId, 1)
	for requestId := uint64(1); requestId <= 4; requestId += 1 {
		keep(peerId, requestId)
	}
	if begin, _ := cache.begin(rpcCallKey{sourceId: peerId, requestId: 1}); begin != idempotencyRun {
		t.Errorf("the oldest was kept past the peer's cap")
	}
	for requestId := uint64(2); requestId <= 4; requestId += 1 {
		if begin, _ := cache.begin(rpcCallKey{sourceId: peerId, requestId: requestId}); begin != idempotencyAnswered {
			t.Errorf("%d: evicted", requestId)
		}
	}
	if begin, _ := cache.begin(rpcCallKey{sourceId: otherId, requestId: 1}); begin != idempotencyAnswered {
		t.Errorf("another peer's answer was evicted")
	}

	// a process budget with no room keeps nothing
	tight := DefaultSidecarProtocolSettings()
	tight.IdempotencyProcessByteCount = idempotencyEntryOverheadByteCount
	tightCache := newIdempotencyCache(tight, NewSubprotocolBudget(tight, 128*1024*1024), clock)
	key := rpcCallKey{sourceId: peerId, requestId: 9}
	_, entry := tightCache.begin(key)
	tightCache.finish(entry, tightCache.outcomeOf(make([]byte, 100), nil, nil))
	if begin, _ := tightCache.begin(key); begin != idempotencyRun {
		t.Errorf("kept past the process cap")
	}
	cache.close()
	if usage := budget.currentUsage(); usage.idempotencyByteCount != 0 {
		t.Errorf("%d B still reserved after close", usage.idempotencyByteCount)
	}
}
