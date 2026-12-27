//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// Local read ownership. No live key source, holder receipt or settlement.
package sidecar

import (
	"context"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// A positive queued-branch result is useful only with the complete history.
func TestStorageReadLedgerQueued(t *testing.T) {
	ctx := t.Context()
	queued := &EvsFileInfo{Queued: &EvsQueued{Count: 1}}
	if (storageReadObservation{}).meteredBytes() != nil {
		t.Fatal("an absent observation became zero")
	}
	result := new(storageReadLedger).seal(ctx, true, queued, nil)
	if value := result.meteredBytes(); value == nil || *value != 0 {
		t.Fatal("a completely observed empty history lost its zero")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	for _, test := range []struct {
		name     string
		ctx      context.Context
		eligible bool
		info     *EvsFileInfo
		err      error
		want     storageReadGap
	}{
		{name: "ordinary", ctx: ctx, eligible: false, info: &EvsFileInfo{}, err: nil, want: storageReadUnverified},
		{name: "cache", ctx: ctx, eligible: true, info: &EvsFileInfo{Offline: &EvsOfflineRead{}}, err: nil, want: storageReadUnverified},
		{name: "wrong branch", ctx: ctx, eligible: false, info: queued, err: nil, want: storageReadUnverified},
		{
			name: "mixed", ctx: ctx, eligible: true, info: &EvsFileInfo{Queued: &EvsQueued{}, Offline: &EvsOfflineRead{}}, err: nil,
			want: storageReadUnverified,
		},
		{name: "error", ctx: ctx, eligible: true, info: queued, err: io.ErrUnexpectedEOF, want: storageReadFailed},
		{name: "canceled", ctx: canceled, eligible: true, info: queued, err: nil, want: storageReadCanceled},
		{name: "missing", ctx: ctx, eligible: true, info: nil, err: nil, want: storageReadFailed},
	} {
		got := new(storageReadLedger).seal(test.ctx, test.eligible, test.info, test.err)
		if got.gaps&test.want == 0 || got.meteredBytes() != nil {
			t.Fatalf("%s result %+v", test.name, got)
		}
	}
	owner := new(storageReadLedger)
	owner.begin(false)
	owner.finish(false, nil, false, false)
	if got := owner.seal(ctx, true, queued, nil); got.localCalls != 1 || got.meteredBytes() != nil {
		t.Fatal("a queued result hid earlier local activity")
	}
}

// The store these tests' transports are of. Its link counts what the holder answers, and dials nothing here; its holder
// answered before, so an answer changes nothing that it would announce or ask a status for.
func newTestStorageReadStore(t *testing.T) *storageRemoteStore {
	t.Helper()
	link, err := NewStorageHolderLink(&StorageHolderLinkArgs{Dial: func(context.Context, protocol.StoreOpenKind) (net.Conn, error) {
		return nil, errors.New("a read's store dialed its holder")
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(link.Close)
	return &storageRemoteStore{link: link, answered: true}
}

// A stand-in for the first lookup during ref resolution. It only sends an
// ordinary GET over the shared store transport, then returns a sentinel.
type testStorageReadLookup struct {
	GkmClient
	transport     *storageRemoteTransport
	seen, wrapped bool
	err           error
}

func (self *testStorageReadLookup) CurrentRepoKey(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	self.seen = storageReadOwner(ctx) != nil
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, StorageServiceUrl+"/", nil)
	if err != nil {
		return nil, err
	}
	response, err := self.transport.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	_, self.wrapped = response.Body.(*storageReadBody)
	body, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil || string(body) != "ok" {
		return nil, errors.New("unexpected lookup response")
	}
	return nil, self.err
}

// A versioned ReadQueued delegates to ReadHead. The lookup precedes the EVS
// POST, so an owner attached only to the POST would miss the entire call.
func TestStorageReadLedgerLookup(t *testing.T) {
	wire := testStorageAttemptTransport(t, []string{testStorageFixed, testStorageChunked})
	lookup := &testStorageReadLookup{transport: &storageRemoteTransport{store: newTestStorageReadStore(t), transport: wire}, err: errors.New("lookup stopped")}
	repo := newEvsTestWriter(t).repo
	repo.client.args.Gkm = lookup
	args := &EvsReadArgs{Version: 1, Path: "p", NoWait: true}
	info, got, err := repo.observeStorageRead(t.Context(), args, io.Discard, true)
	if info != nil || err != lookup.err || !lookup.seen || !lookup.wrapped || !args.NoWait {
		t.Fatalf("lookup %v, observed %t, wrapped %t", err, lookup.seen, lookup.wrapped)
	}
	want := storageReadMissingRequest | storageReadUnknownCarrier | storageReadFailed
	if got.calls != 1 || got.assignments != 1 || got.framedResponses != 1 || got.gaps&want != want || got.meteredBytes() != nil {
		t.Fatalf("lookup result %+v", got)
	}
	if _, err := repo.ReadHead(t.Context(), args, io.Discard); err != lookup.err || lookup.seen || lookup.wrapped {
		t.Fatal("ordinary lookup inherited the observation")
	}
}

func testStorageReadRequest(t *testing.T, owner *storageReadLedger) *http.Request {
	t.Helper()
	ctx := context.WithValue(t.Context(), storageReadOwnerKey{}, owner)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, StorageServiceUrl+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

// A completed exchange followed by a retried one and a successful cache hit.
// The cache supplies no evidence about any of the three HTTP assignments.
func TestStorageReadLedgerRetry(t *testing.T) {
	wire := testStorageAttemptTransport(t, []string{testStorageFixed, ""}, []string{testStorageFixed})
	remote := &storageRemoteTransport{store: newTestStorageReadStore(t), transport: wire}
	owner := new(storageReadLedger)
	for range 2 {
		response, err := remote.RoundTrip(testStorageReadRequest(t, owner))
		if err != nil {
			t.Fatal(err)
		}
		data, readErr := io.ReadAll(response.Body)
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || string(data) != "ok" {
			t.Fatalf("body %q, read %v, close %v", data, readErr, closeErr)
		}
	}
	got := owner.seal(t.Context(), false, &EvsFileInfo{Offline: &EvsOfflineRead{}}, nil)
	want := storageReadRetry | storageReadMissingRequest | storageReadMissingResponse
	if !got.cached || got.calls != 2 || got.assignments != 3 || got.framedResponses != 1 || got.gaps&want != want || got.meteredBytes() != nil {
		t.Fatalf("retry result %+v", got)
	}
}

// Cleanup can race an abandoned response. Sealing cannot wait for a drain,
// count an early close as consumption or mutate after a late successful read.
func TestStorageReadLedgerTerminal(t *testing.T) {
	for _, name := range []string{"pending", "early", "failed"} {
		// each case in its own call, so the failed case's early return ends it alone
		func() {
			reply := testStorageFixed
			if name == "failed" {
				reply = ""
			}
			remote := &storageRemoteTransport{store: newTestStorageReadStore(t), transport: testStorageAttemptTransport(t, []string{reply})}
			owner := new(storageReadLedger)
			response, err := remote.RoundTrip(testStorageReadRequest(t, owner))
			if name == "failed" {
				if err == nil || response != nil {
					t.Fatalf("%s: lost transport error", name)
				}
				got := owner.seal(t.Context(), false, &EvsFileInfo{Offline: &EvsOfflineRead{}}, nil)
				if !got.cached || got.gaps&storageReadTransportError == 0 || got.meteredBytes() != nil {
					t.Fatalf("%s: failed then cached %+v", name, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			pending := owner.pending
			if pending == nil {
				t.Fatalf("%s: no live attempt", name)
			}
			if name == "early" {
				if err := response.Body.Close(); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
			}
			got := owner.seal(t.Context(), true, &EvsFileInfo{Queued: &EvsQueued{}}, nil)
			if got.meteredBytes() != nil || pending.stream != nil || owner.pending != nil {
				t.Fatalf("%s: incomplete response retained or counted", name)
			}
			if name == "pending" {
				if got.gaps&storageReadPending == 0 {
					t.Fatalf("%s: pending call lost", name)
				}
				data, err := io.ReadAll(response.Body)
				if closeErr := response.Body.Close(); err != nil || closeErr != nil || string(data) != "ok" {
					t.Fatalf("%s: observer changed an outstanding read", name)
				}
			} else if got.gaps&storageReadMissingResponse == 0 {
				t.Fatalf("%s: claimed early close", name)
			}
			if after := owner.seal(t.Context(), false, nil, io.EOF); after != got {
				t.Fatalf("%s: late activity changed sealed result", name)
			}
		}()
	}
}

// Positive response evidence remains one-sided. A checked sum must also
// fit a nonnegative int64 in the eventual compatible representation.
func TestStorageReadLedgerCounts(t *testing.T) {
	for _, carrier := range []connect.ReceiveCarrier{connect.ReceiveCarrierRelay, connect.ReceiveCarrierDirect} {
		s, _, attempt := testStorageAttempt(t)
		owner := new(storageReadLedger)
		owner.begin(true)
		attempt.returned = true
		if !owner.bind(attempt) {
			t.Fatal("missing binding")
		}
		s.receive(&protocol.StreamData{Data: []byte(testStorageFixed)}, carrier)
		testStreamReadFull(t, s, len(testStorageFixed))
		owner.finish(true, attempt, true, false)
		got := owner.seal(t.Context(), false, &EvsFileInfo{}, nil)
		var want uint64
		if carrier == connect.ReceiveCarrierRelay {
			want = uint64(len(testStorageFixed))
		}
		if got.knownResponses != 1 || got.responseRelayBytes != want || got.gaps&storageReadMissingRequest == 0 || got.meteredBytes() != nil {
			t.Fatalf("one-sided result %+v", got)
		}
	}
	s, _, attempt := testStorageAttempt(t)
	attempt.returned = true
	owner := new(storageReadLedger)
	owner.responseRelayBytes = math.MaxInt64
	owner.assignments = math.MaxUint64
	owner.begin(true)
	owner.bind(attempt)
	s.receive(&protocol.StreamData{Data: []byte(testStorageFixed)}, connect.ReceiveCarrierRelay)
	testStreamReadFull(t, s, len(testStorageFixed))
	owner.finish(true, attempt, true, false)
	got := owner.seal(t.Context(), false, &EvsFileInfo{}, nil)
	if got.gaps&storageReadOverflow == 0 || got.responseRelayBytes != math.MaxInt64 || got.assignments != math.MaxUint64 || got.meteredBytes() != nil {
		t.Fatalf("overflow %+v", got)
	}
}

// Only one cursor can be held, and no activity leaks to a different read.
func TestStorageReadLedgerIsolation(t *testing.T) {
	a, b := new(storageReadLedger), new(storageReadLedger)
	ctxA := context.WithValue(t.Context(), storageReadOwnerKey{}, a)
	ctxB := context.WithValue(t.Context(), storageReadOwnerKey{}, b)
	if storageReadOwner(ctxA) != a || storageReadOwner(ctxB) != b || storageReadOwner(t.Context()) != nil {
		t.Fatal("owner leak")
	}
	if tracked, observe := a.begin(true); !tracked || !observe {
		t.Fatal("first assignment not eligible")
	}
	if tracked, observe := a.begin(true); !tracked || observe {
		t.Fatal("second cursor allowed")
	}
	queued := &EvsFileInfo{Queued: &EvsQueued{}}
	if got := a.seal(ctxA, true, queued, nil); got.calls != 2 || got.gaps&storageReadConcurrent == 0 || got.meteredBytes() != nil {
		t.Fatalf("overlap %+v", got)
	}
	if value := b.seal(ctxB, true, queued, nil).meteredBytes(); value == nil || *value != 0 {
		t.Fatal("other read contaminated")
	}
	if tracked, _ := a.begin(true); tracked {
		t.Fatal("accepted a late call")
	}
}

// A role-compatible URL alone is not a stable queue source. A switch back to
// an earlier transport must still invalidate the original endpoint snapshot.
func TestStorageReadLedgerQueueSource(t *testing.T) {
	client := &EvsClient{http: &evsHttp{}}
	repo := &EvsRepo{client: client}
	set := func(transport http.RoundTripper) {
		client.http.setEndpoint(StorageEndpoint{Url: StorageServiceUrl, PeerAuthenticated: true, Transport: transport})
	}
	local := &storageOwnTransport{}
	set(local)
	if repo.storageReadQueueSource() != nil {
		t.Fatal("local transport gave a remote queue proof")
	}
	remote := &storageRemoteTransport{store: newTestStorageReadStore(t), transport: &storageTransport{}}
	set(remote)
	if repo.storageReadQueueSource() != nil {
		t.Fatal("unbound handle")
	}
	remote.store.transport = remote
	source := repo.storageReadQueueSource()
	if source == nil {
		t.Fatal("lost concrete queue source")
	}
	set(local)
	set(remote)
	if repo.storageReadQueueSource() == source {
		t.Fatal("stale endpoint retained")
	}
}
