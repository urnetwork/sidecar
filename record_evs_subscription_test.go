//go:build !ios_extension && !js

// A Record subscription can start while GKM still lacks the new vault's
// configuration or its first reader key.
package sidecar

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Returns the transient GKM states a new vault's reader can see before its
// first key arrives.
type recordSubscriptionGkm struct {
	GkmClient
	stateLock sync.Mutex
	refusals  []error
	reads     atomic.Int32
}

// The succeeding attempt uses the same keys as the signed EVS fixture.
func (self *recordSubscriptionGkm) CurrentRepoKey(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	self.reads.Add(1)
	err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if len(self.refusals) == 0 {
			return nil
		}
		err := self.refusals[0]
		self.refusals = self.refusals[1:]
		return err
	}()
	if err != nil {
		return nil, err
	}
	return self.GkmClient.CurrentRepoKey(ctx, repoId)
}

// A first Record read can miss a key even if the lease then finds it on its
// first attempt. The standing pin cannot itself raise a new EVS change.
func TestRecordEvsSubscriptionWaitsForTheNewVault(t *testing.T) {
	t.Run("key already available to the lease", func(t *testing.T) {
		testRecordSubscriptionWakesPinnedNote(t, nil)
	})
	t.Run("key follows the verified config", func(t *testing.T) {
		testRecordSubscriptionWakesPinnedNote(t, []error{ErrGkmNoRepo, ErrGkmUnavailable})
	})
}

// Verifies the whole-vault lease and its initial Record read-again hint.
func testRecordSubscriptionWakesPinnedNote(t *testing.T, refusals []error) {
	t.Helper()
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "note", content: []byte("a signed fixture note")})
	leases := newEvsTestLeases(world)
	posted := make(chan struct{}, 1)
	store := newEvsTestStore(t)
	test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		leases.ServeHTTP(writer, request)
		if request.Method == http.MethodPost && request.URL.Path == "/evs/v1/subscriptions" {
			select {
			case posted <- struct{}{}:
			default:
			}
		}
	}), store)
	test.client.args.Gkm = world.gkm
	test.client.args.Config = func() GkmAuthView { return world.config }
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	// Another reader already pinned the note on this EVS client. A lease's
	// initial marks include that pin, so its sync cannot raise the same change.
	info, err := test.client.Repo(world.repoId).ReadHead(ctx, &EvsReadArgs{Path: "note"}, io.Discard)
	if err != nil || info == nil || info.Version == 0 {
		t.Fatalf("pin the vault's standing note: %v", err)
	}
	test.client.args.Gkm = &recordSubscriptionGkm{GkmClient: world.gkm, refusals: refusals}
	streams, err := NewRecordEvsStreams(&RecordEvsStreamsArgs{Client: test.client, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan Id, 1)
	remove := streams.Subscribe(world.repoId, func(repoId Id) {
		select {
		case ready <- repoId:
		default:
		}
	})
	defer remove()
	select {
	case <-posted:
	case <-ctx.Done():
		t.Fatal("the record subscription never leased the vault after GKM caught up")
	}
	if want := []string{evsTestLeaseField(nil, 1, nil)}; !slices.Equal(leases.fields(), want) {
		t.Fatal("the subscriber did not lease the whole vault")
	}
	select {
	case repoId := <-ready:
		if repoId != world.repoId {
			t.Fatal("the ready lease woke another vault")
		}
	case <-ctx.Done():
		t.Fatal("the installed lease did not wake Record to read the already-pinned note")
	}
}

// Parks a preparation wait so the test can cancel before the retry.
type recordSubscriptionClock struct {
	Clock
	waits chan time.Duration
	tick  chan time.Time
}

// Reports the requested delay without advancing the clock.
func (self *recordSubscriptionClock) After(delay time.Duration) <-chan time.Time {
	self.waits <- delay
	return self.tick
}

// Cancellation ends a delayed preparation and a typed denial never retries.
func TestRecordEvsSubscriptionStopsBeforeRetry(t *testing.T) {
	for _, testCase := range []struct {
		name    string
		refusal error
		waits   bool
	}{
		{name: "preparation canceled", refusal: ErrGkmNoRepo, waits: true},
		{name: "authorization refused", refusal: ErrGkmAuthentication},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			world := newEvsTestWorld(t)
			leases := newEvsTestLeases(world)
			store := newEvsTestStore(t)
			test := newEvsSubscribeTest(t, world, leases, store)
			gkm := &recordSubscriptionGkm{GkmClient: world.gkm, refusals: []error{testCase.refusal}}
			test.client.args.Gkm = gkm
			clock := &recordSubscriptionClock{Clock: test.clock, waits: make(chan time.Duration, 2), tick: make(chan time.Time)}
			test.client.clock = clock
			test.client.settings.SubscribeRetryMinWait = 3 * time.Second
			test.client.settings.SubscribeRetryMaxWait = time.Second
			streams, err := NewRecordEvsStreams(&RecordEvsStreamsArgs{Client: test.client, Store: store})
			if err != nil {
				t.Fatal(err)
			}
			guard, stop := context.WithTimeout(t.Context(), 3*time.Second)
			defer stop()
			ctx, cancel := context.WithCancel(guard)
			defer cancel()
			answer := make(chan error, 1)
			go func() {
				lease, err := streams.leaseRepo(ctx, world.repoId)
				lease.Close()
				answer <- err
			}()
			want := testCase.refusal
			if testCase.waits {
				select {
				case delay := <-clock.waits:
					if delay != test.client.settings.SubscribeRetryMaxWait {
						t.Fatalf("first preparation wait was %s, want the configured cap", delay)
					}
				case <-guard.Done():
					t.Fatal("preparation did not reach the retry wait")
				}
				cancel()
				close(clock.tick)
				want = context.Canceled
			}
			select {
			case err := <-answer:
				if !errors.Is(err, want) {
					t.Fatalf("preparation ended with %v, want %v", err, want)
				}
			case <-clock.waits:
				t.Fatal("preparation unexpectedly retried")
			case <-guard.Done():
				t.Fatal("preparation did not end")
			}
			if gkm.reads.Load() != 1 || leases.postCount() != 0 {
				t.Fatal("preparation read another key or posted an EVS lease after its end")
			}
		})
	}
}
