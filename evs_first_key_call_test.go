//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// A call that waits for a repo's first key.

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// A person opens a file in the app in the seconds between the log's giving their device the repo and the first key's
// coming (FIND-2): the call is made again once the key came, and past the bound it says what is waited for. A call that
// fails with a key held is made once, whatever its failure, since it may have written.
func TestEvsCallWithFirstKeyWaitsForTheKey(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	config := publisher.writer.world.config
	keyless := func(name string) (*EvsClient, *evsTestFirstKeyGkm, Id) {
		func() {
			config.stateLock.Lock()
			defer config.stateLock.Unlock()
			config.readers = append(config.readers, evsTestId(name))
		}()
		device, gkm := newEvsTestDevice(t, publisher, name), newEvsTestFirstKeyGkm()
		client := device.test.client
		client.args.Gkm = gkm
		client.clock = evsTestStillClock{}
		client.settings = DefaultEvsSettings()
		return client, gkm, device.engine.mount.RepoId
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	client, keys, repoId := keyless("a phone")
	calls := 0
	open := func() error {
		calls += 1
		_, err := client.args.Gkm.CurrentRepoKey(ctx, repoId)
		return err
	}
	ended := make(chan error, 1)
	go func() { ended <- client.CallWithFirstKey(ctx, repoId, open) }()
	// the call's own ask, then the wait's
	for range 2 {
		select {
		case <-keys.asked:
		case err := <-ended:
			t.Fatalf("the call ended before the key came: %v", err)
		}
	}
	keys.take()
	if err := <-ended; err != nil || calls != 2 {
		t.Errorf("the call once the key came: %v, made %d times", err, calls)
	}

	calls = 0
	refused := fmt.Errorf("%w: the service did not answer", ErrGkmUnavailable)
	if err := client.CallWithFirstKey(ctx, repoId, func() error { calls += 1; return refused }); !errors.Is(err, refused) || calls != 1 {
		t.Errorf("a call that fails with the key held: %v, made %d times", err, calls)
	}

	// no key can come from a store that is away: the person is told of the store at once, with no wait for a key
	client, _, repoId = keyless("a phone whose store is away")
	calls = 0
	away := fmt.Errorf("%w: no generation of the repo is held: %w", ErrGkmUnavailable, &EvsHolderOfflineError{Holder: "nas", Err: ErrStorageHolderOffline})
	if err := client.CallWithFirstKey(ctx, repoId, func() error { calls += 1; return away }); err != away || calls != 1 {
		t.Errorf("a call with the store away: %v, made %d times", err, calls)
	}

	client, _, repoId = keyless("a slow phone")
	client.clock = clockOrReal(nil)
	client.settings.FirstKeyTimeout = time.Millisecond
	calls = 0
	if err := client.CallWithFirstKey(ctx, repoId, open); !errors.Is(err, ErrEvsFirstKeyWaits) || !errors.Is(err, ErrGkmUnavailable) || calls != 1 {
		t.Errorf("a call with no key past the bound: %v, made %d times", err, calls)
	}
}
