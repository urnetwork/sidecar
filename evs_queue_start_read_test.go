//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The write queue of a device whose network's log has yet to be read: not at all since a restart
// (config_client_start_read.go), or not to the entry a new key was made at (gkm_pin_wait.go).

package sidecar

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
)

// A key client that waits for the log of its own device before it names a key to write with, as GkmGroupClient does.
type evsStartReadTestGkm struct {
	GkmClient
	awaitStartRead func(ctx context.Context) error
}

// Waits for the device's own log first.
func (self *evsStartReadTestGkm) EnsureWritable(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	if err := self.awaitStartRead(ctx); err != nil {
		return nil, err
	}
	return self.GkmClient.EnsureWritable(ctx, repoId)
}

// A device that restarts takes what a person writes before its log is read: with the store's holder away, and with the
// holder there but the log not to be read to its end yet, whether or not a change was waiting before the restart. No round
// that ends so counts against a change, however many there are, and once the log is read each lands once and in the order
// made.
func TestEvsQueueTakesChangesBeforeARestartReadsItsLog(t *testing.T) {
	for _, test := range []struct{ holderAway, kept bool }{{holderAway: true, kept: true}, {holderAway: true, kept: false}, {holderAway: false, kept: true}, {holderAway: false, kept: false}} {
		world := newTestConfigClientWorld(t)
		world.publish()
		settings := DefaultConfigClientSettings()
		client := world.client(settings)
		world.caughtUp(client)
		client.Close()

		writer := newEvsQueueTestWriter(t)
		writer.commit(t, "out/seed.txt", []byte("seed"))
		queueIds := []Id{}
		writer.holder.goAway()
		if test.kept {
			queueIds = append(queueIds, writer.queue(t, "out/a.txt", []byte("a"), 1, nil))
		}

		log, waits := &testAwayProjection{testConfigProjection: world.projection, err: errors.New("a base's head waits for its key")}, ErrConfigStartUnread
		if test.holderAway {
			log.err, waits = &EvsHolderOfflineError{HolderId: writer.holder.holderId, Holder: "desk", Err: ErrStorageHolderOffline}, ErrEvsHolderOffline
		}
		restarted := world.clientWith(settings, func(args *ConfigClientArgs) { args.Projection = log })
		defer restarted.Close()
		// it has been out of reach for longer than a start may take
		world.clock.Advance(settings.StartReadTimeout)
		device := &Sidecar{settings: DefaultSidecarSettings(), clock: RealClock{}}
		device.authorities.authority = &ConfigAuthority{client: restarted}
		args := writer.test.client.args
		args.Gkm = &evsStartReadTestGkm{GkmClient: args.Gkm, awaitStartRead: device.awaitStartRead}
		writer.restart(t)
		if !test.holderAway {
			writer.holder.comeBack()
		}

		queueIds = append(queueIds, writer.queue(t, "out/b.txt", []byte("b"), len(queueIds)+1, nil))
		evs := writer.test.client
		for round := range evs.settings.QueueFailureCount + 1 {
			if err := evs.DeliverQueue(t.Context()); !errors.Is(err, waits) {
				t.Fatalf("%+v: round %d before the log is read: %v", test, round, err)
			}
		}
		for _, queueId := range queueIds {
			if entry := writer.entry(t, queueId); entry.State != EvsQueueWaiting {
				t.Errorf("%+v: before the log is read the change of %q is %s %s", test, entry.Paths, entry.State, entry.Code)
			}
		}

		if test.holderAway {
			writer.holder.comeBack()
		}
		log.back.Store(true)
		if err := restarted.CatchUp(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := evs.DeliverQueue(t.Context()); err != nil {
			t.Fatalf("%+v: the round once the log is read: %v", test, err)
		}
		writer.requireCommittedOnceInOrder(t, queueIds...)
	}
}

// A key client whose device's log does not reach the entry a key was made at while behind is set.
type evsLogBehindTestGkm struct {
	GkmClient
	behind atomic.Bool
}

// The key client's answer past its wait.
func (self *evsLogBehindTestGkm) EnsureWritable(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	if self.behind.Load() {
		return nil, &GkmLogBehindError{Needs: 22, Read: 21, Cause: errors.New("api did not answer"), ahead: ErrGkmAuthAhead}
	}
	return self.GkmClient.EnsureWritable(ctx, repoId)
}

// What a person writes while this device cannot read the entry a new key was made at is kept, however many rounds end so,
// and lands once the log is read.
func TestEvsQueueKeepsAChangeWhileItsLogIsBehindAKey(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.commit(t, "out/seed.txt", []byte("seed"))
	args := writer.test.client.args
	keys := &evsLogBehindTestGkm{GkmClient: args.Gkm}
	args.Gkm = keys
	writer.restart(t)
	keys.behind.Store(true)

	queueId := writer.queue(t, "out/a.txt", []byte("a"), 1, nil)
	evs := writer.test.client
	for round := range evs.settings.QueueFailureCount + 1 {
		if err := evs.DeliverQueue(t.Context()); !errors.Is(err, ErrGkmAuthAhead) {
			t.Fatalf("round %d before the entry is read: %v", round, err)
		}
	}
	if entry := writer.entry(t, queueId); entry.State != EvsQueueWaiting {
		t.Fatalf("before the entry is read the change is %s %s", entry.State, entry.Code)
	}

	keys.behind.Store(false)
	if err := evs.DeliverQueue(t.Context()); err != nil {
		t.Fatalf("the round once the entry is read: %v", err)
	}
	writer.requireCommittedOnceInOrder(t, queueId)
}
