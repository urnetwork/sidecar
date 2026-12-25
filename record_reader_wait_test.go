//go:build !js && !ios_extension && !sidecar_http

package sidecar

// A record read that waits for another no longer than its context.

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A sync and a body fetch wait for the log's other read no longer than their context allows. A session's first prompt
// gives its program's record 10 seconds, and in a vault with 2,000 runs to read it waited out the whole read (TEE-2).
func TestRecordReaderWaitEndsWithItsContext(t *testing.T) {
	eraser, log, _ := testRunEntriesReader(t)
	reader := eraser.record.reader
	reads := map[string]func(ctx context.Context) error{
		"sync": func(ctx context.Context) error { return reader.Sync(ctx, log.logId) },
		"body fetch": func(ctx context.Context) error {
			_, err := reader.fetchBodies(ctx, log.logId, recordBodySelection{})
			return err
		},
	}
	log.syncLock.Lock()
	for name, read := range reads {
		ctx, cancel := context.WithCancel(t.Context())
		ended := make(chan error, 1)
		go func() { ended <- read(ctx) }()
		cancel()
		select {
		case err := <-ended:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("a %s beside another read ended with %v", name, err)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("a %s outlived its context, waiting for another read", name)
		}
	}
	log.syncLock.Unlock()

	// what stopped waiting left the lock free
	if err := log.lockSync(t.Context()); err != nil {
		t.Fatal(err)
	}
	log.syncLock.Unlock()
}
