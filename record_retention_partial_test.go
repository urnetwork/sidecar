//go:build !js && !ios_extension && !sidecar_http

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// End the pass as soon as the completed erasure retires its journal.
type testRetentionCompletedStore struct {
	sidecar.SidecarStore
	cancel context.CancelFunc
}

func (self *testRetentionCompletedStore) Remove(name string) error {
	err := self.SidecarStore.Remove(name)
	if err == nil && strings.HasPrefix(name, "erase/") {
		self.cancel()
	}
	return err
}

// A failed final mark returns the successful batch, leaves it effective
// and does not report the pass as finished.
func TestRecordRetentionFinalMarkPartialPass(t *testing.T) {
	world := newTestRecordWorld(t)
	device, _ := world.eraserDevice()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	device.store = &testRetentionCompletedStore{SidecarStore: device.store, cancel: cancel}
	record := device.open()
	testRetentionSet(t, record, &sidecar.RecordRetentionSetArgs{
		LogId: world.vaultId, Class: sidecar.RecordClassCoordination, KeepDays: 1, Confirmed: true,
	})
	note := testRecordAppend(t, record, testRecordNote(nil, "completed")).EntryId
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(2 * testRetentionDay)
	pass, err := record.Retention().Expire(ctx, &sidecar.RecordRetentionExpireArgs{LogId: world.vaultId})
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "final archive policies") ||
		pass == nil || len(pass.Erasures) != 1 || !slices.Equal(pass.Expired, []sidecar.Id{note}) || pass.Archived != nil {
		t.Fatalf("lost partial result: %+v, %v", pass, err)
	}
	entry, ok := record.Reader().Entry(world.vaultId, note)
	if !ok || entry.State != sidecar.RecordEntryExpired || entry.Body != nil {
		t.Fatal("completed expiry lost after final mark failure")
	}
	retry, err := record.Retention().Expire(t.Context(), &sidecar.RecordRetentionExpireArgs{LogId: world.vaultId})
	if err != nil || len(retry.Expired) != 0 || len(retry.Erasures) != 0 {
		t.Fatalf("retry repeated the completed batch: %+v, %v", retry, err)
	}
}
