//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
)

// Only Write and ReadQueued produce the queue record and the returned metadata.
// The read callback lets the same cases exercise a caller's method directly.
func testStorageReadQueueContent(t *testing.T, read func(*EvsRepo, context.Context, *EvsReadArgs, io.Writer, bool) (*EvsFileInfo, *int64, error)) {
	t.Helper()
	writer := newEvsTestWriter(t)
	holder := newStorageCurrentRemoteTestHolder(t, writer.server)
	device := newStorageCurrentRemoteTestDevice(t, holder, newTestArmedClock())
	handle := storageCurrentRemoteTestUse(t, writer.test, device)
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)

	const path = "docs/queued.txt"
	want := []byte("queued content\n")
	result, err := writer.write(t, path, want)
	if err != nil || result == nil || result.Queued == nil || result.Queued.Count != 1 ||
		result.Queued.QueueId == (Id{}) || result.Version != 0 || result.PushId != (Id{}) {
		t.Fatalf("offline write did not queue a single change: %+v, %v", result, err)
	}
	checkQueue := func() {
		t.Helper()
		status, err := writer.test.client.QueueStatus()
		if err != nil || status == nil || status.Count != 1 || status.HolderId == nil || *status.HolderId != holder.holderId {
			t.Fatalf("queue status: %+v, %v", status, err)
		}
		entry, ok, err := writer.repo.QueuedVersion(nil, path)
		if err != nil || !ok || entry == nil || *entry != *result.Queued {
			t.Fatalf("queued version: %+v, %v, %v", entry, ok, err)
		}
	}
	checkQueue()
	if holder.dialCount() == 0 {
		t.Fatal("the setup write never attempted the in-process holder")
	}
	waited := len(writer.test.clock.waited())
	args := &EvsReadArgs{Path: path, MaxByteCount: int64(len(want)), NoWait: true, Provenance: true}
	checkContent := func(info *EvsFileInfo, out *bytes.Buffer, err error) {
		t.Helper()
		if err != nil || info == nil || info.Path != path || info.Queued == nil || *info.Queued != *result.Queued ||
			info.Version != 0 || info.Offline != nil || info.Size != uint64(len(want)) || !bytes.Equal(out.Bytes(), want) {
			t.Fatalf("queued content: %+v, %d bytes, %v", info, out.Len(), err)
		}
	}
	var out bytes.Buffer
	info, err := writer.repo.ReadQueued(t.Context(), args, &out)
	checkContent(info, &out, err)

	out.Reset()
	info, count, err := read(writer.repo, t.Context(), args, &out, true)
	checkContent(info, &out, err)
	if count == nil || *count != 0 {
		t.Fatal("successful local queued content must have a measured zero")
	}

	out.Reset()
	short := *args
	short.MaxByteCount--
	_, count, err = read(writer.repo, t.Context(), &short, &out, true)
	if !errors.Is(err, ErrEvsReadTooLarge) || out.Len() != 0 || count != nil {
		t.Fatalf("queued size refusal: %d bytes, report %v, %v", out.Len(), count, err)
	}

	stop := errors.New("stop copying queued content")
	fail := testStorageQueueOutput(func([]byte) (int, error) { return 0, stop })
	_, count, err = read(writer.repo, t.Context(), args, fail, true)
	if !errors.Is(err, stop) || count != nil {
		t.Fatalf("failed output: report %v, %v", count, err)
	}

	// Republish even the same handle during the copy, after ReadQueued's
	// snapshot. Keep the normal read result while declining the measurement.
	out.Reset()
	swapped := false
	switchEndpoint := testStorageQueueOutput(func(p []byte) (int, error) {
		if !swapped {
			if err := writer.test.client.SetStoreEndpoint(handle.Evs()); err != nil {
				return 0, err
			}
			swapped = true
		}
		return out.Write(p)
	})
	info, count, err = read(writer.repo, t.Context(), args, switchEndpoint, true)
	checkContent(info, &out, err)
	if !swapped || count != nil {
		t.Fatalf("endpoint replacement during output: swapped %v, report %v", swapped, count)
	}

	out.Reset()
	info, count, err = read(writer.repo, t.Context(), args, &out, true)
	checkContent(info, &out, err)
	if count == nil || *count != 0 {
		t.Fatal("a new read on the stable endpoint must recover the measured zero")
	}
	checkQueue()
	if len(writer.test.clock.waited()) != waited || holder.dialCount() != 0 {
		t.Fatal("queued reads waited or dialed the holder")
	}
	if routes, _, _ := holder.seen(); len(routes) != 0 {
		t.Fatalf("holder saw %d HTTP requests", len(routes))
	}
}

type testStorageQueueOutput func([]byte) (int, error)

func (write testStorageQueueOutput) Write(p []byte) (int, error) {
	return write(p)
}

func TestStorageReadQueueContent(t *testing.T) {
	testStorageReadQueueContent(t, func(repo *EvsRepo, ctx context.Context, args *EvsReadArgs, out io.Writer, queued bool) (*EvsFileInfo, *int64, error) {
		info, observation, err := repo.observeStorageRead(ctx, args, out, queued)
		return info, observation.meteredBytes(), err
	})
}
