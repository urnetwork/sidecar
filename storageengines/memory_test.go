//go:build !js

package storageengines

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"runtime"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The live heap once what is garbage now is collected, a finalizer's included.
func liveHeapByteCount() int64 {
	runtime.GC()
	runtime.GC()
	stats := &runtime.MemStats{}
	runtime.ReadMemStats(stats)
	return int64(stats.HeapAlloc)
}

// The largest heap in use while act runs, read every few milliseconds.
func peakHeapByteCount(act func()) int64 {
	done := make(chan struct{})
	peak := make(chan int64)
	go func() {
		highest := uint64(0)
		stats := &runtime.MemStats{}
		for {
			runtime.ReadMemStats(stats)
			highest = max(highest, stats.HeapAlloc)
			select {
			case <-done:
				peak <- int64(highest)
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}()
	act()
	close(done)
	return <-peak
}

// A phone holds the free plan's storage in the app's own process (owner decision 1148). What it keeps in memory doesn't grow
// with what is stored: after 32 MiB written and read it holds at most 8 MiB more than idle, the size of its caches among
// them. The peaks are printed for the release's table and not judged, since the test's own servers run in the process too.
func TestAPhonesStorageKeepsLittleInMemory(t *testing.T) {
	const growthCeiling = 8 << 20
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	defer net.Close()
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}
	networkId := sidecar.NewId()
	api.SetPersonalOwner(networkId, sidecar.NewId())
	// a read of 16 MiB has the store's limits too, by this clock
	defer passTestTimeAt(ctx, net, restoreTestSecond)()

	phone := newTestIslandOn(t, ctx, net, networkId, "phone", nil)
	phone.startNetwork()
	created, err := phone.evs().CreateRepo(ctx, &sidecar.EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err != nil {
		t.Fatal(err)
	}
	repo := phone.evs().Repo(created.RepoId())
	idle := liveHeapByteCount()

	// 16 files of 1 MiB and one of 16 MiB, of bytes that don't compress
	sizes := map[string]int64{"large": 16 << 20}
	for i := range 16 {
		sizes[fmt.Sprintf("file %d", i)] = 1 << 20
	}
	writePeak := peakHeapByteCount(func() {
		for path, size := range sizes {
			content := io.LimitReader(rand.NewChaCha8([32]byte{byte(len(path)), byte(size >> 20)}), size)
			if _, err := repo.Write(ctx, &sidecar.EvsWriteArgs{Path: path, Content: content, Size: size}); err != nil {
				t.Errorf("%s: %v", path, err)
				return
			}
		}
	})
	written := liveHeapByteCount()
	readPeak := peakHeapByteCount(func() {
		for path, size := range sizes {
			count := &countingWriter{}
			if _, err := repo.ReadHead(ctx, &sidecar.EvsReadArgs{Path: path, Fresh: true}, count); err != nil || count.byteCount != size {
				t.Errorf("%s reads %d bytes: %v", path, count.byteCount, err)
				return
			}
		}
	})
	read := liveHeapByteCount()

	mib := func(byteCount int64) string { return fmt.Sprintf("%.1f MiB", float64(byteCount)/(1<<20)) }
	t.Logf("[storage-mem] idle %s, written %s (peak %s), read %s (peak %s)", mib(idle), mib(written), mib(writePeak), mib(read), mib(readPeak))
	if growth := max(written, read) - idle; growthCeiling < growth {
		t.Errorf("the storage keeps %s more than idle", mib(growth))
	}
}

// Counts what is written to it.
type countingWriter struct {
	byteCount int64
}

func (self *countingWriter) Write(p []byte) (int, error) {
	self.byteCount += int64(len(p))
	return len(p), nil
}
