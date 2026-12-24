//go:build ((darwin && (!ios || macos)) || (linux && !android) || windows) && !ios_extension && !sidecar_http && !sidecar_page

package goappengine

import (
	"math"
	"runtime/debug"
	"runtime/metrics"
	"sync"
	"sync/atomic"
	"time"
)

// The engine tells nobody how far it is with a file, so the allocations of this process since the start do, as an
// estimate. By two measurements of Go's compiler that agree: the bytes allocated for each byte of the file, and the
// thousandths of the time that had gone by then. For another file the pace is uneven, and still only goes up.
var compilePace = []struct{ allocated, progress float64 }{
	{0, 0}, {2.3, 50}, {4.2, 140}, {4.9, 250}, {7.2, 320}, {11.3, 380}, {12.2, 460}, {13.1, 630}, {20.3, 680}, {21.2, 700},
	{22.2, 840}, {22.6, 940}, {27.3, 990},
}

// The thousandths, up to 990, for so many bytes allocated.
func compileProgress(allocated uint64, fileByteCount int) int64 {
	perByte := float64(allocated) / float64(max(1, fileByteCount))
	for i, point := range compilePace[1:] {
		if before := compilePace[i]; perByte < point.allocated {
			return int64(before.progress + (perByte-before.allocated)/(point.allocated-before.allocated)*(point.progress-before.progress))
		}
	}
	return int64(compilePace[len(compilePace)-1].progress)
}

// The heap's own limit is the whole process's, so what sets it while a file is compiled takes turns.
var heapLimitLock sync.Mutex

type heapLimit struct {
	before int64
	set    int64
}

// Compiling leaves several times of what it needs to the collector, which would let the heap double first. This has it
// collect earlier, from byteCount above what the process uses now. A limit that is lower already stays.
func limitHeap(byteCount int64) *heapLimit {
	heapLimitLock.Lock()
	samples := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
	metrics.Read(samples)
	limit := &heapLimit{before: debug.SetMemoryLimit(-1), set: math.MaxInt64}
	if samples[0].Value.Kind() == metrics.KindUint64 && samples[1].Value.Kind() == metrics.KindUint64 {
		limit.set = int64(samples[0].Value.Uint64()-samples[1].Value.Uint64()) + byteCount
	}
	if limit.set < limit.before {
		debug.SetMemoryLimit(limit.set)
	}
	return limit
}

// Puts the limit back, unless somebody else has set one meanwhile, and gives what the compile left to the system.
func (self *heapLimit) end() {
	defer heapLimitLock.Unlock()
	if self.set < self.before && debug.SetMemoryLimit(-1) == self.set {
		debug.SetMemoryLimit(self.before)
	}
	debug.FreeOSMemory()
}

type allocationWatch struct {
	done chan struct{}
	gone chan struct{}
}

// Sets progress by what this process allocates from now on (compileProgress).
func watchAllocations(fileByteCount int, progress *atomic.Int64) *allocationWatch {
	read := func() uint64 {
		samples := []metrics.Sample{{Name: "/gc/heap/allocs:bytes"}}
		metrics.Read(samples)
		if samples[0].Value.Kind() != metrics.KindUint64 {
			return 0
		}
		return samples[0].Value.Uint64()
	}
	watch, started := &allocationWatch{done: make(chan struct{}), gone: make(chan struct{})}, read()
	go func() {
		defer close(watch.gone)
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-watch.done:
				return
			case <-ticker.C:
				progress.Store(compileProgress(read()-started, fileByteCount))
			}
		}
	}()
	return watch
}

func (self *allocationWatch) end() {
	close(self.done)
	<-self.gone
}
