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

// How many bytes the engine allocates for each byte of a file that it compiles, by a measurement of Go's compiler. It
// tells nobody how far it is, so the allocations of this process since the start do, as an estimate.
const compileAllocationFactor = 40

// The thousandths of that which reading the program and its machine code comes to, where nothing is compiled.
const readProgress = 50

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

// Sets progress to the thousandths of expected bytes that this process has allocated since now, up to 990.
func watchAllocations(expected int64, progress *atomic.Int64) *allocationWatch {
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
				progress.Store(min(990, int64(float64(read()-started)*1000/float64(max(1, expected)))))
			}
		}
	}()
	return watch
}

func (self *allocationWatch) end() {
	close(self.done)
	<-self.gone
}
