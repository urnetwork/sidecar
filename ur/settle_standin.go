//go:build wasip1 && ur_standin

// For tests of the host with a Go that isn't ours, whose runtime has no hook for a host that can't wait: the goroutines
// are counted, and the host is asked to look again after a while, since the next timer isn't known. No shipped build has
// the tag. A program built so exports ur_start itself, calling StandinStart.

package ur

import (
	"os"
	"runtime"
	"runtime/metrics"
)

// How long until the host looks for a timer that came due.
const standinWakeNanos = 5_000_000

//go:wasmimport ur.rt idle
func rtIdle(due int64)

//go:wasmexport ur_wake
func urWake() {
	settle()
}

// Starts main as the runtime's ur_start does.
func StandinStart(main func()) {
	go func() {
		main()
		os.Exit(0)
	}()
	settle()
}

func settle() {
	samples := []metrics.Sample{{Name: "/sched/goroutines/runnable:goroutines"}}
	for {
		runtime.Gosched()
		metrics.Read(samples)
		if samples[0].Value.Uint64() == 0 {
			break
		}
	}
	rtIdle(standinWakeNanos)
}
