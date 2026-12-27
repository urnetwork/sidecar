//go:build wasip1 && ur_standin

// For a test of this program with a Go that isn't ours (ur/settle_standin.go). No shipped build has the tag.

package main

import (
	"os"
	"runtime"
	"runtime/metrics"
)

// How long until the host looks for a timer that came due.
const standinWakeNanos = 5_000_000

//go:wasmimport ur.rt idle
func rtIdle(due int64)

//go:wasmexport ur_start
func urStart() {
	go func() {
		main()
		os.Exit(0)
	}()
	settle()
}

//go:wasmexport ur_wake
func urWake() {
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
