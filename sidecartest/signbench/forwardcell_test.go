//go:build sidecar_signbench_forwardcell && !js

// Observes signing and checking while the tested Forwarder holds a representative state under its
// Apple settings. This is a surrogate process, separate from the standalone and native tunnel runs.
package signbench

import (
	"encoding/json"
	"runtime"
	"runtime/debug"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/forwardcell"
)

// One sampling point with process-wide Go allocator counters.
type forwardCellSample struct {
	Phase         string `json:"phase"`
	HeapAlloc     uint64 `json:"heap_alloc_bytes"`
	HeapInuse     uint64 `json:"heap_inuse_bytes"`
	StackInuse    uint64 `json:"stack_inuse_bytes"`
	RuntimeMemory uint64 `json:"sys_minus_heap_released_bytes"`
}

// The existing Apple admission configuration, state and independent signature observations.
type forwardCellReading struct {
	Target               measurementTarget                 `json:"target"`
	Settings             measurementSettings               `json:"measurement_settings"`
	Round                int                               `json:"round"`
	DeviceCount          int                               `json:"devices"`
	GoMemoryLimit        int64                             `json:"go_memory_limit_bytes"`
	CompileMemoryCap     int64                             `json:"compile_memory_cap_bytes"`
	CompileHeapCeiling   int64                             `json:"compile_heap_ceiling_bytes"`
	CompileRowsFactor    int64                             `json:"compile_rows_factor"`
	CompileHeadFactor    int64                             `json:"compile_head_factor"`
	CompileStateFactor   int64                             `json:"compile_state_factor"`
	CompileOverheadBytes int64                             `json:"compile_overhead_bytes"`
	CompileEstimate      int64                             `json:"compile_estimate_bytes"`
	CompileAdmission     sidecar.ForwarderCompileAdmission `json:"compile_admission"`
	CompileCount         uint64                            `json:"compile_count"`
	CompileErrorCount    uint64                            `json:"compile_error_count"`
	CompileRefusedCount  uint64                            `json:"compile_refused_count"`
	CompileAlarms        []string                          `json:"compile_alarms"`
	RowsBytes            int64                             `json:"rows_bytes"`
	HeadBytes            int64                             `json:"head_bytes"`
	TailBytes            int64                             `json:"tail_bytes"`
	StateBytes           int64                             `json:"held_state_bytes"`
	Samples              []forwardCellSample               `json:"forwarding_heap_samples"`
	SigningOperations    []operationReading                `json:"signing_operations,omitempty"`
	SigningUnavailable   string                            `json:"signing_unavailable,omitempty"`
}

// Reads the existing fixture's memory checkpoints, then times signatures with the handed state held.
func measureForwardCell(t *testing.T, deviceCount int) forwardCellReading {
	t.Helper()
	settings := defaultMeasurementSettings()
	operations, _ := benchOperations(t, settings.BodyByteCount)
	forwarderSettings := sidecar.DefaultForwarderSettings(sidecar.ForwarderHostApple)
	network, err := forwardcell.NewNetwork(deviceCount, nil)
	if err != nil {
		t.Fatal(err)
	}
	reading := forwardCellReading{
		Target:               benchTarget(),
		Settings:             settings,
		DeviceCount:          deviceCount,
		GoMemoryLimit:        debug.SetMemoryLimit(-1),
		CompileMemoryCap:     forwarderSettings.CompileMemoryMaxByteCount,
		CompileHeapCeiling:   forwarderSettings.CompileHeapCeilingByteCount,
		CompileRowsFactor:    forwarderSettings.CompileEstimateRowsFactor,
		CompileHeadFactor:    forwarderSettings.CompileEstimateHeadFactor,
		CompileStateFactor:   forwarderSettings.CompileEstimateStateFactor,
		CompileOverheadBytes: forwarderSettings.CompileEstimateOverheadByteCount,
	}
	var stateLock sync.Mutex
	samples := []forwardCellSample{}
	record := func(phase string) runtime.MemStats {
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		stateLock.Lock()
		samples = append(samples, forwardCellSample{
			Phase:         phase,
			HeapAlloc:     stats.HeapAlloc,
			HeapInuse:     stats.HeapInuse,
			StackInuse:    stats.StackInuse,
			RuntimeMemory: stats.Sys - stats.HeapReleased,
		})
		stateLock.Unlock()
		return stats
	}
	run, err := network.Start(t.Context(), &forwardcell.RunArgs{
		Settings: forwarderSettings,
		HeapInUse: func() int64 {
			return int64(min(record("admission").HeapInuse, uint64(1<<63-1)))
		},
		Sample: func() { record("head_read_or_state_handoff") },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer run.Close()
	result, err := run.Compile(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	reading.CompileEstimate = result.EstimateByteCount
	reading.CompileAdmission = result.Admission
	reading.CompileCount = result.CompileCount
	reading.CompileErrorCount = result.CompileErrorCount
	reading.CompileRefusedCount = result.CompileRefusedCount
	reading.CompileAlarms = result.Alarms
	reading.RowsBytes = result.RowsByteCount
	reading.HeadBytes = result.HeadByteCount
	reading.TailBytes = result.TailByteCount
	reading.StateBytes = result.StateByteCount
	if result.State == nil {
		reading.SigningUnavailable = "the forwarding compile handed no state"
		if result.CompileErrorCount != 0 {
			t.Errorf("forwarding fixture did not compile: %v", result.Alarms)
		}
	} else {
		record("held_state_before_signatures")
		for _, operation := range operations {
			switch operation.name {
			case "double.sign", "double.verify":
				reading.SigningOperations = append(reading.SigningOperations, measureOperation(t, settings, operation))
			}
		}
		record("held_state_after_signatures")
		runtime.KeepAlive(result.State)
	}
	stateLock.Lock()
	reading.Samples = append([]forwardCellSample{}, samples...)
	stateLock.Unlock()
	return reading
}

// The two forwarding shapes match the existing live-heap and large compile fixtures.
func TestSignBenchForwardCell(t *testing.T) {
	for round := 1; round <= 2; round++ {
		for _, deviceCount := range []int{1_000, 3_000} {
			reading := measureForwardCell(t, deviceCount)
			reading.Round = round
			data, err := json.Marshal(reading)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("SIGNBENCH_FORWARDCELL %s", data)
		}
	}
}
