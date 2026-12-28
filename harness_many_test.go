//go:build !ios_extension && !sidecar_http && !js

// MANY-13 (DESIGN-COMPUTE §53, R-MANY-1, R-MANY-4): 200 agents work on one desktop for 10 minutes, their record this
// device's on a real disk. No limit of the device refuses a call, a tool call waits under 100 ms at the 95th percentile,
// and text keeps streaming (harness_many_export_test.go). External, as record_writer_test.go.
//
// It measures time, so it runs only when asked for, alone on its machine, with the temp directory on the disk to measure:
//
//	UR_TEST_MANY_AGENTS=10m go test -run '^TestHarnessManyAgentsAtWork$' -timeout 30m -v .

package sidecar_test

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

func TestHarnessManyAgentsAtWork(t *testing.T) {
	const agentCount = 200
	asked := os.Getenv("UR_TEST_MANY_AGENTS")
	if asked == "" {
		t.Skip("it measures time for 10 minutes: set UR_TEST_MANY_AGENTS=10m and run it alone")
	}
	duration, err := time.ParseDuration(asked)
	if err != nil || duration <= 0 {
		t.Fatalf("UR_TEST_MANY_AGENTS is no duration: %q", asked)
	}
	world := newTestRecordWorld(t)
	world.clock.AdvanceTo(time.Now())
	device := world.device(true)
	record := (*sidecar.SidecarRecord)(nil)
	many := sidecar.NewHarnessManyForTest(t, func(store sidecar.SidecarStore) *sidecar.SidecarRecord {
		device.store = store
		record = device.open()
		// the record's own loop pushes what the agents write, its clock following the system's
		ctx, stop := context.WithCancel(context.Background())
		var loops sync.WaitGroup
		t.Cleanup(func() {
			stop()
			loops.Wait()
		})
		loops.Go(func() { record.Run(ctx) })
		loops.Go(func() {
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					world.clock.AdvanceTo(time.Now())
				case <-ctx.Done():
					return
				}
			}
		})
		return record
	})
	many.Work(agentCount, duration)
	if err := record.Flush(t.Context()); err != nil {
		t.Error(err)
	}
	device.stateLock.Lock()
	defer device.stateLock.Unlock()
	if len(device.gaps) != 0 || len(device.alarms) != 0 {
		t.Errorf("the record has %d gaps and %d alarms: %v", len(device.gaps), len(device.alarms), device.gaps[:min(3, len(device.gaps))])
	}
}
