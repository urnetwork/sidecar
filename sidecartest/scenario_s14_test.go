//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !js && !ios_extension

package sidecartest_test

// S14 on T2 (§22.7's S14, §3.7's F14; owner decision 816; D-EVS-76, D-SDK-37; EVS1-M5-01; STORAGE-814 T46), under the
// scenario harness and its schema guard, with canaries in every user field the flow writes: each path's directory and
// name, and each content, inline and in a segment. FS-130's world (sidecartest/fault's fs130.go) runs it: D and P are
// Community devices whose store the store indexer I holds, each reaching I's evs engine through its link to I with the
// world's evs handlers serving through the capture, and the reader reads what landed from evs. Then:
//
//   - F14's steps 1 to 7: D's push of a path through I lands, and the reader and P read it;
//   - 3' to 5': I away from D and P, D queues a change of the path, its quiet status "1 change waiting for I" and its
//     read of the path its queued change, while its read of what its cache lacks answers EVS_HOLDER_OFFLINE naming I
//     at once; P queues a change of the same path from the same base;
//   - I back: D's change is delivered once, as one push, and the reader reads it; D's next write, online, lands after
//     it; and P's change, whose base D's passed, ends in PATH_CONFLICT kept against its queue_id with evs_conflict
//     raised, the lost race §11.11's journal settles;
//   - after every step, FI-32 (bound here) and the evs world's checks; at the end, the privacy scan of every evs
//     handler's requests and answers, every object and every Redis key and value, and the schema guard over the
//     stores.
//
// Not here: the sockets Find and the OPEN of evs/store, which the link stands in for (FS-129's world and
// storage_current_remote.go run the held store's real transport), I's hint reaching a reader over its open hints
// stream (FS-129's hints clause, fs129_hints.go), the redial on HolderRetryInterval (the queue's loop's own tests in
// sidecar's evs_queue_deliver_test.go), and T3, which waits for server's sidecart3 to compose a held network store.

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/fault"
)

func TestScenarioS14(t *testing.T) {
	sidecartest.RunScenario(t, &sidecartest.Scenario{Id: "S14", Run: s14Run}, nil)
}

func s14Run(ctx context.Context, run *sidecartest.ScenarioRun) error {
	world := fault.NewFs130World(run.Net, true)
	directory := run.CanaryText("s14 directory name")
	path := directory + "/" + run.CanaryText("s14 file name")
	other := directory + "/" + run.CanaryText("s14 other file name")
	online := run.Canary("s14 online content")
	otherContent := run.Canary("s14 other content")
	// a segment's worth, so the queued change's delivery seals and uploads one
	queued := bytes.Repeat(run.Canary("s14 queued content"), 2*1024)
	raced := run.Canary("s14 raced content")
	later := run.Canary("s14 later content")
	steps := []*fault.Step{
		{Actor: "D", Action: world.Setup},
		// F14's steps 1 to 7
		{Actor: "D", Action: world.Write("D", path, online)},
		{Actor: "P", Action: world.Write("P", other, otherContent)},
		{Actor: "reader", Action: world.World.Verify("reader", path, other)},
		{Actor: "P", Action: world.World.Verify("P", path)},
		// 3' to 5': I away
		{Actor: "check", Action: world.Away("D", "P")},
		{Actor: "D", Action: world.Queue("D", path, queued, 1, sidecar.EvsQueueCommitted, "")},
		{Actor: "D", Action: world.ExpectStatus("D", 1, 0)},
		{Actor: "D", Action: world.ExpectQueuedRead("D", path, queued)},
		{Actor: "D", Action: world.ExpectOffline("D", other)},
		{Actor: "P", Action: world.Queue("P", path, raced, 1, sidecar.EvsQueueConflict, "PATH_CONFLICT")},
		{Actor: "P", Action: world.ExpectStatus("P", 1, 0)},
		// I back
		{Actor: "check", Action: world.Back("D", "P")},
		{Actor: "D", Action: world.Deliver("D")},
		{Actor: "D", Action: world.ExpectStatus("D", 0, 0)},
		{Actor: "check", Action: world.ExpectPosted("D", 2)},
		{Actor: "check", Action: world.ExpectAttempts("D", path, 1)},
		{Actor: "reader", Action: world.World.Verify("reader", path)},
		{Actor: "D", Action: world.Write("D", path, later)},
		{Actor: "P", Action: world.Deliver("P")},
		{Actor: "P", Action: world.ExpectConflicts("P", 1)},
		{Actor: "P", Action: world.ExpectStatus("P", 0, 0)},
		{Actor: "reader", Action: world.World.Verify("reader", path, other)},
	}
	result := fault.Run(ctx, &fault.Schedule{Id: "S14", Steps: steps, Check: world.Checks()}, run.Net)
	if result.Err != nil {
		return fmt.Errorf("%s", result)
	}
	// the scan reads what the evs engines took and said, as well as the stores RunScenario holds it to
	for _, class := range []sidecartest.PrivacyClass{sidecartest.PrivacyClassHandler, sidecartest.PrivacyClassLog} {
		if run.Net.Capture().ItemCount(class) == 0 {
			return fmt.Errorf("the scan read nothing of %s", class)
		}
	}
	return nil
}
