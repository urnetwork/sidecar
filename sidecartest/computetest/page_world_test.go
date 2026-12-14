//go:build !js && !ios_extension && !sidecar_http

// Go-driven cases for the CTEST-M13-07 Node page fixture. The model file
// and the page host are synthetic. The downloader and open guard are real.
package computetest

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
)

// Pulls through the page's frame and checks the progress shown to the person.
func pullPageModel(t *testing.T, world *PageWorld, first int, last int, wantError string) {
	t.Helper()
	var doneChunkCounts []int
	err := world.call("download", nil, nil, func(update pageProgress) {
		if update.ChunkCount != 4 || update.ByteCount != int64(len(pageModelFixture)) || !update.OpenRefused {
			t.Fatalf("invalid page download progress: %+v", update)
		}
		if update.DoneByteCount != min(int64(len(pageModelFixture)), int64(update.DoneChunkCount*pageChunkByteCount)) {
			t.Fatalf("incorrect byte progress: %+v", update)
		}
		doneChunkCounts = append(doneChunkCounts, update.DoneChunkCount)
	})
	if wantError == "" && err != nil || wantError != "" && (err == nil || err.Error() != wantError) {
		t.Fatalf("download error = %v, want %q", err, wantError)
	}
	var expected []int
	for count := first; count <= last; count++ {
		expected = append(expected, count)
	}
	if !slices.Equal(doneChunkCounts, expected) {
		t.Fatalf("page progress = %v, want %v", doneChunkCounts, expected)
	}
}

// Verifies only the first unverified chunk and its successors were requested.
func requirePageChunkRequests(t *testing.T, world *PageWorld, expected ...int) {
	t.Helper()
	requests, unexpected := world.api.requests()
	if !slices.Equal(requests, expected) || len(unexpected) != 0 {
		t.Fatalf("chunk requests = %v, want %v; unexpected requests = %v", requests, expected, unexpected)
	}
}

// Checks whether the fake engine obtained a checked file, without exposing
// model bytes to the frame.
func requirePageModelOpen(t *testing.T, world *PageWorld, whole bool) {
	t.Helper()
	var byteCount int64
	err := world.call("open-model", nil, &byteCount, nil)
	if whole {
		if err != nil || byteCount != int64(len(pageModelFixture)) || world.modelLoads != 1 {
			t.Fatalf("engine load: %d bytes, %d opens, %v", byteCount, world.modelLoads, err)
		}
	} else if err == nil || err.Error() != "model_not_whole" || world.modelLoads != 0 {
		t.Fatalf("partial model load: %d opens, %v", world.modelLoads, err)
	}
}

// A short response leaves the previous verified chunk. The same page resumes
// on the first missing chunk, with visible byte and chunk progress.
func TestPageDownloadResumesAfterConnectionDrop(t *testing.T) {
	world := NewPageWorld(t)
	world.api.setFaults(1, -1)
	pullPageModel(t, world, 0, 1, "download_unavailable")
	requirePageModelOpen(t, world, false)
	world.api.setFaults(-1, -1)
	pullPageModel(t, world, 1, 4, "")
	requirePageModelOpen(t, world, true)
	requirePageChunkRequests(t, world, 0, 1, 1, 2, 3)
}

// A new Node process and download host resume a partial file from disk while
// the host environment requests four processors.
func TestPageDownloadResumesAfterReload(t *testing.T) {
	t.Setenv("GOMAXPROCS", "4")
	world := NewPageWorld(t)
	world.api.setFaults(2, -1)
	pullPageModel(t, world, 0, 2, "download_unavailable")
	world.Reload()
	requirePageModelOpen(t, world, false)
	world.api.setFaults(-1, -1)
	pullPageModel(t, world, 2, 4, "")
	requirePageModelOpen(t, world, true)
	requirePageChunkRequests(t, world, 0, 1, 2, 2, 3)
}

// One altered chunk is fetched again, earns no progress of its own and
// cannot reach the engine before the entire checked file is marked whole.
func TestPageDownloadRefetchesAlteredChunk(t *testing.T) {
	world := NewPageWorld(t)
	world.api.setFaults(-1, 1)
	requirePageModelOpen(t, world, false)
	pullPageModel(t, world, 0, 4, "")
	requirePageModelOpen(t, world, true)
	requirePageChunkRequests(t, world, 0, 1, 1, 2, 3)
}

// The synthetic host capabilities exercise the page's desktop model offer
// and the distinct alternatives shown without WebGPU or enough memory.
func TestPageExplainsWhyADeviceCannotUseTheLocalModel(t *testing.T) {
	world := NewPageWorld(t)
	type device struct {
		WebGpu    bool
		MemoryGib int
	}
	type offer struct{ Model, Reason, Alternative string }
	for _, fixture := range []struct {
		device device
		want   offer
	}{
		{device: device{WebGpu: true, MemoryGib: 16}, want: offer{Model: "local-gemma-4-e2b-off"}},
		{device: device{MemoryGib: 16}, want: offer{Reason: "webgpu-unavailable", Alternative: "desktop-app"}},
		{device: device{WebGpu: true, MemoryGib: 2}, want: offer{Reason: "insufficient-memory", Alternative: "desktop-app"}},
	} {
		var seen offer
		if err := world.call("probe", fixture.device, &seen, nil); err != nil || seen != fixture.want {
			t.Fatalf("page offer for %+v = %+v, %v; want %+v", fixture.device, seen, err, fixture.want)
		}
	}
}

// No classifier decision reaches the fake engine before a passing bench.
// The page asks for the person after an absent or failing bench result.
func TestPageClassifierWaitsForPassingBench(t *testing.T) {
	world := NewPageWorld(t)
	classifications := 0
	world.host = func(ctx context.Context, method string, request json.RawMessage) (any, error) {
		if method != "classify" || string(request) != `"fixture action"` {
			return nil, fmt.Errorf("unexpected classifier request %s %s", method, request)
		}
		classifications++
		return "classified", nil
	}
	check := func(want string, wantClassifications int) {
		t.Helper()
		var answer string
		if err := world.call("classify", "fixture action", &answer, nil); err != nil || answer != want || classifications != wantClassifications {
			t.Fatalf("classify = %q, %v, calls %d; want %q, calls %d", answer, err, classifications, want, wantClassifications)
		}
	}
	check("person-required", 0)
	if err := world.call("classifier-bench", false, nil, nil); err != nil {
		t.Fatal(err)
	}
	check("person-required", 0)
	if err := world.call("classifier-bench", true, nil, nil); err != nil {
		t.Fatal(err)
	}
	check("classified", 1)
}
