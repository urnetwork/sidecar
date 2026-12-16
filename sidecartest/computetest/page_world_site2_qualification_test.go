//go:build !js && !ios_extension && !sidecar_http

package computetest

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"testing"
)

// A 503 on the fixture's chunk route leaves only checked chunks. The same
// Node/Wasm page reuses them and opens exactly the original pinned model.
func TestPageDownloadResumesAfterModelApiUnavailable(t *testing.T) {
	seedText, set := os.LookupEnv("SIDECAR_E2E_SEED")
	if !set {
		seedText = "0"
	}
	seed, err := strconv.ParseUint(seedText, 10, 64)
	if err != nil || strconv.FormatUint(seed, 10) != seedText {
		t.Fatal("the Node transfer needs a canonical decimal seed")
	}
	world := NewPageWorld(t)
	worker, download, cache := world.worker, world.download, world.cachePath
	file := *world.file
	if file.Sha256 != fmt.Sprintf("%x", sha256.Sum256([]byte(pageModelFixture))) ||
		file.IndexSha256 != fmt.Sprintf("%x", sha256.Sum256(world.api.index.Bytes())) || file.ByteCount != int64(len(pageModelFixture)) {
		t.Fatal("the model and chunk index pins must name the original fixture bytes")
	}

	missing := 1 + int(seed%3)
	world.api.setUnavailableChunk(missing)
	pullPageModel(t, world, 0, missing, "download_unavailable")
	requirePageModelOpen(t, world, false)
	requests := make([]int, missing+1)
	for chunk := range requests {
		requests[chunk] = chunk
	}
	requirePageChunkRequests(t, world, requests...)
	faults := world.api.setUnavailableChunk(-1)
	if faults != 1 {
		t.Fatalf("the interrupted route returned %d unavailable responses, want one", faults)
	}

	pullPageModel(t, world, missing, world.api.index.ChunkCount(), "")
	requirePageModelOpen(t, world, true)
	for chunk := missing; chunk < world.api.index.ChunkCount(); chunk++ {
		requests = append(requests, chunk)
	}
	requirePageChunkRequests(t, world, requests...)
	if world.worker != worker || world.download != download || world.cachePath != cache ||
		world.file.InferManifestFile != file.InferManifestFile || world.file.IndexSha256 != file.IndexSha256 {
		t.Fatal("recovery must use the same page, cache, and pinned model")
	}
	t.Logf(`SIDECAR_E2E_SITE2_TRANSFER {"seed":%q,"faults":%d,"chunk":%d,"status":%d,"bytes":%d,"model_sha256":%q,"index_sha256":%q}`,
		seedText, faults, missing, http.StatusServiceUnavailable, file.ByteCount, file.Sha256, file.IndexSha256)
}
