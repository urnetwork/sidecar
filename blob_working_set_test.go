//go:build !js && !ios_extension

// Blobs' working set (blob.go; R-EVS-14; §11's evs working set row: never a whole file, segment or delta base over
// 1 MiB in RAM, and at most 4 MiB in the iOS app process, §18.4; owner decisions 814 and 815): 64 MiB written and read
// back through blobs on one budget, on a sealed store on disk, holds the budget and about three chunks past it, and the
// same through blobs whose budget takes every byte holds all 64 MiB, which is how the probe shows a blob that keeps
// everything in memory. It streams through files, which js has none of.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"hash"
	"io"
	"runtime"
	"testing"
)

// What blobs on a budget hold past it: at the move to the store, the budget full, the store's two buffers of the chunk
// it seals (state_seal.go), two chunks, ReadFrom reading straight into the blob's own; and a third for the store's and
// the probe's small holdings, which load moves by tens of KiB. Measured at two chunks and 14 to 16 KiB, in nine runs
// (2026-11-30).
const blobTestWorkingSetSlack = 3 * blobChunkByteCount

// 64 MiB through blobs on one budget, as a read's ranges and results are: twelve small blobs of 40 KiB written a piece
// at a time, which the budget keeps in memory, and one of the rest copied from a source that holds nothing (ReadFrom),
// which outgrows what the budget has left and goes to the store; then each read back, the large one through a reader
// a piece at a time from offsets no chunk starts at. Under DeltaBaseMemoryByteCount's 1 MiB the heap grows by at most
// the budget and blobTestWorkingSetSlack; under a budget that takes all 64 MiB it grows by at least half of them.
func TestBlobWorkingSetStaysUnderItsBudget(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	backend, err := NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	store := storeOf(t, instance, testNetworkId, evsComponentName)
	budgetByteCount := DefaultEvsSettings().DeltaBaseMemoryByteCount
	const totalByteCount = 64 * 1024 * 1024
	const smallCount, smallByteCount = 12, 40 * 1024

	// what the run uses beside its blobs, made before it and kept live through it (evsHeapGrowthWhile): the piece it
	// writes and reads through, and the hashes of what went in and came back
	piece := make([]byte, 10000)
	var written, read hash.Hash
	type outcome struct {
		storedCount int
		err         error
	}
	run := func(budget *BlobBudget) outcome {
		blobs := []*Blob{}
		defer func() {
			for _, blob := range blobs {
				blob.Close()
			}
		}()
		for index := range smallCount {
			source := newBlobTestSource("small "+string(rune('a'+index)), smallByteCount)
			writer := NewBlobWriter(store, budget)
			for {
				n, readErr := source.Read(piece)
				written.Write(piece[:n])
				if _, err := writer.Write(piece[:n]); err != nil {
					return outcome{err: err}
				}
				if readErr == io.EOF {
					break
				}
			}
			blob, err := writer.Blob()
			if err != nil {
				return outcome{err: err}
			}
			blobs = append(blobs, blob)
		}
		large, err := CopyToBlob(store, budget, io.TeeReader(newBlobTestSource("large", totalByteCount-smallCount*smallByteCount), written), -1)
		if err != nil {
			return outcome{err: err}
		}
		blobs = append(blobs, large)
		storedCount := 0
		for _, blob := range blobs {
			if blob.stored {
				storedCount += 1
			}
			reader := blob.Reader()
			if _, err := io.CopyBuffer(read, reader, piece); err != nil {
				reader.Close()
				return outcome{err: err}
			}
			reader.Close()
		}
		return outcome{storedCount: storedCount}
	}
	measure := func(label string, byteCount int64, wantStored int) uint64 {
		written, read = sha256.New(), sha256.New()
		var result outcome
		growth := evsHeapGrowthWhile(t, func() { result = run(NewBlobBudget(byteCount)) })
		if result.err != nil {
			t.Fatalf("%s: %v", label, result.err)
		}
		if result.storedCount != wantStored {
			t.Fatalf("%s: %d blobs stored, not %d", label, result.storedCount, wantStored)
		}
		if !bytes.Equal(written.Sum(nil), read.Sum(nil)) {
			t.Fatalf("%s: the blobs read back as other bytes", label)
		}
		return growth
	}
	// the store's keys and the chunk pool warmed first, by a blob through the store, so neither run counts them
	warm, err := CopyToBlob(store, NewBlobBudget(0), bytes.NewReader(piece), -1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(warm.Reader()); err != nil {
		t.Fatal(err)
	}
	warm.Close()
	bound := uint64(budgetByteCount) + blobTestWorkingSetSlack
	growth := measure("one budget", budgetByteCount, 1)
	if bound < growth {
		// a chunk the collector marked twice can pass the probe's clamp while the run allocates on a loaded machine
		// (evsHeapGrowthWhile), and the slack leaves less than a chunk: one growth past the bound is measured again,
		// and the lesser counts, since blobs that hold more than they may grow the heap past it every time
		t.Logf("blobs on a budget of %d B grew the heap %d B: measured again", budgetByteCount, growth)
		growth = min(growth, measure("one budget, again", budgetByteCount, 1))
	}
	control := measure("a budget of all of it", 2*totalByteCount, 0)
	runtime.KeepAlive(piece)
	runtime.KeepAlive(store)
	t.Logf("64 MiB through blobs on a budget of %d B grew the heap %d B; on a budget of all of it, %d B", budgetByteCount, growth, control)
	if bound < growth {
		t.Errorf("blobs on a budget of %d B grew the heap %d B, past its %d B and %d B of slack", budgetByteCount, growth, budgetByteCount, blobTestWorkingSetSlack)
	}
	if control < totalByteCount/2 {
		t.Errorf("blobs that kept all 64 MiB in memory grew the heap only %d B: the probe would not show one that does", control)
	}
}
