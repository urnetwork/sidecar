//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The local backend's working set (§11.15's 4 MiB, §22.5's heap probe; owner decisions 814 and 815; STORAGE-HANDOFF
// §5.1 item 8), measured by sidecartest/heapprobe in a stopped-world child: a segment of 64 MiB streams in through
// PutStream and out through Get and GetRange on a store on this system's disk, each within the bound. Each probe has a
// buffering variant, a chunk as long as the body or a reader that holds what it read, which the same probe must fail:
// a twin test runs the probe's test again in a process of its own with the variant chosen and passes only when that
// run fails past the limit, so the measure is shown to catch the bound lost.
//
// Each probe runs alone in its process (heapprobe's rule), so none of these tests calls t.Parallel.

package sidecar_test

import (
	"context"
	"crypto/sha256"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/heapprobe"
)

const (
	// §11.15's working set.
	storageWorkingSetLimit = 4 * 1024 * 1024
	// what each probe streams: many times the bound
	storageWorkingSetBodyByteCount = 64 * 1024 * 1024
	// the chunk a streaming reader reads by
	storageWorkingSetChunkByteCount = 64 * 1024
	// set in a twin's process to the variant its probe runs
	storageWorkingSetVariantEnv = "SIDECAR_STORAGE_WORKINGSET_VARIANT"
	// the variant that holds what it should stream
	storageWorkingSetBuffered = "buffered"
	// heapprobe's message for a case past its limit (sidecartest/heapprobe's overLimitMarker)
	storageWorkingSetOverLimit = "grew past its limit"
)

// The variant this process's probes run: "" streams, storageWorkingSetBuffered holds.
func storageWorkingSetVariant() string {
	return os.Getenv(storageWorkingSetVariantEnv)
}

// A body of storageWorkingSetBodyByteCount bytes made as it is read, one 64 KiB block of it held.
type storageWorkingSetBody struct {
	block     []byte
	remaining int64
}

func newStorageWorkingSetBody() *storageWorkingSetBody {
	block := make([]byte, storageWorkingSetChunkByteCount)
	for index := range block {
		block[index] = byte(index*31 + 7)
	}
	return &storageWorkingSetBody{block: block, remaining: storageWorkingSetBodyByteCount}
}

func (self *storageWorkingSetBody) Read(p []byte) (int, error) {
	if self.remaining == 0 {
		return 0, io.EOF
	}
	offset := int(storageWorkingSetBodyByteCount-self.remaining) % len(self.block)
	count := copy(p[:min(int64(len(p)), self.remaining)], self.block[offset:])
	self.remaining -= int64(count)
	return count, nil
}

// The SHA-256 of the body newStorageWorkingSetBody makes.
func storageWorkingSetBodySha256(t *testing.T) []byte {
	t.Helper()
	hash := sha256.New()
	if _, err := io.Copy(hash, newStorageWorkingSetBody()); err != nil {
		t.Fatal(err)
	}
	return hash.Sum(nil)
}

// Reads reader to its end and answers its SHA-256: streamed by a 64 KiB chunk, or, in the buffered variant, held whole
// first.
func storageWorkingSetDrain(t *testing.T, reader io.Reader, buffered bool) []byte {
	t.Helper()
	hash := sha256.New()
	if buffered {
		held, err := io.ReadAll(reader)
		if err != nil {
			t.Error(err)
		}
		heapprobe.Sample()
		hash.Write(held)
		runtime.KeepAlive(held)
		return hash.Sum(nil)
	}
	if _, err := io.CopyBuffer(hash, reader, make([]byte, storageWorkingSetChunkByteCount)); err != nil {
		t.Error(err)
	}
	return hash.Sum(nil)
}

// Runs testName's probe again in a process of its own in the buffered variant and fails t unless that run failed past
// the working set. The twin's process runs the probe's whole test, which runs heapprobe's own child under it.
func storageWorkingSetExpectBufferedFails(t *testing.T, testName string) {
	t.Helper()
	if storageWorkingSetVariant() != "" {
		t.Skip("a twin's own process runs only the probe")
	}
	ctx := context.Background()
	if deadline, ok := t.Deadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+regexp.QuoteMeta(testName)+"$", "-test.count=1", "-test.v")
	command.Env = append(os.Environ(), storageWorkingSetVariantEnv+"="+storageWorkingSetBuffered)
	output, err := command.CombinedOutput()
	switch {
	case err == nil:
		t.Fatalf("%s's buffered variant held within the working set, so the probe would not catch the bound lost:\n%s", testName, output)
	case !strings.Contains(string(output), storageWorkingSetOverLimit):
		t.Fatalf("%s's buffered variant failed, but not past its limit: %v\n%s", testName, err, output)
	case !strings.Contains(string(output), "--- FAIL: "+testName):
		t.Fatalf("%s's buffered variant's run never failed that test: %v\n%s", testName, err, output)
	}
}

// A local backend on this system's disk, closed with the test, and its segment cluster. settings nil is the defaults.
func openStorageWorkingSetBackend(t *testing.T, settings *sidecar.StorageBackendSettings) (*sidecar.StorageBackend, sidecar.BlobCluster) {
	t.Helper()
	if settings == nil {
		settings = sidecar.DefaultStorageBackendSettings()
	}
	storageFs, err := sidecar.NewStorageOsFs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	backend, err := sidecar.OpenStorageBackend(storageFs, "network", nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { backend.Close() })
	segments, err := backend.BlobStore().SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	return backend, segments
}

const storageWorkingSetSegmentKey = "seg/0198c2d4e5f60718293a4b5c6d7e8f90/a"

// PutStream of 64 MiB holds under 4 MiB; its buffered variant copies by a chunk as long as the body.
func TestStorageBackendPutStreamWorkingSet(t *testing.T) {
	settings := sidecar.DefaultStorageBackendSettings()
	if storageWorkingSetVariant() == storageWorkingSetBuffered {
		settings.CopyByteCount = storageWorkingSetBodyByteCount
	}
	_, segments := openStorageWorkingSetBackend(t, settings)
	sum := storageWorkingSetBodySha256(t)
	body := newStorageWorkingSetBody()
	heapprobe.Run(t, "put", func() {
		if _, err := segments.PutStream(context.Background(), storageWorkingSetSegmentKey, body, storageWorkingSetBodyByteCount, sum); err != nil {
			t.Error(err)
		}
	}, storageWorkingSetLimit)
	runtime.KeepAlive(body)
}

func TestStorageBackendPutStreamWorkingSetBufferedFails(t *testing.T) {
	storageWorkingSetExpectBufferedFails(t, "TestStorageBackendPutStreamWorkingSet")
}

// Puts the 64 MiB segment, streamed, before a read is measured.
func putStorageWorkingSetSegment(t *testing.T, segments sidecar.BlobCluster) []byte {
	t.Helper()
	sum := storageWorkingSetBodySha256(t)
	if _, err := segments.PutStream(context.Background(), storageWorkingSetSegmentKey, newStorageWorkingSetBody(), storageWorkingSetBodyByteCount, sum); err != nil {
		t.Fatal(err)
	}
	return sum
}

// Get of 64 MiB, read to its end with the header's hash checked, holds under 4 MiB; its buffered variant reads the
// object whole.
func TestStorageBackendGetWorkingSet(t *testing.T) {
	_, segments := openStorageWorkingSetBackend(t, nil)
	sum := putStorageWorkingSetSegment(t, segments)
	buffered := storageWorkingSetVariant() == storageWorkingSetBuffered
	heapprobe.Run(t, "get", func() {
		object, err := segments.Get(context.Background(), storageWorkingSetSegmentKey)
		if err != nil {
			t.Error(err)
			return
		}
		defer object.Body.Close()
		if read := storageWorkingSetDrain(t, object.Body, buffered); string(read) != string(sum) {
			t.Error("a get read other bytes")
		}
	}, storageWorkingSetLimit)
}

func TestStorageBackendGetWorkingSetBufferedFails(t *testing.T) {
	storageWorkingSetExpectBufferedFails(t, "TestStorageBackendGetWorkingSet")
}

// GetRange of all but 2 KiB of the 64 MiB holds under 4 MiB; its buffered variant reads the range whole.
func TestStorageBackendGetRangeWorkingSet(t *testing.T) {
	_, segments := openStorageWorkingSetBackend(t, nil)
	putStorageWorkingSetSegment(t, segments)
	buffered := storageWorkingSetVariant() == storageWorkingSetBuffered
	const offset, byteCount = 1024, storageWorkingSetBodyByteCount - 2048
	want := sha256.New()
	source := newStorageWorkingSetBody()
	if _, err := io.CopyN(io.Discard, source, offset); err != nil {
		t.Fatal(err)
	}
	if _, err := io.CopyN(want, source, byteCount); err != nil {
		t.Fatal(err)
	}
	wantSum := want.Sum(nil)
	heapprobe.Run(t, "range", func() {
		object, err := segments.GetRange(context.Background(), storageWorkingSetSegmentKey, offset, byteCount)
		if err != nil {
			t.Error(err)
			return
		}
		defer object.Body.Close()
		if read := storageWorkingSetDrain(t, object.Body, buffered); string(read) != string(wantSum) {
			t.Error("a range read other bytes")
		}
	}, storageWorkingSetLimit)
}

func TestStorageBackendGetRangeWorkingSetBufferedFails(t *testing.T) {
	storageWorkingSetExpectBufferedFails(t, "TestStorageBackendGetRangeWorkingSet")
}
