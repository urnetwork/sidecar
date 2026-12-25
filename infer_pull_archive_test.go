//go:build !ios_extension && !sidecar_http && !js

package sidecar

// An engine library that its release gives only inside a zip (InferManifestDeflated): taken by one Range request for its
// own part, inflated and held to the size and the SHA-256 the manifest gives the file itself.

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// A zip of three libraries, the middle one the manifest's, and what the release server answers for it.
type testInferArchive struct {
	content []byte
	data    []byte
	file    *InferManifestFile
	// the server's answer in place of the range asked for, nil for the range
	answer func(w http.ResponseWriter, start int64, end int64)
	ranges []string
}

// The archive, served as release.example through world's transport.
func newTestInferArchive(t *testing.T, world *testInferDownloadWorld) *testInferArchive {
	t.Helper()
	archive := &testInferArchive{content: bytes.Repeat([]byte("engine library in a zip "), 4000)}
	buffer := &bytes.Buffer{}
	writer := zip.NewWriter(buffer)
	for _, member := range []struct {
		name    string
		content []byte
	}{
		{name: "lib/first/libengine.so", content: bytes.Repeat([]byte("another platform's "), 3000)},
		{name: "lib/second/libengine.so", content: archive.content},
		{name: "lib/third/libengine.so", content: bytes.Repeat([]byte("a third platform's "), 3000)},
	} {
		entry, err := writer.Create(member.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write(member.content); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	archive.data = buffer.Bytes()
	reader, err := zip.NewReader(bytes.NewReader(archive.data), int64(len(archive.data)))
	if err != nil {
		t.Fatal(err)
	}
	offset, err := reader.File[1].DataOffset()
	if err != nil {
		t.Fatal(err)
	}
	archive.file = &InferManifestFile{
		Name:      "libengine.so",
		Url:       "https://release.example/v0.21.0/engine.zip",
		ByteCount: int64(len(archive.content)),
		Sha256:    testInferSha256(string(archive.content)),
		Deflated: &InferManifestDeflated{
			Offset:           offset,
			ByteCount:        int64(reader.File[1].CompressedSize64),
			ArchiveByteCount: int64(len(archive.data)),
		},
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		archive.ranges = append(archive.ranges, r.Header.Get("Range"))
		start, end, ok := testInferParseRange(r.Header.Get("Range"))
		if !ok {
			http.Error(w, "a request for the whole archive", http.StatusBadRequest)
			return
		}
		if archive.answer != nil {
			archive.answer(w, start, end)
			return
		}
		archive.serve(w, archive.data[start:end+1], start, end)
	}))
	server.StartTLS()
	t.Cleanup(server.Close)
	world.addresses["release.example"] = server.Listener.Addr().String()
	return archive
}

// Answers a 206 of data as the archive's bytes start to end.
func (self *testInferArchive) serve(w http.ResponseWriter, data []byte, start int64, end int64) {
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(self.data)))
	w.Header().Set("Content-Length", fmt.Sprint(len(data)))
	w.WriteHeader(http.StatusPartialContent)
	w.Write(data)
}

// The pull asks for the library's own part of the zip and puts the library in place whole.
func TestPullEngineFileFromItsArchive(t *testing.T) {
	world := newTestInferDownloadWorld(t, 4096+1, 4096)
	archive := newTestInferArchive(t, world)
	device := testInferDevice("darwin/arm64", InferDeviceClassDesktop, 32, true)
	pull, engineDirectory := newTestInferPull(t, world, testInferPullManifest(world, archive.file), device, true)
	if err := pull.Pull(context.Background(), "local-test-model-off", nil); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(engineDirectory, archive.file.Name))
	if err != nil || !bytes.Equal(data, archive.content) {
		t.Fatalf("the library in place differs (%v)", err)
	}
	deflated := archive.file.Deflated
	want := fmt.Sprintf("bytes=%d-%d", deflated.Offset, deflated.Offset+deflated.ByteCount-1)
	if !slices.Equal(archive.ranges, []string{want}) {
		t.Fatalf("the archive was asked for %v, not %s once", archive.ranges, want)
	}
}

// Whatever else the release answers is refused, with nothing left in the engine's folder and the model never asked for.
func TestPullEngineFileRefusesAnotherPartOfTheArchive(t *testing.T) {
	world := newTestInferDownloadWorld(t, 4096+1, 4096)
	archive := newTestInferArchive(t, world)
	device := testInferDevice("darwin/arm64", InferDeviceClassDesktop, 32, true)
	corrupt, unavailable := ErrInferDownloadCorrupt, ErrInferDownloadUnavailable
	for _, c := range []struct {
		why    string
		change func(file *InferManifestFile)
		answer func(w http.ResponseWriter, start int64, end int64)
		want   error
	}{
		{why: "the whole archive", want: unavailable, answer: func(w http.ResponseWriter, start int64, end int64) {
			w.Write(archive.data)
		}},
		{why: "another range", want: corrupt, answer: func(w http.ResponseWriter, start int64, end int64) {
			archive.serve(w, archive.data[start-1:end], start-1, end-1)
		}},
		{why: "a shorter range", want: corrupt, answer: func(w http.ResponseWriter, start int64, end int64) {
			archive.serve(w, archive.data[start:end], start, end)
		}},
		{why: "a flipped byte", want: corrupt, answer: func(w http.ResponseWriter, start int64, end int64) {
			data := bytes.Clone(archive.data[start : end+1])
			data[len(data)/2] ^= 0x10
			archive.serve(w, data, start, end)
		}},
		{why: "bytes that are no deflate stream", want: corrupt, answer: func(w http.ResponseWriter, start int64, end int64) {
			archive.serve(w, bytes.Repeat([]byte{0xff}, int(end-start+1)), start, end)
		}},
		// a stream that inflates past the manifest's size is cut off a byte past it, not written out
		{why: "a file longer than its size", want: corrupt, change: func(file *InferManifestFile) { file.ByteCount -= 1 }},
		{why: "a file shorter than its size", want: corrupt, change: func(file *InferManifestFile) { file.ByteCount += 1 }},
		{why: "a file off its SHA-256", want: corrupt, change: func(file *InferManifestFile) { file.Sha256 = testInferSha256("other") }},
	} {
		file := *archive.file
		if c.change != nil {
			c.change(&file)
		}
		archive.answer = c.answer
		pull, engineDirectory := newTestInferPull(t, world, testInferPullManifest(world, &file), device, true)
		if err := pull.Pull(context.Background(), "local-test-model-off", nil); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.why, err)
		}
		if entries, _ := os.ReadDir(engineDirectory); len(entries) != 0 {
			t.Errorf("%s left %v", c.why, entries)
		}
	}
	if world.requestCount() != 0 {
		t.Errorf("the model was asked for after its engine failed: %d requests", world.requestCount())
	}
}
