//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A model's download by the chunk index the build carries beside its manifest, which its pin checks as the api's.

import (
	"context"
	"errors"
	"testing"
)

// A download of world's file whose build carries data as every file's index.
func (self *testInferDownloadWorld) newCarriedDownload(t *testing.T, data []byte) *InferModelDownload {
	t.Helper()
	download, err := NewInferModelDownload(&InferModelDownloadArgs{
		ApiUrl:        "https://api.example",
		Transport:     self.transport,
		Directory:     self.directory,
		Settings:      self.settings,
		Log:           NewNoopLogger(),
		FreeByteCount: func(directory string) (int64, error) { return 1024 * 1024 * 1024, nil },
		Index:         func(fileSha256 string) []byte { return data },
	})
	if err != nil {
		t.Fatal(err)
	}
	return download
}

// A build that carries the file's index asks the api for the chunks alone, and one that holds none of them is
// download_absent, as with an index of the api's.
func TestModelDownloadByTheCarriedIndex(t *testing.T) {
	world := newTestInferDownloadWorld(t, 6*1024+300, 1024)
	world.setAnswer(func(asked string, attempt int) testInferDownloadAnswer { return testInferDownloadNotFound })
	download := world.newCarriedDownload(t, world.index.Bytes())
	if _, err := download.Fetch(context.Background(), world.file, nil); !errors.Is(err, ErrInferDownloadAbsent) {
		t.Fatalf("an api with no copy answered %v", err)
	}
	world.setAnswer(nil)
	file, err := download.Fetch(context.Background(), world.file, nil)
	if err != nil {
		t.Fatal(err)
	}
	world.assertWhole(t, file)
	if count := world.countOf("api index"); count != 0 {
		t.Errorf("the api was asked for the index the build carries %d times", count)
	}
}

// A carried index is no more trusted than the api's: one off the manifest's pin is dropped and the api asked.
func TestModelDownloadCarriedIndexOffItsPin(t *testing.T) {
	world := newTestInferDownloadWorld(t, 2*1024+5, 1024)
	other := newTestInferDownloadWorld(t, 2*1024+6, 1024)
	file, err := world.newCarriedDownload(t, other.index.Bytes()).Fetch(context.Background(), world.file, nil)
	if err != nil {
		t.Fatal(err)
	}
	world.assertWhole(t, file)
	if world.countOf("api index") != 1 {
		t.Fatalf("the api was asked for the index %d times, not once", world.countOf("api index"))
	}
}
