//go:build !ios_extension && !sidecar_http

// What keeps a pull's model files (DESIGN-COMPUTE §6.5; INFER-M11-06, INFER-M13-02): a directory of this process's disk
// through InferModelDownload, on every desktop and in every app, or, for ur.io's pages, whose core has no disk, the
// browser's own storage behind the engine's Worker (infer_host_worker.go). InferPull resolves a name to its file and
// reports the progress the same over both.

package sidecar

import (
	"context"
	"os"
)

// One place of model files, each by its SHA-256. Safe for concurrent use; one file's fetch and removal run one at a time.
type inferModelStore interface {
	// WholePath, what the engine over the store loads a file by: the disk's path, the Worker's SHA-256.
	InferModelFiles
	// Fetches file whole from the api, each chunk checked against the index the manifest pins, going on where the last
	// fetch stopped. listener, where not nil, hears the progress one call at a time, in order. An error is ctx's, an
	// *InferDownloadError or the store's own; what was done is kept whatever stopped it.
	fetch(ctx context.Context, file *InferManifestModelFile, listener func(*InferModelDownloadProgress)) error
	// Deletes every state of file.
	remove(ctx context.Context, file *InferManifestModelFile) error
	// How far file is here, read without waiting or checking a chunk.
	fileState(file *InferManifestModelFile) InferPullFileState
	// Whether the room for what is left of file, and the settings' margin, looks free; true where it does not read.
	hasRoom(file *InferManifestModelFile) bool
}

// Model files in one directory of the disk.
type inferModelDirectory struct {
	download *InferModelDownload
}

// See inferModelStore.
func (self *inferModelDirectory) fetch(ctx context.Context, file *InferManifestModelFile, listener func(*InferModelDownloadProgress)) error {
	_, err := self.download.Fetch(ctx, file, listener)
	return err
}

// See inferModelStore: its part, its list of chunks done, its whole file and its kept index.
func (self *inferModelDirectory) remove(ctx context.Context, file *InferManifestModelFile) error {
	modelFile, err := self.download.File(file)
	if err != nil {
		return err
	}
	return modelFile.Remove(ctx)
}

// See InferModelFiles: the whole file's path, opened whole once to check it.
func (self *inferModelDirectory) WholePath(ctx context.Context, file *InferManifestModelFile) (string, error) {
	modelFile, err := self.download.File(file)
	if err != nil {
		return "", err
	}
	opened, err := modelFile.OpenWhole(ctx)
	if err != nil {
		return "", err
	}
	opened.Close()
	return modelFile.Path(), nil
}

// See inferModelStore: whole where its whole mark matches it, part where a download of it began, else absent.
func (self *inferModelDirectory) fileState(file *InferManifestModelFile) InferPullFileState {
	modelFile, err := self.download.File(file)
	if err != nil {
		return InferPullFileAbsent
	}
	if info, err := os.Stat(modelFile.paths.whole); err == nil {
		if mark := modelFile.readMark(); mark != nil && mark.matches(modelFile.file, info) {
			return InferPullFileWhole
		}
		return InferPullFilePart
	}
	if _, err := os.Stat(modelFile.paths.part); err == nil {
		return InferPullFilePart
	}
	return InferPullFileAbsent
}

// See inferModelStore.
func (self *inferModelDirectory) hasRoom(file *InferManifestModelFile) bool {
	return self.download.HasRoom(file)
}
