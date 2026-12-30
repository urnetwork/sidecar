//go:build !ios_extension && !sidecar_http

// Pulling a local model (DESIGN-COMPUTE §6.5, CO-49, R-INFER-10, D-INFER-12, IC-5; INFER-M11-06): InferPull, what
// `ur models pull`, an app's Models().Pull and their removals take, over one directory's InferModelDownload, the one
// downloader of every Go host (INFER-M11-11; CONTRACTS C-44).
//
//   - A pull takes a local model by its canonical name or alias, as this device's local view resolves it: a model the
//     device lacks the memory, a build or an accelerator for is refused with the catalog's reason, never pulled.
//   - The model's file is the one the engine would load on this device (inferLocalModelFile: the GPU build where the
//     device and the model have one), taken from the api in chunks each checked against the index the signed manifest
//     pins, resumed at the first chunk missing, and from nowhere else; it is opened only once whole (InferModelFile.OpenWhole), which WholePath is how an engine finds it.
//   - The engine is never pulled: it is part of ur's own download and of each app (CO-274).
//   - Progress is the model's chunks done, one call at a time, in order.
//   - Remove deletes a model's every state: its part, its list of chunks done, its whole file and its kept index.
//
// A pull starts only when its caller asks, at the person's first pick, never at install (§6.12), and goes from the
// device itself with no credential: no token, cookie or member id reaches the api or a cache, so the api sees a file
// and an address and no member. Nothing here is an inference's request (IC-5). Safe for
// concurrent use: one file's fetch and removal run one at a time.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
)

// What a pull's phase is.
type InferPullPhase string

const (
	// The model's file, in chunks: all that a pull takes.
	InferPullPhaseModel InferPullPhase = "model"
)

// How far a pull is, as `ur models pull` and the bot tab show it (§15.4): the file in hand, by chunks done, and the files
// of the pull.
type InferPullProgress struct {
	// The canonical name pulled.
	Name  string         `json:"name"`
	Phase InferPullPhase `json:"phase"`
	// The file in hand: its name in the manifest and its SHA-256.
	File   string `json:"file"`
	Sha256 string `json:"sha256"`
	// Its chunks, from its index.
	ChunkCount     int `json:"chunk_count"`
	DoneChunkCount int `json:"done_chunk_count"`
	// Its size, and the bytes done, in bytes.
	ByteCount     int64 `json:"byte_count"`
	DoneByteCount int64 `json:"done_byte_count"`
	// Where its bytes come from: api.
	Source string `json:"source"`
	// The file's place among the pull's, from 1.
	FileIndex int `json:"file_index"`
	FileCount int `json:"file_count"`
}

// Where a pull's bytes come from.
const inferPullSourceApi = "api"

// What a model file of this device's is: whole, a part a download began, or nothing.
type InferPullFileState string

const (
	InferPullFileWhole  InferPullFileState = "whole"
	InferPullFilePart   InferPullFileState = "part"
	InferPullFileAbsent InferPullFileState = "absent"
)

// What a pull needs from its host.
type InferPullArgs struct {
	// The api's base url, https://<host>: the host list's (SidecarSettings.ApiUrl).
	ApiUrl string
	// What every request goes through: the host's egress-bound transport, never net/http's default.
	Transport http.RoundTripper
	// Where the model files are kept, absolute: an app's <state>/models, a desktop instance's
	// <ur>/_local/<instance>/models (InferDesktopLocalDirectory).
	ModelDirectory string
	// The release manifest; nil for this build's.
	Manifest *InferManifest
	// This device, as its local engine reports it. Required.
	Device func(ctx context.Context) (*InferDeviceCapabilities, error)
	// Nil for the defaults.
	Settings *InferSettings
	// Nil for real time.
	Clock Clock
	// Nil logs to connect's default logger.
	Log Logger
	// The bytes free to this process on a directory's volume; nil reads the OS's.
	FreeByteCount func(directory string) (int64, error)
	// Told each time a pull left a model's files whole. It returns promptly. Nil for nobody.
	Installed func()
}

// Pulls local models and removes them (see the file comment).
type InferPull struct {
	download  *InferModelDownload
	manifest  *InferManifest
	device    func(ctx context.Context) (*InferDeviceCapabilities, error)
	settings  *InferSettings
	installed func()
}

// A pull on args, refused unless its api url, transport and directories are fit.
func NewInferPull(args *InferPullArgs) (*InferPull, error) {
	if args == nil || args.Device == nil {
		return nil, errors.New("model pull: no device")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultInferSettings()
	}
	freeByteCount := args.FreeByteCount
	if freeByteCount == nil {
		freeByteCount = inferDownloadFreeByteCount
	}
	download, err := NewInferModelDownload(&InferModelDownloadArgs{
		ApiUrl:        args.ApiUrl,
		Transport:     args.Transport,
		Directory:     args.ModelDirectory,
		Settings:      settings,
		Clock:         args.Clock,
		Log:           args.Log,
		FreeByteCount: freeByteCount,
	})
	if err != nil {
		return nil, err
	}
	manifest := args.Manifest
	if manifest == nil {
		manifest, err = InferReleaseManifest(settings)
		if err != nil {
			return nil, err
		}
	}
	return &InferPull{
		download:  download,
		manifest:  manifest,
		device:    args.Device,
		settings:  settings,
		installed: args.Installed,
	}, nil
}

// The model file of entry the engine would load on device, and its backend: the GPU build where the device has a GPU
// and the model runs on one, else the one every accelerator loads (§6.5); model_refused where none serves.
func inferLocalModelFile(entry *InferCatalogEntry, device *InferDeviceCapabilities) (*InferManifestModelFile, InferAccelerator, error) {
	local := entry.Local
	if local == nil {
		return nil, "", newInferError(InferErrorModelRefused, "no local model")
	}
	backend := InferAcceleratorCpu
	if slices.Contains(device.Accelerators, InferAcceleratorGpu) && slices.Contains(local.Accelerators, InferAcceleratorGpu) {
		backend = InferAcceleratorGpu
	}
	// the build for the backend's accelerator, else the one every accelerator loads
	var modelFile *InferManifestModelFile
	for _, file := range local.Files {
		if file.Accelerator == backend || (file.Accelerator == "" && modelFile == nil) {
			modelFile = file
		}
	}
	if modelFile == nil {
		return nil, "", newInferError(InferErrorModelRefused, "no build of %s runs on this device's %s", entry.Provider+"-"+entry.Model, backend)
	}
	return modelFile, backend, nil
}

// The local entry name names on this device, refused with the local view's reason where the device may not run it,
// and the device.
func (self *InferPull) resolve(ctx context.Context, name string) (*InferCatalogResolution, *InferDeviceCapabilities, error) {
	device, err := self.device(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("model pull: this device's capabilities do not read: %w", err)
	}
	catalog, err := NewInferLocalCatalog(self.manifest, device, self.settings)
	if err != nil {
		return nil, nil, err
	}
	resolution, err := catalog.Resolve(name, "")
	if err != nil {
		if reason := catalog.LocalUnavailable(); reason != "" && errors.Is(err, ErrInferModelUnknown) {
			return nil, nil, fmt.Errorf("%w: no local model here: %s", err, reason)
		}
		return nil, nil, err
	}
	if resolution.Entry.Kind != InferCatalogKindLocal {
		return nil, nil, fmt.Errorf("%w: %s is no local model", ErrInferModelUnknown, name)
	}
	return resolution, device, nil
}

// Pulls name's local model, reporting progress to listener where it is not nil, one call at a time, in order; it should
// return promptly. An error is ctx's, the catalog's refusal, an
// *InferDownloadError (download_corrupt naming its chunk, download_absent, download_unavailable, download_no_space), or a local file's;
// what was done is kept for the next try.
func (self *InferPull) Pull(ctx context.Context, name string, listener func(*InferPullProgress)) error {
	resolution, device, err := self.resolve(ctx, name)
	if err != nil {
		return err
	}
	modelFile, _, err := inferLocalModelFile(resolution.Entry, device)
	if err != nil {
		return err
	}
	_, err = self.download.Fetch(ctx, modelFile, func(progress *InferModelDownloadProgress) {
		if listener == nil {
			return
		}
		listener(&InferPullProgress{
			Name:           resolution.Name,
			Phase:          InferPullPhaseModel,
			File:           modelFile.Name,
			Sha256:         progress.Sha256,
			ChunkCount:     progress.ChunkCount,
			DoneChunkCount: progress.DoneChunkCount,
			ByteCount:      progress.ByteCount,
			DoneByteCount:  progress.DoneByteCount,
			Source:         inferPullSourceApi,
			FileIndex:      1,
			FileCount:      1,
		})
	})
	if err == nil && self.installed != nil {
		self.installed()
	}
	return err
}

// Deletes every state of name's model on this device, each of its files of any build: whole, part, the chunks done
// and the kept index. A model not pulled removes nothing.
func (self *InferPull) Remove(ctx context.Context, name string) error {
	parsed, err := InferParseModelName(name, self.settings)
	if err != nil {
		return err
	}
	model := self.manifest.Model(parsed.Model)
	if parsed.Provider != computeLocalProvider || model == nil {
		return fmt.Errorf("%w: %s is no local model this build lists", ErrInferModelUnknown, parsed.String())
	}
	for _, file := range model.Files {
		modelFile, err := self.download.File(file)
		if err != nil {
			return err
		}
		if err := modelFile.Remove(ctx); err != nil {
			return err
		}
	}
	return nil
}

// See InferModelFiles: the whole file's path, opened whole once to check it.
func (self *InferPull) WholePath(ctx context.Context, file *InferManifestModelFile) (string, error) {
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

// How far file is on this device, read without waiting or checking a chunk: whole where its whole mark matches it,
// part where a download of it began, else absent. A listing's reading; only WholePath is a loader's.
func (self *InferPull) FileState(file *InferManifestModelFile) InferPullFileState {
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

// How far name's model is on this device: its file for this device's backend, as FileState reads it, and the file.
func (self *InferPull) State(ctx context.Context, name string) (InferPullFileState, *InferManifestModelFile, error) {
	resolution, device, err := self.resolve(ctx, name)
	if err != nil {
		return InferPullFileAbsent, nil, err
	}
	modelFile, _, err := inferLocalModelFile(resolution.Entry, device)
	if err != nil {
		return InferPullFileAbsent, nil, err
	}
	return self.FileState(modelFile), modelFile, nil
}

// Why a pull failed, as every surface shows it: its code (download_corrupt, download_absent, download_unavailable or download_no_space,
// model_refused, canceled, or pull_failed), the chunk download_corrupt names, -1 for the index, and why in the pull's
// own words.
type InferPullError struct {
	Code    string `json:"code"`
	Chunk   *int   `json:"chunk,omitempty"`
	Message string `json:"message"`
}

// The pull's error err as the surfaces show it.
func InferPullErrorOf(err error) *InferPullError {
	var downloadErr *InferDownloadError
	var inferErr *InferError
	switch {
	case errors.As(err, &downloadErr):
		pullErr := &InferPullError{Code: string(downloadErr.Code), Message: downloadErr.Message}
		if downloadErr.Code == InferDownloadErrorCorrupt {
			chunk := downloadErr.Chunk
			pullErr.Chunk = &chunk
		}
		return pullErr
	case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		return &InferPullError{Code: string(InferErrorCanceled), Message: "the pull was stopped"}
	case errors.As(err, &inferErr):
		return &InferPullError{Code: string(inferErr.Code), Message: inferErr.Message}
	case errors.Is(err, ErrInferModelUnknown) || errors.Is(err, ErrInferModelUnavailable) || errors.Is(err, ErrInferModelNameInvalid):
		return &InferPullError{Code: string(InferErrorModelRefused), Message: err.Error()}
	}
	return &InferPullError{Code: "pull_failed", Message: err.Error()}
}

// The transport this Sidecar's api calls go through, bound to its egress: what a host's InferPull downloads with,
// sending no credential of its own (CO-49). ur's daemon hands it to the pull it keeps for the instance.
func (self *Sidecar) InferDownloadTransport() http.RoundTripper {
	if self.sidecarApi == nil {
		return nil
	}
	return self.sidecarApi.Transport()
}

// The api's url this Sidecar's settings name, the host list's.
func (self *Sidecar) InferApiUrl() string {
	return self.settings.ApiUrl
}
