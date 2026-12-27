//go:build !ios_extension && !sidecar_http

// The classifier's files on a device (DESIGN-COMPUTE §27.5's Shipping and Falling back; SAFE-M13-05): SafetyModelStore,
// which fetches the files the release pins for this device (safety_manifest.go) and loads none until its SHA-256
// matches.
//
//   - Which files: the model the device's class runs, its vocabulary, the confusables table, and on a desktop the
//     runtime library its platform pins; an app's runtime is in its bundle. The model, vocabulary and table go to
//     <models>/safety, beside the local models, and the runtime to <engine>/safety, the two directories the ur-engine
//     helper may read (§6.5); an app keeps <state>/models/safety.
//   - When: Fetch, which the page's button calls and the component at the device's first tainted run in auto mode
//     (safety_component_fetch.go), never at install.
//   - How: as the local models come (InferModelDownload): from the api by the file's SHA-256, in checked chunks, with no
//     credential, a cut or a restart costing only the chunks in flight, into <models>/safety/parts. A file in place on
//     its pin is kept; one off it is deleted first. The whole file is hashed once more against the manifest's SHA-256
//     before it takes its name, so nothing is loaded on the index's word alone. The manifest's url says where the file's
//     publisher keeps it, and no device asks it.
//   - Check verifies what is in place without the network, as at a daemon's start: each file hashed whole, the
//     vocabulary and the table parsed from the very bytes hashed. Ready is false until every file of the device's
//     model is verified.
//
// Classifier answers the verified set, or ErrSafetyUnavailable, so every verdict asks, reason unavailable: before the
// files are verified, where this build pins no classifier or none for this device's class or platform, after a file
// failed its hash, where the release ships the model's switch off, and on a device that runs no classifier at all,
// the extension, a tagged or cloud sidecar or a read_only device, whose store fetches nothing (Excluded). The threshold
// and the switch are the verified manifest's alone (Q-SAFE-6).
//
// A store implements SafetyEngineFiles for the desktop's engine scorer. Safe for concurrent use: one fetch or check runs
// at a time.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
)

// The directory under the models' and the engine's that keeps the classifier's files.
const safetyFileDirectoryName = "safety"

// The directory in it that the download keeps its parts in.
const safetyPartDirectoryName = "parts"

// The kinds of file a fetch reports.
type SafetyFileKind string

const (
	SafetyFileModel       SafetyFileKind = "model"
	SafetyFileVocabulary  SafetyFileKind = "vocabulary"
	SafetyFileConfusables SafetyFileKind = "confusables"
	SafetyFileRuntime     SafetyFileKind = "runtime"
)

// How far a fetch is: the file in hand by its bytes, and its place among the fetch's.
type SafetyFetchProgress struct {
	Kind          SafetyFileKind `json:"kind"`
	File          string         `json:"file"`
	ByteCount     int64          `json:"byte_count"`
	DoneByteCount int64          `json:"done_byte_count"`
	FileIndex     int            `json:"file_index"`
	FileCount     int            `json:"file_count"`
}

// What a device's classifier runs on, every file verified.
type SafetyModelSet struct {
	// The release whose manifest pinned it, which each auto_verdict entry names.
	Release string
	// The model's entry: its name, threshold and switch.
	Model *SafetyManifestModel
	// The model's verified file.
	ModelPath   string
	ModelSha256 string
	// The runtime library, verified; nil on an app, whose runtime is in its bundle.
	Runtime *SafetyRuntimeFile
	// The vocabulary's tokenizer and the confusables table, parsed from the bytes verified.
	Tokenizer   *SafetyTokenizer
	Confusables *SafetyConfusables
}

// What a store needs from its host.
type SafetyModelStoreArgs struct {
	// The release's pins; nil for this build's.
	Manifest *SafetyManifest
	// This device, as its local engine reports it: its platform and class. Required.
	Device func(ctx context.Context) (*InferDeviceCapabilities, error)
	// Where the local models are kept, absolute (InferModelDirectory); the store keeps <it>/safety.
	ModelDirectory string
	// Where a desktop's engine files are kept, absolute (InferEngineDirectory), the store keeping <it>/safety; empty on
	// an app, which fetches no runtime.
	EngineDirectory string
	// Why this device runs no classifier: the extension, a tagged or cloud sidecar, a read_only device (§27.5's last
	// row); empty where it runs one. A store with a reason fetches nothing and answers unavailable.
	Excluded string
	// The api the files come from (SidecarSettings.ApiUrl), and what every request goes through: the host's egress-bound
	// transport, never net/http's default. Required where the store fetches.
	ApiUrl    string
	Transport http.RoundTripper
	// Nil for the defaults.
	Settings *SafetySettings
	// The download's; nil for the defaults.
	InferSettings *InferSettings
	// Nil for real time.
	Clock Clock
	// Nil logs to connect's default logger.
	Log Logger
	// The bytes free to this process on a directory's volume; nil reads the OS's.
	FreeByteCount func(directory string) (int64, error)
}

// The classifier's files on this device (see the file comment).
type SafetyModelStore struct {
	manifest        *SafetyManifest
	device          func(ctx context.Context) (*InferDeviceCapabilities, error)
	modelDirectory  string
	engineDirectory string
	excluded        string
	settings        *SafetySettings
	inferSettings   *InferSettings
	// what brings the files, nil where the store fetches nothing
	download *InferModelDownload

	// one fetch or check at a time, for as long as it holds the slot
	work chan struct{}
	// a fetch holds the slot or waits for it, which a check does not wait for
	fetchCount atomic.Int32

	stateLock sync.Mutex
	// the device's verified files, nil until Check or Fetch verifies them
	verified *SafetyModelSet
	// why the files are not verified, once a check found one off its pin
	failed error
}

// A store on args, refused unless its directories and transport are fit. It reads nothing until Check or Fetch.
func NewSafetyModelStore(args *SafetyModelStoreArgs) (*SafetyModelStore, error) {
	if args == nil || args.Device == nil {
		return nil, errors.New("safety model store: no device")
	}
	if args.ModelDirectory == "" || !filepath.IsAbs(args.ModelDirectory) || (args.EngineDirectory != "" && !filepath.IsAbs(args.EngineDirectory)) {
		return nil, errors.New("safety model store: a directory that is not absolute")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSafetySettings()
	}
	manifest := args.Manifest
	if manifest == nil {
		var err error
		manifest, err = SafetyReleaseManifest(settings)
		if err != nil {
			return nil, err
		}
	}
	self := &SafetyModelStore{
		manifest:       manifest,
		device:         args.Device,
		modelDirectory: filepath.Join(args.ModelDirectory, safetyFileDirectoryName),
		excluded:       args.Excluded,
		settings:       settings,
		inferSettings:  args.InferSettings,
		work:           make(chan struct{}, 1),
	}
	if self.inferSettings == nil {
		self.inferSettings = DefaultInferSettings()
	}
	if args.Excluded == "" {
		download, err := NewInferModelDownload(&InferModelDownloadArgs{
			ApiUrl:        args.ApiUrl,
			Transport:     args.Transport,
			Directory:     filepath.Join(self.modelDirectory, safetyPartDirectoryName),
			Settings:      args.InferSettings,
			Clock:         args.Clock,
			Log:           args.Log,
			FreeByteCount: args.FreeByteCount,
		})
		if err != nil {
			return nil, fmt.Errorf("safety model store: %w", err)
		}
		self.download = download
	}
	if args.EngineDirectory != "" {
		self.engineDirectory = filepath.Join(args.EngineDirectory, safetyFileDirectoryName)
	}
	return self, nil
}

// The device has too little memory for its class's model.
var errSafetyMemory = safetyUnavailable("this device has too little memory for the classifier")

// One file of the device's set and where it is kept.
type safetyStoreFile struct {
	kind      SafetyFileKind
	file      *SafetyManifestFile
	directory string
}

// The path the file is kept at.
func (self *safetyStoreFile) path() string {
	return filepath.Join(self.directory, self.file.Name)
}

// The device's model and runtime and the files they take, or unavailable: an excluded device, a build that pins no
// classifier, or none for this device's class or, on a desktop, its platform.
func (self *SafetyModelStore) selection(ctx context.Context) (*SafetyManifestModel, *SafetyManifestRuntime, []*safetyStoreFile, error) {
	if self.excluded != "" {
		return nil, nil, nil, safetyUnavailable("this device runs no classifier: %s", self.excluded)
	}
	device, err := self.device(ctx)
	if err != nil {
		return nil, nil, nil, safetyUnavailable("this device's capabilities do not read: %s", err)
	}
	model := self.manifest.ModelFor(device.Class)
	if model == nil {
		return nil, nil, nil, safetyUnavailable("this build pins no classifier for a %s", device.Class)
	}
	// a device that doesn't say how much it has isn't held to it
	if 0 < device.MemoryByteCount && !device.holdsMemory(model.MemoryMinByteCount, self.inferSettings) {
		return nil, nil, nil, errSafetyMemory
	}
	files := []*safetyStoreFile{}
	var runtime *SafetyManifestRuntime
	if self.engineDirectory != "" {
		runtime = self.manifest.RuntimeFor(device.Platform)
		if runtime == nil {
			return nil, nil, nil, safetyUnavailable("this build pins no classifier runtime for %s", device.Platform)
		}
		files = append(files, &safetyStoreFile{kind: SafetyFileRuntime, file: runtime.Library, directory: self.engineDirectory})
	}
	files = append(files,
		&safetyStoreFile{kind: SafetyFileModel, file: model.Model, directory: self.modelDirectory},
		&safetyStoreFile{kind: SafetyFileVocabulary, file: model.Vocabulary, directory: self.modelDirectory},
		&safetyStoreFile{kind: SafetyFileConfusables, file: self.manifest.Confusables, directory: self.modelDirectory},
	)
	return model, runtime, files, nil
}

// Whether this build pins a classifier for this device whose switch is on, so that its files are worth fetching.
func (self *SafetyModelStore) pins(ctx context.Context) bool {
	model, _, _, err := self.selection(ctx)
	return err == nil && model.Auto
}

// Fetches each file of the device's set that is not in place on its pin, then verifies them all (see the file
// comment), reporting progress to listener where it is not nil, one call at a time. An error matches
// ErrSafetyUnavailable; what was written is kept for the next fetch.
func (self *SafetyModelStore) Fetch(ctx context.Context, listener func(*SafetyFetchProgress)) error {
	self.fetchCount.Add(1)
	defer self.fetchCount.Add(-1)
	release, err := self.takeWork(ctx)
	if err != nil {
		return err
	}
	defer release()
	_, _, files, err := self.selection(ctx)
	if err != nil {
		return err
	}
	for i, file := range files {
		report := func(done int64) {
			if listener != nil {
				listener(&SafetyFetchProgress{Kind: file.kind, File: file.file.Name, ByteCount: file.file.ByteCount,
					DoneByteCount: done, FileIndex: i + 1, FileCount: len(files)})
			}
		}
		if err := self.fetchFile(ctx, file, report); err != nil {
			return err
		}
	}
	return self.checkWithLock(ctx)
}

// Verifies the device's set in place, without the network: Ready once every file matches its pin. While a fetch runs,
// which may take minutes and verifies what it fetched, it answers unavailable at once. An error matches
// ErrSafetyUnavailable.
func (self *SafetyModelStore) Check(ctx context.Context) error {
	if self.fetchCount.Load() != 0 {
		return safetyUnavailable("the classifier's files are being fetched")
	}
	release, err := self.takeWork(ctx)
	if err != nil {
		return err
	}
	defer release()
	return self.checkWithLock(ctx)
}

// Waits for the fetch or check under way, which a daemon's other network may have started, or until ctx ends.
func (self *SafetyModelStore) takeWork(ctx context.Context) (release func(), err error) {
	select {
	case self.work <- struct{}{}:
		return func() { <-self.work }, nil
	case <-ctx.Done():
		return nil, safetyUnavailable("the classifier's files are at work elsewhere: %s", ctx.Err())
	}
}

// Check's work, with the slot taken.
func (self *SafetyModelStore) checkWithLock(ctx context.Context) error {
	set, err := self.verify(ctx)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.verified, self.failed = set, err
	return err
}

// The device's set, each file read whole and matched to its pin, the vocabulary and the table parsed from the bytes
// matched.
func (self *SafetyModelStore) verify(ctx context.Context) (*SafetyModelSet, error) {
	model, runtime, files, err := self.selection(ctx)
	if err != nil {
		return nil, err
	}
	set := &SafetyModelSet{Release: self.manifest.Release, Model: model}
	for _, file := range files {
		switch file.kind {
		case SafetyFileVocabulary, SafetyFileConfusables:
			data, err := safetyReadPinned(file.path(), file.file)
			if err != nil {
				return nil, err
			}
			if file.kind == SafetyFileVocabulary {
				vocabulary, err := LoadSafetyVocabulary(data, self.settings)
				if err != nil {
					return nil, err
				}
				if set.Tokenizer, err = NewSafetyTokenizer(vocabulary, self.settings); err != nil {
					return nil, err
				}
			} else if set.Confusables, err = LoadSafetyConfusables(data, self.settings); err != nil {
				return nil, err
			}
		default:
			matches, err := safetyFileMatches(file.path(), file.file)
			if err != nil || !matches {
				return nil, safetyUnavailable("%s is not on its pin", file.file.Name)
			}
			if file.kind == SafetyFileModel {
				set.ModelPath, set.ModelSha256 = file.path(), file.file.Sha256
			} else {
				set.Runtime = &SafetyRuntimeFile{Path: file.path(), Sha256: file.file.Sha256, ApiVersion: runtime.ApiVersion}
			}
		}
	}
	return set, nil
}

// Whether every file of the device's set is verified.
func (self *SafetyModelStore) Ready() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.verified != nil
}

// The verified set, where its model's switch is on; else ErrSafetyUnavailable, saying why, so every verdict asks.
func (self *SafetyModelStore) Classifier() (*SafetyModelSet, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch {
	case self.excluded != "":
		return nil, safetyUnavailable("this device runs no classifier: %s", self.excluded)
	case self.verified == nil && self.failed != nil:
		return nil, self.failed
	case self.verified == nil:
		return nil, safetyUnavailable("the classifier's files are not verified yet")
	case !self.verified.Model.Auto:
		return nil, safetyUnavailable("the release ships %s with automatic approvals off", self.verified.Model.Name)
	}
	return self.verified, nil
}

// See SafetyEngineFiles: the verified runtime library.
func (self *SafetyModelStore) Runtime(ctx context.Context) (*SafetyRuntimeFile, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.verified == nil || self.verified.Runtime == nil {
		return nil, safetyUnavailable("no verified runtime")
	}
	runtime := *self.verified.Runtime
	return &runtime, nil
}

// See SafetyEngineFiles: the pin of the verified model at path.
func (self *SafetyModelStore) ModelSha256(ctx context.Context, path string) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.verified == nil || self.verified.ModelPath != path {
		return "", safetyUnavailable("no verified model at that path")
	}
	return self.verified.ModelSha256, nil
}

// The bytes of the file at path, read whole and matched to file's size and SHA-256.
func safetyReadPinned(path string, file *SafetyManifestFile) ([]byte, error) {
	opened, err := os.Open(path)
	if err != nil {
		return nil, safetyUnavailable("%s is not in place", file.Name)
	}
	defer opened.Close()
	data, err := io.ReadAll(io.LimitReader(opened, file.ByteCount+1))
	if err != nil {
		return nil, safetyUnavailable("%s does not read", file.Name)
	}
	digest := sha256.Sum256(data)
	if int64(len(data)) != file.ByteCount || hex.EncodeToString(digest[:]) != file.Sha256 {
		return nil, safetyUnavailable("%s is not on its pin", file.Name)
	}
	return data, nil
}

// Whether the file at path is file, by its size and SHA-256; an error only where it is there and does not read.
func safetyFileMatches(path string, file *SafetyManifestFile) (bool, error) {
	opened, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer opened.Close()
	info, err := opened.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != file.ByteCount {
		return false, err
	}
	digest := sha256.New()
	if _, err := io.Copy(digest, opened); err != nil {
		return false, err
	}
	return hex.EncodeToString(digest.Sum(nil)) == file.Sha256, nil
}

// A fetch's failure: unavailable, naming the file.
func safetyFetchFault(file *SafetyManifestFile, format string, a ...any) error {
	return safetyUnavailable("%s: %s", file.Name, fmt.Sprintf(format, a...))
}

// Takes one file whole into its directory (see the file comment): kept where it is in place on its pin, else brought by
// the download and moved into place only on its pin. report hears the bytes done.
func (self *SafetyModelStore) fetchFile(ctx context.Context, store *safetyStoreFile, report func(done int64)) error {
	file := store.file
	if err := os.MkdirAll(store.directory, 0o700); err != nil {
		return safetyFetchFault(file, "its directory: %s", err)
	}
	path := store.path()
	matches, err := safetyFileMatches(path, file)
	if err != nil {
		return safetyFetchFault(file, "it does not read: %s", err)
	}
	if matches {
		report(file.ByteCount)
		return nil
	}
	// a file off its pin is deleted before anything is fetched over it
	if err := inferRemoveIfExists(path); err != nil {
		return safetyFetchFault(file, "%s", err)
	}
	fetched, err := self.download.Fetch(ctx, file.modelFile(), func(progress *InferModelDownloadProgress) {
		report(progress.DoneByteCount)
	})
	if err != nil {
		if ctx.Err() != nil {
			return safetyUnavailable("%s", ctx.Err())
		}
		// what went wrong is the download's to say
		return fmt.Errorf("%w: %s: %w", ErrSafetyUnavailable, file.Name, err)
	}
	matches, err = safetyFileMatches(fetched.Path(), file)
	if err != nil || !matches {
		// its chunks passed and the whole does not: the pins disagree, so it goes
		fetched.Remove(ctx)
		return safetyFetchFault(file, "what came is not the release's file, so it was deleted")
	}
	if err := os.Rename(fetched.Path(), path); err != nil {
		return safetyFetchFault(file, "%s", err)
	}
	if err := inferSyncDirectory(store.directory); err != nil {
		return safetyFetchFault(file, "%s", err)
	}
	// what is left of the download: its index and its mark
	if err := fetched.Remove(ctx); err != nil {
		return safetyFetchFault(file, "%s", err)
	}
	report(file.ByteCount)
	return nil
}
