//go:build !ios_extension && !sidecar_http

// The Go compiler as a download, for an app that came without it (DESIGN-COMPUTE.md §58.3): Android's from F-Droid and from
// our own page. Google Play's and Apple's stores let no app fetch what it runs, so theirs carry it, and a desktop's does.
//
//	what     one file, the pack that cmd/gotoolchainpack makes: the compiler, itself a WebAssembly file, and the compiled
//	         library. The app is built with its SHA-256, its size and the hash of each part (GoToolchainPin), so only that
//	         one file is ever taken, wherever it comes from
//	where    our api's model files, by its SHA-256 alone (infer_download.go): no account, token or device id goes with it.
//	         Each part is checked as it comes; one that was cut off goes on where it stopped
//	when     as the person's build needs it and they said yes to its size. No agent starts it, no page that opens, no start
//	         of the app
//	as what  data. The web view of the app's Go process reads its files and runs the compiler as it runs every WebAssembly
//	         file, in the same sandbox as the one that Google Play's app carries. Nothing of it is ever a program of
//	         Android's: none of it is marked to be executed, loaded as a library or handed to another process
//	removal  the person frees it among what takes space; the next build asks again. The pack of an earlier app goes as a
//	         newer app looks for its own

package sidecar

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
)

const goToolchainComponentName = "go-toolchain"

// The folder of the pack in the app's own state.
const goToolchainDirectory = "go-toolchain"

// The one pack that this app takes. Which files it was made from is in it too, so that a test tells a pin that is behind.
type GoToolchainPin struct {
	// the toolchain's own (goapp.ToolchainManifest)
	Id        string `json:"id"`
	GoVersion string `json:"go_version"`
	// of its compiler
	ToolSha256 string `json:"tool_sha256"`
	// of the source that its library's ur package was compiled from (GoToolchainBridgeSum)
	BridgeSum string `json:"bridge_sum"`
	// the pack's
	ByteCount   int64  `json:"byte_count"`
	Sha256      string `json:"sha256"`
	IndexSha256 string `json:"index_sha256"`
}

// Written by cmd/gotoolchainpack.
//
//go:embed go_toolchain_pack.json
var goToolchainPinJson []byte

//go:embed go_toolchain_pack_index.json
var goToolchainPackIndex []byte

var releaseGoToolchainPin = sync.OnceValue(func() *GoToolchainPin {
	pin := &GoToolchainPin{}
	if json.Unmarshal(goToolchainPinJson, pin) != nil {
		return nil
	}
	return pin
})

// The pack that this app is built to take, nil for none. The caller changes nothing of it.
func ReleaseGoToolchainPin() *GoToolchainPin {
	return releaseGoToolchainPin()
}

// How a release's source names protocol/wire, whose path has the release's version in it, and how the library does.
var goToolchainWirePath = regexp.MustCompile(`"github\.com/urnetwork/sidecar(/v[0-9]+)?/protocol/wire"`)

// Split, so that a release's rewrite of this repository's import paths leaves it.
const goToolchainWireLibraryPath = `"github.com/urnetwork/` + `sidecar/ur/wire"`

// The hash of the source that a toolchain's ur package is compiled from, as go.sum has one: the folders ur and
// protocol/wire without their tests, named and importing each other as in the library, so that every release of the same
// source has the same. A toolchain's own list names it too (goapp.ToolchainManifest's BridgeSum).
func GoToolchainBridgeSum(ur fs.FS, wire fs.FS) (string, error) {
	nameLines := map[string]string{}
	for _, folder := range []struct {
		prefix string
		source fs.FS
	}{{source: ur}, {prefix: "wire/", source: wire}} {
		entries, err := fs.ReadDir(folder.source, ".")
		if err != nil {
			return "", err
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			content, err := fs.ReadFile(folder.source, entry.Name())
			if err != nil {
				return "", err
			}
			name := folder.prefix + entry.Name()
			content = goToolchainWirePath.ReplaceAllLiteral(content, []byte(goToolchainWireLibraryPath))
			nameLines[name] = fmt.Sprintf("%x  %s\n", sha256.Sum256(content), name)
		}
	}
	list := sha256.New()
	for _, name := range slices.Sorted(maps.Keys(nameLines)) {
		list.Write([]byte(nameLines[name]))
	}
	return "h1:" + base64.StdEncoding.EncodeToString(list.Sum(nil)), nil
}

// Why the compiler couldn't be downloaded, in words for the person: a build's error shows them.
var (
	ErrGoToolchainNoSpace     = errors.New("the Go compiler wasn't downloaded: this device has too little free space")
	ErrGoToolchainUnavailable = errors.New("the Go compiler couldn't be downloaded: check the internet connection and build again")
	ErrGoToolchainCorrupt     = errors.New("the Go compiler wasn't downloaded: what came isn't the file that this app expects")
)

// The same as ids (GoAppBuild.ToolsError), for an app's own sentences.
const (
	GoAppToolsErrorNoSpace = "tools_no_space"
	GoAppToolsErrorOffline = "tools_offline"
	GoAppToolsErrorWrong   = "tools_wrong"
)

// "" where it wasn't the compiler's download that failed.
func goAppToolsErrorOf(err error) string {
	switch {
	case errors.Is(err, ErrGoToolchainNoSpace):
		return GoAppToolsErrorNoSpace
	case errors.Is(err, ErrGoToolchainUnavailable):
		return GoAppToolsErrorOffline
	case errors.Is(err, ErrGoToolchainCorrupt):
		return GoAppToolsErrorWrong
	}
	return ""
}

// The compiler's download on this device. One for a Sidecar (Sidecar.GoToolchain). Safe for concurrent use.
type GoToolchain struct {
	pin       *GoToolchainPin
	directory string
	download  *InferModelDownload

	// one download at a time: a second build waits for the first one's
	fetchLock sync.Mutex

	stateLock sync.Mutex
	isRead    bool
	isWhole   bool
	// of the pack, what is here
	doneByteCount int64
}

// Gives every Sidecar the download of the Go compiler this release names, which is unavailable without api or a state directory.
func init() {
	registerComputeComponent(goToolchainComponentName, func(sidecar *Sidecar) (*GoToolchain, error) {
		state, err := sidecar.inferStateDirectory()
		if err != nil {
			return nil, err
		}
		if sidecar.sidecarApi == nil {
			return nil, ErrGoToolchainUnavailable
		}
		return newGoToolchain(ReleaseGoToolchainPin(), &InferModelDownloadArgs{
			ApiUrl: sidecar.settings.ApiUrl, Transport: sidecar.sidecarApi.Transport(), Directory: filepath.Join(state, goToolchainDirectory),
			Settings: sidecar.settings.Infer, Clock: sidecar.clock, Log: sidecar.log,
			Index: func(string) []byte { return goToolchainPackIndex },
		})
	}, func(*GoToolchain) {})
}

// The compiler's download. ErrComputeComponentUnavailable before the Sidecar started and after it closed.
func (self *Sidecar) GoToolchain() (*GoToolchain, error) {
	return sidecarComputeComponent[GoToolchain](self, goToolchainComponentName)
}

// The download of one pinned compiler into a directory, refused where the pin or the directory won't do.
func newGoToolchain(pin *GoToolchainPin, args *InferModelDownloadArgs) (*GoToolchain, error) {
	if pin == nil {
		return nil, fmt.Errorf("%w: this app names none", ErrGoToolchainUnavailable)
	}
	download, err := NewInferModelDownload(args)
	if err != nil {
		return nil, err
	}
	self := &GoToolchain{pin: pin, directory: filepath.Clean(args.Directory), download: download}
	if _, err := self.file(); err != nil {
		return nil, err
	}
	return self, nil
}

// The pinned compiler as the model download describes a file.
func (self *GoToolchain) modelFile() *InferManifestModelFile {
	return &InferManifestModelFile{
		InferManifestFile: InferManifestFile{Sha256: self.pin.Sha256, ByteCount: self.pin.ByteCount}, IndexSha256: self.pin.IndexSha256,
	}
}

// The downloaded compiler's file, checked against the pin.
func (self *GoToolchain) file() (*InferModelFile, error) {
	return self.download.File(self.modelFile())
}

// The Go release of the pack.
func (self *GoToolchain) GoVersion() string {
	return self.pin.GoVersion
}

// The whole pack's file, empty while it isn't here whole. Its bytes were checked, and the file lies among the app's own.
func (self *GoToolchain) PackPath() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.readWithLock()
	if !self.isWhole {
		return ""
	}
	file, err := self.file()
	if err != nil {
		return ""
	}
	return file.Path()
}

// What is still to be downloaded, 0 once it is here.
func (self *GoToolchain) LeftByteCount() int64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.readWithLock()
	if self.isWhole {
		return 0
	}
	// a pack with every part here still has to be put together
	return max(1, self.pin.ByteCount-self.doneByteCount)
}

// What it takes on the device now, a part of it too.
func (self *GoToolchain) KeptByteCount() int64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.readWithLock()
	if self.isWhole {
		return self.pin.ByteCount
	}
	return self.doneByteCount
}

// Looks once at what an earlier run of the app left here, and removes the packs of other apps than this one.
func (self *GoToolchain) readWithLock() {
	if self.isRead {
		return
	}
	self.isRead = true
	entries, err := os.ReadDir(self.directory)
	if err != nil {
		// nothing was downloaded here
		return
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), self.pin.Sha256) {
			_ = os.Remove(filepath.Join(self.directory, entry.Name()))
		}
	}
	file, err := self.file()
	if err != nil {
		return
	}
	if opened, err := file.OpenWhole(context.Background()); err == nil {
		opened.Close()
		self.isWhole, self.doneByteCount = true, self.pin.ByteCount
		return
	}
	self.doneByteCount, _ = file.keptByteCount()
}

// Downloads what is missing. progress hears the bytes that are here and all of them. Ending ctx ends it, and the next call
// goes on from there. The caller has the person's yes to the size.
func (self *GoToolchain) Fetch(ctx context.Context, progress func(doneByteCount int64, byteCount int64)) error {
	self.fetchLock.Lock()
	defer self.fetchLock.Unlock()
	if self.LeftByteCount() == 0 {
		return nil
	}
	_, err := self.download.Fetch(ctx, self.modelFile(), func(now *InferModelDownloadProgress) {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.doneByteCount = now.DoneByteCount
		}()
		progress(now.DoneByteCount, now.ByteCount)
	})
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, ErrInferDownloadNoSpace):
		return fmt.Errorf("%w (%w)", ErrGoToolchainNoSpace, err)
	case errors.Is(err, ErrInferDownloadCorrupt):
		return fmt.Errorf("%w (%w)", ErrGoToolchainCorrupt, err)
	case errors.Is(err, ErrInferDownloadUnavailable), errors.Is(err, ErrInferDownloadAbsent):
		return fmt.Errorf("%w (%w)", ErrGoToolchainUnavailable, err)
	case err != nil:
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.isWhole, self.doneByteCount = true, self.pin.ByteCount
	return nil
}

// Frees what it takes, once a download that is out has ended.
func (self *GoToolchain) Remove(ctx context.Context) error {
	file, err := self.file()
	if err != nil {
		return err
	}
	if err := file.Remove(ctx); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.isRead, self.isWhole, self.doneByteCount = true, false, 0
	return nil
}

// The bytes of the parts that are here, 0 while a download of it runs or for none.
func (self *InferModelFile) keptByteCount() (int64, error) {
	release, ok := self.download.tryTakeSlot(self.file.Sha256)
	if !ok {
		return 0, nil
	}
	defer release()
	index := self.keptIndex()
	if index == nil {
		return 0, nil
	}
	return self.doneByteCountWithLock(index)
}
