// The modules a Go app uses (§58.3, Q-WASM-7): downloaded from Go's public proxy through URnetwork's own fetch, held to
// go.sum and to Go's checksum database, and kept in the person's EVS afterwards. A module's bytes are never used before
// their hash is known, and nothing a module holds runs while building (WASM-13).

package goapp

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"
)

// The answer that Go's proxy has no such thing, which an error of a ModuleFetcher wraps for the statuses 404 and 410.
var ErrModuleNotFound = errors.New("not found")

// Reads one https address, whole. The app leaves by the network's own way out (§22), so the proxy sees an exit's
// address. A body over maxByteCount is an error. Safe for concurrent use.
type ModuleFetcher interface {
	FetchModuleUrl(ctx context.Context, url string, maxByteCount int64) ([]byte, error)
}

// Where downloads are kept: a folder of the person's EVS. A name has forward slashes, and an absent one gives an error
// that wraps fs.ErrNotExist. A build goes on without a module file that it can't read or write here. What it returns is checked again, so a store that somebody else can write is no danger.
// Safe for concurrent use.
type ModuleStore interface {
	ReadModuleFile(ctx context.Context, name string) ([]byte, error)
	WriteModuleFile(ctx context.Context, name string, content []byte) error
}

// A store that keeps nothing longer than itself.
type MemoryModuleStore struct {
	stateLock    sync.Mutex
	nameContents map[string][]byte
}

func NewMemoryModuleStore() *MemoryModuleStore {
	return &MemoryModuleStore{nameContents: map[string][]byte{}}
}

func (self *MemoryModuleStore) ReadModuleFile(ctx context.Context, name string) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	content, ok := self.nameContents[name]
	if !ok {
		return nil, fmt.Errorf("%s: %w", name, fs.ErrNotExist)
	}
	return content, nil
}

func (self *MemoryModuleStore) WriteModuleFile(ctx context.Context, name string, content []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.nameContents[name] = content
	return nil
}

// Refuses a module whose bytes aren't the ones go.sum or the checksum database knows. Nothing of it was used.
type ModuleChecksumError struct {
	Module string
	// what was downloaded: a version, or a version with /go.mod
	Version string
	Got     string
	Want    string
}

func (self *ModuleChecksumError) Error() string {
	return fmt.Sprintf("%s@%s: the downloaded bytes have the checksum %s, and %s is expected: it was refused", self.Module, self.Version, self.Got, self.Want)
}

// The modules of one build: fetched, checked and opened once each. Safe for concurrent use.
type moduleCache struct {
	settings *BuildSettings
	fetcher  ModuleFetcher
	store    ModuleStore
	checksum *checksumDb
	// may be nil
	progress func(progress BuildProgress)

	stateLock sync.Mutex
	// go.sum's lines, "<module> <version>[/go.mod]" to its hashes
	sums map[string][]string
	// true once a line was added
	sumsChanged bool
	// each download, begun once
	nameDownloads map[string]func() ([]byte, error)
	versionFiles  map[module.Version]func() (fs.FS, error)
	// downloads begun and ended
	fetchCount   int
	fetchedCount int
}

func newModuleCache(settings *BuildSettings, fetcher ModuleFetcher, store ModuleStore, goSum []byte, progress func(progress BuildProgress)) (*moduleCache, error) {
	cache := &moduleCache{
		settings: settings, fetcher: fetcher, store: store, progress: progress,
		sums: map[string][]string{}, nameDownloads: map[string]func() ([]byte, error){}, versionFiles: map[module.Version]func() (fs.FS, error){},
	}
	lineNumber := 0
	for line := range strings.Lines(string(goSum)) {
		lineNumber += 1
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 3 {
			return nil, &SourceError{Diagnostics: []*Diagnostic{{File: "go.sum", Line: lineNumber, Message: "not a module, a version and a checksum"}}}
		}
		key := fields[0] + " " + fields[1]
		cache.sums[key] = append(cache.sums[key], fields[2])
	}
	checksum, err := newChecksumDb(settings, fetcher, store)
	if err != nil {
		return nil, err
	}
	cache.checksum = checksum
	return cache, nil
}

// go.sum with the lines this build added, in Go's order; nil when there is none to add.
func (self *moduleCache) changedGoSum() []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.sumsChanged {
		return nil
	}
	versions := []module.Version{}
	for key := range self.sums {
		modulePath, version, _ := strings.Cut(key, " ")
		versions = append(versions, module.Version{Path: modulePath, Version: version})
	}
	module.Sort(versions)
	text := bytes.Buffer{}
	for _, version := range versions {
		for _, sum := range self.sums[version.Path+" "+version.Version] {
			fmt.Fprintf(&text, "%s %s %s\n", version.Path, version.Version, sum)
		}
	}
	return text.Bytes()
}

// go.sum's checksum of a version's files, or empty for one that has none.
func (self *moduleCache) moduleSum(version module.Version) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	sums := self.sums[version.Path+" "+version.Version]
	if len(sums) == 0 {
		return ""
	}
	return sums[0]
}

// The proxy's path of one file of a version, which is its name in the store too.
func proxyPath(version module.Version, suffix string) (string, error) {
	if err := module.Check(version.Path, version.Version); err != nil {
		return "", err
	}
	escapedPath, err := module.EscapePath(version.Path)
	if err != nil {
		return "", err
	}
	escapedVersion, err := module.EscapeVersion(version.Version)
	if err != nil {
		return "", err
	}
	return escapedPath + "/@v/" + escapedVersion + suffix, nil
}

// One checked file of a version, from the store or the proxy. hash gives the checksum go.sum has for it, under
// sumVersion.
func (self *moduleCache) checkedFile(ctx context.Context, version module.Version, suffix string, sumVersion string, maxByteCount int64, hash func(content []byte) (string, error)) ([]byte, error) {
	name, err := proxyPath(version, suffix)
	if err != nil {
		return nil, err
	}
	download := func() ([]byte, error) {
		if content, err := self.store.ReadModuleFile(ctx, "module/"+name); err == nil {
			// a kept file that no longer matches is fetched again, and the fetched one has to match
			if self.checkSum(ctx, version, sumVersion, content, hash) == nil {
				return content, nil
			}
		}
		self.countFetch(version, 1, 0)
		defer self.countFetch(version, 0, 1)
		content, err := self.fetcher.FetchModuleUrl(ctx, self.settings.ModuleProxyUrl+"/"+name, maxByteCount)
		if err != nil {
			return nil, &ModuleFetchError{Modules: []string{version.Path + "@" + version.Version}, Err: err}
		}
		if err := self.checkSum(ctx, version, sumVersion, content, hash); err != nil {
			return nil, err
		}
		// a build doesn't need its store: one that can't be written makes the next build download again
		self.store.WriteModuleFile(ctx, "module/"+name, content)
		return content, nil
	}
	return self.downloadOnce(name, download)()
}

func (self *moduleCache) countFetch(version module.Version, begun int, ended int) {
	progress := func() BuildProgress {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.fetchCount += begun
		self.fetchedCount += ended
		return BuildProgress{Phase: BuildPhaseModules, DoneCount: self.fetchedCount, TotalCount: self.fetchCount, Name: version.Path + "@" + version.Version}
	}()
	if self.progress != nil {
		self.progress(progress)
	}
}

func (self *moduleCache) downloadOnce(name string, download func() ([]byte, error)) func() ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	once, ok := self.nameDownloads[name]
	if !ok {
		once = sync.OnceValues(download)
		self.nameDownloads[name] = once
	}
	return once
}

// Holds content to go.sum, and to the checksum database for a version go.sum doesn't have, whose line is then added.
func (self *moduleCache) checkSum(ctx context.Context, version module.Version, sumVersion string, content []byte, hash func(content []byte) (string, error)) error {
	got, err := hash(content)
	if err != nil {
		return fmt.Errorf("%s@%s: %w", version.Path, version.Version, err)
	}
	key := version.Path + " " + sumVersion
	wants := func() []string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.sums[key])
	}()
	known := 0 < len(wants)
	if !known {
		want, err := self.checksum.lookup(ctx, version.Path, sumVersion)
		if fetchErr := (*ModuleFetchError)(nil); errors.As(err, &fetchErr) {
			return &ModuleFetchError{Modules: []string{version.Path + "@" + version.Version}, Err: err}
		}
		if err != nil {
			return fmt.Errorf("%s@%s: Go's checksum database: %w", version.Path, version.Version, err)
		}
		wants = []string{want}
	}
	if !slices.Contains(wants, got) {
		return &ModuleChecksumError{Module: version.Path, Version: sumVersion, Got: got, Want: strings.Join(wants, " or ")}
	}
	if !known {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if len(self.sums[key]) == 0 {
			self.sums[key] = []string{got}
			self.sumsChanged = true
		}
	}
	return nil
}

// A version's go.mod.
func (self *moduleCache) goMod(ctx context.Context, version module.Version) (*modfile.File, error) {
	content, err := self.checkedFile(ctx, version, ".mod", version.Version+"/go.mod", self.settings.ModuleRecordMaxByteCount, func(content []byte) (string, error) {
		return dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(content)), nil })
	})
	if err != nil {
		return nil, err
	}
	file, err := modfile.ParseLax(version.Path+"@"+version.Version+"/go.mod", content, nil)
	if err != nil {
		return nil, err
	}
	if file.Module == nil {
		return nil, fmt.Errorf("%s@%s: its go.mod names no module", version.Path, version.Version)
	}
	return file, nil
}

// A version's files, read from its zip.
func (self *moduleCache) files(ctx context.Context, version module.Version) (fs.FS, error) {
	open := func() (fs.FS, error) {
		content, err := self.checkedFile(ctx, version, ".zip", version.Version, self.settings.ModuleMaxByteCount, func(content []byte) (string, error) {
			reader, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
			if err != nil {
				return "", err
			}
			nameFiles := map[string]*zip.File{}
			names := []string{}
			for _, file := range reader.File {
				names = append(names, file.Name)
				nameFiles[file.Name] = file
			}
			// one hash reads a name once, so a second file of the same name would go unchecked
			if len(nameFiles) != len(names) {
				return "", errors.New("the module's zip holds two files of one name")
			}
			return dirhash.Hash1(names, func(name string) (io.ReadCloser, error) { return nameFiles[name].Open() })
		})
		if err != nil {
			return nil, err
		}
		reader, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
		if err != nil {
			return nil, err
		}
		prefix := version.Path + "@" + version.Version
		for _, file := range reader.File {
			if !strings.HasPrefix(file.Name, prefix+"/") || path.Clean(file.Name) != file.Name {
				return nil, fmt.Errorf("%s: the module's zip holds %q", prefix, file.Name)
			}
		}
		return fs.Sub(reader, prefix)
	}
	once := func() func() (fs.FS, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		once, ok := self.versionFiles[version]
		if !ok {
			once = sync.OnceValues(open)
			self.versionFiles[version] = once
		}
		return once
	}()
	return once()
}

// The newest release of a module as the proxy knows it. Only for adding a module: a build uses the versions go.mod
// names.
func (self *moduleCache) latest(ctx context.Context, modulePath string) (string, error) {
	escapedPath, err := module.EscapePath(modulePath)
	if err != nil {
		return "", err
	}
	content, err := self.fetcher.FetchModuleUrl(ctx, self.settings.ModuleProxyUrl+"/"+escapedPath+"/@latest", self.settings.ModuleRecordMaxByteCount)
	if err != nil {
		return "", err
	}
	description := struct{ Version string }{}
	if err := json.Unmarshal(content, &description); err != nil {
		return "", fmt.Errorf("%s: the proxy's answer doesn't read: %w", modulePath, err)
	}
	if err := module.Check(modulePath, description.Version); err != nil {
		return "", err
	}
	return description.Version, nil
}
