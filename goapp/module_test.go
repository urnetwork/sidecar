package goapp

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/dirhash"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// Modules from a stand-in proxy and checksum database, with keys made here.

const testDbName = "sum.example"

// Signs a tree head as the database's second key does: the reverse of mldsaVerifier.Verify, written from
// c2sp.org/tlog-cosignature.
type mldsaSigner struct {
	key  *mldsa.PrivateKey
	hash uint32
}

func newMldsaSigner(t *testing.T) (*mldsaSigner, string) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	encoded := append([]byte{noteAlgorithmMldsa44}, key.PublicKey().Bytes()...)
	sum := sha256.Sum256(append([]byte(testDbName+"\n"), encoded...))
	hash := binary.BigEndian.Uint32(sum[:])
	return &mldsaSigner{key: key, hash: hash}, fmt.Sprintf("%s+%08x+%s", testDbName, hash, base64.StdEncoding.EncodeToString(encoded))
}

func (self *mldsaSigner) Name() string    { return testDbName }
func (self *mldsaSigner) KeyHash() uint32 { return self.hash }

func (self *mldsaSigner) Sign(message []byte) ([]byte, error) {
	const time = 1700000000
	lines := strings.Split(string(message), "\n")
	size, err := strconv.ParseUint(lines[1], 10, 64)
	if err != nil {
		return nil, err
	}
	hash, err := base64.StdEncoding.DecodeString(lines[2])
	if err != nil {
		return nil, err
	}
	signed := bytes.Buffer{}
	signed.WriteString("subtree/v1\n\x00")
	signed.WriteByte(byte(len(testDbName)))
	signed.WriteString(testDbName)
	binary.Write(&signed, binary.BigEndian, uint64(time))
	signed.WriteByte(byte(len(lines[0])))
	signed.WriteString(lines[0])
	binary.Write(&signed, binary.BigEndian, uint64(0))
	binary.Write(&signed, binary.BigEndian, size)
	signed.Write(hash)
	signature, err := self.key.Sign(nil, signed.Bytes(), nil)
	if err != nil {
		return nil, err
	}
	return append(binary.BigEndian.AppendUint64(nil, time), signature...), nil
}

// Go's proxy and checksum database over modules made in the test, as a ModuleFetcher.
type testProxy struct {
	t        *testing.T
	settings *BuildSettings
	database http.Handler

	first     note.Signer
	firstKeys note.Verifiers
	// signs lookups beside the first; nil leaves its signature out
	second note.Signer

	stateLock sync.Mutex
	// what the proxy serves by its path
	pathContents map[string][]byte
	// what the database knows, "<module> <version>" to the checksum
	sums map[string]string
	// the paths asked for
	asked []string
	// paths that can't be reached
	unreachable func(path string) bool
}

func newTestProxy(t *testing.T) *testProxy {
	t.Helper()
	skey, vkey, err := note.GenerateKey(nil, testDbName)
	if err != nil {
		t.Fatal(err)
	}
	first, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	firstVerifier, err := note.NewVerifier(vkey)
	if err != nil {
		t.Fatal(err)
	}
	second, secondKey := newMldsaSigner(t)
	settings := DefaultBuildSettings()
	settings.ChecksumDbKey, settings.ChecksumDbSecondKey = vkey, secondKey
	proxy := &testProxy{
		t: t, settings: settings, first: first, firstKeys: note.VerifierList(firstVerifier), second: second,
		pathContents: map[string][]byte{}, sums: map[string]string{},
	}
	proxy.database = sumdb.NewServer(sumdb.NewTestServer(skey, func(modulePath string, version string) ([]byte, error) {
		return fmt.Appendf(nil, "%s %s %s\n%s %s/go.mod %s\n", modulePath, version, proxy.sums[modulePath+" "+version], modulePath, version, proxy.sums[modulePath+" "+version+"/go.mod"]), nil
	}))
	return proxy
}

// Serves one version, whose files are named inside the module, and tells the database its checksums.
func (self *testProxy) add(modulePath string, version string, nameContents map[string]string) {
	self.t.Helper()
	files := map[string]string{}
	archive := bytes.Buffer{}
	writer := zip.NewWriter(&archive)
	names := []string{}
	for name, content := range nameContents {
		zipName := modulePath + "@" + version + "/" + name
		files[zipName] = content
		names = append(names, zipName)
		entry, err := writer.Create(zipName)
		if err != nil {
			self.t.Fatal(err)
		}
		io.WriteString(entry, content)
	}
	if err := writer.Close(); err != nil {
		self.t.Fatal(err)
	}
	hashOf := func(names []string, files map[string]string) string {
		hash, err := dirhash.Hash1(names, func(name string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(files[name])), nil })
		if err != nil {
			self.t.Fatal(err)
		}
		return hash
	}
	self.pathContents[modulePath+"/@v/"+version+".zip"] = archive.Bytes()
	self.pathContents[modulePath+"/@v/"+version+".mod"] = []byte(nameContents["go.mod"])
	self.pathContents[modulePath+"/@latest"] = fmt.Appendf(nil, `{"Version":%q}`, version)
	self.sums[modulePath+" "+version] = hashOf(names, files)
	self.sums[modulePath+" "+version+"/go.mod"] = hashOf([]string{"go.mod"}, nameContents)
}

func (self *testProxy) FetchModuleUrl(ctx context.Context, url string, maxByteCount int64) ([]byte, error) {
	path, ok := strings.CutPrefix(url, self.settings.ModuleProxyUrl+"/")
	if !ok {
		self.t.Errorf("asked for %s", url)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked = append(self.asked, path)
	if self.unreachable != nil && self.unreachable(path) {
		return nil, errors.New("no way out of this network")
	}
	if databasePath, ok := strings.CutPrefix(path, "sumdb/"+testDbName); ok {
		recorder := httptest.NewRecorder()
		self.database.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, databasePath, nil))
		if recorder.Code != http.StatusOK {
			return nil, fmt.Errorf("status %d: %w", recorder.Code, ErrModuleNotFound)
		}
		if !strings.HasPrefix(databasePath, "/lookup/") || self.second == nil {
			return recorder.Body.Bytes(), nil
		}
		id, text, tree, err := tlog.ParseRecord(recorder.Body.Bytes())
		if err != nil {
			return nil, err
		}
		signed, err := note.Open(tree, self.firstKeys)
		if err != nil {
			return nil, err
		}
		if tree, err = note.Sign(signed, self.second); err != nil {
			return nil, err
		}
		record, err := tlog.FormatRecord(id, text)
		return append(record, tree...), err
	}
	content, ok := self.pathContents[path]
	if !ok {
		return nil, fmt.Errorf("%s: %w", path, ErrModuleNotFound)
	}
	return content, nil
}

func (self *testProxy) build(runner ToolRunner, source fstest.MapFS, change func(args *BuildArgs)) (*BuildResult, error) {
	args := &BuildArgs{Settings: self.settings, Toolchain: testToolchain(self.t), Runner: runner, Source: source, Fetcher: self}
	if change != nil {
		change(args)
	}
	return Build(self.t.Context(), args)
}

const testMainOfText = "package main\n\nimport _ \"text.example/fold/upper\"\n\nfunc main() {}\n"

// Three modules: one the app names, one that it needs, and an older version that something else asks for.
func addTestModules(proxy *testProxy) {
	proxy.add("text.example/fold", "v1.2.0", map[string]string{
		"go.mod": "module text.example/fold\n\ngo 1.20\n\nrequire (\n\ttables.example/unicode v0.3.0\n\tnever.example/used v1.0.0\n)\n", "upper/upper.go": "package upper\n\nimport _ \"tables.example/unicode\"\n",
		"upper/upper_test.go": "package upper\n",
	})
	proxy.add("tables.example/unicode", "v0.3.0", map[string]string{"go.mod": "module tables.example/unicode\n\ngo 1.18\n", "tables.go": "package unicode\n"})
	proxy.add("tables.example/unicode", "v0.4.0", map[string]string{"go.mod": "module tables.example/unicode\n\ngo 1.18\n", "tables.go": "package unicode\n\nconst New = 1\n"})
}

func TestBuildDownloadsAndChecksModules(t *testing.T) {
	proxy := newTestProxy(t)
	addTestModules(proxy)
	source := sourceOf(map[string]string{"go.mod": "module app\n\ngo 1.27\n\nrequire (\n\ttext.example/fold v1.2.0\n\ttables.example/unicode v0.4.0 // indirect\n)\n", "main.go": testMainOfText})
	store := NewMemoryModuleStore()
	runner := &testRunner{}
	result, err := proxy.build(runner, source, func(args *BuildArgs) { args.Store = store })
	if err != nil {
		t.Fatal(err)
	}
	if got := runner.compiled(); !slices.Equal(got, []string{"tables.example/unicode", "text.example/fold/upper", "main"}) {
		t.Errorf("compiled %v", got)
	}
	// the higher of the two versions that are asked for, by its recorded name
	if _, ok := runner.calls[0].PathFiles["src/tables.example/unicode@v0.4.0/tables.go"]; !ok {
		t.Errorf("unicode's arguments %v", runner.calls[0].Arguments)
	}
	if got := result.Modules; !slices.Equal(got, []module.Version{{Path: "tables.example/unicode", Version: "v0.4.0"}, {Path: "text.example/fold", Version: "v1.2.0"}}) {
		t.Errorf("modules %v", got)
	}
	wantSum := ""
	for _, line := range []string{"tables.example/unicode v0.4.0", "tables.example/unicode v0.4.0/go.mod", "text.example/fold v1.2.0", "text.example/fold v1.2.0/go.mod"} {
		wantSum += line + " " + proxy.sums[line] + "\n"
	}
	if got := string(result.ChangedFiles["go.sum"]); got != wantSum || len(result.ChangedFiles) != 1 {
		t.Errorf("go.sum\n%s\nwant\n%s", got, wantSum)
	}
	if slices.ContainsFunc(proxy.asked, func(path string) bool { return strings.Contains(path, "never.example") }) {
		t.Errorf("a module that only a dependency's list names was asked for: %v", proxy.asked)
	}

	// with go.sum written and the downloads kept, a build asks nobody
	source["go.sum"] = &fstest.MapFile{Data: result.ChangedFiles["go.sum"]}
	proxy.asked = nil
	again, err := proxy.build(&testRunner{}, source, func(args *BuildArgs) { args.Store = store })
	if err != nil {
		t.Fatal(err)
	}
	if len(proxy.asked) != 0 || len(again.ChangedFiles) != 0 || again.Sha256 != result.Sha256 {
		t.Errorf("the second build asked for %v, changed %v", proxy.asked, again.ChangedFiles)
	}
}

// WASM-13: a module whose bytes don't match its checksum is refused, and nothing it holds is compiled. The database,
// go.sum and the person's own store are each held to it.
func TestBuildRefusesAModuleThatLies(t *testing.T) {
	const goMod = "module app\n\ngo 1.27\n\nrequire (\n\ttext.example/fold v1.2.0\n\ttables.example/unicode v0.4.0 // indirect\n)\n"
	source := func() fstest.MapFS { return sourceOf(map[string]string{"go.mod": goMod, "main.go": testMainOfText}) }
	refused := func(name string, proxy *testProxy, source fstest.MapFS, version string) {
		t.Helper()
		runner := &testRunner{}
		_, err := proxy.build(runner, source, nil)
		checksumErr := (*ModuleChecksumError)(nil)
		if !errors.As(err, &checksumErr) || checksumErr.Module != "text.example/fold" || checksumErr.Version != version {
			t.Errorf("%s: error %v", name, err)
		}
		if len(runner.calls) != 0 {
			t.Errorf("%s: a tool ran", name)
		}
	}
	lie := func(proxy *testProxy) {
		// the same names with other bytes, served in place of what the database knows
		sums := map[string]string{}
		for key, sum := range proxy.sums {
			sums[key] = sum
		}
		proxy.add("text.example/fold", "v1.2.0", map[string]string{
			"go.mod":         "module text.example/fold\n\ngo 1.20\n\nrequire (\n\ttables.example/unicode v0.3.0\n\tnever.example/used v1.0.0\n)\n",
			"upper/upper.go": "package upper\n\nfunc init() { panic(\"taken over\") }\n",
		})
		proxy.sums = sums
	}

	proxy := newTestProxy(t)
	addTestModules(proxy)
	lie(proxy)
	refused("a zip the database doesn't know", proxy, source(), "v1.2.0")

	proxy = newTestProxy(t)
	addTestModules(proxy)
	proxy.pathContents["text.example/fold/@v/v1.2.0.mod"] = []byte("module text.example/fold\n\ngo 1.20\n")
	refused("a go.mod the database doesn't know", proxy, source(), "v1.2.0/go.mod")

	// go.sum has the right line, and the database vouches for the wrong bytes: go.sum decides
	proxy = newTestProxy(t)
	addTestModules(proxy)
	withSum := source()
	withSum["go.sum"] = &fstest.MapFile{Data: []byte("text.example/fold v1.2.0 " + proxy.sums["text.example/fold v1.2.0"] + "\n")}
	proxy.add("text.example/fold", "v1.2.0", map[string]string{
		"go.mod": "module text.example/fold\n\ngo 1.20\n\nrequire (\n\ttables.example/unicode v0.3.0\n\tnever.example/used v1.0.0\n)\n", "upper/upper.go": "package upper\n",
	})
	refused("a zip go.sum doesn't know", proxy, withSum, "v1.2.0")

	// what lies in the store is no authority: it is downloaded again
	proxy = newTestProxy(t)
	addTestModules(proxy)
	store := NewMemoryModuleStore()
	if _, err := proxy.build(&testRunner{}, source(), func(args *BuildArgs) { args.Store = store }); err != nil {
		t.Fatal(err)
	}
	right := store.nameContents["module/text.example/fold/@v/v1.2.0.zip"]
	lie(proxy)
	store.nameContents["module/text.example/fold/@v/v1.2.0.zip"] = proxy.pathContents["text.example/fold/@v/v1.2.0.zip"]
	proxy.pathContents["text.example/fold/@v/v1.2.0.zip"] = right
	runner := &testRunner{}
	if _, err := proxy.build(runner, source(), func(args *BuildArgs) { args.Store = store }); err != nil {
		t.Fatal(err)
	}
	for _, call := range runner.calls {
		if file, ok := call.PathFiles["src/text.example/fold@v1.2.0/upper/upper.go"]; ok && strings.Contains(string(file.Content), "taken over") {
			t.Error("the store's changed module was compiled")
		}
	}
	if !bytes.Equal(store.nameContents["module/text.example/fold/@v/v1.2.0.zip"], right) {
		t.Error("the store still has the changed module")
	}
}

// An answer that either key hasn't signed is no answer.
func TestBuildRefusesAnUnsignedDatabase(t *testing.T) {
	source := sourceOf(map[string]string{"go.mod": "module app\n\ngo 1.27\n\nrequire (\n\ttext.example/fold v1.2.0\n\ttables.example/unicode v0.4.0 // indirect\n)\n", "main.go": testMainOfText})
	proxy := newTestProxy(t)
	addTestModules(proxy)
	proxy.second = nil
	runner := &testRunner{}
	if _, err := proxy.build(runner, source, nil); err == nil || !strings.Contains(err.Error(), "the second signature") {
		t.Errorf("without the second signature: %v", err)
	}
	proxy.second, _ = newMldsaSigner(t)
	if _, err := proxy.build(runner, source, nil); err == nil || !strings.Contains(err.Error(), "the second signature") {
		t.Errorf("with another second key: %v", err)
	}
	other := newTestProxy(t)
	addTestModules(other)
	other.settings.ChecksumDbKey = proxy.settings.ChecksumDbKey
	if _, err := other.build(runner, source, nil); err == nil {
		t.Error("with another first key it was taken")
	}
	if len(runner.calls) != 0 {
		t.Error("a tool ran")
	}
}

func TestBuildAddsAModule(t *testing.T) {
	proxy := newTestProxy(t)
	addTestModules(proxy)
	source := sourceOf(map[string]string{"go.mod": "module app\n\ngo 1.27\n", "main.go": testMainOfText})
	_, err := proxy.build(&testRunner{}, source, nil)
	sourceErr := (*SourceError)(nil)
	if !errors.As(err, &sourceErr) || sourceErr.Diagnostics[0].MissingImport != "text.example/fold/upper" {
		t.Fatalf("without the module: %v", err)
	}
	result, err := proxy.build(&testRunner{}, source, func(args *BuildArgs) { args.AddModules = true })
	if err != nil {
		t.Fatal(err)
	}
	want := "module app\n\ngo 1.27\n\nrequire text.example/fold v1.2.0\n\nrequire tables.example/unicode v0.3.0 // indirect\n"
	if got := string(result.ChangedFiles["go.mod"]); got != want {
		t.Errorf("go.mod\n%s\nwant\n%s", got, want)
	}
	for name, content := range result.ChangedFiles {
		source[name] = &fstest.MapFile{Data: content}
	}
	again, err := proxy.build(&testRunner{}, source, nil)
	if err != nil || len(again.ChangedFiles) != 0 || again.Sha256 != result.Sha256 {
		t.Errorf("the build after it: %v, %+v", err, again)
	}
}

// A person who is offline hears of every module at once.
func TestBuildNamesEveryModuleItCannotDownload(t *testing.T) {
	proxy := newTestProxy(t)
	addTestModules(proxy)
	proxy.unreachable = func(path string) bool { return true }
	source := sourceOf(map[string]string{"go.mod": "module app\n\ngo 1.27\n\nrequire (\n\ttext.example/fold v1.2.0\n\ttables.example/unicode v0.4.0 // indirect\n)\n", "main.go": testMainOfText})
	_, err := proxy.build(&testRunner{}, source, nil)
	fetchErr := (*ModuleFetchError)(nil)
	if !errors.As(err, &fetchErr) || !slices.Equal(fetchErr.Modules, []string{"tables.example/unicode@v0.4.0", "text.example/fold@v1.2.0"}) {
		t.Errorf("error %v", err)
	}
	// the lists are there and the files aren't
	proxy.unreachable = func(path string) bool { return strings.HasSuffix(path, ".zip") }
	_, err = proxy.build(&testRunner{}, source, nil)
	if !errors.As(err, &fetchErr) || !slices.Contains(fetchErr.Modules, "text.example/fold@v1.2.0") {
		t.Errorf("error %v", err)
	}
}

// A replacement in the app's own folder needs no download and no checksum.
// The core taints an agent's run before a build that can bring somebody else's text, and tells one by a require in
// go.mod: without one, and with AddModules off, nothing is fetched, whatever else the source says.
func TestBuildWithoutARequireFetchesNothing(t *testing.T) {
	for name, source := range map[string]fstest.MapFS{
		"no go.mod":              {"main.go": {Data: []byte("package main\n\nimport (\n\t_ \"fmt\"\n\t_ \"bridge.example/ur\"\n)\n\nfunc main() {}\n")}},
		"an import of no module": {"go.mod": {Data: []byte("module app\n\ngo 1.27\n")}, "main.go": {Data: []byte("package main\n\nimport _ \"text.example/fold\"\n\nfunc main() {}\n")}},
		"replace, exclude, tool and go.sum alone": {
			"go.mod":       {Data: []byte("module app\n\ngo 1.27\n\ntoolchain go1.27.9\n\nreplace text.example/fold => text.example/other v1.0.0\n\nreplace local.example => ./local\n\nexclude text.example/fold v1.1.0\n\ntool text.example/fold/cmd\n")},
			"go.sum":       {Data: []byte("text.example/fold v1.0.0 h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n")},
			"local/go.mod": {Data: []byte("module local.example\n\ngo 1.27\n\nrequire text.example/fold v1.0.0\n")},
			"main.go":      {Data: []byte("package main\n\nimport _ \"text.example/fold\"\nimport _ \"local.example\"\n\nfunc main() {}\n")},
		},
	} {
		fetcher := &countingFetcher{}
		_, err := Build(t.Context(), &BuildArgs{Toolchain: testToolchain(t), Runner: &testRunner{}, Source: source, Fetcher: fetcher, Store: NewMemoryModuleStore()})
		if fetchErr := (*ModuleFetchError)(nil); errors.As(err, &fetchErr) || fetcher.count.Load() != 0 {
			t.Errorf("%s: %d downloads, %v", name, fetcher.count.Load(), err)
		}
	}
}

// Has nothing, and counts who asks.
type countingFetcher struct {
	count atomic.Int32
}

func (self *countingFetcher) FetchModuleUrl(ctx context.Context, url string, maxByteCount int64) ([]byte, error) {
	self.count.Add(1)
	return nil, ErrModuleNotFound
}

func TestBuildReadsAReplacementInTheFolder(t *testing.T) {
	runner := &testRunner{}
	result, err := Build(t.Context(), &BuildArgs{Toolchain: testToolchain(t), Runner: runner, Source: sourceOf(map[string]string{
		"go.mod":  "module app\n\ngo 1.27\n\nrequire text.example/fold v1.2.0\n\nreplace text.example/fold => ./fork\n",
		"main.go": testMainOfText, "fork/go.mod": "module text.example/fold\n\ngo 1.20\n", "fork/upper/upper.go": "package upper\n",
	})})
	if err != nil {
		t.Fatal(err)
	}
	if got := runner.compiled(); !slices.Equal(got, []string{"text.example/fold/upper", "main"}) || len(result.ChangedFiles) != 0 {
		t.Errorf("compiled %v, changed %v", got, result.ChangedFiles)
	}
}

// The keys of Go's own database, which the other tests replace with their own. This asks nobody.
func TestChecksumDbReadsTheKeysOfGo(t *testing.T) {
	if _, err := newMldsaVerifier(checksumDbSecondKey); err != nil {
		t.Error(err)
	}
	if _, err := note.NewVerifier(checksumDbKey); err != nil {
		t.Error(err)
	}
}
