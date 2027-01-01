// ur update's test world (DESIGN-COMPUTE §45; UPDATES-E2E-HANDOFF.md's harness, in one process): a stand-in
// for GitHub's releases of the sidecar repository, an httptest server recording every request; release keys
// made here and releases published with them; an install laid out under a temporary folder; and a runner that stands in
// for sudo and the package tools. The runner runs install, cp, chmod, tar, ln, mv and rm for real, without sudo, and only on
// paths under the test's own folders, so the switch's renames are the system's; a package manager's install is
// recorded, never run. Every key is a throwaway one made here, and no request leaves the loopback.

package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect/releasesig"
)

// The time the tests' world starts at.
var testUpdateStart = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// The commit the tests' releases say they were built from.
const testUpdateCommit = "0123456789abcdef0123456789abcdef01234567"

// A test's release keys, one of each kind, and the signatures factury/release writes with them.
type testUpdateKeys struct {
	ed25519 ed25519.PrivateKey
	mldsa   *mldsa.PrivateKey
}

func newTestUpdateKeys(t *testing.T) *testUpdateKeys {
	t.Helper()
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	return &testUpdateKeys{ed25519: private, mldsa: mldsaKey}
}

// The keys as a build holds them, each of others' as another key of its kind, as a spare is.
func (self *testUpdateKeys) public(others ...*testUpdateKeys) releasesig.Keys {
	public := releasesig.Keys{}
	for _, keys := range append([]*testUpdateKeys{self}, others...) {
		public.Ed25519 = append(public.Ed25519, keys.ed25519.Public().(ed25519.PublicKey))
		public.MlDsa87 = append(public.MlDsa87, keys.mldsa.PublicKey())
	}
	return public
}

// SHA256SUMS.sig and SHA256SUMS.sigs over sums.
func (self *testUpdateKeys) sign(t *testing.T, sums []byte) ([]byte, []byte) {
	t.Helper()
	return self.signWithin(t, sums, releasesig.ReleaseContext)
}

// The same with the ML-DSA-87 signature made within another context.
func (self *testUpdateKeys) signWithin(t *testing.T, sums []byte, within string) ([]byte, []byte) {
	t.Helper()
	edSignature := ed25519.Sign(self.ed25519, sums)
	mldsaSignature, err := self.mldsa.Sign(nil, sums, &mldsa.Options{Context: within})
	if err != nil {
		t.Fatal(err)
	}
	return []byte(base64.StdEncoding.EncodeToString(edSignature) + "\n"), releasesig.RenderSigs([]releasesig.SigLine{
		{Name: releasesig.Ed25519Name, KeyId: releasesig.KeyId(releasesig.Ed25519Name, self.ed25519.Public().(ed25519.PublicKey)), Signature: edSignature},
		{Name: releasesig.MlDsa87Name, KeyId: releasesig.KeyId(releasesig.MlDsa87Name, self.mldsa.PublicKey().Bytes()), Signature: mldsaSignature},
	})
}

// A stand-in for GitHub's releases: a release's file at /releases/download/v<version>/<name>, served whole, or past its
// end without end, after one redirect to an object store as GitHub serves it; and the release marked Latest's at
// /releases/latest/download/<name>, a redirect to it, or 404 while none is. Every request is recorded.
type testUpdateServer struct {
	server    *httptest.Server
	stateLock sync.Mutex
	// the version of the release marked Latest, empty for none
	latest string
	// each file by its /releases/download path
	files    map[string][]byte
	endless  map[string]bool
	requests []*http.Request
	// how many redirects to each path are not followed yet, and the paths asked for otherwise
	redirected map[string]int
	asked      []string
	// called with each request's path before it is answered
	during func(path string)
}

// Where the stand-in serves version's file of name, its release's tag in the path.
func testUpdateFilePath(version string, name string) string {
	return "/releases/download/v" + version + "/" + name
}

// Marks version's release Latest; empty for none.
func (self *testUpdateServer) markLatest(version string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.latest = version
}

func newTestUpdateServer(t *testing.T) *testUpdateServer {
	t.Helper()
	server := &testUpdateServer{files: map[string][]byte{}, endless: map[string]bool{}, redirected: map[string]int{}}
	server.server = httptest.NewServer(http.HandlerFunc(server.serve))
	t.Cleanup(server.server.Close)
	return server
}

func (self *testUpdateServer) serve(writer http.ResponseWriter, request *http.Request) {
	self.stateLock.Lock()
	self.requests = append(self.requests, request.Clone(context.Background()))
	if 0 < self.redirected[request.URL.Path] {
		self.redirected[request.URL.Path] -= 1
	} else {
		self.asked = append(self.asked, request.URL.Path)
	}
	latest := self.latest
	stored, isStored := strings.CutPrefix(request.URL.Path, "/objects/")
	path := request.URL.Path
	if isStored {
		path = "/releases/download/" + stored
	}
	content, found := self.files[path]
	endless := self.endless[path]
	during := self.during
	self.stateLock.Unlock()
	if during != nil {
		during(request.URL.Path)
	}
	if name, ok := strings.CutPrefix(request.URL.Path, "/releases/latest/download/"); ok && latest != "" {
		self.redirect(writer, request, testUpdateFilePath(latest, name))
		return
	}
	if !found {
		http.NotFound(writer, request)
		return
	}
	if !isStored {
		self.redirect(writer, request, "/objects/"+strings.TrimPrefix(path, "/releases/download/"))
		return
	}
	writer.WriteHeader(http.StatusOK)
	if _, err := writer.Write(content); err != nil || !endless {
		return
	}
	// without end, until the reader goes
	chunk := bytes.Repeat([]byte("x"), 32*1024)
	for {
		if _, err := writer.Write(chunk); err != nil {
			return
		}
		if request.Context().Err() != nil {
			return
		}
	}
}

func (self *testUpdateServer) setDuring(during func(path string)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.during = during
}

func (self *testUpdateServer) redirect(writer http.ResponseWriter, request *http.Request, path string) {
	self.stateLock.Lock()
	self.redirected[path] += 1
	self.stateLock.Unlock()
	http.Redirect(writer, request, path, http.StatusFound)
}

// The paths ur asked for itself, in order, without those a redirect sent it to.
func (self *testUpdateServer) askedPaths() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.asked)
}

func (self *testUpdateServer) put(path string, content []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.files[path] = content
	delete(self.endless, path)
}

func (self *testUpdateServer) remove(path string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.files, path)
}

func (self *testUpdateServer) sendWithoutEnd(path string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, ok := self.files[path]; !ok {
		self.files[path] = []byte{}
	}
	self.endless[path] = true
}

func (self *testUpdateServer) requestPaths() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	paths := []string{}
	for _, request := range self.requests {
		paths = append(paths, request.URL.Path)
	}
	return paths
}

// A release as the stand-ins serve it.
type testUpdateRelease struct {
	version   string
	signed    time.Time
	statement []byte
	sums      []byte
	files     map[string][]byte
}

// A release's version as its binary carries it, yyyy.m.d+code: build's sed over sidecar.go.
func testUpdateBinaryVersion(version string) string {
	return strings.Replace(version, "-", "+", 1)
}

// The stub a release's ur is: it names its version as a release's binary carries it, yyyy.m.d+code, and passes its
// self-test, or, broken, exits at start.
func testUpdateStub(version string, broken bool) []byte {
	if broken {
		return []byte("#!/bin/sh\nexit 1\n")
	}
	return []byte("#!/bin/sh\ncase \"$1\" in\n--version) echo \"ur " + testUpdateBinaryVersion(version) + "\" ;;\nupdate) echo self-test passed ;;\nesac\nexit 0\n")
}

// A release archive, ur and ur-engine at its top.
func testUpdateArchive(t *testing.T, version string, broken bool) []byte {
	t.Helper()
	buffer := &bytes.Buffer{}
	zipped := gzip.NewWriter(buffer)
	writer := tar.NewWriter(zipped)
	for _, file := range []struct {
		name    string
		content []byte
	}{{"ur", testUpdateStub(version, broken)}, {"ur-engine", []byte("#!/bin/sh\nexit 0\n")}} {
		if err := writer.WriteHeader(&tar.Header{Name: file.name, Mode: 0o755, Size: int64(len(file.content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(file.content); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zipped.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

// The test's world: the stand-ins, the release keys, the install, the runner and the clock.
type testUpdateWorld struct {
	t        *testing.T
	github   *testUpdateServer
	signers  map[int]*testUpdateKeys
	root     string
	cache    string
	state    string
	settings *urUpdateSettings
	host     *urUpdateHost
	runner   *testUpdateRunner
	clock    time.Time
	apiTime  time.Time
	apiKnown bool
	// the cli's environment
	environment map[string]string
	harness     bool
	euid        int
}

func newTestUpdateWorld(t *testing.T, running string) *testUpdateWorld {
	t.Helper()
	world := &testUpdateWorld{
		t:           t,
		github:      newTestUpdateServer(t),
		signers:     map[int]*testUpdateKeys{},
		root:        t.TempDir(),
		cache:       filepath.Join(t.TempDir(), "update"),
		state:       t.TempDir(),
		clock:       testUpdateStart,
		environment: map[string]string{},
		euid:        1000,
	}
	settings := defaultUrUpdateSettings()
	settings.ReleasesBaseUrl = world.github.server.URL + "/releases"
	settings.ScriptBinDirectory = filepath.Join(world.root, "usr", "local", "bin")
	settings.ScriptLibDirectory = filepath.Join(world.root, "usr", "local", "lib", "ur")
	settings.PackageBinPath = filepath.Join(world.root, "usr", "bin", "ur")
	settings.PackageCacheDirectory = filepath.Join(world.root, "var", "cache", "ur")
	settings.SystemConfigPath = filepath.Join(world.root, "etc", "ur", "update.json")
	settings.ImageMarkerPath = filepath.Join(world.root, "etc", "ur", "image")
	settings.SnapDirectory = filepath.Join(world.root, "snap")
	settings.HomebrewPrefixes = []string{filepath.Join(world.root, "opt", "homebrew")}
	world.settings = settings
	world.runner = &testUpdateRunner{t: t, allowed: []string{world.root, world.cache}, failFrom: -1, tools: map[string]bool{}}
	world.host = &urUpdateHost{
		goos:       "linux",
		goarch:     "amd64",
		version:    running,
		now:        func() time.Time { return world.clock },
		euid:       func() int { return world.euid },
		executable: func() (string, error) { return world.executable() },
		tool: func(name string) (string, error) {
			if world.runner.tools[name] || slices.Contains([]string{"sudo", "true", "install", "cp", "chmod", "tar", "ln", "mv", "rm"}, name) {
				return "/usr/bin/" + name, nil
			}
			return "", os.ErrNotExist
		},
		run:            world.runner.run,
		stateDirectory: func(cli *urCli) (string, error) { return world.state, nil },
		cacheDirectory: func(cli *urCli) (string, error) { return world.cache, nil },
		releaseKeys:    world.keys(1).public(),
		apiTime:        func(ctx context.Context) (time.Time, bool) { return world.apiTime, world.apiKnown },
		underHarness: func(ctx context.Context, cli *urCli, settings *urUpdateSettings) (bool, error) {
			return world.harness, nil
		},
		daemonsLine: urUpdateDaemonsLine,
		// a fixed seed, so the daily check's drawn minutes repeat from run to run
		random: rand.New(rand.NewPCG(1, 2)).Int64N,
	}
	return world
}

// A ur of this world's, as a command or a daemon runs it: its own process, the world's settings and system.
func (self *testUpdateWorld) updater() *urUpdater {
	cli, _, _ := newTestUrCli("")
	cli.settings.Update = self.settings
	cli.updateHost = self.host
	cli.getenv = func(name string) string { return self.environment[name] }
	return cli.updater()
}

// The requests a stand-in recorded, in order.
func (self *testUpdateServer) recorded() []*http.Request {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.requests)
}

// The keys of the given number, made on first use. This world's ur holds number 1's.
func (self *testUpdateWorld) keys(number int) *testUpdateKeys {
	if self.signers[number] == nil {
		self.signers[number] = newTestUpdateKeys(self.t)
	}
	return self.signers[number]
}

// Where this ur's executable resolves: the release in use of a script install, or a package's /usr/bin/ur.
func (self *testUpdateWorld) executable() (string, error) {
	if target, err := filepath.EvalSymlinks(filepath.Join(self.settings.ScriptBinDirectory, "ur")); err == nil {
		return target, nil
	}
	return self.settings.PackageBinPath, nil
}

// Lays a script install of version out: its release folder and the link.
func (self *testUpdateWorld) installScript(version string) {
	self.t.Helper()
	folder := filepath.Join(self.settings.ScriptLibDirectory, version)
	for _, directory := range []string{folder, self.settings.ScriptBinDirectory} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			self.t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(folder, "ur"), testUpdateStub(version, false), 0o755); err != nil {
		self.t.Fatal(err)
	}
	link := filepath.Join(self.settings.ScriptBinDirectory, "ur")
	os.Remove(link)
	if err := os.Symlink(filepath.Join(folder, "ur"), link); err != nil {
		self.t.Fatal(err)
	}
}

// Lays a package install out: /usr/bin/ur, a plain file.
func (self *testUpdateWorld) installPackage(version string) {
	self.t.Helper()
	if err := os.MkdirAll(filepath.Dir(self.settings.PackageBinPath), 0o755); err != nil {
		self.t.Fatal(err)
	}
	if err := os.WriteFile(self.settings.PackageBinPath, testUpdateStub(version, false), 0o755); err != nil {
		self.t.Fatal(err)
	}
}

// Where the script install's link points.
func (self *testUpdateWorld) linkTarget() string {
	self.t.Helper()
	target, err := os.Readlink(filepath.Join(self.settings.ScriptBinDirectory, "ur"))
	if err != nil {
		self.t.Fatal(err)
	}
	return target
}

// Every file and link under the install's root, with its content or target: what a refusal must leave unchanged.
func (self *testUpdateWorld) snapshot() map[string]string {
	self.t.Helper()
	files := map[string]string{}
	filepath.Walk(self.root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			target, _ := os.Readlink(path)
			files[path] = "-> " + target
		case info.Mode().IsRegular():
			content, _ := os.ReadFile(path)
			files[path] = string(content)
		default:
			files[path] = "dir"
		}
		return nil
	})
	return files
}

// Publishes version's release, signed by the keys numbered signer at signed, and marks it Latest: its statement, sums,
// signatures, archives and packages. broken makes its ur exit at start.
func (self *testUpdateWorld) release(version string, signer int, signed time.Time, broken bool) *testUpdateRelease {
	self.t.Helper()
	release := &testUpdateRelease{version: version, signed: signed, files: map[string][]byte{}}
	release.files[fmt.Sprintf("ur-%s-linux-amd64.tar.gz", version)] = testUpdateArchive(self.t, version, broken)
	release.files[fmt.Sprintf("ur_%s_amd64.deb", version)] = []byte("a test .deb of " + version + "\n")
	release.files[fmt.Sprintf("ur-%s.x86_64.rpm", version)] = []byte("a test .rpm of " + version + "\n")
	release.files[fmt.Sprintf("ur-%s-x86_64.pkg.tar.zst", version)] = []byte("a test pacman package of " + version + "\n")
	sizes := map[string]int64{}
	names := []string{}
	for name, content := range release.files {
		sizes[name] = int64(len(content))
		names = append(names, name)
	}
	sort.Strings(names)
	statement, err := json.MarshalIndent(map[string]any{
		"version":   version,
		"commit":    testUpdateCommit,
		"artifacts": names,
		"signed":    signed.Format(time.RFC3339),
		"expires":   signed.Add(60 * 24 * time.Hour).Format(time.RFC3339),
		"sizes":     sizes,
	}, "", "  ")
	if err != nil {
		self.t.Fatal(err)
	}
	release.statement = append(statement, '\n')
	release.sums = self.sums(release, release.statement)
	self.publish(release, signer)
	return release
}

// release's SHA256SUMS over its files and statement, as ursums writes them.
func (self *testUpdateWorld) sums(release *testUpdateRelease, statement []byte) []byte {
	lines := []string{}
	add := func(name string, content []byte) {
		sum := sha256.Sum256(content)
		lines = append(lines, hex.EncodeToString(sum[:])+"  "+name)
	}
	for name, content := range release.files {
		add(name, content)
	}
	add("ur-release.json", statement)
	sort.Strings(lines)
	return []byte(strings.Join(lines, "\n") + "\n")
}

// Puts release on the stand-in and marks it Latest, its sums signed by the keys numbered signer.
func (self *testUpdateWorld) publish(release *testUpdateRelease, signer int) {
	self.t.Helper()
	files := maps.Clone(release.files)
	files["ur-release.json"] = release.statement
	files["SHA256SUMS"] = release.sums
	files["SHA256SUMS.sig"], files["SHA256SUMS.sigs"] = self.keys(signer).sign(self.t, release.sums)
	for name, content := range files {
		self.github.put(testUpdateFilePath(release.version, name), content)
	}
	self.github.markLatest(release.version)
}

// One ur update with args, its exit code and what it printed; tty answers the question, nil for no terminal.
func (self *testUpdateWorld) update(tty *testTty, args ...string) (int, string, string) {
	self.t.Helper()
	if tty == nil {
		return self.updateIn(context.Background(), nil, args...)
	}
	return self.updateIn(context.Background(), tty, args...)
}

// update under ctx, which a Ctrl-C ends, on any terminal.
func (self *testUpdateWorld) updateIn(ctx context.Context, tty urTty, args ...string) (int, string, string) {
	self.t.Helper()
	cli, stdout, stderr := newTestUrCli("")
	cli.settings.Update = self.settings
	cli.updateHost = self.host
	cli.getenv = func(name string) string { return self.environment[name] }
	if tty != nil {
		cli.openTty = func() (urTty, error) { return tty, nil }
	}
	self.runner.mark()
	code := cli.main(ctx, append([]string{"ur", "update"}, args...))
	return code, stdout.String(), stderr.String()
}

// The person's update state as kept.
func (self *testUpdateWorld) readState() *urUpdateState {
	self.t.Helper()
	data, err := os.ReadFile(filepath.Join(self.state, "update.json"))
	if err != nil {
		self.t.Fatal(err)
	}
	state := &urUpdateState{}
	if err := json.Unmarshal(data, state); err != nil {
		self.t.Fatal(err)
	}
	return state
}

// The runner: sudo and the package tools, stood in for.
type testUpdateRunner struct {
	t         *testing.T
	stateLock sync.Mutex
	// every path a real command may name is under one of these
	allowed []string
	// every command, as given
	calls [][]string
	// how many sudo steps ran, and the count from which every command fails, as when ur update is killed or the
	// machine stops; -1 never
	sudoCount int
	failFrom  int
	// sudo needs a password, so sudo -n fails
	sudoAsksPassword bool
	// the commands that fail once, as tar does on a full disk
	failWords map[string]bool
	// the package tools that the system has
	tools map[string]bool
	// the owner each package tool names for a path, "name\tvendor", none where empty
	dpkgOwner   string
	rpmOwner    string
	pacmanOwner string
	// the package manager installs sudo ran
	managed [][]string
	// the first of calls the current ur update made
	markIndex int
	// run before a real command, with its words
	before func(words []string)
}

// argv with the names of testSystemToolsAt's tools in place of their paths. A command of sudo's has to have its path.
func testSystemToolNames(t *testing.T, argv []string) []string {
	t.Helper()
	names := slices.Clone(argv)
	command := 0
	if filepath.Base(argv[0]) == "sudo" {
		command = 1
		if argv[1] == "-n" {
			command = 2
		}
		if !filepath.IsAbs(argv[0]) || !filepath.IsAbs(argv[command]) {
			t.Errorf("a program is left to a search: %q", argv)
		}
		names[0] = "sudo"
	}
	names[command] = strings.TrimPrefix(argv[command], "/usr/bin/")
	return names
}

func (self *testUpdateRunner) run(ctx context.Context, argv []string) ([]byte, error) {
	self.stateLock.Lock()
	self.calls = append(self.calls, slices.Clone(argv))
	self.stateLock.Unlock()
	argv = testSystemToolNames(self.t, argv)
	if argv[0] != "sudo" {
		return self.runAsPerson(ctx, argv)
	}
	words := argv[1:]
	if words[0] == "-n" {
		if self.sudoAsksPassword {
			return []byte("sudo: a password is required"), errors.New("exit status 1")
		}
		words = words[1:]
	}
	if slices.Equal(words, []string{"true"}) {
		return nil, nil
	}
	self.stateLock.Lock()
	self.sudoCount += 1
	cut := 0 <= self.failFrom && self.failFrom < self.sudoCount
	self.stateLock.Unlock()
	if cut {
		return nil, errors.New("signal: killed")
	}
	self.stateLock.Lock()
	failOnce := self.failWords[words[0]]
	delete(self.failWords, words[0])
	self.stateLock.Unlock()
	if failOnce {
		return []byte(words[0] + ": write error: No space left on device"), errors.New("exit status 1")
	}
	switch words[0] {
	case "install", "cp", "chmod", "tar", "ln", "mv", "rm":
		for _, word := range words[1:] {
			if strings.HasPrefix(word, "/") && !slices.ContainsFunc(self.allowed, func(allowed string) bool { return strings.HasPrefix(word, allowed+"/") }) {
				self.t.Errorf("sudo named %s, outside the test's folders", word)
				return nil, errors.New("outside the test's folders")
			}
		}
		if self.before != nil {
			self.before(words)
		}
		return exec.CommandContext(ctx, words[0], words[1:]...).CombinedOutput()
	case "apt-get", "dpkg", "dnf", "rpm", "pacman":
		self.stateLock.Lock()
		self.managed = append(self.managed, slices.Clone(words))
		self.stateLock.Unlock()
		return nil, nil
	}
	self.t.Errorf("sudo ran %v, which no update step is", words)
	return nil, errors.New("not an update step")
}

func (self *testUpdateRunner) runAsPerson(ctx context.Context, argv []string) ([]byte, error) {
	owner := func(line string) (string, string, bool) {
		name, vendor, found := strings.Cut(line, "\t")
		return name, vendor, found && line != ""
	}
	switch argv[0] {
	case "dpkg":
		if name, _, ok := owner(self.dpkgOwner); ok {
			return []byte(name + ": " + argv[2] + "\n"), nil
		}
		return []byte("dpkg-query: no path found matching pattern " + argv[2] + "\n"), errors.New("exit status 1")
	case "dpkg-query":
		_, vendor, _ := owner(self.dpkgOwner)
		return []byte(vendor), nil
	case "rpm":
		if name, vendor, ok := owner(self.rpmOwner); ok {
			return []byte(name + "\t" + vendor + "\n"), nil
		}
		return []byte("file " + argv[len(argv)-1] + " is not owned by any package\n"), errors.New("exit status 1")
	case "pacman":
		name, vendor, ok := owner(self.pacmanOwner)
		if argv[1] == "-Qo" {
			if ok {
				return []byte(argv[2] + " is owned by " + name + " 2026.12.9-1\n"), nil
			}
			return []byte("error: No package owns " + argv[2] + "\n"), errors.New("exit status 1")
		}
		return []byte("Name            : " + name + "\nPackager        : " + vendor + "\n"), nil
	}
	// the self-test: the link, run as the person
	if !slices.ContainsFunc(self.allowed, func(allowed string) bool { return strings.HasPrefix(argv[0], allowed+"/") }) {
		self.t.Errorf("ur ran %v as the person, outside the test's folders", argv)
		return nil, errors.New("outside the test's folders")
	}
	return exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput()
}

// The steps sudo ran, each as ur would print it after sudo.
func (self *testUpdateRunner) sudoSteps() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	steps := []string{}
	for _, call := range self.calls {
		if call[0] != "/usr/bin/sudo" || slices.Equal(call[1:], []string{"-n", "/usr/bin/true"}) {
			continue
		}
		steps = append(steps, urUpdateQuote(call))
	}
	return steps
}

// Marks where the next ur update's calls start.
func (self *testUpdateRunner) mark() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.markIndex = len(self.calls)
}

// Checks every step sudo ran in the last ur update was named in its preview, as `sudo <step>` (the preview shows a
// terminal's sudo).
func (self *testUpdateRunner) checkNamed(t *testing.T, preview string) {
	t.Helper()
	self.stateLock.Lock()
	calls := slices.Clone(self.calls[self.markIndex:])
	self.stateLock.Unlock()
	for _, call := range calls {
		if call[0] != "/usr/bin/sudo" || slices.Equal(call[1:], []string{"-n", "/usr/bin/true"}) {
			continue
		}
		step := urUpdateQuote(call)
		named := strings.Replace(step, "/sudo -n ", "/sudo ", 1)
		if !strings.Contains(preview, "    "+named+"\n") {
			t.Errorf("sudo ran %q, which the preview did not name:\n%s", step, preview)
		}
	}
}

// Every request's path, query and headers, for the stand-ins' records.
func testUpdateRequestLines(requests []*http.Request) []string {
	lines := []string{}
	for _, request := range requests {
		headers := []string{}
		for name := range request.Header {
			headers = append(headers, name)
		}
		sort.Strings(headers)
		lines = append(lines, fmt.Sprintf("%s %s ?%s %v", request.Method, request.URL.Path, request.URL.RawQuery, headers))
	}
	return lines
}
