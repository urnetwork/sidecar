package cli

// ur go (cmd_go.go) over a stand-in compiler, and its module downloads (cmd_go_modules.go) through a test daemon whose
// session leads to a stand-in proxy: goapp's own tests hold the build itself.

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goapp"
	"github.com/urnetwork/sidecar/goappbuilder"
)

const testUrGoManifest = `{"formatVersion":1,"goVersion":"go1.27.5","id":"test","packages":[
	{"importPath":"fmt","file":"lib/fmt.a","imports":["runtime"]},{"importPath":"runtime","file":"lib/runtime.a"}]}`

// A wasm file that imports ur.evs.read and nothing else.
const testUrGoFile = "\x00asm\x01\x00\x00\x00" + "\x01\x04\x01\x60\x00\x00" + "\x02\x0f\x01" + "\x06ur.evs" + "\x04read" + "\x00\x00"

// Answers each compile with an archive, or the fault, and the link with the file above.
type testUrGoRunner struct {
	fault string
}

func (self *testUrGoRunner) RunTool(ctx context.Context, call *goapp.ToolCall) (*goapp.ToolResult, error) {
	if call.Arguments[0] == "compile" && self.fault != "" {
		return &goapp.ToolResult{ExitCode: 2, Stdout: []byte(self.fault)}, nil
	}
	return &goapp.ToolResult{PathOutputs: map[string][]byte{call.OutputPaths[0]: []byte(testUrGoFile)}}, nil
}

// Puts the stand-in compiler in place of the one inside ur, and an empty folder in place of the person's cache.
func setTestUrGoToolchain(t *testing.T, runner goapp.ToolRunner) {
	t.Helper()
	toolchain, err := goapp.ReadToolchain([]byte(testUrGoManifest))
	if err != nil {
		t.Fatal(err)
	}
	cacheFolder := t.TempDir()
	opened, cached := openUrGoToolchain, urGoCacheFolder
	t.Cleanup(func() { openUrGoToolchain, urGoCacheFolder = opened, cached })
	openUrGoToolchain = func() (*goappbuilder.DesktopToolchain, error) {
		return &goappbuilder.DesktopToolchain{Toolchain: toolchain, Manifest: []byte(testUrGoManifest), Runner: runner}, nil
	}
	urGoCacheFolder = func() (string, error) { return cacheFolder, nil }
}

func writeTestUrGoSource(t *testing.T, nameContents map[string]string) string {
	t.Helper()
	folder := filepath.Join(t.TempDir(), "notes")
	if err := os.MkdirAll(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range nameContents {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return folder
}

const testUrGoMain = "package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println() }\n"

func TestUrGoBuildWritesTheFileBesideItsSource(t *testing.T) {
	setTestUrGoToolchain(t, &testUrGoRunner{})
	folder := writeTestUrGoSource(t, map[string]string{"main.go": testUrGoMain})
	cli, stdout, stderr := newTestUrCli("")
	if code := cli.main(t.Context(), []string{"ur", "go", "build", folder}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	want := filepath.Join(folder, "notes.wasm") + "  0.0 MB, go1.27.5\nuses    ur.evs\nwrote   go.mod\n"
	if stdout.String() != want || stderr.Len() != 0 {
		t.Errorf("printed %q and %q, want %q", stdout, stderr, want)
	}
	if file, err := os.ReadFile(filepath.Join(folder, "notes.wasm")); err != nil || string(file) != testUrGoFile {
		t.Errorf("the file holds %q, %v", file, err)
	}
	if goMod, err := os.ReadFile(filepath.Join(folder, "go.mod")); err != nil || string(goMod) != "module app\n\ngo 1.27\n" {
		t.Errorf("go.mod holds %q, %v", goMod, err)
	}

	stdout.Reset()
	outputPath := filepath.Join(t.TempDir(), "other.wasm")
	if code := cli.main(t.Context(), []string{"ur", "go", "build", folder, "--output=" + outputPath, "--json"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	built := &urGoBuilt{}
	if err := json.Unmarshal(stdout.Bytes(), built); err != nil {
		t.Fatal(err)
	}
	if built.File != outputPath || built.ByteCount != len(testUrGoFile) || len(built.Sha256) != 64 || built.Toolchain != "test" || !slices.Equal(built.Areas, []string{"ur.evs"}) || len(built.Changed) != 0 {
		t.Errorf("built %+v", built)
	}
}

func TestUrGoBuildPrintsFaults(t *testing.T) {
	setTestUrGoToolchain(t, &testUrGoRunner{fault: "src/app/main.go:5:15: undefined: x\n\thint\n"})
	folder := writeTestUrGoSource(t, map[string]string{"main.go": testUrGoMain})
	cli, stdout, stderr := newTestUrCli("")
	if code := cli.main(t.Context(), []string{"ur", "go", "build", folder}); code != urExitFailed || stdout.Len() != 0 {
		t.Errorf("exit %d, %q", code, stdout)
	}
	if !strings.HasPrefix(stderr.String(), "main.go:5:15: undefined: x\n") {
		t.Errorf("printed %q", stderr)
	}
	stderr.Reset()
	if code := cli.main(t.Context(), []string{"ur", "go", "build", folder, "--json"}); code != urExitFailed {
		t.Errorf("exit %d", code)
	}
	built := &urGoBuilt{}
	if err := json.Unmarshal(stdout.Bytes(), built); err != nil || len(built.Faults) != 1 || built.Faults[0].Line != 5 || built.File != "" {
		t.Errorf("printed %s, %v", stdout, err)
	}
	if _, err := os.Stat(filepath.Join(folder, "notes.wasm")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a file was written: %v", err)
	}
}

// A link that leads out of the source folder isn't read.
func TestUrGoBuildStaysInItsFolder(t *testing.T) {
	setTestUrGoToolchain(t, &testUrGoRunner{})
	outside := filepath.Join(t.TempDir(), "outside.go")
	if err := os.WriteFile(outside, []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	folder := writeTestUrGoSource(t, map[string]string{"main.go": testUrGoMain})
	if err := os.Symlink(outside, filepath.Join(folder, "linked.go")); err != nil {
		t.Skipf("no link on this system: %v", err)
	}
	cli, _, stderr := newTestUrCli("")
	if code := cli.main(t.Context(), []string{"ur", "go", "build", folder}); code != urExitFailed || stderr.Len() == 0 {
		t.Errorf("exit %d, %q", code, stderr)
	}
}

type testUrGoHost struct {
	calls []string
}

func (self *testUrGoHost) run(ctx context.Context, cli *urCli, args *urGoRunArgs) error {
	self.calls = append(self.calls, "run "+filepath.Base(args.filePath)+" "+filepath.Base(args.sourceFolder)+" "+args.network)
	return nil
}

func (self *testUrGoHost) ls(ctx context.Context, cli *urCli, network string, jsonOut bool) error {
	self.calls = append(self.calls, "ls "+network)
	return nil
}

func (self *testUrGoHost) stop(ctx context.Context, cli *urCli, network string, app string) error {
	self.calls = append(self.calls, "stop "+app)
	return nil
}

func (self *testUrGoHost) permissions(ctx context.Context, cli *urCli, network string, app string, jsonOut bool) error {
	self.calls = append(self.calls, "permissions "+app)
	return nil
}

func (self *testUrGoHost) log(ctx context.Context, cli *urCli, args *urGoLogArgs) error {
	return nil
}

func (self *testUrGoHost) runOn(ctx context.Context, cli *urCli, network string, app string, device string) error {
	return nil
}

func TestUrGoHandsTheRestToTheHost(t *testing.T) {
	setTestUrGoToolchain(t, &testUrGoRunner{})
	folder := writeTestUrGoSource(t, map[string]string{"main.go": testUrGoMain})
	host := urGoApps
	t.Cleanup(func() { urGoApps = host })
	urGoApps = nil
	cli, stdout, stderr := newTestUrCli("")
	if code := cli.main(t.Context(), []string{"ur", "go", "ls"}); code != urExitFailed || !strings.Contains(stderr.String(), errUrGoCannotRun.Error()) {
		t.Errorf("without a host: exit %d, %q", code, stderr)
	}
	testHost := &testUrGoHost{}
	urGoApps = testHost
	for _, args := range [][]string{{"run", folder, "--network=home"}, {"run", filepath.Join(folder, "notes.wasm")}, {"ls"}, {"stop", "notes"}, {"permissions"}, {"permissions", "notes"}} {
		if code := cli.main(t.Context(), append([]string{"ur", "go"}, args...)); code != urExitOk {
			t.Errorf("%v: exit %d, %s", args, code, stderr)
		}
	}
	want := []string{"run notes.wasm notes home", "run notes.wasm . ", "ls ", "stop notes", "permissions ", "permissions notes"}
	if !slices.Equal(testHost.calls, want) || stdout.Len() != 0 {
		t.Errorf("calls %q, printed %q", testHost.calls, stdout)
	}
}

// The compiler is inside ur itself, and a ur that was built without it says where one comes from.
func TestUrGoToolchainIsInsideUr(t *testing.T) {
	if _, err := openUrGoToolchain(); !errors.Is(err, errUrGoNoToolchain) {
		t.Errorf("the test program: %v", err)
	}
	socketPath := urContainerSocketPath
	urContainerSocketPath = "/run/ur.sock"
	_, err := openUrGoToolchain()
	urContainerSocketPath = socketPath
	if !errors.Is(err, errUrGoNotInEnclave) {
		t.Errorf("an enclave's: %v", err)
	}
	library := bytes.Buffer{}
	writer := zip.NewWriter(&library)
	entry, err := writer.Create("manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	entry.Write([]byte(testUrGoManifest))
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { urLinkedGoToolchain = nil })
	LinkGoToolchain(&LinkedGoToolchain{Arguments: []string{"__go-tool", "h1:test"}, ChangedExitCode: 86, Library: library.String()})
	toolchain, err := openUrGoToolchain()
	if err != nil {
		t.Fatal(err)
	}
	if string(toolchain.Manifest) != testUrGoManifest || toolchain.Close() != nil {
		t.Errorf("manifest %s", toolchain.Manifest)
	}
	// the program that a call starts is this one, wherever it lies by now
	program, err := urItsOwnProgram()
	if err != nil {
		t.Fatal(err)
	}
	started, startedErr := os.Stat(program)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if running, err := os.Stat(executable); err != nil || startedErr != nil || !os.SameFile(started, running) {
		t.Errorf("%s isn't this program: %v, %v", program, startedErr, err)
	}
}

// A session to a stand-in proxy, whatever address is asked for.
type testUrGoSession struct {
	address string
	closed  chan struct{}
}

func (self *testUrGoSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("192.0.2.7")}, nil
}

func (self *testUrGoSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "tcp", self.address)
}

func (self *testUrGoSession) Close() error {
	close(self.closed)
	return nil
}

type testUrGoProxy struct {
	stateLock sync.Mutex
	// what happened, in order
	events   []string
	taintErr error
	session  *testUrGoSession
}

func (self *testUrGoProxy) note(event string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.events = append(self.events, event)
}

func (self *testUrGoProxy) takeEvents() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	events := self.events
	self.events = nil
	return events
}

// A ur over a daemon that downloads modules from the stand-in proxy.
func testUrGoModuleCli(t *testing.T, proxy *testUrGoProxy) (*urCli, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		proxy.note("get " + request.URL.Path)
		if request.URL.Path != "/there" {
			writer.WriteHeader(http.StatusNotFound)
			return
		}
		writer.Write([]byte("content"))
	}))
	t.Cleanup(server.Close)
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(server.Certificate())
	proxy.session = &testUrGoSession{address: server.Listener.Addr().String(), closed: make(chan struct{})}
	settings := goapp.DefaultBuildSettings()
	settings.ModuleProxyUrl = "https://example.com"
	downloads := newUrGoModuleDownloads(&urGoModuleDownloadsArgs{
		// longer than a busy machine takes between two downloads: the stand-in has one session, which closes once
		Settings: settings, IdleTimeout: 2 * time.Second,
		Open: func(ctx context.Context, running *sidecar.Sidecar) (goapp.ModuleSession, error) {
			proxy.note("open")
			return proxy.session, nil
		},
		Taint: func(ctx context.Context, running *sidecar.Sidecar, pid int) error {
			proxy.note("taint")
			if pid != os.Getpid() {
				t.Errorf("the caller is %d", pid)
			}
			return proxy.taintErr
		},
		fetcherArgs: func(args *goapp.SessionModuleFetcherArgs) { args.RootCAs = rootCAs },
	})
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range downloads.methods() {
			// the test daemon hosts no network
			method.Network = false
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	return newTestUrCli(daemon.socketPath)
}

func TestUrGoModulesComeThroughTheDaemon(t *testing.T) {
	proxy := &testUrGoProxy{}
	cli, _, _ := testUrGoModuleCli(t, proxy)
	fetcher := &urGoModuleFetcher{cli: cli}
	for range 2 {
		if content, err := fetcher.FetchModuleUrl(t.Context(), "https://example.com/there", 7); err != nil || string(content) != "content" {
			t.Fatalf("%q, %v", content, err)
		}
	}
	// one session for both, and the runs above ur are tainted before each answer
	if events := proxy.takeEvents(); !slices.Equal(events, []string{"open", "get /there", "taint", "get /there", "taint"}) {
		t.Errorf("events %q", events)
	}
	if _, err := fetcher.FetchModuleUrl(t.Context(), "https://example.com/none", 7); !errors.Is(err, goapp.ErrModuleNotFound) {
		t.Errorf("a file that isn't there: %v", err)
	}
	if _, err := fetcher.FetchModuleUrl(t.Context(), "https://example.com/there", 6); err == nil {
		t.Error("a file over the limit was taken")
	}
	proxy.takeEvents()
	for _, url := range []string{"https://other.example/there", "https://example.com.other.example/there", "http://example.com/there", "https://example.com"} {
		if _, err := fetcher.FetchModuleUrl(t.Context(), url, 7); err == nil || !strings.Contains(err.Error(), errUrGoModuleUrl.Error()) {
			t.Errorf("%s: %v", url, err)
		}
	}
	if events := proxy.takeEvents(); len(events) != 0 {
		t.Errorf("a refused address led to %q", events)
	}
	proxy.taintErr = errors.New("no taint")
	if _, err := fetcher.FetchModuleUrl(t.Context(), "https://example.com/there", 7); err == nil || strings.Contains(err.Error(), "content") {
		t.Errorf("without the taint: %v", err)
	}
	select {
	case <-proxy.session.closed:
	case <-time.After(30 * time.Second):
		t.Error("the session stayed open")
	}
}

func TestUrGoBuildSaysWhatIsMissing(t *testing.T) {
	setTestUrGoToolchain(t, &testUrGoRunner{})
	folder := writeTestUrGoSource(t, map[string]string{"main.go": "package main\n\nimport _ \"text.example/fold\"\n\nfunc main() {}\n"})
	cli, _, stderr := newTestUrCli("")
	if code := cli.main(t.Context(), []string{"ur", "go", "build", folder, "--offline"}); code != urExitFailed {
		t.Errorf("exit %d", code)
	}
	want := "main.go:3:8: no module in go.mod has the package text.example/fold\nur go build --add-modules adds the modules that are missing.\n"
	if !strings.HasPrefix(stderr.String(), want) {
		t.Errorf("printed %q", stderr)
	}
}

// An app's own toolchain is taken and never one of ur's, and is told by its manifest and its compiler's file.
func TestUrGoDaemonOpensTheAppsToolchain(t *testing.T) {
	setTestUrGoToolchain(t, &testUrGoRunner{})
	t.Cleanup(func() { urInAppArgs.Store(nil) })
	urInAppArgs.Store(&sidecar.InAppDaemonArgs{})
	if folder, err := urInAppGoAppsFolder(); err != nil || !filepath.IsAbs(folder) || filepath.Base(folder) != "go-apps" {
		t.Errorf("beside the app's program: %q, %v", folder, err)
	}
	helperDirectory := t.TempDir()
	folder := filepath.Join(helperDirectory, "go-apps")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	urInAppArgs.Store(&sidecar.InAppDaemonArgs{HelperDirectory: helperDirectory})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if builder, err := newUrGoAppBuilder(ctx, &sidecar.Sidecar{}, t.TempDir()); builder != nil || err != nil {
		t.Errorf("an app without the compiler: %v, %v", builder, err)
	}
	manifest := strings.Replace(testUrGoManifest, `"packages"`, `"wasmTool":{"file":"go-tool.wasm"},"packages"`, 1)
	for name, content := range map[string]string{"manifest.json": manifest, "go-tool.wasm": "no program"} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	builder, err := newUrGoAppBuilder(ctx, &sidecar.Sidecar{}, t.TempDir())
	if err != nil || builder == nil {
		t.Fatalf("an app with the compiler: %v, %v", builder, err)
	}
	if _, err := builder.BuildGoApp(ctx, &sidecar.GoAppBuildRun{Source: fstest.MapFS{"main.go": {Data: []byte(testUrGoMain)}}}); err == nil {
		t.Error("ur's compiler was taken")
	}
}

func TestUrGoDaemonBuildsWithTheCompilerInsideUr(t *testing.T) {
	opened := openUrGoToolchain
	t.Cleanup(func() { openUrGoToolchain = opened })
	openUrGoToolchain = func() (*goappbuilder.DesktopToolchain, error) { return nil, errUrGoNoToolchain }
	if builder, err := newUrGoAppBuilder(t.Context(), &sidecar.Sidecar{}, t.TempDir()); builder != nil || err != nil {
		t.Errorf("without the compiler: %v, %v", builder, err)
	}
	setTestUrGoToolchain(t, &testUrGoRunner{})
	// a Sidecar that is in no network yet
	builder, err := newUrGoAppBuilder(t.Context(), &sidecar.Sidecar{}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	built, err := builder.BuildGoApp(t.Context(), &sidecar.GoAppBuildRun{Source: fstest.MapFS{"main.go": {Data: []byte(testUrGoMain)}}})
	if err != nil || string(built.File) != testUrGoFile {
		t.Errorf("built %+v, %v", built, err)
	}
}

// Nothing else that ur prints says how the source gets at the person's files.
func TestUrGoHelpShowsHowTheSourceOpensAFile(t *testing.T) {
	cli, stdout, _ := newTestUrCli("")
	code := cli.main(t.Context(), []string{"ur", "go", "--help"})
	for _, want := range []string{"ur go build [<folder>]", `import "github.com/urnetwork/` + `sidecar/ur":`, `ur.Open("/evs/family/visits.csv", "r")`} {
		if code != urExitOk || !strings.Contains(stdout.String(), want) {
			t.Errorf("the help: %d, without %q in\n%s", code, want, stdout)
		}
	}
}
