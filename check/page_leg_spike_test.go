//go:build sidecar_check && sidecar_size

// §18.10's size spike at M13a's entry (HARN-M13-01; owner decision 794, compute-plan-page-worker-leg): ur.io's page
// Worker's main, sdk's cmd/sidecarwasm on the sidecar_page leg, built once with the full connect client and once with a
// C17-shaped one, each measured unstripped and stripped and started in Node, and a tool-using turn of the root's
// Harness on the same leg, its linear memory read once it ends. make page-leg-spike runs it, needing node and the
// sibling sdk and connect; with SIDECAR_REGENERATE_PAGE_LEG_SPIKE=1, and the reason for a new baseline in
// SIDECAR_PAGE_LEG_SPIKE_REASON, it writes check/testdata/page_leg_spike.json, the baseline that says what the main
// weighed and why it was measured. The main's limit is the owner's 200 MB (decision 1492; size_page_test.go), and no
// record sets it. Without the variable the spike measures, logs how far each figure moved from the record, and writes nothing.
//
// C17, a js connect build without gVisor or the IP stack, does not exist (DESIGN-DEFER's C17 is the extension's
// streaming Worker's, Later). Its overlay keeps tun.go's settings and address pools and refuses every Tun.
// The HTTP upgrade omits that stack's sockets. IP transport checksums use connect's portable sum. The spike checks that the
// resulting build's closure holds no gVisor package.
// That shape is what the page leg would weigh without the stack its tools' egress needs (FETCH-M13-01's Tun), which is
// why compute-plan-page-worker-leg takes the full client.
//
// The turn is check/testdata/page_leg_spike/turn: a scripted model whose first call names a tool and whose second
// answers, in memory, on the root's Harness. The browser's workspace is HARN-M13-04's and harness_workspace_js.go
// refuses one until it lands, so the spike builds the turn with an overlay making an empty one, and says so in the
// record; once the file makes a workspace itself, the overlay is not needed and the record says that instead.

package check

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// What the page Worker's loader gives sidecar.wasm as go.env (owner decision 492), which Node gives each build here.
var pageLegSpikeGoEnv = map[string]string{"GODEBUG": "gcstoptheworld=1"}

// The spike's record's format version.
const pageLegSpikeVersion = 1

// Starts one build in Node, from its bytes in memory to its main publishing urnetworkSidecar, and prints the time and
// linear memory as JSON.
const pageLegSpikeStartScript = `import {readFileSync} from "node:fs";
import {createRequire} from "node:module";
const [wasmPath, wasmExecPath, goEnvJson] = process.argv.slice(2);
createRequire(import.meta.url)(wasmExecPath);
const bytes = readFileSync(wasmPath);
const go = new globalThis.Go();
go.env = JSON.parse(goEnvJson);
const start = performance.now();
const module = await WebAssembly.compile(bytes);
const instance = await WebAssembly.instantiate(module, go.importObject);
go.run(instance);
const end = performance.now();
const published = typeof globalThis.urnetworkSidecar === "object";
console.log(JSON.stringify({milliseconds: end - start, published, memory: instance.exports.mem.buffer.byteLength}));
process.exit(0);
`

// Runs a program to its exit in Node and prints its linear memory then, on stderr.
const pageLegSpikeRunScript = `import {readFileSync} from "node:fs";
import {createRequire} from "node:module";
const [wasmPath, wasmExecPath, goEnvJson] = process.argv.slice(2);
createRequire(import.meta.url)(wasmExecPath);
const go = new globalThis.Go();
go.env = JSON.parse(goEnvJson);
let exitCode = null;
go.exit = (code) => { exitCode = code; };
const {instance} = await WebAssembly.instantiate(readFileSync(wasmPath), go.importObject);
await go.run(instance);
console.error("page leg spike: wasm memory " + instance.exports.mem.buffer.byteLength + " bytes");
const flushed = (stream) => new Promise((resolve) => stream.write("", resolve));
await flushed(process.stdout);
await flushed(process.stderr);
process.exit(exitCode ?? 3);
`

// The turn program, from the root module.
const pageLegSpikeTurnPackage = "./check/testdata/page_leg_spike/turn"

// What the turn program prints.
type pageLegSpikeTurnReport struct {
	Events             []string `json:"events"`
	ToolCalls          int      `json:"tool_calls"`
	ModelCalls         int      `json:"model_calls"`
	HeapInUseByteCount int64    `json:"heap_in_use_byte_count"`
	HeapSysByteCount   int64    `json:"heap_sys_byte_count"`
}

// The root's js workspace file and the refusal the turn's overlay replaces.
const (
	pageLegSpikeWorkspaceFile    = "harness_workspace_js.go"
	pageLegSpikeWorkspaceRefusal = "return nil, ErrHarnessWorkspaceUnavailable"
)

func TestPageLegSpike(t *testing.T) {
	repository, err := thisCheckout()
	if err != nil {
		t.Fatal(err)
	}
	settings := repository.settings
	regenerate, reason := os.Getenv("SIDECAR_REGENERATE_PAGE_LEG_SPIKE") == "1", strings.TrimSpace(os.Getenv("SIDECAR_PAGE_LEG_SPIKE_REASON"))
	if regenerate && reason == "" {
		t.Fatal("a new baseline needs its reason: say in SIDECAR_PAGE_LEG_SPIKE_REASON what changed since the last one")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("the spike starts each build in Node, which this host lacks")
	}
	nodeVersion, err := exec.Command(node, "--version").Output()
	if err != nil {
		t.Fatal(err)
	}
	environment := goEnvironment("GOOS=js", "GOARCH=wasm", "CGO_ENABLED=0")
	goVersion, err := runGo(repository.moduleDirectory, environment, "env", "GOVERSION")
	if err != nil {
		t.Fatal(err)
	}
	goroot, err := runGo(repository.moduleDirectory, environment, "env", "GOROOT")
	if err != nil {
		t.Fatal(err)
	}
	wasmExecPath := filepath.Join(strings.TrimSpace(string(goroot)), "lib", "wasm", "wasm_exec.js")
	scriptDirectory := t.TempDir()
	startScript := filepath.Join(scriptDirectory, "start.mjs")
	runScript := filepath.Join(scriptDirectory, "run.mjs")
	for path, script := range map[string]string{startScript: pageLegSpikeStartScript, runScript: pageLegSpikeRunScript} {
		if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	goEnvJson, err := json.Marshal(pageLegSpikeGoEnv)
	if err != nil {
		t.Fatal(err)
	}

	c17Overlay := repository.pageLegC17Overlay(t)
	spike := &pageLegSpike{
		Version:             pageLegSpikeVersion,
		Date:                time.Now().UTC().Format(time.DateOnly),
		Go:                  strings.TrimSpace(string(goVersion)),
		Reason:              reason,
		Main:                sdkBasePath + "/js/cmd/sidecarwasm",
		Goos:                "js",
		Goarch:              "wasm",
		Tags:                []string{sidecarPageTag},
		StrippedLinkerFlags: settings.sidecarPageLinkerFlags,
		NodeGoEnv:           pageLegSpikeGoEnv,
		Node:                strings.TrimSpace(string(nodeVersion)),
	}
	for _, c := range []struct {
		name    string
		client  string
		overlay string
	}{
		{name: "full", client: "the full connect client, its userspace TCP/IP stack (gVisor) among it, as the page leg links it"},
		{name: "c17", client: "C17-shaped: connect with a stand-in that refuses every Tun, omits its socket case from HTTP upgrade backoff and uses the portable IP checksum", overlay: c17Overlay},
	} {
		unstripped, _ := repository.buildSidecarPageMain(t, "", c.overlay)
		stripped, strippedPath := repository.buildSidecarPageMain(t, settings.sidecarPageLinkerFlags, c.overlay)
		build := &pageLegSpikeBuild{
			Name:                c.name,
			Client:              c.client,
			UnstrippedByteCount: unstripped,
			StrippedByteCount:   stripped,
			GvisorPackageCount:  repository.pageLegGvisorPackageCount(t, c.overlay),
		}
		runCount := max(settings.sidecarPageSpikeStartRunCount, 1)
		for range runCount {
			output, err := exec.Command(node, startScript, strippedPath, wasmExecPath, string(goEnvJson)).Output()
			if err != nil {
				t.Fatalf("starting the %s build in Node: %v", c.name, err)
			}
			started := struct {
				Milliseconds float64 `json:"milliseconds"`
				Published    bool    `json:"published"`
				Memory       int64   `json:"memory"`
			}{}
			if err := json.Unmarshal(output, &started); err != nil {
				t.Fatalf("the %s build's start: %v\n%s", c.name, err, output)
			}
			if !started.Published {
				t.Fatalf("the %s build's main published no urnetworkSidecar in Node", c.name)
			}
			build.StartMilliseconds = append(build.StartMilliseconds, math.Round(started.Milliseconds*10)/10)
			build.BootLinearMemoryByteCount = max(build.BootLinearMemoryByteCount, started.Memory)
		}
		sorted := slices.Sorted(slices.Values(build.StartMilliseconds))
		build.StartMedianMilliseconds = sorted[len(sorted)/2]
		spike.Builds = append(spike.Builds, build)
		t.Logf("%s: %d B unstripped, %d B stripped, %d gVisor packages, start %.1f ms median of %v, %d B linear memory at boot",
			c.name, build.UnstrippedByteCount, build.StrippedByteCount, build.GvisorPackageCount, build.StartMedianMilliseconds,
			build.StartMilliseconds, build.BootLinearMemoryByteCount)
	}
	if full, c17 := spike.Build("full"), spike.Build("c17"); full.GvisorPackageCount == 0 || c17.GvisorPackageCount != 0 {
		t.Fatalf("the full build links %d gVisor packages and the C17-shaped %d: the overlay did not take the stack out", full.GvisorPackageCount, c17.GvisorPackageCount)
	}
	spike.Turn = repository.pageLegSpikeTurn(t, node, runScript, wasmExecPath, string(goEnvJson))
	spike.Choice = "full: ur.io's page Worker builds GOOS=js -tags sidecar_page with the full connect client " +
		"(compute-plan-page-worker-leg, QD-1410; owner decision 794), since its tools' egress through URnetwork's network is " +
		"the userspace TCP/IP stack C17 leaves out"
	t.Logf("turn: %+v", spike.Turn)
	t.Logf("the full build: %s stripped", megabytes(spike.Build("full").StrippedByteCount))

	recordPath := filepath.Join(repository.moduleDirectory, filepath.FromSlash(settings.sidecarPageSpikePath))
	if regenerate {
		encoded, err := json.MarshalIndent(spike, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(recordPath, append(encoded, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s", settings.sidecarPageSpikePath)
		return
	}
	recorded, err := repository.readPageLegSpike()
	if err != nil {
		t.Fatalf("no record to compare with: %v", err)
	}
	for _, build := range spike.Builds {
		if was := recorded.Build(build.Name); was != nil {
			t.Logf("%s moved %+d B stripped and %+d B unstripped since %s", build.Name, build.StrippedByteCount-was.StrippedByteCount,
				build.UnstrippedByteCount-was.UnstrippedByteCount, recorded.Date)
		}
	}
}

// gVisor's packages in the page main's closure, through overlay when it is not empty.
func (self *repository) pageLegGvisorPackageCount(t testing.TB, overlay string) int {
	t.Helper()
	arguments := []string{"list", "-deps", "-tags=" + sidecarPageTag}
	if overlay != "" {
		arguments = append(arguments, "-overlay="+overlay)
	}
	output, err := runGo(self.siblingPath(sidecarPageMainModule), goEnvironment("GOOS=js", "GOARCH=wasm", "CGO_ENABLED=0"),
		append(arguments, sidecarPageMainPattern)...)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, line := range strings.Split(string(output), "\n") {
		if underPath(strings.TrimSpace(line), gvisorBasePath) {
			count += 1
		}
	}
	return count
}

// Only the comparison build substitutes the IP stack, its upgrade case and its packet checksum helper.
func (self *repository) pageLegC17Overlay(t testing.TB) string {
	t.Helper()
	connectDirectory := self.siblingPath("connect")
	directory := t.TempDir()
	replace := map[string]string{}
	overlay := func(name string, transform func(string) (string, error)) {
		t.Helper()
		path := filepath.Join(connectDirectory, name)
		source, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		standIn, err := transform(string(source))
		if err != nil {
			t.Fatalf("connect's %s no longer takes the C17 stand-in: %v", name, err)
		}
		standInPath := filepath.Join(directory, name)
		if err := os.WriteFile(standInPath, []byte(standIn), 0o600); err != nil {
			t.Fatal(err)
		}
		replace[path] = standInPath
		if physical, err := filepath.EvalSymlinks(path); err == nil {
			replace[physical] = standInPath
		}
	}
	overlay("tun.go", pageLegC17TunSource)
	overlay("http_upgrade.go", pageLegC17UpgradeSource)
	overlay("ip.go", pageLegC17ChecksumSource)
	data, err := json.Marshal(map[string]map[string]string{"Replace": replace})
	if err != nil {
		t.Fatal(err)
	}
	overlayPath := filepath.Join(directory, "overlay.json")
	if err := os.WriteFile(overlayPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return overlayPath
}

// The C17 stand-in never creates a TunTcpConn. Omit just its case and the now-unused tcpip import,
// retaining the wrappers and fallback for every socket the spike can actually see.
func pageLegC17UpgradeSource(source string) (string, error) {
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, "http_upgrade.go", source, 0)
	if err != nil {
		return "", err
	}
	// Unlike the Tun stand-in, this file keeps every unrelated import, including side effects and dot imports.
	var tcpip ast.Node
	var matches []*ast.CaseClause
	for _, decl := range file.Decls {
		if group, ok := decl.(*ast.GenDecl); ok && group.Tok == token.IMPORT {
			for _, spec := range group.Specs {
				imp := spec.(*ast.ImportSpec)
				path, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					return "", err
				}
				if path != "gvisor.dev/gvisor/pkg/tcpip" {
					continue
				}
				if tcpip != nil || imp.Name != nil {
					return "", errors.New("expected a single unaliased tcpip import")
				}
				tcpip = imp
				if len(group.Specs) == 1 {
					tcpip = group
				}
			}
			continue
		}
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Name.Name != "limitH1UpgradeBackoff" {
			continue
		}
		ast.Inspect(fn, func(node ast.Node) bool {
			switchStmt, ok := node.(*ast.TypeSwitchStmt)
			if !ok {
				return true
			}
			for _, branch := range switchStmt.Body.List {
				clause := branch.(*ast.CaseClause)
				if len(clause.List) != 1 {
					continue
				}
				expr := clause.List[0]
				if source[files.Position(expr.Pos()).Offset:files.Position(expr.End()).Offset] == "*TunTcpConn" {
					matches = append(matches, clause)
				}
			}
			return true
		})
	}
	if len(matches) != 1 {
		return "", fmt.Errorf("expected one TunTcpConn case in limitH1UpgradeBackoff, found %d", len(matches))
	}
	if tcpip == nil {
		return "", errors.New("missing gVisor tcpip import")
	}
	offset := func(pos token.Pos) int { return files.Position(pos).Offset }
	trimmed := source[:offset(tcpip.Pos())] + source[offset(tcpip.End()):offset(matches[0].Pos())] + source[offset(matches[0].End()):]
	formatted, err := format.Source([]byte(trimmed))
	return string(formatted), err
}

func TestPageLegC17UpgradeSource(t *testing.T) {
	const fixture = `package connect
import "gvisor.dev/gvisor/pkg/tcpip"
func limitH1UpgradeBackoff(conn any) {
	switch conn.(type) {
	case *TunTcpConn:
		var _ tcpip.TCPMaxRTOOption
	case *Wrapper:
		keep()
	default:
		fallback()
	}
}
func unrelated() { keepOther() }
`
	got, err := pageLegC17UpgradeSource(fixture)
	if err != nil || strings.Contains(got, "gvisor.dev/") || strings.Contains(got, "TunTcpConn") ||
		!strings.Contains(got, "case *Wrapper:") || !strings.Contains(got, "keep()") ||
		!strings.Contains(got, "fallback()") || !strings.Contains(got, "keepOther()") {
		t.Fatalf("the overlay changed more than the Tun socket case: %v\n%s", err, got)
	}
	const tcpip = `import "gvisor.dev/gvisor/pkg/tcpip"`
	const group = `import (
	_ "fixture/init"
	"gvisor.dev/gvisor/pkg/tcpip"
	. "fixture/dot"
	renamed "fixture/pkg"
)`
	got, err = pageLegC17UpgradeSource(strings.Replace(fixture, tcpip, group, 1))
	if err != nil || strings.Contains(got, "gvisor.dev/") || !strings.Contains(got, `_ "fixture/init"`) ||
		!strings.Contains(got, `. "fixture/dot"`) || !strings.Contains(got, `renamed "fixture/pkg"`) {
		t.Fatalf("the overlay changed an unrelated import: %v\n%s", err, got)
	}
	for _, changed := range []string{
		strings.Replace(fixture, tcpip, "", 1),
		strings.Replace(fixture, tcpip, tcpip+"\n"+tcpip, 1),
		strings.Replace(fixture, tcpip, `import alias "gvisor.dev/gvisor/pkg/tcpip"`, 1),
		strings.Replace(fixture, "limitH1UpgradeBackoff", "other", 1),
		strings.Replace(fixture, "conn.(type)", "conn", 1),
		strings.Replace(fixture, "*TunTcpConn", "*TunTcpConn, *Other", 1),
		strings.Replace(fixture, "*Wrapper", "*TunTcpConn", 1),
	} {
		if _, err := pageLegC17UpgradeSource(changed); err == nil {
			t.Fatal("accepted an unsupported import or Tun socket case")
		}
	}
}

// In the C17 comparison only, use connect's portable segment sum from before 9cd9fd81.
// The IP pseudo-header, packet handling and all other imports stay as in the full build.
func pageLegC17ChecksumSource(source string) (string, error) {
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, "ip.go", source, 0)
	if err != nil {
		return "", err
	}
	const body = "^checksum.Checksum(transport, ^checksumFinish(sum))"
	offset := func(pos token.Pos) int { return files.Position(pos).Offset }
	var imported ast.Node
	var checksum ast.Expr
	for _, decl := range file.Decls {
		switch node := decl.(type) {
		case *ast.GenDecl:
			for _, spec := range node.Specs {
				imp, ok := spec.(*ast.ImportSpec)
				if !ok || imp.Path.Value != `"gvisor.dev/gvisor/pkg/tcpip/checksum"` {
					continue
				}
				if imported != nil || imp.Name != nil {
					return "", errors.New("expected a single unaliased checksum import")
				}
				imported = imp
				if len(node.Specs) == 1 {
					imported = node
				}
			}
		case *ast.FuncDecl:
			if node.Name.Name != "transportChecksum" || node.Recv != nil || node.Body == nil || len(node.Body.List) == 0 {
				continue
			}
			result, ok := node.Body.List[len(node.Body.List)-1].(*ast.ReturnStmt)
			if !ok || len(result.Results) != 1 || checksum != nil {
				return "", errors.New("expected one final transportChecksum result")
			}
			checksum = result.Results[0]
		}
	}
	if imported == nil || checksum == nil || imported.End() > checksum.Pos() || strings.Count(source, "checksum.") != 1 ||
		source[offset(checksum.Pos()):offset(checksum.End())] != body {
		return "", errors.New("transportChecksum no longer has the expected gVisor sum")
	}
	const portable = "checksumFinish(checksumAdd(sum, transport))"
	trimmed := source[:offset(imported.Pos())] + source[offset(imported.End()):offset(checksum.Pos())] +
		portable + source[offset(checksum.End()):]
	formatted, err := format.Source([]byte(trimmed))
	return string(formatted), err
}

// Only the imported segment sum changes. A moved or altered call needs a new reading.
func TestPageLegC17ChecksumSource(t *testing.T) {
	const fixture = `package connect
import (
	_ "fixture/init"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	alias "fixture/keep"
)
func transportChecksum(transport []byte) uint16 {
	sum := pseudoHeader(transport)
	return ^checksum.Checksum(transport, ^checksumFinish(sum))
}
func unrelated() { alias.Keep() }
`
	got, err := pageLegC17ChecksumSource(fixture)
	if err != nil || strings.Contains(got, "gvisor.dev/") || !strings.Contains(got, `_ "fixture/init"`) ||
		!strings.Contains(got, `alias "fixture/keep"`) || !strings.Contains(got, "alias.Keep()") ||
		!strings.Contains(got, "sum := pseudoHeader(transport)") || !strings.Contains(got, "return checksumFinish(checksumAdd(sum, transport))") {
		t.Fatalf("unexpected checksum comparison source: %v\n%s", err, got)
	}
	const path = `"gvisor.dev/gvisor/pkg/tcpip/checksum"`
	for _, changed := range []string{
		strings.Replace(fixture, path, "", 1),
		strings.Replace(fixture, path, "other "+path, 1),
		strings.Replace(fixture, path, path+"\n"+path, 1),
		strings.Replace(fixture, "transportChecksum", "other", 1),
		strings.Replace(fixture, "alias.Keep()", "checksum.Keep()", 1),
		strings.Replace(fixture, "checksumFinish(sum)", "checksumFinish(sum+1)", 1),
		strings.Replace(fixture, "return ^checksum", "return checksum", 1),
	} {
		if _, err := pageLegC17ChecksumSource(changed); err == nil {
			t.Fatal("accepted an unsupported checksum source")
		}
	}
}

// The C17 stand-in for connect's tun.go: the file's settings, up to the first line that needs gVisor's header package,
// and its address pools, with gVisor's NIC id as a plain integer and no clock of gVisor's, then a Tun that carries nothing and every method of
// the real one that another of connect's files calls, each refusing. Imports are what the result names.
func pageLegC17TunSource(source string) (string, error) {
	lines := strings.Split(source, "\n")
	indexOf := func(prefix string) int {
		return slices.IndexFunc(lines, func(line string) bool { return strings.HasPrefix(line, prefix) })
	}
	settingsEnd := indexOf("// tunIpv6MinimumMtu is the smallest")
	poolsStart := indexOf("type NicIdAllocator struct")
	tunStart := indexOf("type Tun struct")
	if settingsEnd < 0 || poolsStart < 0 || tunStart < 0 || !(settingsEnd < poolsStart && poolsStart < tunStart) {
		return "", errors.New("its settings, address pools and Tun are not where the stand-in takes them from")
	}
	for 0 < poolsStart && strings.HasPrefix(lines[poolsStart-1], "//") {
		poolsStart -= 1
	}
	head := []string{}
	for _, line := range lines[:settingsEnd] {
		if !strings.Contains(line, "gvisor.dev/") {
			head = append(head, line)
		}
	}
	pools := strings.ReplaceAll(strings.Join(lines[poolsStart:tunStart], "\n"), "tcpip.NICID", "uint32")
	settings := strings.ReplaceAll(strings.Join(head, "\n"), "tcpip.Clock", "any")
	standIn := settings + `
// IPv6's minimum link mtu (RFC 8200 §5), header.IPv6MinimumMTU.
const tunIpv6MinimumMtu = 1280

` + pools + `
// The C17 shape: no IP stack, so every Tun is refused.
var errTunNoIpStack = errors.New("this build carries no IP stack")

type Tun struct{}

func CreateTunWithDefaults(ctx context.Context) (*Tun, error) {
	return CreateTun(ctx, DefaultTunSettings())
}

func CreateTun(ctx context.Context, settings *TunSettings) (*Tun, error) {
	return CreateTunWithResolver(ctx, settings, nil)
}

func CreateTunWithResolver(ctx context.Context, settings *TunSettings, dnsResolverSettings *DnsResolverSettings) (*Tun, error) {
	return nil, errTunNoIpStack
}

func (self *Tun) Ipv6Enabled() bool { return false }

func (self *Tun) DohCache() *DohCache { return nil }

func (self *Tun) buildDohCache(*DnsResolverSettings, time.Duration) *DohCache { return nil }

func (self *Tun) dohCacheSettings(*DnsResolverSettings, time.Duration) *DohSettings { return DefaultDohSettings() }

func (self *Tun) SetDnsResolverSettings(dnsResolverSettings *DnsResolverSettings, requestTimeout time.Duration) {}

func (self *Tun) LocalAddresses() []netip.Addr { return nil }

func (self *Tun) Read() ([]byte, error) { return nil, errTunNoIpStack }

func (self *Tun) ReadBatch(packets [][]byte) (int, error) { return 0, errTunNoIpStack }

func (self *Tun) Write(packet []byte) (int, error) { return 0, errTunNoIpStack }

func (self *Tun) WriteBatch(packets [][]byte) (int, error) { return 0, errTunNoIpStack }

func (self *Tun) ListenTCP(addr *net.TCPAddr) (net.Listener, error) { return nil, errTunNoIpStack }

func (self *Tun) DialContext(ctx context.Context, network string, address string) (net.Conn, error) {
	return nil, errTunNoIpStack
}

func (self *Tun) DialResolvedContext(ctx context.Context, network string, address string, addrs []netip.Addr) (net.Conn, error) {
	return nil, errTunNoIpStack
}

func (self *Tun) Dial(network, address string) (net.Conn, error) { return nil, errTunNoIpStack }

func (self *Tun) Close() error { return nil }

type TunLinkStatsSnapshot struct {
	OutboundDropCount uint64
}

func (self *Tun) LinkStats() TunLinkStatsSnapshot { return TunLinkStatsSnapshot{} }

func (self *Tun) OutboundDropCount() uint64 { return 0 }

// As tun.go's: a conn that isn't a Tun's holds nothing here once it closed, and one that can end with a reset does.
func afterConnRelease(conn net.Conn, f func()) {
	if released, ok := conn.(interface{ AfterRelease(f func()) }); ok {
		released.AfterRelease(f)
		return
	}
	f()
}

func closeConnWithReset(conn net.Conn) error {
	if reset, ok := conn.(interface{ CloseWithReset() error }); ok {
		return reset.CloseWithReset()
	}
	return conn.Close()
}
`
	return pageLegFixImports(standIn)
}

// source with its import block cut to the packages it names, and errors, context, net, net/netip and time added where
// it names them and does not import them.
func pageLegFixImports(source string) (string, error) {
	fileSet := token.NewFileSet()
	syntax, err := parser.ParseFile(fileSet, "tun_c17.go", source, parser.ParseComments)
	if err != nil {
		return "", err
	}
	named := map[string]bool{}
	ast.Inspect(syntax, func(node ast.Node) bool {
		if selector, ok := node.(*ast.SelectorExpr); ok {
			if identifier, ok := selector.X.(*ast.Ident); ok {
				named[identifier.Name] = true
			}
		}
		return true
	})
	imports := map[string]string{}
	for _, spec := range syntax.Imports {
		path, _ := strconv.Unquote(spec.Path.Value)
		name := path[strings.LastIndex(path, "/")+1:]
		if spec.Name != nil {
			name = spec.Name.Name
		}
		imports[path] = name
	}
	for _, path := range []string{"errors", "context", "net", "net/netip", "time"} {
		imports[path] = path[strings.LastIndex(path, "/")+1:]
	}
	kept := []string{}
	for path, name := range imports {
		if !named[name] {
			continue
		}
		if name != path[strings.LastIndex(path, "/")+1:] {
			kept = append(kept, name+" "+strconv.Quote(path))
		} else {
			kept = append(kept, strconv.Quote(path))
		}
	}
	sort.Strings(kept)
	start := fileSet.Position(syntax.Decls[0].Pos()).Offset
	end := start
	for _, decl := range syntax.Decls {
		if gen, ok := decl.(*ast.GenDecl); ok && gen.Tok == token.IMPORT {
			end = fileSet.Position(gen.End()).Offset
			continue
		}
		break
	}
	rebuilt := source[:start] + "import (\n\t" + strings.Join(kept, "\n\t") + "\n)" + source[end:]
	formatted, err := format.Source([]byte(rebuilt))
	if err != nil {
		return "", fmt.Errorf("the stand-in does not format: %w", err)
	}
	return string(formatted), nil
}

// The tool-using turn on the page leg: built with the workspace overlay while harness_workspace_js.go refuses, run in
// Node, its report and linear memory read.
func (self *repository) pageLegSpikeTurn(t testing.TB, node string, runScript string, wasmExecPath string, goEnvJson string) *pageLegSpikeTurn {
	t.Helper()
	workspacePath := filepath.Join(self.moduleDirectory, pageLegSpikeWorkspaceFile)
	source, err := os.ReadFile(workspacePath)
	if err != nil {
		t.Fatal(err)
	}
	what := "one prompt on the root's Harness on the sidecar_page leg, in a program of its own whose linear memory holds " +
		"its own code's data beside the heap, scripted: a model call naming a tool, the tool's 4 KiB result, a model call " +
		"answering; its journal and run store in memory"
	arguments := []string{"build", "-tags=" + sidecarPageTag}
	if strings.Contains(string(source), pageLegSpikeWorkspaceRefusal) {
		directory := t.TempDir()
		standInPath := filepath.Join(directory, pageLegSpikeWorkspaceFile)
		if err := os.WriteFile(standInPath, []byte(strings.Replace(string(source), pageLegSpikeWorkspaceRefusal, "return &harnessWorkspace{}, nil", 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		arguments = append(arguments, "-overlay="+writeOverlay(t, directory, workspacePath, standInPath))
		what += "; harness_workspace_js.go refuses a workspace until HARN-M13-04's in-memory one, so the turn ran on an empty " +
			"one, its 64 MiB cap and the file tools not counted"
	}
	binaryPath := filepath.Join(t.TempDir(), "turn.wasm")
	arguments = append(arguments, "-o", binaryPath, pageLegSpikeTurnPackage)
	if _, err := runGo(self.moduleDirectory, goEnvironment("GOOS=js", "GOARCH=wasm", "CGO_ENABLED=0"), arguments...); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(node, runScript, binaryPath, wasmExecPath, goEnvJson)
	stdout := strings.Builder{}
	stderr := strings.Builder{}
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		t.Fatalf("the turn in Node: %v\n%s%s", err, stdout.String(), stderr.String())
	}
	report := &pageLegSpikeTurnReport{}
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout.String())), report); err != nil {
		t.Fatalf("the turn's report: %v\n%s", err, stdout.String())
	}
	if report.ToolCalls != 1 || report.ModelCalls != 2 || !slices.Contains(report.Events, "tool_execution_end") {
		t.Fatalf("the turn ran %d tool calls and %d model calls: %v", report.ToolCalls, report.ModelCalls, report.Events)
	}
	memory := int64(0)
	for _, line := range strings.Split(stderr.String(), "\n") {
		if text, found := strings.CutPrefix(line, "page leg spike: wasm memory "); found {
			memory, _ = strconv.ParseInt(strings.TrimSuffix(text, " bytes"), 10, 64)
		}
	}
	if memory <= 0 {
		t.Fatalf("the turn reported no linear memory:\n%s", stderr.String())
	}
	info, err := os.Stat(binaryPath)
	if err != nil {
		t.Fatal(err)
	}
	return &pageLegSpikeTurn{
		Measured:                   true,
		What:                       what,
		ProgramUnstrippedByteCount: info.Size(),
		LinearMemoryByteCount:      memory,
		HeapInUseByteCount:         report.HeapInUseByteCount,
		HeapSysByteCount:           report.HeapSysByteCount,
	}
}
