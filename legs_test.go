//go:build !js

// Proves §4.4's build rule: the sidecar_http js leg links no connect, gVisor or operator-core package
// (QD-856), every file that names one carries !sidecar_http, and every host_ file does whether it names
// one or not. These run on the host, where go and the source tree are, and read the leg through an explicit go/build
// context or `go list`, which -tags does not reach. It also runs that leg's tests in a Worker's shape,
// and holds the seams later tracks build on, each proved on a planted violation: NewSidecar runs
// validate, requests go through the transport files, and engines authenticate through the host.

package sidecar

import (
	"bytes"
	"context"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func sidecarHttpBuildContext() build.Context {
	buildContext := build.Default
	buildContext.GOOS = "js"
	buildContext.GOARCH = "wasm"
	buildContext.CgoEnabled = false
	buildContext.BuildTags = []string{"sidecar_http"}
	return buildContext
}

func rootGoFiles(t *testing.T) []string {
	t.Helper()
	goFiles, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	if len(goFiles) == 0 {
		t.Fatal("no go files")
	}
	return goFiles
}

// connect, gVisor, which package connect links into every importer, or operator-core, which imports
// connect: what the sidecar_http leg names none of (QD-856).
func namesConnect(importPath string) bool {
	return importPath == "github.com/urnetwork/connect" ||
		strings.HasPrefix(importPath, "github.com/urnetwork/connect/") ||
		importPath == "github.com/urnetwork/operator-core" ||
		strings.HasPrefix(importPath, "github.com/urnetwork/operator-core/") ||
		strings.HasPrefix(importPath, "gvisor.dev/")
}

func TestEveryHostFileIsOffTheHttpLeg(t *testing.T) {
	buildContext := sidecarHttpBuildContext()
	hostFileCount := 0
	for _, goFile := range rootGoFiles(t) {
		if !strings.HasPrefix(goFile, "host_") {
			continue
		}
		hostFileCount += 1
		matched, err := buildContext.MatchFile(".", goFile)
		if err != nil {
			t.Fatal(err)
		}
		if matched {
			t.Errorf("%s builds on the sidecar_http leg", goFile)
		}
	}
	if hostFileCount == 0 {
		t.Error("no host_ files")
	}
}

// The support files are a compute family. The forwarding extension and the HTTP Worker share vault clients,
// but their no-op logging methods belong with the other stand-ins on those legs.
func TestSupportFilesKeepToTheirLegs(t *testing.T) {
	extension := build.Default
	extension.GOOS = "ios"
	extension.GOARCH = "arm64"
	extension.CgoEnabled = true
	extension.BuildTags = []string{"sdk_mobile_bind", "ios_extension", "ios"}
	legs := []build.Context{sidecarHttpBuildContext(), extension}
	supportFileCount := 0
	for _, goFile := range rootGoFiles(t) {
		if !strings.HasPrefix(goFile, "support_") || strings.HasSuffix(goFile, "_test.go") {
			continue
		}
		supportFileCount += 1
		for _, leg := range legs {
			matched, err := leg.MatchFile(".", goFile)
			if err != nil {
				t.Fatal(err)
			}
			if matched {
				t.Errorf("%s builds with %v", goFile, leg.BuildTags)
			}
		}
	}
	if supportFileCount == 0 {
		t.Error("no support_ files")
	}
}

func TestOnlyFilesOffTheHttpLegNameConnect(t *testing.T) {
	buildContext := sidecarHttpBuildContext()
	fileSet := token.NewFileSet()
	for _, goFile := range rootGoFiles(t) {
		file, err := parser.ParseFile(fileSet, goFile, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		matched, err := buildContext.MatchFile(".", goFile)
		if err != nil {
			t.Fatal(err)
		}
		for _, importSpec := range file.Imports {
			importPath, err := strconv.Unquote(importSpec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if matched && namesConnect(importPath) {
				t.Errorf("%s imports %s on the sidecar_http leg", goFile, importPath)
			}
		}
	}
}

// A blank import to hold the require must not outlive the first real one: connect_require.go's comment
// has it deleted in that change, and a second one would keep connect in go.mod by accident.
func TestConnectRequireHolderIsGone(t *testing.T) {
	if _, err := os.Stat("connect_require.go"); !os.IsNotExist(err) {
		t.Errorf("connect_require.go: %v", err)
	}
}

func goListDeps(t *testing.T, env []string, args ...string) []string {
	t.Helper()
	command := exec.Command("go", append([]string{"list", "-deps"}, args...)...)
	command.Env = append(os.Environ(), env...)
	output, err := command.Output()
	if err != nil {
		stderr := ""
		if exitError, ok := err.(*exec.ExitError); ok {
			stderr = string(exitError.Stderr)
		}
		t.Fatalf("go list: %v\n%s", err, stderr)
	}
	return strings.Fields(string(output))
}

// A Worker's globals, in node: no process, so net/http's fetch path runs, and a fetch that records what
// it is handed and then fails, so nothing leaves. The test binary's flags follow the two paths. It keeps
// the two exit rules of the toolchain's wasm_exec_node.js, which are the verdict's: node goes with the Go
// program, or a timer the runtime armed fires into a program that has gone and fails a passing run, and
// node never ends 0 with Go still running, or a suite that stalled would pass. Going with the program
// means dropping those timers and letting node end, where wasm_exec_node.js calls process.exit: that
// joins V8's workers, and one waiting on a collection the main thread will never run hangs it there,
// which a run allocating this much reaches about one time in ten.
//
// It also runs each GC cycle to its end before the program goes on, using GODEBUG=gcstoptheworld=1.
// It carries the host test's time factor for hang guards. js/wasm has one thread and no preemption, so the background mark
// worker runs only when the program blocks. Until then a cycle marks only in the assists that
// allocations pay, which fall far behind a loop of large blocks and stop altogether once the GC CPU
// limiter turns them off. Whatever a test allocates meanwhile is marked live, and the next cycle's
// goal is twice that: the leg's suite, whose largest test holds 65 MB live, grew to 2.8 GB of wasm's
// 4 GiB that way, and one run died of it partway, every test before it passing. The harness ends by
// reporting what linear memory grew to, which a program never gives back, so a run can be held to a
// bound.
//
// wasm_exec.js's own fs answers a write before the call returns, on the goroutine that wrote. One in a
// testing/synctest bubble panics there, since the answer enters the bubble again, so the harness answers
// a moment later, as node's fs does.
const workerHarness = `
const fs = require("fs");
const nodeProcess = process;
const [wasmPath, wasmExecPath, ...testArgs] = nodeProcess.argv.slice(2);
delete globalThis.process;
require(wasmExecPath);
const writeAtOnce = globalThis.fs.write;
globalThis.fs.write = (fd, buf, offset, length, position, callback) => {
	writeAtOnce.call(globalThis.fs, fd, buf, offset, length, position, (err, byteCount) => queueMicrotask(() => {
		if (!go.exited) {
			callback(err, byteCount);
		}
	}));
};
globalThis.workerFetchCalls = [];
globalThis.fetch = (url, options) => {
	globalThis.workerFetchCalls.push({url: url, authorization: options.headers.get("authorization")});
	return Promise.reject(new Error("the harness's fetch sends nothing"));
};
const go = new Go();
go.argv = [wasmPath, ...testArgs];
go.env = ` + workerHarnessGoEnv + `;
const testTimeFactorVariable = "` + testTimeFactorVariable + `";
const testTimeFactor = nodeProcess.env[testTimeFactorVariable];
if (testTimeFactor !== undefined) {
	go.env[testTimeFactorVariable] = testTimeFactor;
}
let memory = null;
go.exit = (code) => {
	nodeProcess.exitCode = code;
	console.error("worker harness: wasm memory " + memory.buffer.byteLength + " bytes");
	for (const timeout of go._scheduledTimeouts.values()) {
		clearTimeout(timeout);
	}
};
WebAssembly.instantiate(fs.readFileSync(wasmPath), go.importObject)
	.then((result) => {
		memory = result.instance.exports.mem;
		nodeProcess.on("exit", (code) => {
			if (code === 0 && !go.exited) {
				// an event of id 0 makes Go print the deadlock and its stacks, and exit
				go._pendingEvent = { id: 0 };
				go._resume();
			}
		});
		return go.run(result.instance);
	})
	.catch((err) => { console.error(err); nodeProcess.exit(1); });
`

// The base environment the harness gives a program, the one the page Worker's loader gives sidecar.wasm
// (mmm's sidecar.ur.io/v1/worker.js, QD-909), so the leg runs here as it does there: workerHarness
// says why.
const workerHarnessGoEnv = `{GODEBUG: "gcstoptheworld=1"}`

// The line the harness ends with, which names the bytes of linear memory the run grew to.
var workerHarnessMemoryPattern = regexp.MustCompile(`worker harness: wasm memory ([0-9]+) bytes`)

// Runs a js/wasm binary in the harness, with these arguments after its path.
func runInWorkerHarness(t *testing.T, wasmPath string, args ...string) ([]byte, error) {
	t.Helper()
	return runInHarness(t, workerHarness, wasmPath, nil, nil, args...)
}

// What the failed tests of a verbose run printed, and the run's last lines, where a crash or its limit shows: a leg
// runs thousands of tests, and the few that failed are lost between them.
func failedTestOutput(output []byte) string {
	lines := strings.Split(string(output), "\n")
	kept := []string{}
	begun := 0
	for i, line := range lines {
		switch {
		case strings.HasPrefix(line, "=== RUN ") && !strings.Contains(line, "/"):
			begun = i
		case strings.HasPrefix(line, "--- FAIL: "):
			kept = append(kept, lines[begun:i+1]...)
			begun = i + 1
		}
	}
	return strings.Join(append(kept, lines[max(begun, len(lines)-40):]...), "\n")
}

// How long before go test's own limit a program in the harness is ended.
const harnessEndTimeout = 10 * time.Second

// Runs a js/wasm binary in harness, which is workerHarness or a test's variant of it, in a node started with nodeArgs.
func runInHarness(t *testing.T, harness string, wasmPath string, nodeArgs []string, extraEnv []string, args ...string) ([]byte, error) {
	t.Helper()
	return workerHarnessCommand(t, harness)(wasmPath, nodeArgs, extraEnv, args...).CombinedOutput()
}

// What runs a js/wasm binary in harness, in a node started with nodeArgs, as often as asked and from any goroutine.
func workerHarnessCommand(t *testing.T, harness string) func(wasmPath string, nodeArgs []string, extraEnv []string, args ...string) *exec.Cmd {
	t.Helper()
	// a failure and not a skip: a leg that did not run has not passed
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("the sidecar_http leg runs in node: %v", err)
	}
	goroot, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	harnessPath := filepath.Join(t.TempDir(), "worker.js")
	if err := os.WriteFile(harnessPath, []byte(harness), 0o600); err != nil {
		t.Fatal(err)
	}
	wasmExecPath := filepath.Join(strings.TrimSpace(string(goroot)), "lib", "wasm", "wasm_exec.js")
	ctx := t.Context()
	if deadline, ok := t.Deadline(); ok {
		// a program still at work is ended here, with what it printed: go test's own limit would leave its node running
		deadlineCtx, cancel := context.WithDeadline(ctx, deadline.Add(-harnessEndTimeout))
		t.Cleanup(cancel)
		ctx = deadlineCtx
	}
	return func(wasmPath string, nodeArgs []string, extraEnv []string, args ...string) *exec.Cmd {
		command := exec.CommandContext(ctx, node, slices.Concat(nodeArgs, []string{harnessPath, wasmPath, wasmExecPath}, args)...)
		command.Env = append(os.Environ(), extraEnv...)
		return command
	}
}

// The bytes of linear memory a run in the harness grew to, or false when its output does not end the
// harness's way.
func workerHarnessMemoryByteCount(output []byte) (int64, bool) {
	match := workerHarnessMemoryPattern.FindSubmatch(output)
	if match == nil {
		return 0, false
	}
	byteCount, err := strconv.ParseInt(string(match[1]), 10, 64)
	return byteCount, err == nil
}

// Builds a one-file program for js/wasm, which the harness can then run.
func buildWorkerProgram(t *testing.T, source string) string {
	t.Helper()
	directory := t.TempDir()
	sourcePath := filepath.Join(directory, "main.go")
	wasmPath := filepath.Join(directory, "program.wasm")
	if err := os.WriteFile(sourcePath, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	build := exec.Command("go", "build", "-o", wasmPath, sourcePath)
	build.Dir = directory
	build.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, output)
	}
	return wasmPath
}

// Ends the way its one argument names. armed exits with a runtime timer live in JS: when every goroutine
// is parked the scheduler hands the sleeper's timer to setTimeout, and main wakes from a JS callback due
// sooner, so the order is the event loop's and not the scheduler's.
const workerEndingProgram = `package main

import (
	"fmt"
	"os"
	"syscall/js"
	"time"
)

func main() {
	switch os.Args[1] {
	case "armed":
		go time.Sleep(50 * time.Millisecond)
		woken := make(chan struct{})
		wake := js.FuncOf(func(js.Value, []js.Value) any {
			close(woken)
			return nil
		})
		js.Global().Call("setTimeout", wake, 0)
		<-woken
		fmt.Println("ended")
		os.Exit(0)
	case "failed":
		fmt.Println("ended")
		os.Exit(3)
	case "stalled":
		fmt.Println("stalling")
		select {}
	}
}
`

// A js leg's program is one on every host, so one with no node leaves it to Linux's run.
func skipWithoutNode(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil && runtime.GOOS == "windows" {
		t.Skipf("the js legs' programs run on Linux: %v", err)
	}
}

// The harness's exit code is how its program ended, and the leg's verdict starts from it. A run that
// passed with a timer armed once failed here, and a run that stalled once passed. Each ending also
// reports linear memory, which the leg's bound reads.
func TestWorkerHarnessEndsAsItsProgramDoes(t *testing.T) {
	skipWithoutNode(t)
	wasmPath := buildWorkerProgram(t, workerEndingProgram)

	cases := []struct {
		ending     string
		exitCode   int
		wantOutput string
	}{
		{ending: "armed", exitCode: 0, wantOutput: "ended"},
		{ending: "failed", exitCode: 3, wantOutput: "ended"},
		{ending: "stalled", exitCode: 2, wantOutput: "all goroutines are asleep"},
	}
	for _, c := range cases {
		output, err := runInWorkerHarness(t, wasmPath, c.ending)
		exitCode := 0
		if err != nil {
			exitError, ok := err.(*exec.ExitError)
			if !ok {
				t.Fatalf("%s: %v", c.ending, err)
			}
			exitCode = exitError.ExitCode()
		}
		if exitCode != c.exitCode {
			t.Errorf("%s: exit code %d, want %d\n%s", c.ending, exitCode, c.exitCode, output)
		}
		if !strings.Contains(string(output), c.wantOutput) {
			t.Errorf("%s: no %q in\n%s", c.ending, c.wantOutput, output)
		}
		if _, ok := workerHarnessMemoryByteCount(output); !ok {
			t.Errorf("%s: no memory report in\n%s", c.ending, output)
		}
	}
}

// A Worker test sees the same guard factor as the command that started it.
func TestWorkerHarnessForwardsTheTestTimeFactor(t *testing.T) {
	skipWithoutNode(t)
	wasmPath := buildWorkerProgram(t, `package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Println(os.Getenv("`+testTimeFactorVariable+`"))
}
`)
	output, err := runInHarness(t, workerHarness, wasmPath, nil, []string{testTimeFactorVariable + "=2.5"})
	if err != nil || !slices.Contains(strings.Split(string(output), "\n"), "2.5") {
		t.Fatalf("the Worker did not receive the guard factor: %v\n%s", err, output)
	}
}

// What a long test does to the runtime: it marks a heap of pointers, as every cycle must, while a loop
// that never blocks allocates 256 MiB of garbage in 64 KiB blocks.
const workerGcProgram = `package main

type node struct {
	next  *node
	links [7]*node
}

var live *node

var garbage []byte

func main() {
	for i := 0; i < 64*1024; i += 1 {
		live = &node{next: live}
	}
	for i := 0; i < 4*1024; i += 1 {
		garbage = make([]byte, 64*1024)
	}
}
`

// The harness's GC setting, both ways on one program. Under the harness each cycle ends where it
// starts, and the program needs about 12 MB, its 4 MiB heap of pointers and a little garbage. Without
// the setting the loop runs ahead of every cycle, each block a cycle saw allocated is marked live, and
// the program holds over 200 MB, nearly all the garbage it made: the leg's suite out of memory, in
// small. That half shows it is the setting the first half holds.
func TestWorkerHarnessFinishesEachGcCycleBeforeItsProgramGoesOn(t *testing.T) {
	skipWithoutNode(t)
	wasmPath := buildWorkerProgram(t, workerGcProgram)
	memoryByteCount := func(harness string) int64 {
		t.Helper()
		output, err := runInHarness(t, harness, wasmPath, nil, nil)
		if err != nil {
			t.Fatalf("the program failed: %v\n%s", err, output)
		}
		byteCount, ok := workerHarnessMemoryByteCount(output)
		if !ok {
			t.Fatalf("no memory report in\n%s", output)
		}
		return byteCount
	}

	if byteCount := memoryByteCount(workerHarness); 64*1024*1024 < byteCount {
		t.Errorf("under the harness the program grew wasm memory to %d bytes: a cycle let it run on with its garbage", byteCount)
	}
	setEnv := "go.env = " + workerHarnessGoEnv + ";"
	unsetHarness := strings.Replace(workerHarness, setEnv, "go.env = {};", 1)
	if unsetHarness == workerHarness {
		t.Fatalf("the harness holds no %q to take out", setEnv)
	}
	if byteCount := memoryByteCount(unsetHarness); byteCount < 128*1024*1024 {
		t.Errorf("without the GC setting the program grew wasm memory to only %d bytes, so this no longer shows what the setting does", byteCount)
	}
}

// The whole sidecar_http suite on the leg itself, in a Worker's shape, which go_js_wasm_exec is not:
// under node's process global net/http never calls fetch, and what the page Worker's transport does
// with a url is a fetch matter (api_transport.go). So this is what proves §18.10's leg, and it names
// its fetch tests, the known answers for X-Wing and the socket_ it keeps, and mail's, tls's, gkm's, evs's, the index's
// and presence's vectors, since a run that skipped them would still exit 0. The run is held to a quarter of wasm's 4
// GiB, where it needs under 200 MB, so memory a change adds fails here by name rather than as an out-of-memory death on
// some later run.
//
// The suite's tests take more than an hour one after another, so many Workers share them, at most eight
// side by side. A Worker's tests are from all over the list, since the long ones stand together in it.
func TestHttpLegPassesInAWorker(t *testing.T) {
	skipWithoutNode(t)
	wasmPath := filepath.Join(t.TempDir(), "sidecar.test.wasm")

	build := exec.Command("go", "test", "-c", "-tags", "sidecar_http", "-o", wasmPath, ".")
	build.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go test -c: %v\n%s", err, output)
	}

	listed, err := runInWorkerHarness(t, wasmPath, "-test.list", ".*")
	if err != nil {
		t.Fatalf("the leg's tests are not listed: %v\n%s", err, listed)
	}
	// these read the source tree, which a Worker has no file system for
	skipped := []string{"TestHookFilesSplitOnTag", "TestHooksEmptyWithoutTag", "TestAgentMarksAreTakenFromTheTests"}
	names, nameByteCount := []string{}, 0
	for line := range strings.Lines(string(listed)) {
		name := strings.TrimSpace(line)
		if (strings.HasPrefix(name, "Test") || strings.HasPrefix(name, "Fuzz") || strings.HasPrefix(name, "Example")) && !slices.Contains(skipped, name) {
			names = append(names, name)
			nameByteCount += len(name) + 1
		}
	}
	if len(names) == 0 {
		t.Fatalf("no tests listed:\n%s", listed)
	}
	// wasm_exec.js takes 8 KiB of arguments and environment in all, and the parts' names aren't equally long
	parts := make([][]string, 1+nameByteCount/(6*1024))
	for index, name := range names {
		parts[index%len(parts)] = append(parts[index%len(parts)], name)
	}

	// a Worker ends half a minute before go test's own limit, naming the test it was at, and leaves no node running
	timeout := "-test.timeout=0"
	if deadline, ok := t.Deadline(); ok {
		timeout = "-test.timeout=" + max(time.Second, time.Until(deadline)-30*time.Second).String()
	}
	command := workerHarnessCommand(t, workerHarness)
	outputs, errs := make([][]byte, len(parts)), make([]error, len(parts))
	turns := make(chan struct{}, 8)
	var group sync.WaitGroup
	for part, names := range parts {
		group.Go(func() {
			turns <- struct{}{}
			defer func() { <-turns }()
			outputs[part], errs[part] = command(wasmPath, nil, nil, "-test.v", "-test.count=1", timeout, "-test.run", "^("+strings.Join(names, "|")+")$").CombinedOutput()
		})
	}
	group.Wait()
	for part, output := range outputs {
		if errs[part] != nil {
			t.Errorf("the leg's tests failed: %v\n%s", errs[part], failedTestOutput(output))
			continue
		}
		memoryByteCount, ok := workerHarnessMemoryByteCount(output)
		if !ok {
			t.Errorf("no memory report in\n%s", output)
		} else if maxByteCount := int64(1024 * 1024 * 1024); maxByteCount < memoryByteCount {
			t.Errorf("the leg's tests grew wasm memory to %d bytes, past %d", memoryByteCount, maxByteCount)
		}
	}
	if t.Failed() {
		return
	}
	output := bytes.Join(outputs, nil)
	for _, name := range []string{
		"TestWorkerFetchGetsNoRequestWithAnEmptyServiceUrl",
		"TestWorkerFetchTakesARelativeUrlFromNetHttp",
		"TestWorkerFetchGetsAnAbsoluteUrl",
		"TestValidSettingsPass",
		"TestAuthChainVectors",
		"TestXWingKatDecapsulationThroughHpke",
		"TestXWingKatEncapsulationThroughHpke",
		"TestLinkedTablesAreNormalizerOne",
		"TestNormalizationVectors",
		"TestEntryVectors",
		"TestSlotVectors",
		"TestSocketTokenVectors",
		"TestSocketSealVectors",
		"TestSocketSealDropVectors",
		"TestSocketTicketVectorsSign",
		"TestSocketTicketVectorsVerify",
		"TestSocketTicketVerifiesOverReceivedBytes",
		"TestSocketTicketVectorRefusals",
		"TestMailVectorsRoundTrip",
		"TestMailVectorsCoverEveryField",
		"TestMailVectorNames",
		"TestMailVectorMonths",
		"TestMailVectorClocks",
		"TestMailVectorOrders",
		"TestKeychainVectorsAreByteEqual",
		"TestKeychainVectorsOpen",
		"TestGkmLadderVectors",
		"TestGkmWrapAadVectors",
		"TestGkmWrapPathVectors",
		// The Worker checks sponsor vault rights and exchanges. Only the gate needs AclHonorScope.
		"TestAgentsEnclaveSponsorVaultRights",
		"TestAgentsEnclaveSponsorVaultCallerDenial",
		"TestAgentsEnclaveSponsorVaultInterval",
		"TestAgentsEnclaveSponsorVaultRevocation",
		"TestAgentsEnclaveSponsorVaultScope",
		// gkm's client runs on every leg, the page Worker's included (KEYS-M2-18)
		"TestGkmApiBatchesRepoScopesSixtyFourAToken",
		"TestGkmApiMapsAnswers",
		"TestGkmHintsCoalesceABurstIntoOneWake",
		"TestGkmHintsLostHintRecoveredAtResync",
		"TestGkmUpkeepKeepsAReaderKeyEverySixDays",
		"TestGkmUpkeepKeepsAPrivateKeyExactlyThirtyDaysPastItsNotAfter",
		"TestEvsTokenVectors",
		"TestEvsDigestVectors",
		"TestEvsChainVectors",
		"TestEvsNfcAndNfdNamesAreTwoPaths",
		"TestEvsAnyReaderDerivesMainsRefId",
		"TestEvsMerkleKnownAnswers",
		"TestEvsPadmeTable",
		"TestEvsRecordVectors",
		"TestEvsSegmentVectors",
		"TestEvsSegmentFuzzSeeds",
		"TestEvsNameTableFuzzSeeds",
		"TestEvsPushVectors",
		"TestEvsBatchVectors",
		"TestEvsWindowVectors",
		"TestEvsPushFuzzSeeds",
		"TestEvsBatchFuzzSeeds",
		"TestDpopVectorsAreByteEqual",
		"TestDpopVectorsVerify",
		"TestTlsKeyAttestationVectorsAreByteEqual",
		"TestTlsKeyAttestationVectorsVerify",
		"TestPresenceVectorsAreByteEqual",
		"TestPresenceVectorsVerify",
		"TestPresenceCborRefusesNonCanonicalForms",
		"TestRefreshNotSentWithoutSigner",
		"TestEnrollRefusesBundle",
		"TestExchangeTokenPostsItsFormAndProof",
		// the Worker's clock is the api's only where the lb exposes Date (QD-776)
		"TestSkewedPageWorkerRenewsExchangesAndMintsWithDateExposed",
		"TestSkewedPageWorkerStaysRefusedWithDateNotExposed",
		// §6's wire freeze, byte-equal on this leg too (PROTO-M2-06)
		"TestWireGoldensAreByteEqual",
		"TestWireDecodersSkipUnknownFields",
		"TestWireLockedErrorCodesRead",
		"TestWireLockedRejectCodesRead",
		"TestWireLockedResetCodesRead",
		// this leg's own Id, Clock, quota types and standing read as operator-core's do (QD-856)
		"TestIdTwinReadsAsOperatorIdDoes",
		"TestIdTwinReadsASweepAsOperatorIdDoes",
		"TestIdTwinOrdersByByte",
		"TestIdTwinRefusesInOperatorIdsWords",
		"TestIdTwinHoldsOperatorIdsMethods",
		"TestEachReaderOfAnIdTakesTheSameTexts",
		"TestClockTwinHoldsOperatorCoresMethods",
		"TestQuotaTwinEncodesAsOperatorCoresDoes",
		"TestAbuseStandingTwinHoldsOperatorCoresValues",
		// a key by its hash in the invite's fragment and join MAC and in §5.6's two numbers, byte-equal on this leg
		// too (owner decision 821; QD-1731)
		"TestMemberInviteFragmentVector",
		"TestMemberInviteJoinMacVectors",
		"TestSafetyNumberTakesTheKeyHash",
		"TestPairingNumberVector",
	} {
		if !bytes.Contains(output, []byte("--- PASS: "+name+" ")) {
			t.Errorf("%s did not pass", name)
		}
	}
}

// Parses every root file that is not a test, on every leg at once, since a seam a leg's file skips is
// the flaw these look for.
func parseRootFiles(t *testing.T) map[string]*ast.File {
	t.Helper()
	files := map[string]*ast.File{}
	for _, goFile := range rootGoFiles(t) {
		if !strings.HasSuffix(goFile, "_test.go") {
			files[goFile] = parseGoFile(t, goFile)
		}
	}
	return files
}

func parseGoFile(t *testing.T, goFile string) *ast.File {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), goFile, nil, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

func parseSyntheticFile(t *testing.T, src string) *ast.File {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "synthetic.go", "package sidecar\n"+src, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

// Whether file declares a NewSidecar that never calls validate.
func newSidecarSkipsValidate(file *ast.File) bool {
	for _, decl := range file.Decls {
		function, ok := decl.(*ast.FuncDecl)
		if !ok || function.Recv != nil || function.Name.Name != "NewSidecar" || function.Body == nil {
			continue
		}
		validated := false
		ast.Inspect(function.Body, func(node ast.Node) bool {
			if call, ok := node.(*ast.CallExpr); ok {
				if selector, ok := call.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "validate" {
					validated = true
				}
			}
			return true
		})
		if !validated {
			return true
		}
	}
	return false
}

// What keeps an empty url from the page Worker's fetch is settings.validate, so it holds only if every
// NewSidecar runs it. Nothing declares NewSidecar yet: CORE-M1-08 and CORE-M4-01 do, one per leg, and
// this fails either that leaves it out.
func TestNewSidecarRunsValidate(t *testing.T) {
	for goFile, file := range parseRootFiles(t) {
		if newSidecarSkipsValidate(file) {
			t.Errorf("%s: NewSidecar does not call settings.validate()", goFile)
		}
	}
}

func TestNewSidecarRuleCatchesAPlantedSkip(t *testing.T) {
	skipping := parseSyntheticFile(t, "func NewSidecar(settings *SidecarSettings) error { return nil }")
	if !newSidecarSkipsValidate(skipping) {
		t.Error("a NewSidecar with no validate passed")
	}
	calling := parseSyntheticFile(t, "func NewSidecar(settings *SidecarSettings) error { return settings.validate() }")
	if newSidecarSkipsValidate(calling) {
		t.Error("a NewSidecar calling validate failed")
	}
}

// The net/http names that reach its default transport, by-passing absoluteUrlTransport, found in file.
func defaultHttpNames(file *ast.File) []string {
	names := []string{}
	ast.Inspect(file, func(node ast.Node) bool {
		if selector, ok := node.(*ast.SelectorExpr); ok {
			if packageName, ok := selector.X.(*ast.Ident); ok && packageName.Name == "http" {
				switch selector.Sel.Name {
				case "DefaultTransport", "DefaultClient", "Get", "Head", "Post", "PostForm":
					names = append(names, selector.Sel.Name)
				}
			}
		}
		return true
	})
	return names
}

// Only the transport files may reach net/http's defaults: on the sidecar_http leg they are fetch, with
// no refusal of a relative url, and on a connect leg an unbound socket that can follow a tunnel's
// default route back into this process (CORE-M1-04).
func TestOnlyTheTransportFilesReachNetHttpDefaults(t *testing.T) {
	for goFile, file := range parseRootFiles(t) {
		if strings.HasPrefix(goFile, "api_transport") {
			continue
		}
		if names := defaultHttpNames(file); len(names) != 0 {
			t.Errorf("%s reaches http.%s", goFile, names[0])
		}
	}
}

func TestDefaultHttpRuleCatchesAPlantedCall(t *testing.T) {
	file := parseSyntheticFile(t, `import "net/http"
func f() { http.Post("/sidecar/bind", "", nil) }`)
	if names := defaultHttpNames(file); !slices.Equal(names, []string{"Post"}) {
		t.Errorf("names %q", names)
	}
}

// Whether file reads ServiceHost.Authenticator, which reaches round the checks in Authenticate.
func readsAuthenticatorField(file *ast.File) bool {
	found := false
	ast.Inspect(file, func(node ast.Node) bool {
		if selector, ok := node.(*ast.SelectorExpr); ok && selector.Sel.Name == "Authenticator" {
			found = true
		}
		return true
	})
	return found
}

// Engines come later, each in its <svc>service, and this fails the first to skip the checks.
func TestEnginesAuthenticateThroughTheHost(t *testing.T) {
	engineGoFiles, err := filepath.Glob("*service/*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, goFile := range engineGoFiles {
		if strings.HasSuffix(goFile, "_test.go") {
			continue
		}
		if readsAuthenticatorField(parseGoFile(t, goFile)) {
			t.Errorf("%s reads ServiceHost.Authenticator: call host.Authenticate", goFile)
		}
	}
	for goFile, file := range parseRootFiles(t) {
		if goFile != "host_auth.go" && readsAuthenticatorField(file) {
			t.Errorf("%s reads ServiceHost.Authenticator: call host.Authenticate", goFile)
		}
	}
}

func TestAuthenticatorRuleCatchesAPlantedRead(t *testing.T) {
	file := parseSyntheticFile(t, `func f(host *ServiceHost) { host.Authenticator.Authenticate(nil, "evs", "") }`)
	if !readsAuthenticatorField(file) {
		t.Error("a direct read passed")
	}
	file = parseSyntheticFile(t, `func f(host *ServiceHost) { host.Authenticate(nil, "evs", "") }`)
	if readsAuthenticatorField(file) {
		t.Error("the host's own call failed")
	}
}

// What `make check` enforces from M1 (§4.7), on the whole transitive graph: the page Worker's leg links
// no connect or gVisor package, and no operator-core, which imports connect. The root's Id is its own
// type there, id_http.go's (QD-856, amending owner decision 251 for this one leg).
func TestHttpLegLinksNoConnectOrGvisor(t *testing.T) {
	deps := goListDeps(t, []string{"GOOS=js", "GOARCH=wasm"}, "-tags", "sidecar_http", ".")
	if !slices.Contains(deps, "github.com/urnetwork/sidecar") {
		t.Fatalf("deps %v", deps)
	}
	for _, dep := range deps {
		if namesConnect(dep) {
			t.Errorf("the sidecar_http leg links %s", dep)
		}
	}
}

// The source of each top-level declaration of a root file, its doc comment included, by name: a function
// by its own, a method as its receiver's type, a dot and its own, and a type, variable or constant by
// its own.
func declarationSources(t *testing.T, goFile string) map[string]string {
	t.Helper()
	source, err := os.ReadFile(goFile)
	if err != nil {
		t.Fatal(err)
	}
	fileSet := token.NewFileSet()
	file, err := parser.ParseFile(fileSet, goFile, source, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	text := func(doc *ast.CommentGroup, node ast.Node) string {
		start := node.Pos()
		if doc != nil {
			start = doc.Pos()
		}
		return string(source[fileSet.Position(start).Offset:fileSet.Position(node.End()).Offset])
	}
	sources := map[string]string{}
	for _, decl := range file.Decls {
		switch decl := decl.(type) {
		case *ast.FuncDecl:
			name := decl.Name.Name
			if decl.Recv != nil && len(decl.Recv.List) == 1 {
				receiver := decl.Recv.List[0].Type
				if star, ok := receiver.(*ast.StarExpr); ok {
					receiver = star.X
				}
				if receiverName, ok := receiver.(*ast.Ident); ok {
					name = receiverName.Name + "." + name
				}
			}
			sources[name] = text(decl.Doc, decl)
		case *ast.GenDecl:
			for _, spec := range decl.Specs {
				switch spec := spec.(type) {
				case *ast.TypeSpec:
					sources[spec.Name.Name] = text(decl.Doc, decl)
				case *ast.ValueSpec:
					for _, name := range spec.Names {
						sources[name.Name] = text(decl.Doc, decl)
					}
				}
			}
		}
	}
	return sources
}

// Where a declaration a file shares with its sidecar_http twin differs between the two, or is gone from
// either, and where either file is on the wrong leg: the twin repeats the declaration because the two
// files compile on opposite legs (QD-856), so a change to one that skips the other would give the page
// Worker a different rule.
func twinSourceFindings(t *testing.T, goFile string, twinGoFile string, names ...string) []string {
	t.Helper()
	findings := []string{}
	buildContext := sidecarHttpBuildContext()
	for _, c := range []struct {
		goFile string
		onLeg  bool
	}{
		{goFile: goFile, onLeg: false},
		{goFile: twinGoFile, onLeg: true},
	} {
		matched, err := buildContext.MatchFile(filepath.Dir(c.goFile), filepath.Base(c.goFile))
		if err != nil {
			t.Fatal(err)
		}
		if matched != c.onLeg {
			findings = append(findings, c.goFile+" on the sidecar_http leg: "+strconv.FormatBool(matched))
		}
	}
	sources := declarationSources(t, goFile)
	twinSources := declarationSources(t, twinGoFile)
	for _, name := range names {
		source, found := sources[name]
		twinSource, twinFound := twinSources[name]
		if !found || !twinFound {
			findings = append(findings, name+" is not in both "+goFile+" and "+twinGoFile)
			continue
		}
		if source != twinSource {
			findings = append(findings, name+" differs between "+goFile+" and "+twinGoFile+":\n"+source+"\n\n"+twinSource)
		}
	}
	return findings
}

// id_http.go's generator and parsing are id.go's.
func TestIdTwinKeepsTheSharedSource(t *testing.T) {
	for _, finding := range twinSourceFindings(t, "id.go", "id_http.go",
		"idDrawByteCount", "idGenerator", "processIdGenerator", "NewId", "idGenerator.next", "IdFromBytes", "ParseId") {
		t.Error(finding)
	}
}

// clock_http.go's RealClock and helpers are clock.go's.
func TestClockTwinKeepsTheSharedSource(t *testing.T) {
	for _, finding := range twinSourceFindings(t, "clock.go", "clock_http.go",
		"RealClock", "RealClock.Now", "RealClock.After", "RealClock.AfterFunc", "clockOrReal", "SidecarSettings.ClockOrReal") {
		t.Error(finding)
	}
}

// The rule above finds a twin that strays, in its code or its comment, one that drops a declaration, and
// a file on the wrong leg.
func TestTwinSourceRuleCatchesAPlantedDifference(t *testing.T) {
	directory := t.TempDir()
	write := func(name string, source string) string {
		goFile := filepath.Join(directory, name)
		if err := os.WriteFile(goFile, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
		return goFile
	}
	shared := "// Doubles.\nfunc double(n int) int {\n\treturn n * 2\n}\n"
	offLeg := "//go:build !sidecar_http\n\npackage sidecar\n\n"
	onLeg := "//go:build sidecar_http\n\npackage sidecar\n\n"
	goFile := write("planted.go", offLeg+shared)
	same := write("planted_same.go", onLeg+shared)

	for _, c := range []struct {
		goFile     string
		twinGoFile string
		want       string
	}{
		{goFile: goFile, twinGoFile: same, want: ""},
		{goFile: goFile, twinGoFile: write("planted_strayed.go", onLeg+strings.Replace(shared, "n * 2", "n + n", 1)), want: "double differs"},
		{goFile: goFile, twinGoFile: write("planted_recommented.go", onLeg+strings.Replace(shared, "Doubles.", "Twice.", 1)), want: "double differs"},
		{goFile: goFile, twinGoFile: write("planted_dropped.go", onLeg), want: "double is not in both"},
		// a first file the leg compiles too would declare everything twice
		{goFile: write("planted_untagged.go", "package sidecar\n\n"+shared), twinGoFile: same, want: "planted_untagged.go on the sidecar_http leg: true"},
		{goFile: goFile, twinGoFile: write("planted_off.go", offLeg+shared), want: "planted_off.go on the sidecar_http leg: false"},
	} {
		findings := twinSourceFindings(t, c.goFile, c.twinGoFile, "double")
		if c.want == "" {
			if len(findings) != 0 {
				t.Errorf("%s: findings %q", c.twinGoFile, findings)
			}
			continue
		}
		if len(findings) != 1 || !strings.Contains(findings[0], c.want) {
			t.Errorf("%s and %s: findings %q, want %q", c.goFile, c.twinGoFile, findings, c.want)
		}
	}
}

// §4.5: engines never import server, so its libraries stay out of this module.
func TestRootLinksNoHostLibrary(t *testing.T) {
	deps := goListDeps(t, nil, ".")
	if !slices.Contains(deps, "github.com/urnetwork/connect") {
		t.Fatalf("the connect leg links no connect: %v", deps)
	}
	for _, dep := range deps {
		for _, refused := range []string{
			"github.com/urnetwork/server",
			"github.com/urnetwork/sdk",
			"github.com/redis/go-redis",
			"github.com/minio/minio-go",
			"github.com/prometheus/client_golang",
		} {
			if dep == refused || strings.HasPrefix(dep, refused+"/") {
				t.Errorf("the root links %s", dep)
			}
		}
	}
}
