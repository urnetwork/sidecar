//go:build sidecar_check && !js && !ios_extension && !sidecar_http

// Run the focused page tests with
// go test -tags sidecar_check -count=1 -timeout 60m -run '^TestPageWorkerServices' .
// This uses the same Node environment as the HTTP Worker, and the page's own
// build with nothing left out: the actual clients, tools, TLS servers and
// memory carriers. What only a desktop has says so in its build line. The
// root's part without the hooks is the build of TestPageLegPassesInAWorker.
package sidecar

import (
	"go/build"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// Whether the page's build has this test file and neither this one nor another browser's does.
func pageOnlyTestFile(t *testing.T, dir string, name string, tags string) bool {
	t.Helper()
	has := func(goos string, goarch string, buildTags ...string) bool {
		buildContext := build.Default
		buildContext.GOOS, buildContext.GOARCH, buildContext.CgoEnabled, buildContext.BuildTags = goos, goarch, false, buildTags
		matched, err := buildContext.MatchFile(dir, name)
		if err != nil {
			t.Fatal(err)
		}
		return matched
	}
	return has("js", "wasm", strings.Split(tags, ",")...) && !has("js", "wasm", "sidecar_testhooks") && !has("js", "wasm") &&
		!has(runtime.GOOS, runtime.GOARCH, "sidecar_testhooks") && !has(runtime.GOOS, runtime.GOARCH)
}

// The cases, without their Test, of the files in dir that the page's build alone has. They are read from the files, so
// that a new one runs with no word here.
func pageOnlyCases(t *testing.T, dir string, tags string) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []string{}
	for _, path := range paths {
		if !pageOnlyTestFile(t, dir, filepath.Base(path), tags) {
			continue
		}
		source, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range pageCasePattern.FindAllStringSubmatch(string(source), -1) {
			cases = append(cases, match[1])
		}
	}
	return cases
}

// A test function's declaration, its name without the Test.
var pageCasePattern = regexp.MustCompile(`(?m)^func Test([A-Z0-9_]\w*)\(t \*testing\.T\)`)

// Every named case, and every other that the page's build alone has, must run in the actual Worker. Skips and a failure
// to load the harness are failures, even if Node returned zero.
func checkPageWorkerServices(t *testing.T, tags string) {
	t.Helper()
	run := func(pkg string, cases []string) {
		t.Helper()
		for _, name := range pageOnlyCases(t, pkg, tags) {
			if !slices.Contains(cases, name) {
				cases = append(cases, name)
			}
		}
		path := filepath.Join(t.TempDir(), "page.test.wasm")
		build := exec.CommandContext(t.Context(), "go", "test", "-tags", tags, "-c", "-o", path, pkg)
		build.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm", "CGO_ENABLED=0")
		if output, err := build.CombinedOutput(); err != nil {
			t.Fatalf("building %s on %s: %v\n%s", pkg, tags, err, output)
		}
		// Node 24's optimizer runs out of memory and aborts the process on the page build's largest function, the
		// package's init of about 1 MB, whatever the cases did. They read what the program does and not how fast, so
		// the baseline compiler alone runs them.
		output, err := runInHarness(t, workerHarness, path, []string{"--liftoff-only"}, nil, "-test.v", "-test.run=^Test("+strings.Join(cases, "|")+")$")
		if err != nil {
			t.Fatalf("Worker %s on %s: %v\n%s", pkg, tags, err, output)
		}
		if _, ok := workerHarnessMemoryByteCount(output); !ok {
			t.Fatalf("missing Worker exit for %s\n%s", pkg, output)
		}
		for _, name := range cases {
			if strings.Count(string(output), "--- PASS: Test"+name+" ") != 1 {
				t.Fatalf("expected exactly one pass of Test%s\n%s", name, output)
			}
		}
		t.Logf("%s on %s\n%s", pkg, tags, output)
	}
	run(".", []string{
		"GitPageWorkspaceDirectoryActivity", "GitWorktreeCountsTowardPageCap",
		"GitRoundTripOnPageLeg", "GitPageToolSharesAgentFiles",
		"MailToolsOnPageLeg", "CalendarAddOnPageLeg",
		"CalendarLinkSecretStaysInWorker", "DirectCallOnPageLeg",
		"WebSearchOnPageLeg", "ServiceCallOnPageLeg",
		"ServicePageSignInRefusal", "ServicePageDisconnectOnly",
		"ConnectionRequestOnPageNamesWhereToConnect", "FetchOnPageLeg",
		"FetchPageNeverUsesBrowserFetch", "FetchOnPageLegWithCarrier",
		"WebFetchTaintedComposedIsKind23",
	})
	run("./sidecartest/computetest", []string{
		"WorkerServiceAddressAndClose", "FakeCalDavCreateOnlyPut",
		"FakeWebRebindsWhenTold", "FakeParallelVerifiesTheAuthorization",
	})
}

// Verify the ordinary Worker, including authenticated service calls.
func TestPageWorkerServices(t *testing.T) {
	checkPageWorkerServices(t, "sidecar_page")
}

// The hooks build must keep transport choice and authorization identical.
func TestPageWorkerServicesWithHooks(t *testing.T) {
	checkPageWorkerServices(t, "sidecar_page,sidecar_testhooks")
}
