//go:build sidecar_check && !js && !ios_extension && !sidecar_http

// Run the focused page tests with
// go test -tags sidecar_check -count=1 -timeout 60m -run '^TestPageWorkerServices' .
// This uses the same Node environment as the HTTP Worker. The desktop fake
// servers cannot be compiled for the page. Keep the actual clients, tools,
// TLS servers and memory carriers, and select their portable fixtures only.
package sidecar

import (
	"encoding/json"
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// The required fixture sources. Internal tests and every production file
// stay in place. External tests for the native daemon and its services
// depend on the real server packages and do not belong in this image.
var pageWorkerFixtures = map[string][]string{
	".": {
		"calendar_caldav_test.go", "calendar_component_test.go", "calendar_google_test.go",
		"calendar_http_test.go", "calendar_ics_test.go", "calendar_oauth_dispatch_test.go",
		"calendar_reconcile_test.go", "calendar_tool_write_test.go", "calendar_tools_test.go",
		"fetch_get_test.go", "infer_direct_test.go", "oauth_action_test.go", "oauth_client_test.go",
		"oauth_disconnect_test.go", "oauth_egress_test.go", "oauth_flow_test.go",
		"oauth_here_test.go", "oauth_listener_js_test.go", "oauth_page_test.go",
		"oauth_request_attached_test.go", "oauth_service_call_test.go", "oauth_strict_test.go",
		"oauth_tools_test.go", "service_worker_external_js_test.go", "websearch_client_test.go",
		"websearch_eip712_test.go", "websearch_seal_test.go",
	},
	"sidecartest": {
		"actor.go", "barrier.go", "barrier_stall.go",
		"clock.go", "fake_clock_check.go", "fake_store.go",
		"faults.go", "smtp_mx.go", "timefactor.go",
	},
	"sidecartest/computetest": {
		"base.go", "base_evm.go", "base_test.go",
		"calendar.go", "calendar_caldav.go", "calendar_google.go",
		"calendar_graph.go", "calendar_ics.go", "calendar_test.go",
		"fake_https.go", "fake_service_js.go", "fake_service_js_test.go",
		"oauth.go", "oauth_egress.go", "oauth_google.go",
		"oauth_microsoft.go", "parallel.go", "parallel_test.go",
		"policy.go", "policy_testhooks.go", "policy_untagged.go",
		"provider.go", "provider_cache.go", "provider_direct.go",
		"provider_forms.go", "scripted_model.go", "stores.go",
		"stores_apple.go", "stores_catalog.go", "stores_play.go",
		"stores_stripe.go", "stores_stripe_paygo.go", "stores_stripe_subscriptions.go",
		"stores_stripe_yearly.go", "stores_traffic.go", "web.go",
		"web_resolver.go", "web_test.go",
	},
}

// Filter only tests in the root and fixtures under sidecartest. Never
// overlay a production client or replace code with a different caller.
func pageWorkerFixtureOverlay(t *testing.T) string {
	t.Helper()
	omitted := map[string]string{}
	for dir, keep := range pageWorkerFixtures {
		pattern := "*.go"
		if dir == "." {
			pattern = "*_test.go"
		}
		names, err := filepath.Glob(filepath.Join(dir, pattern))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range keep {
			if !slices.Contains(names, filepath.Join(dir, name)) {
				t.Fatalf("required page fixture %s is missing from %s", name, dir)
			}
		}
		for _, name := range names {
			if slices.Contains(keep, filepath.Base(name)) {
				continue
			}
			if dir == "." {
				file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.PackageClauseOnly)
				if err != nil {
					t.Fatal(err)
				}
				if file.Name.Name != "sidecar_test" {
					continue
				}
			}
			absolute, err := filepath.Abs(name)
			if err != nil {
				t.Fatal(err)
			}
			omitted[absolute] = ""
		}
	}
	raw, err := json.Marshal(map[string]map[string]string{"Replace": omitted})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "fixtures.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The cases, without their Test, of the files in dir that the page's build has and neither this one nor another browser's
// does. They are read from the files, so that a new one runs with no word here.
func pageOnlyCases(t *testing.T, dir string, tags string) []string {
	t.Helper()
	has := func(goos string, goarch string, name string, buildTags ...string) bool {
		buildContext := build.Default
		buildContext.GOOS, buildContext.GOARCH, buildContext.CgoEnabled, buildContext.BuildTags = goos, goarch, false, buildTags
		matched, err := buildContext.MatchFile(dir, name)
		if err != nil {
			t.Fatal(err)
		}
		return matched
	}
	names, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []string{}
	for _, path := range names {
		name := filepath.Base(path)
		if !has("js", "wasm", name, strings.Split(tags, ",")...) || has("js", "wasm", name, "sidecar_testhooks") || has("js", "wasm", name) ||
			has(runtime.GOOS, runtime.GOARCH, name, "sidecar_testhooks") || has(runtime.GOOS, runtime.GOARCH, name) {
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
	overlay := pageWorkerFixtureOverlay(t)
	run := func(pkg string, cases []string) {
		t.Helper()
		for _, name := range pageOnlyCases(t, pkg, tags) {
			if !slices.Contains(cases, name) {
				cases = append(cases, name)
			}
		}
		path := filepath.Join(t.TempDir(), "page.test.wasm")
		build := exec.CommandContext(t.Context(), "go", "test", "-overlay", overlay, "-tags", tags, "-c", "-o", path, pkg)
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
