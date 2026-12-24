//go:build !js && !ios && !android && !sidecar_http && !ios_extension

// ur.io's page Worker's own tests, in a Worker (§18.10's sidecar_page leg; owner decision 794). TestLegs builds that leg
// and no test of it, and the tests that only it compiles ran nowhere, so for weeks its test files did not compile.
package sidecar

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The root's tests for GOOS=js with sidecar_page compile, and each that only a Worker can run passes in the harness: a
// page's fetch, tools, git and sign-in never reach the browser's own fetch. node keeps to its baseline compiler, since
// optimizing a test binary of this size ends it out of memory.
func TestPageLegPassesInAWorker(t *testing.T) {
	wasmPath := filepath.Join(t.TempDir(), "sidecar.page.test.wasm")
	build := exec.Command("go", "test", "-c", "-tags", "sidecar_page", "-o", wasmPath, ".")
	build.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go test -c: %v\n%s", err, output)
	}
	names := []string{
		"TestFetchOnPageLeg",
		"TestFetchPageNeverUsesBrowserFetch",
		"TestCalendarLinkSecretStaysInWorker",
		"TestMailToolsOnPageLeg",
		"TestWebSearchOnPageLeg",
		"TestDirectCallOnPageLeg",
		"TestCalendarAddOnPageLeg",
		"TestFetchOnPageLegWithCarrier",
		"TestPageGitChildMergeBoundary",
		"TestGitPageToolSharesAgentFiles",
		"TestServicePageSignInRefusal",
		"TestServiceEgressDirectAbsentOnJs",
		"TestTeeVerifiersRefuseMalformedEvidenceOnJs",
		"TestStorageBackendOpensNoStoreOnJs",
	}
	args := []string{"-test.v", "-test.count=1", "-test.run", "^(" + strings.Join(names, "|") + ")$"}
	if deadline, ok := t.Deadline(); ok {
		args = append(args, "-test.timeout="+max(time.Second, time.Until(deadline)-30*time.Second).String())
	}
	output, err := runInHarness(t, workerHarness, wasmPath, []string{"--liftoff-only"}, nil, args...)
	if err != nil {
		t.Fatalf("the page leg's tests failed: %v\n%s", err, output)
	}
	for _, name := range names {
		if !strings.Contains(string(output), "--- PASS: "+name+" ") {
			t.Errorf("%s did not pass\n%s", name, output)
		}
	}
}
