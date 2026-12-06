//go:build sidecar_signbench_driver && (darwin || linux) && !ios && !android

// Builds a standalone measurement page and, when asked, reads the same page's results from a local
// headless Chromium instance. The compiler and browser are supplied by the caller.
package signbench

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const signBenchBrowserLeg = "headless Chrome sidecar_http js/wasm"

//go:embed browser.html
var browserPage string

// The child's test exit and observations. Both go through the same path on a file or on loopback.
type browserReading struct {
	Error   string              `json:"error"`
	Reports []measurementReport `json:"reports"`
}

// Uses the installed compiler's matching Wasm runtime. The resulting file can be opened on its own.
func buildBrowserPage(t *testing.T, ctx context.Context, goCommand string) string {
	t.Helper()
	goRoot := signBenchGoRoot(t, ctx, goCommand)
	runtimeScript, err := os.ReadFile(filepath.Join(goRoot, "lib", "wasm", "wasm_exec.js"))
	if err != nil {
		t.Fatal(err)
	}
	binaryPath := filepath.Join(t.TempDir(), "signbench.wasm")
	command := exec.CommandContext(ctx, goCommand, "test", "-c", "-tags", "sidecar_http", "-o", binaryPath, ".")
	command.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm", "CGO_ENABLED=0")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("compile benchmark for sidecar_http js/wasm: %v\n%s", err, output)
	}
	binary, err := os.ReadFile(binaryPath)
	if err != nil {
		t.Fatal(err)
	}
	return strings.NewReplacer(
		"{{WASM_EXEC}}", string(runtimeScript),
		"{{WASM_BINARY}}", base64.StdEncoding.EncodeToString(binary),
	).Replace(browserPage)
}

// Only the explicit loopback capture run starts a browser. An offline page export uses the same bits.
func TestSignBenchBrowser(t *testing.T) {
	chrome := os.Getenv("SIDECAR_SIGNBENCH_CHROME")
	pagePath := os.Getenv("SIDECAR_SIGNBENCH_PAGE")
	if chrome == "" && pagePath == "" {
		t.Skip("set SIDECAR_SIGNBENCH_CHROME for loopback capture or SIDECAR_SIGNBENCH_PAGE for standalone HTML")
	}
	goCommand := os.Getenv(signBenchGoEnv)
	if goCommand == "" {
		t.Fatal("set SIDECAR_SIGNBENCH_GO to the pinned lowgo wrapper")
	}
	ctx, cancel := context.WithTimeout(t.Context(), signBenchScaled(t, 15*time.Minute))
	defer cancel()
	page := buildBrowserPage(t, ctx, goCommand)
	if pagePath != "" {
		if err := os.WriteFile(pagePath, []byte(page), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Logf("standalone benchmark page written to %s", pagePath)
	}
	if chrome == "" {
		t.Log("Headless Chrome not run. SIDECAR_SIGNBENCH_CHROME was not supplied.")
		return
	}

	received := make(chan browserReading, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(page))
		case r.Method == http.MethodPost && r.URL.Path == "/result":
			var reading browserReading
			body := http.MaxBytesReader(w, r.Body, 1<<20)
			if err := json.NewDecoder(body).Decode(&reading); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			select {
			case received <- reading:
				w.WriteHeader(http.StatusNoContent)
			default:
				http.Error(w, "benchmark result already received", http.StatusConflict)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	var browserOutput bytes.Buffer
	chromeArgs := []string{
		"--headless", "--enable-logging=stderr", "--user-data-dir=" + t.TempDir(), "--no-first-run", "--no-default-browser-check",
		"--disable-background-networking", "--disable-component-update", "--disable-crash-reporter",
		"--disable-sync", "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
	}
	// Hosts that disable unprivileged user namespaces cannot start Chrome's
	// sandbox. The page is synthetic, served on loopback, with every other host
	// unresolvable and a throwaway profile, so the caller may opt out of it.
	if os.Getenv("SIDECAR_SIGNBENCH_CHROME_NO_SANDBOX") == "1" {
		chromeArgs = append(chromeArgs, "--no-sandbox")
		t.Log("Chrome sandbox disabled by SIDECAR_SIGNBENCH_CHROME_NO_SANDBOX")
	}
	chromeArgs = append(chromeArgs, server.URL+"/?capture")
	command := exec.CommandContext(ctx, chrome, chromeArgs...)
	command.Stdout = &browserOutput
	command.Stderr = &browserOutput
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Cancel = func() error { return syscall.Kill(-command.Process.Pid, syscall.SIGTERM) }
	command.WaitDelay = signBenchScaled(t, 5*time.Second)
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	select {
	case reading := <-received:
		cancel()
		<-done
		if reading.Error != "" {
			t.Fatalf("browser reported %s\n%s", reading.Error, &browserOutput)
		}
		for _, report := range reading.Reports {
			if report.Target.Runtime != "browser" || !strings.Contains(report.Target.UserAgent, "Chrome/") {
				t.Fatalf("report lacks a Chrome user agent: %+v", report.Target)
			}
		}
		logSignBenchReports(t, signBenchBrowserLeg, "js", "wasm", []string{"sidecar_http"}, reading.Reports)
	case err := <-done:
		t.Fatalf("Chrome exited before publishing a measurement: %v\n%s", err, &browserOutput)
	case <-ctx.Done():
		<-done
		t.Fatalf("Chrome measurement watchdog: %v\n%s", ctx.Err(), &browserOutput)
	}
}
