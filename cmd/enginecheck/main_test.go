package main

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

type roundTrip func(request *http.Request) (*http.Response, error)

func (self roundTrip) RoundTrip(request *http.Request) (*http.Response, error) { return self(request) }

// A chunk comes from the folder's file, else as a part of the publisher's, and reads as the api would answer it. Nothing
// but the release's own model files is asked for.
func TestTransportAnswersAModelsChunks(t *testing.T) {
	sha256 := strings.Repeat("ab", 32)
	manifest := &sidecar.InferManifest{Models: []*sidecar.InferManifestModel{{Files: []*sidecar.InferManifestModelFile{{
		InferManifestFile: sidecar.InferManifestFile{Name: "m.litertlm", Url: "https://models.example/repo/m.litertlm", ByteCount: 10, Sha256: sha256},
	}}}}}
	folder := t.TempDir()
	if err := os.WriteFile(filepath.Join(folder, "m.litertlm"), []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	get := func(transport http.RoundTripper, address string, span string) (int, string, error) {
		request, err := http.NewRequest(http.MethodGet, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		if span != "" {
			request.Header.Set("Range", span)
		}
		response, err := transport.RoundTrip(request)
		if err != nil {
			return 0, "", err
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil || response.ContentLength != int64(len(body)) {
			t.Errorf("%s: %v, %d bytes and not %d", address, err, len(body), response.ContentLength)
		}
		return response.StatusCode, string(body), nil
	}
	chunk := checkApiUrl + "/compute/models/" + sha256 + "/chunks/"

	asked := ""
	status := http.StatusPartialContent
	network := roundTrip(func(request *http.Request) (*http.Response, error) {
		asked = request.URL.String() + " " + request.Header.Get("Range")
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("net")), ContentLength: 3, Request: request}, nil
	})
	fromFolder, fromNetwork := newCheckTransport(manifest, 4, folder), newCheckTransport(manifest, 4, "")
	fromFolder.network, fromNetwork.network = network, network

	for number, want := range []string{"0123", "4567", "89"} {
		if status, body, err := get(fromFolder, chunk+string(rune('0'+number)), ""); err != nil || status != http.StatusOK || body != want {
			t.Errorf("chunk %d is %d %q, %v", number, status, body, err)
		}
	}
	if status, body, err := get(fromFolder, "https://engine.example/v1/m.litertlm", "bytes=2-4"); err != nil || status != http.StatusPartialContent || body != "234" {
		t.Errorf("a part of the folder's file is %d %q, %v", status, body, err)
	}
	if _, _, err := get(fromFolder, "https://engine.example/v1/m.litertlm", "bytes=2-40"); err == nil {
		t.Error("a part past the file's end was given")
	}
	if asked != "" {
		t.Errorf("the network was asked for %s", asked)
	}
	if _, _, err := get(fromFolder, "https://engine.example/v1/other.zip", "bytes=0-2"); err != nil || asked != "https://engine.example/v1/other.zip bytes=0-2" {
		t.Errorf("a file that the folder has not: %v, asked for %q", err, asked)
	}
	if got, body, err := get(fromNetwork, chunk+"2", ""); err != nil || got != http.StatusOK || body != "net" || asked != "https://models.example/repo/m.litertlm bytes=8-9" {
		t.Errorf("the publisher's part is %d %q, %v, asked for %q", got, body, err, asked)
	}
	status = http.StatusOK
	if _, _, err := get(fromNetwork, chunk+"0", ""); err == nil {
		t.Error("a whole file in place of its part was taken")
	}
	for _, address := range []string{chunk + "3", chunk + "-1", chunk + "x", checkApiUrl + "/compute/models/" + strings.Repeat("cd", 32) + "/chunks/0", checkApiUrl + "/other"} {
		if _, _, err := get(fromFolder, address, ""); err == nil {
			t.Errorf("%s was answered", address)
		}
	}
}

func TestReportSaysYesOrNoFirst(t *testing.T) {
	report := &checkReport{}
	report.add("platform", "%s", "windows/arm64")
	if got := report.String(); got != "yes\nplatform: windows/arm64\n" {
		t.Errorf("%q", got)
	}
	report.why = "two\nlines"
	if got := report.String(); got != "no: two lines\nplatform: windows/arm64\n" {
		t.Errorf("%q", got)
	}
}

func TestSpeedLeavesOutTheFirstWord(t *testing.T) {
	generated := &checkGenerated{tokenCount: 11, firstText: time.Minute, restText: 2 * time.Second}
	if got := generated.tokensPerSecond(); got != 5 {
		t.Errorf("%g tokens a second", got)
	}
	if got := (&checkGenerated{tokenCount: 1}).tokensPerSecond(); got != 0 {
		t.Errorf("one token is %g a second", got)
	}
}

// A computer whose ur-engine is missing is a no with its reason, in the file too, and nothing of the check stays. A folder of
// somebody's own is left alone.
func TestCheckWithoutAnEngineIsANo(t *testing.T) {
	home := t.TempDir()
	for _, name := range []string{"HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "XDG_STATE_HOME", "XDG_DATA_HOME"} {
		t.Setenv(name, home)
	}
	state, err := sidecar.SidecarStateDirectory(checkInstanceName)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "result.txt")
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	args := []string{"-engine", filepath.Join(t.TempDir(), "ur-engine"), "-out", out}
	if code := run(args, stdout, stderr); code != 1 || !strings.HasPrefix(stdout.String(), "no: ") {
		t.Errorf("%d %q %q", code, stdout, stderr)
	}
	if data, err := os.ReadFile(out); err != nil || string(data) != stdout.String() {
		t.Errorf("the file says %q, %v", data, err)
	}
	for _, folder := range []string{state, sidecar.InferDesktopLocalDirectory(state)} {
		if _, err := os.Stat(folder); err == nil {
			t.Errorf("%s stays", folder)
		}
	}

	own := filepath.Join(state, "own")
	if err := os.MkdirAll(own, 0o700); err != nil {
		t.Fatal(err)
	}
	if code := run(args, io.Discard, io.Discard); code != 1 {
		t.Errorf("a folder of somebody's own was taken: %d", code)
	}
	if _, err := os.Stat(own); err != nil {
		t.Errorf("a folder of somebody's own is gone: %v", err)
	}
	if code := run(nil, io.Discard, io.Discard); code != 64 {
		t.Errorf("no arguments end with %d", code)
	}
}
