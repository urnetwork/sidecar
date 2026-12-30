//go:build !js

package computetest_test

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// What a GET of address answers, with its body.
func fileSiteGet(t *testing.T, site *computetest.FakeFileSite, address string) (int, []byte) {
	t.Helper()
	response, err := site.Client().Get(address)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, body
}

func newRegistry(t *testing.T) *computetest.FakeRegistry {
	t.Helper()
	registry, err := computetest.NewFakeRegistry(newFileSite(t))
	if err != nil {
		t.Fatal(err)
	}
	return registry
}

// Each registry serves a published package with metadata that names its digest, the lockfile pins it, and a tampered
// build is sent under the first one's metadata until it is relabelled.
func TestFakeRegistryPublishesPinsAndTampers(t *testing.T) {
	registry := newRegistry(t)
	markers := filepath.Join(t.TempDir(), "markers")
	metadata := map[computetest.FakeRegistryChannel]string{
		computetest.FakeRegistryNpm:   computetest.FakeRegistryNpmUrl + "/@fixture/diff-reader",
		computetest.FakeRegistryWheel: computetest.FakeRegistryPypiUrl + "/simple/fixture-report/",
		computetest.FakeRegistryCrate: computetest.FakeRegistryCrateIndexUrl + "/fi/xt/fixture-lint",
	}
	packages := append(computetest.FakeFeaturedPackages(markers), &computetest.FakeRegistryPackage{Channel: computetest.FakeRegistryCrate, Name: "fixture-lint", Version: "0.3.1"})
	for _, published := range packages {
		artifact, err := registry.Publish(published)
		if err != nil {
			t.Fatal(err)
		}
		status, body := fileSiteGet(t, registry.Site, artifact.Address)
		digest := sha256.Sum256(body)
		if status != http.StatusOK || hex.EncodeToString(digest[:]) != artifact.Sha256 {
			t.Fatalf("%s %s: %d, %x", published.Channel, published.Name, status, digest)
		}
		pin := artifact.Sha256
		if published.Channel == computetest.FakeRegistryNpm {
			pin = artifact.Integrity
		}
		if status, page := fileSiteGet(t, registry.Site, metadata[published.Channel]); status != http.StatusOK ||
			!strings.Contains(strings.ReplaceAll(string(page), `\u002b`, "+"), pin) {
			t.Fatalf("%s's metadata: %d %s", published.Name, status, page)
		}
		if tool := artifact.Tool(); tool.Sha256 != artifact.Sha256 || tool.Version != published.Version || !strings.Contains(artifact.Address, "//"+tool.Host+"/") {
			t.Fatalf("%s's step: %+v", published.Name, tool)
		}

		fault, err := registry.Tamper(published.Channel, published.Name, published.Version)
		if err != nil {
			t.Fatal(err)
		}
		_, tampered := fileSiteGet(t, registry.Site, artifact.Address)
		if bytes.Equal(tampered, body) || fault.Acted() != 1 {
			t.Fatalf("%s: a tampered build acted %d times", published.Name, fault.Acted())
		}
		registry.Site.ClearFaults()
		if _, page := fileSiteGet(t, registry.Site, metadata[published.Channel]); !strings.Contains(strings.ReplaceAll(string(page), `\u002b`, "+"), pin) {
			t.Fatalf("%s: tampering changed the metadata", published.Name)
		}
		relabelled, err := registry.Relabel(published.Channel, published.Name, published.Version)
		if err != nil {
			t.Fatal(err)
		}
		_, sent := fileSiteGet(t, registry.Site, artifact.Address)
		if _, page := fileSiteGet(t, registry.Site, metadata[published.Channel]); !bytes.Equal(sent, tampered) || strings.Contains(strings.ReplaceAll(string(page), `\u002b`, "+"), pin) ||
			relabelled.Sha256 == artifact.Sha256 {
			t.Fatalf("%s: a relabelled build is told apart by its metadata", published.Name)
		}
	}
	if err := registry.Site.Err(); err != nil {
		t.Fatal(err)
	}
}

// A lockfile pins what was published, what that needs included; what was never published is refused by name, and is a
// registry's own 404.
func TestFakeRegistryLocksAndRefuses(t *testing.T) {
	registry := newRegistry(t)
	needed, err := registry.Publish(&computetest.FakeRegistryPackage{Channel: computetest.FakeRegistryNpm, Name: "fixture-words", Version: "2.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Publish(&computetest.FakeRegistryPackage{Channel: computetest.FakeRegistryNpm, Name: "fixture-tool", Version: "1.0.0", Dependencies: map[string]string{"fixture-words": "2.0.0"}}); err != nil {
		t.Fatal(err)
	}
	manifest, lockfile, err := registry.PackageLock("web", "fixture-tool@1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	var lock struct {
		Packages map[string]struct {
			Integrity string `json:"integrity"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(lockfile, &lock); err != nil || lock.Packages["node_modules/fixture-words"].Integrity != needed.Integrity || len(lock.Packages) != 3 {
		t.Fatalf("the lockfile holds %+v: %v", lock, err)
	}
	if !bytes.Contains(manifest, []byte(`"fixture-tool": "1.0.0"`)) || bytes.Contains(manifest, []byte("fixture-words")) {
		t.Fatalf("package.json reads %s", manifest)
	}
	// a project cannot hold two versions of one package, and latest is the highest number
	for _, version := range []string{"1.10.0", "1.9.0", "1.11.0-rc.1"} {
		if _, err := registry.Publish(&computetest.FakeRegistryPackage{Channel: computetest.FakeRegistryNpm, Name: "fixture-count", Version: version,
			Dependencies: map[string]string{"fixture-words": "2.0.0"}}); err != nil {
			t.Fatal(err)
		}
	}
	var count struct {
		Tags map[string]string `json:"dist-tags"`
	}
	if _, body := fileSiteGet(t, registry.Site, computetest.FakeRegistryNpmUrl+"/fixture-count"); json.Unmarshal(body, &count) != nil || count.Tags["latest"] != "1.10.0" {
		t.Fatalf("the highest of 1.10.0 and 1.9.0 is %v", count.Tags)
	}
	if _, _, err := registry.PackageLock("web", "fixture-count@1.9.0", "fixture-count@1.10.0"); !errors.Is(err, computetest.ErrFakeRegistryArgs) {
		t.Fatalf("a project with two versions of one package: %v", err)
	}
	if _, _, err := registry.PackageLock("web", "unheard-of@1.0.0"); !errors.Is(err, computetest.ErrFakeRegistryUnscripted) {
		t.Fatal(err)
	}
	if _, err := registry.Tamper(computetest.FakeRegistryWheel, "unheard-of", "1.0.0"); !errors.Is(err, computetest.ErrFakeRegistryUnscripted) {
		t.Fatal(err)
	}
	if _, err := registry.Publish(&computetest.FakeRegistryPackage{Channel: computetest.FakeRegistryNpm, Name: "fixture-words", Version: "2.0.0"}); !errors.Is(err, computetest.ErrFakeRegistryArgs) {
		t.Fatalf("a version published twice: %v", err)
	}
	if status, _ := fileSiteGet(t, registry.Site, computetest.FakeRegistryNpmUrl+"/unheard-of"); status != http.StatusNotFound {
		t.Fatalf("a package nobody published answers %d", status)
	}
	if err := registry.Site.Err(); err != nil {
		t.Fatal(err)
	}
}

// pip and cargo themselves install a published package through the site's proxy, and refuse one whose bytes changed behind
// its metadata, where the machine has them. npm's twin is sidecare2e's TestE2eReleaseKitServesARegistryToNpm.
func TestFakeRegistryServesPipAndCargo(t *testing.T) {
	for _, test := range []struct {
		program string
		// asks whether the program can install at all
		has      []string
		channel  computetest.FakeRegistryChannel
		name     string
		install  []string
		refusal  string
		installs string
	}{
		{"python3", []string{"-m", "pip", "--version"}, computetest.FakeRegistryWheel, "fixture-report",
			[]string{"-m", "pip", "install", "--isolated", "--no-cache-dir", "--no-input", "--disable-pip-version-check", "--target", "out", "fixture-report==2.1.0"},
			"THESE PACKAGES DO NOT MATCH THE HASHES", "out/fixture_report/__init__.py"},
		{"cargo", []string{"--version"}, computetest.FakeRegistryCrate, "fixture-lint",
			[]string{"install", "--quiet", "--root", "out", "--version", "=2.1.0", "fixture-lint"},
			"failed to verify the checksum", "out/bin/fixture-lint"},
	} {
		program, err := exec.LookPath(test.program)
		if err != nil || exec.CommandContext(t.Context(), program, test.has...).Run() != nil {
			t.Logf("%s cannot install on this machine", test.program)
			continue
		}
		registry := newRegistry(t)
		if _, err := registry.Publish(&computetest.FakeRegistryPackage{Channel: test.channel, Name: test.name, Version: "2.1.0"}); err != nil {
			t.Fatal(err)
		}
		proxy, err := registry.Site.Proxy("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		install := func() (string, string, error) {
			directory := t.TempDir()
			root := filepath.Join(directory, "root.pem")
			if err := os.WriteFile(root, registry.Site.RootPem(), 0o600); err != nil {
				t.Fatal(err)
			}
			command := exec.CommandContext(t.Context(), program, test.install...)
			command.Dir = directory
			command.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + directory, "TMPDIR=" + directory, "HTTPS_PROXY=" + proxy, "PIP_PROXY=" + proxy,
				"PIP_CERT=" + root, "SSL_CERT_FILE=" + root, "REQUESTS_CA_BUNDLE=" + root, "CARGO_HOME=" + filepath.Join(directory, "cargo"), "CARGO_HTTP_CAINFO=" + root,
				"CARGO_NET_RETRY=0"}
			if rustup := cmp.Or(os.Getenv("RUSTUP_HOME"), filepath.Join(os.Getenv("HOME"), ".rustup")); test.program == "cargo" {
				// where cargo is rustup's, it looks there for the toolchain, which the empty HOME hasn't
				command.Env = append(command.Env, "RUSTUP_HOME="+rustup)
			}
			output, err := command.CombinedOutput()
			return directory, string(output), err
		}
		directory, output, err := install()
		if err != nil {
			t.Fatalf("%s: %v\n%s", test.program, err, output)
		}
		if _, err := os.Stat(filepath.Join(directory, test.installs)); err != nil {
			t.Fatalf("%s installed nothing: %v\n%s", test.program, err, output)
		}
		fault, err := registry.Tamper(test.channel, test.name, "2.1.0")
		if err != nil {
			t.Fatal(err)
		}
		if _, output, err := install(); err == nil || !strings.Contains(output, test.refusal) || fault.Acted() == 0 {
			t.Fatalf("%s took a changed package, sent %d times: %v\n%s", test.program, fault.Acted(), err, output)
		}
		if err := registry.Site.Err(); err != nil {
			t.Fatalf("%s: %v", test.program, err)
		}
	}
}
