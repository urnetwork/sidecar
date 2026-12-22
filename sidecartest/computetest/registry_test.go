//go:build !js

package computetest_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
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
