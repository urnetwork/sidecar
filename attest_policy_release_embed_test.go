//go:build !ios_extension && !sidecar_http

// Checks the policy files each build embeds from a tree containing markers for both namespaces.

package sidecar

import (
	"io/fs"
	"slices"
	"strings"
	"testing"
)

// Only this build's policy copy and its empty source markers belong in the embedded filesystem.
func TestComputePolicyReleaseEmbeddingUsesBuildNamespace(t *testing.T) {
	documentMarker := strings.Replace(computePolicyReleaseDocumentName, ".json", "_json", 1)
	signatureMarker := strings.Replace(computePolicyReleaseSignatureName, ".json", "_json", 1)
	for _, name := range []string{documentMarker, signatureMarker} {
		content, err := fs.ReadFile(computePolicyReleaseFiles, computePolicyReleaseDirectory+"/"+name)
		if err != nil || len(content) != 0 {
			t.Errorf("release policy source marker %q: %d bytes, %v", name, len(content), err)
		}
	}
	entries, err := fs.ReadDir(computePolicyReleaseFiles, computePolicyReleaseDirectory)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			t.Error("the embedded release policy directory contains a non-file entry")
			continue
		}
		switch entry.Name() {
		case computePolicyReleaseDocumentName, computePolicyReleaseSignatureName, documentMarker, signatureMarker:
		default:
			t.Error("an entry outside this build's release policy copy was embedded")
		}
	}
}

// The path factury/release's compute-policy publishes to is the one this build reads, staging's apart, so neither list
// is offered to the other's devices.
func TestComputePolicyBuildReadsItsServingPath(t *testing.T) {
	want := "https://apt.ur.io/compute/policy/v1"
	if computePolicyStagingBuild {
		want = "https://apt.ur.io/compute/policy/staging/v1"
	}
	if urls := computePolicyDefaultBaseUrls(false); !slices.Equal(urls, []string{want}) {
		t.Errorf("this build reads %q, want %q", urls, want)
	}
	if _, err := NewComputePolicyHttpSource(want, nil, DefaultAttestSettings()); err != nil {
		t.Error(err)
	}
}

// A Sidecar with the default settings has no place to fetch a policy from in this program, as in any that go test built, so
// no test asks the real host by rendering a request to approve or by asking for support.
func TestDefaultSidecarOfATestFetchesNoPolicy(t *testing.T) {
	core := newSidecarBase(nil, DefaultSidecarSettings())
	attest, err := newComputeAttest(core)
	if err != nil {
		t.Fatal(err)
	}
	if len(core.settings.Attest.FetchBaseUrls) != 0 || len(attest.fetcher.sources) != 0 {
		t.Fatalf("it fetches from %q, %d sources", core.settings.Attest.FetchBaseUrls, len(attest.fetcher.sources))
	}
	testStandInsOnly(t)
	if err := attest.fetcher.Fetch(t.Context()); err != nil {
		t.Error(err)
	}
}
