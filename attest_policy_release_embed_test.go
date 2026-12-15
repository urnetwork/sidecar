//go:build !ios_extension && !sidecar_http

// Checks the policy files each build embeds from a tree containing markers for both namespaces.

package sidecar

import (
	"io/fs"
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
