package model

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar"
)

// The indexed manifest keeps the optional mode under the release's signed checksums.
func TestComputeModelReleaseManifestHarnessMode(t *testing.T) {
	const (
		manifestName = "infer_manifest.json"
		modelName    = "test-mirror-a"
		resolvedName = "local-test-mirror-a-off"
	)
	inferSettings := testComputeModelInferSettings()
	draft := testComputeModelDraftJson(t)
	indexed, err := os.ReadFile(filepath.Join(testComputeModelVectorDirectory, "indexed.json"))
	if err != nil {
		t.Fatal(err)
	}
	indexedManifest, err := sidecar.ParseInferManifest(indexed, inferSettings)
	if err != nil {
		t.Fatal(err)
	}
	pins := map[string]string{}
	for _, file := range ComputeModelManifestFiles(indexedManifest) {
		pins[file.Sha256] = file.IndexSha256
	}

	// Both vectors have one tool-capable model, with the mode member immediately after tools when present.
	anchor := []byte("      \"tools\": true,\n")
	if bytes.Count(draft, anchor) != 1 || bytes.Count(indexed, anchor) != 1 {
		t.Fatal("each manifest vector must have one mode insertion point")
	}
	withMode := func(data []byte, mode sidecar.HarnessMode) []byte {
		if mode == "" {
			return data
		}
		replacement := []byte(fmt.Sprintf("%s      \"harness_mode\": %q,\n", anchor, mode))
		return bytes.Replace(data, anchor, replacement, 1)
	}
	sumsFor := func(data []byte) []byte {
		return []byte(testComputeModelSha256(data) + "  " + manifestName + "\n")
	}

	release := testComputeModelReleaseKey(t, "harness mode")
	keys := []ssh.PublicKey{release.PublicKey()}
	mirrorSettings := DefaultComputeModelMirrorSettings()
	device := &sidecar.InferDeviceCapabilities{
		Platform:        "ios/arm64",
		Class:           sidecar.InferDeviceClassPhone,
		MemoryByteCount: 8 * 1024 * 1024 * 1024,
	}
	cases := []struct {
		name                        string
		declared, effective, edited sidecar.HarnessMode
	}{
		{name: "omitted", effective: sidecar.HarnessModeGuided, edited: sidecar.HarnessModeLean},
		{name: "guided", declared: sidecar.HarnessModeGuided, effective: sidecar.HarnessModeGuided, edited: sidecar.HarnessModeLean},
		{name: "lean", declared: sidecar.HarnessModeLean, effective: sidecar.HarnessModeLean, edited: sidecar.HarnessModeGuided},
	}
	for _, tc := range cases {
		draftManifest, err := ParseComputeModelDraftManifest(withMode(draft, tc.declared), inferSettings)
		if err != nil {
			t.Errorf("%s: parse draft: %v", tc.name, err)
			continue
		}
		if model := draftManifest.Model(modelName); model == nil || model.HarnessMode != tc.declared {
			t.Errorf("%s: the draft did not keep the %q mode on %s", tc.name, tc.declared, modelName)
			continue
		}

		body, err := ComputeModelDraftManifestPinned(draftManifest, pins, inferSettings)
		if err != nil {
			t.Errorf("%s: pin draft: %v", tc.name, err)
			continue
		}
		expected := withMode(indexed, tc.declared)
		if !bytes.Equal(body, expected) {
			t.Errorf("%s: indexed manifest digest %s, want %s", tc.name, testComputeModelSha256(body), testComputeModelSha256(expected))
			continue
		}

		sums := sumsFor(expected)
		signature := testComputeModelReleaseSign(t, release, "ur-release", sums)
		verified, err := VerifyComputeModelReleaseSums(sums, signature, keys, mirrorSettings)
		if err != nil {
			t.Errorf("%s: verify release sums: %v", tc.name, err)
			continue
		}
		if name, listed := verified.Lists(testComputeModelSha256(body)); !listed || name != manifestName {
			t.Errorf("%s: the verified sums did not list the exact body as %s", tc.name, manifestName)
			continue
		}

		manifest, err := sidecar.ParseInferManifest(body, inferSettings)
		if err != nil {
			t.Errorf("%s: parse release manifest: %v", tc.name, err)
			continue
		}
		if model := manifest.Model(modelName); model == nil || model.HarnessMode != tc.declared {
			t.Errorf("%s: the release manifest did not keep the %q mode on %s", tc.name, tc.declared, modelName)
			continue
		}
		catalog, err := sidecar.NewInferLocalCatalog(manifest, device, inferSettings)
		if err != nil {
			t.Errorf("%s: build local catalog: %v", tc.name, err)
			continue
		}
		resolution, err := catalog.Resolve(resolvedName, "")
		if err != nil {
			t.Errorf("%s: resolve model: %v", tc.name, err)
			continue
		}
		if resolution.Name != resolvedName || resolution.Entry.Model != modelName || resolution.Effort != sidecar.InferEffortOff ||
			resolution.Entry.Kind != sidecar.InferCatalogKindLocal || resolution.Entry.HarnessMode != tc.effective {
			t.Errorf("%s: resolved %s (model %s) at effort %q with kind %q and mode %q, want %s with local %q mode",
				tc.name, resolution.Name, resolution.Entry.Model, resolution.Effort, resolution.Entry.Kind, resolution.Entry.HarnessMode, resolvedName, tc.effective)
			continue
		}

		edited := withMode(indexed, tc.edited)
		editedManifest, err := sidecar.ParseInferManifest(edited, inferSettings)
		if err != nil {
			t.Errorf("%s: a manifest with a changed mode should still parse: %v", tc.name, err)
			continue
		}
		if model := editedManifest.Model(modelName); model == nil || model.HarnessMode != tc.edited {
			t.Errorf("%s: the edited manifest did not select mode %q on %s", tc.name, tc.edited, modelName)
			continue
		}
		if _, listed := verified.Lists(testComputeModelSha256(edited)); listed {
			t.Errorf("%s: the verified sums listed a manifest with a changed mode", tc.name)
			continue
		}
		_, err = VerifyComputeModelReleaseSums(sumsFor(edited), signature, keys, mirrorSettings)
		if !errors.Is(err, ErrComputeModelReleaseRefused) || !errors.Is(err, sidecar.ErrComputeReleaseSignatureRefused) {
			t.Errorf("%s: the rewritten sums should fail signature verification: %v", tc.name, err)
			continue
		}
		t.Logf("%s manifest mode checks passed", tc.name)
	}
}
