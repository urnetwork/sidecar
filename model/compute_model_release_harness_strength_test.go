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

// The indexed manifest keeps the optional strength under the release's signed checksums.
func TestComputeModelReleaseManifestHarnessStrength(t *testing.T) {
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

	// Both vectors have one tool-capable model, with the strength member immediately after tools when present.
	anchor := []byte("      \"tools\": true,\n")
	if bytes.Count(draft, anchor) != 1 || bytes.Count(indexed, anchor) != 1 {
		t.Fatal("each manifest vector must have one strength insertion point")
	}
	withStrength := func(data []byte, strength sidecar.HarnessStrength) []byte {
		if strength == "" {
			return data
		}
		replacement := []byte(fmt.Sprintf("%s      \"harness\": %q,\n      \"measured\": true,\n", anchor, strength))
		return bytes.Replace(data, anchor, replacement, 1)
	}
	sumsFor := func(data []byte) []byte {
		return []byte(testComputeModelSha256(data) + "  " + manifestName + "\n")
	}

	release := testComputeModelReleaseKey(t, "harness strength")
	keys := []ssh.PublicKey{release.PublicKey()}
	mirrorSettings := DefaultComputeModelMirrorSettings()
	device := &sidecar.InferDeviceCapabilities{
		Platform:        "ios/arm64",
		Class:           sidecar.InferDeviceClassPhone,
		MemoryByteCount: 8 * 1024 * 1024 * 1024,
	}
	cases := []struct {
		name                        string
		declared, effective, edited sidecar.HarnessStrength
	}{
		{name: "omitted", effective: sidecar.HarnessStrengthStrong, edited: sidecar.HarnessStrengthWeak},
		{name: "strong", declared: sidecar.HarnessStrengthStrong, effective: sidecar.HarnessStrengthStrong, edited: sidecar.HarnessStrengthWeak},
		{name: "weak", declared: sidecar.HarnessStrengthWeak, effective: sidecar.HarnessStrengthWeak, edited: sidecar.HarnessStrengthStrong},
	}
	for _, tc := range cases {
		draftManifest, err := ParseComputeModelDraftManifest(withStrength(draft, tc.declared), inferSettings)
		if err != nil {
			t.Errorf("%s: parse draft: %v", tc.name, err)
			continue
		}
		if model := draftManifest.Model(modelName); model == nil || model.HarnessStrength != tc.declared {
			t.Errorf("%s: the draft did not keep the %q strength on %s", tc.name, tc.declared, modelName)
			continue
		}

		body, err := ComputeModelDraftManifestPinned(draftManifest, pins, inferSettings)
		if err != nil {
			t.Errorf("%s: pin draft: %v", tc.name, err)
			continue
		}
		expected := withStrength(indexed, tc.declared)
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
		if model := manifest.Model(modelName); model == nil || model.HarnessStrength != tc.declared {
			t.Errorf("%s: the release manifest did not keep the %q strength on %s", tc.name, tc.declared, modelName)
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
			resolution.Entry.Kind != sidecar.InferCatalogKindLocal || resolution.Entry.HarnessStrength != tc.effective {
			t.Errorf("%s: resolved %s (model %s) at effort %q with kind %q and strength %q, want %s with local %q strength",
				tc.name, resolution.Name, resolution.Entry.Model, resolution.Effort, resolution.Entry.Kind, resolution.Entry.HarnessStrength, resolvedName, tc.effective)
			continue
		}

		edited := withStrength(indexed, tc.edited)
		editedManifest, err := sidecar.ParseInferManifest(edited, inferSettings)
		if err != nil {
			t.Errorf("%s: a manifest with a changed strength should still parse: %v", tc.name, err)
			continue
		}
		if model := editedManifest.Model(modelName); model == nil || model.HarnessStrength != tc.edited {
			t.Errorf("%s: the edited manifest did not select strength %q on %s", tc.name, tc.edited, modelName)
			continue
		}
		if _, listed := verified.Lists(testComputeModelSha256(edited)); listed {
			t.Errorf("%s: the verified sums listed a manifest with a changed strength", tc.name)
			continue
		}
		_, err = VerifyComputeModelReleaseSums(sumsFor(edited), signature, keys, mirrorSettings)
		if !errors.Is(err, ErrComputeModelReleaseRefused) || !errors.Is(err, sidecar.ErrComputeReleaseSignatureRefused) {
			t.Errorf("%s: the rewritten sums should fail signature verification: %v", tc.name, err)
			continue
		}
		t.Logf("%s manifest strength checks passed", tc.name)
	}
}
