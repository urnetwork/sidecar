package model

// The release tooling's half in model (CSRV-M11-02; DESIGN-COMPUTE §6.5; DESIGN §4.10): a draft manifest parses
// without its index pins and is held to every other rule of the format; the pinned draft parses as a released manifest
// and never moves a pin; and a release's SHA256SUMS is taken only under both release keys' signatures, in shasum's form.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/connect/releasesig"

	"github.com/urnetwork/sidecar"
)

// The draft fixture's bytes.
func testComputeModelDraftJson(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(testComputeModelVectorDirectory, "draft.json"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A draft parses with no pin on its files, which read empty, and its two files once each though one is listed twice;
// ParseInferManifest refuses the same bytes for the missing pins.
func TestComputeModelDraftManifestParsesWithoutPins(t *testing.T) {
	inferSettings := testComputeModelInferSettings()
	data := testComputeModelDraftJson(t)
	manifest, err := ParseComputeModelDraftManifest(data, inferSettings)
	if err != nil {
		t.Fatal(err)
	}
	files := ComputeModelManifestFiles(manifest)
	if len(manifest.Models) != 2 || len(files) != 2 {
		t.Fatalf("%d models, %d files", len(manifest.Models), len(files))
	}
	for _, model := range manifest.Models {
		for _, file := range model.Files {
			if file.IndexSha256 != "" {
				t.Fatalf("%s reads the pin %s", file.Name, file.IndexSha256)
			}
		}
	}
	if _, err := sidecar.ParseInferManifest(data, inferSettings); !errors.Is(err, sidecar.ErrInferManifestInvalid) {
		t.Fatalf("a released manifest's parse took the draft: %v", err)
	}
}

// A draft is held to every rule but the pins: a member unknown or twice, a file with no SHA-256, a url that is not
// https, a malformed pin and one file under two pins are each refused as the format refuses them.
func TestComputeModelDraftManifestRefusesWhatTheFormatRefuses(t *testing.T) {
	inferSettings := testComputeModelInferSettings()
	draft := string(testComputeModelDraftJson(t))
	cases := map[string]string{
		"an unknown member": strings.Replace(draft, `"version": 1,`, `"version": 1, "mirror": true,`, 1),
		"a member twice":    strings.Replace(draft, `"version": 1,`, `"version": 1, "version": 1,`, 1),
		"no SHA-256":        strings.Replace(draft, `"sha256": "35aeff7e048974ee23c365c8faf6bcb868ca0529c69309a00f6cde98bfbf89ce"`, `"sha256": ""`, 1),
		"no https":          strings.Replace(draft, `"url": "https://hub.example/litert-community/test-mirror-a`, `"url": "http://hub.example/litert-community/test-mirror-a`, 1),
		"a malformed pin": strings.Replace(draft, `"byte_count": 2621440,`,
			`"byte_count": 2621440, "index_sha256": "abc",`, 1),
		"one file under two pins": strings.Replace(draft, `"accelerator": "gpu"
        }`, `"accelerator": "gpu",
          "index_sha256": "0000000000000000000000000000000000000000000000000000000000000000"
        }`, 1),
		"a second version": strings.Replace(draft, `"version": 1,`, `"version": 2,`, 1),
	}
	for name, text := range cases {
		if text == draft {
			t.Fatalf("%s: the case changed nothing", name)
		}
		if _, err := ParseComputeModelDraftManifest([]byte(text), inferSettings); !errors.Is(err, sidecar.ErrInferManifestInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	small := testComputeModelInferSettings()
	small.ManifestMaxByteCount = len(draft) - 1
	if _, err := ParseComputeModelDraftManifest([]byte(draft), small); !errors.Is(err, sidecar.ErrInferManifestInvalid) {
		t.Errorf("a draft past its bound: %v", err)
	}
}

// The pinned draft carries every pin and parses as a released manifest; a file with no pin in the map, or already
// pinning another, is refused; the draft parsed is left as it was.
func TestComputeModelDraftManifestPinned(t *testing.T) {
	inferSettings := testComputeModelInferSettings()
	manifest, err := ParseComputeModelDraftManifest(testComputeModelDraftJson(t), inferSettings)
	if err != nil {
		t.Fatal(err)
	}
	files := ComputeModelManifestFiles(manifest)
	pins := map[string]string{}
	for _, file := range files {
		pins[file.Sha256] = testComputeModelSha256([]byte("index of " + file.Sha256))
	}
	data, err := ComputeModelDraftManifestPinned(manifest, pins, inferSettings)
	if err != nil {
		t.Fatal(err)
	}
	released, err := sidecar.ParseInferManifest(data, inferSettings)
	if err != nil {
		t.Fatal(err)
	}
	for _, model := range released.Models {
		for _, file := range model.Files {
			if file.IndexSha256 != pins[file.Sha256] {
				t.Fatalf("%s pins %s", file.Name, file.IndexSha256)
			}
		}
	}
	if files[0].IndexSha256 != "" {
		t.Fatal("pinning changed the draft parsed")
	}

	missing := map[string]string{files[0].Sha256: pins[files[0].Sha256]}
	if _, err := ComputeModelDraftManifestPinned(manifest, missing, inferSettings); !errors.Is(err, ErrComputeModelMirrorRefused) {
		t.Fatalf("a file with no pin: %v", err)
	}
	moved := map[string]string{}
	for sha256Text := range pins {
		moved[sha256Text] = testComputeModelSha256([]byte("another index of " + sha256Text))
	}
	if _, err := ComputeModelDraftManifestPinned(released, moved, inferSettings); !errors.Is(err, ErrComputeModelMirrorRefused) {
		t.Fatalf("a pin moved: %v", err)
	}
	again, err := ComputeModelDraftManifestPinned(released, pins, inferSettings)
	if err != nil || !bytes.Equal(again, data) {
		t.Fatalf("pinning a pinned manifest again: %v", err)
	}
}

// The version of the test releases of ur.
const testComputeModelReleaseVersion = "2026.11.26-1"

// A test release's two private keys and the public halves a build would pin, made for one test.
type testComputeModelReleaseSigner struct {
	ed25519Key ed25519.PrivateKey
	mldsaKey   *mldsa.PrivateKey
	keys       releasesig.Keys
}

func newTestComputeModelReleaseSigner(t *testing.T) *testComputeModelReleaseSigner {
	t.Helper()
	ed25519Public, ed25519Key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	return &testComputeModelReleaseSigner{
		ed25519Key: ed25519Key,
		mldsaKey:   mldsaKey,
		keys:       releasesig.Keys{Ed25519: []ed25519.PublicKey{ed25519Public}, MlDsa87: []*mldsa.PublicKey{mldsaKey.PublicKey()}},
	}
}

// The files of a release with these sums, signed by both keys as factury/release signs them, the ML-DSA-87 one under
// context.
func (self *testComputeModelReleaseSigner) signedUnder(t *testing.T, context string, sums []byte) *ComputeModelReleaseFiles {
	t.Helper()
	ed25519Signature := ed25519.Sign(self.ed25519Key, sums)
	mldsaSignature, err := self.mldsaKey.Sign(nil, sums, &mldsa.Options{Context: context})
	if err != nil {
		t.Fatal(err)
	}
	return &ComputeModelReleaseFiles{
		Sums:      sums,
		Signature: []byte(base64.StdEncoding.EncodeToString(ed25519Signature) + "\n"),
		Signatures: releasesig.RenderSigs([]releasesig.SigLine{
			{
				Name:      releasesig.Ed25519Name,
				KeyId:     releasesig.KeyId(releasesig.Ed25519Name, self.ed25519Key.Public().(ed25519.PublicKey)),
				Signature: ed25519Signature,
			},
			{
				Name:      releasesig.MlDsa87Name,
				KeyId:     releasesig.KeyId(releasesig.MlDsa87Name, self.mldsaKey.PublicKey().Bytes()),
				Signature: mldsaSignature,
			},
		}),
	}
}

func (self *testComputeModelReleaseSigner) signed(t *testing.T, sums []byte) *ComputeModelReleaseFiles {
	t.Helper()
	return self.signedUnder(t, releasesig.ReleaseContext, sums)
}

// The line by which sums are a release of ur's.
func testComputeModelReleaseArchiveLine() string {
	return testComputeModelSha256([]byte("ur")) + "  ur-" + testComputeModelReleaseVersion + "-linux-amd64.tar.gz\n"
}

// Sums that both release keys signed read each file's hash by name. Refused, and nothing read: either signature missing,
// by another key, under another context or over other bytes, a key of a kind not given, another app's release, each line
// not in shasum's form, and files past their bounds.
func TestComputeModelReleaseSumsTakeOnlyBothSignatures(t *testing.T) {
	settings := DefaultComputeModelMirrorSettings()
	release := newTestComputeModelReleaseSigner(t)
	other := newTestComputeModelReleaseSigner(t)
	manifestSha256 := testComputeModelSha256([]byte("a manifest"))
	sums := []byte(testComputeModelReleaseArchiveLine() +
		manifestSha256 + "  infer_manifest.json\n" +
		testComputeModelSha256([]byte("release")) + "  ur-release.json\n")
	files := release.signed(t, sums)

	releaseSums, err := VerifyComputeModelReleaseSums(files, release.keys, settings)
	if err != nil {
		t.Fatal(err)
	}
	if name, ok := releaseSums.Lists(manifestSha256); !ok || name != "infer_manifest.json" {
		t.Fatalf("the manifest's hash reads %q, %t", name, ok)
	}
	if _, ok := releaseSums.Lists(testComputeModelSha256([]byte("a draft"))); ok {
		t.Fatal("the sums list a hash they do not hold")
	}

	otherFiles := other.signed(t, sums)
	altered := append(bytes.Clone(sums), manifestSha256+"  another.json\n"...)
	appSums := []byte(manifestSha256 + "  urnetwork-" + testComputeModelReleaseVersion + "-linux-amd64.tar.gz\n")
	for name, c := range map[string]struct {
		files *ComputeModelReleaseFiles
		keys  releasesig.Keys
	}{
		"no SHA256SUMS.sigs":        {&ComputeModelReleaseFiles{Sums: sums, Signature: files.Signature}, release.keys},
		"no signature":              {&ComputeModelReleaseFiles{Sums: sums}, release.keys},
		"another pair's signatures": {otherFiles, release.keys},
		"another ML-DSA-87 key":     {&ComputeModelReleaseFiles{Sums: sums, Signature: files.Signature, Signatures: otherFiles.Signatures}, release.keys},
		"another Ed25519 key":       {&ComputeModelReleaseFiles{Sums: sums, Signature: otherFiles.Signature, Signatures: files.Signatures}, release.keys},
		"another context":           {release.signedUnder(t, "urnetwork-key-notice-1", sums), release.keys},
		"other bytes":               {&ComputeModelReleaseFiles{Sums: altered, Signature: files.Signature, Signatures: files.Signatures}, release.keys},
		"no ML-DSA-87 key":          {files, releasesig.Keys{Ed25519: release.keys.Ed25519}},
		"no Ed25519 key":            {files, releasesig.Keys{MlDsa87: release.keys.MlDsa87}},
		"no key":                    {files, releasesig.Keys{}},
		"this build's keys":         {files, releasesig.ReleaseKeys},
		"another app's sums":        {release.signed(t, appSums), release.keys},
		"empty":                     {release.signed(t, []byte{}), release.keys},
	} {
		verified, err := VerifyComputeModelReleaseSums(c.files, c.keys, settings)
		if verified != nil || !errors.Is(err, ErrComputeModelReleaseRefused) || !errors.Is(err, errComputeModelReleaseSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}

	archive := testComputeModelReleaseArchiveLine()
	line := manifestSha256 + "  infer_manifest.json\n"
	for name, bad := range map[string]string{
		"no final newline":  strings.TrimSuffix(line, "\n"),
		"an empty line":     line + "\n" + line,
		"one space":         manifestSha256 + " infer_manifest.json\n",
		"binary mode":       manifestSha256 + " *infer_manifest.json\n",
		"uppercase hex":     strings.ToUpper(manifestSha256) + "  infer_manifest.json\n",
		"a path":            manifestSha256 + "  ../infer_manifest.json\n",
		"a hidden name":     manifestSha256 + "  .infer_manifest.json\n",
		"a name twice":      line + testComputeModelSha256([]byte("b")) + "  infer_manifest.json\n",
		"a carriage return": manifestSha256 + "  infer_manifest.json\r\n",
	} {
		verified, err := VerifyComputeModelReleaseSums(release.signed(t, []byte(archive+bad)), release.keys, settings)
		if verified != nil || !errors.Is(err, ErrComputeModelReleaseRefused) || errors.Is(err, errComputeModelReleaseSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}

	for name, small := range map[string]func(settings *ComputeModelMirrorSettings){
		"sums": func(settings *ComputeModelMirrorSettings) { settings.ReleaseSumsMaxByteCount = int64(len(sums) - 1) },
		"signatures": func(settings *ComputeModelMirrorSettings) {
			settings.ReleaseSignatureMaxByteCount = int64(len(files.Signatures) - 1)
		},
	} {
		settings := DefaultComputeModelMirrorSettings()
		small(settings)
		if _, err := VerifyComputeModelReleaseSums(files, release.keys, settings); !errors.Is(err, ErrComputeModelReleaseRefused) {
			t.Errorf("%s past their bound: %v", name, err)
		}
	}
}
