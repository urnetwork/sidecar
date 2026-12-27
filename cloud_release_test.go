//go:build !ios_extension && !sidecar_http

// A cloud enclave's release (cloud_release.go; DESIGN-COMPUTE §11.3, FS-145, FI-35; STORAGE-814 T70): SHA256SUMS under
// both release keys, the manifest the sums list, and the manifest's own format as cloud-images' manifest tool writes it
// (build/cloud/manifest, format 1), on an Ed25519 and an ML-DSA-87 key made here. The admission itself, on the SEV-SNP
// and TDX test worlds, is cloud_release_admit_test.go's.

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/urnetwork/connect/releasesig"
)

// The opaque payload from build/all/ursums' additional artifact fixture.
const testCloudReleaseManifest = "{\"fixture\":true}\n"

// The sums cover the manifest's exact bytes under its own name, beside other artifacts.
func TestCloudReleaseManifestSumCoversExactArtifact(t *testing.T) {
	manifest := []byte(testCloudReleaseManifest)
	hash := sha256.Sum256(manifest)
	sums := fmt.Appendf(nil, "%x  copy.json\n%x  ur-cloud-images.json\n%x  ur-release.json\n",
		hash, hash, sha256.Sum256([]byte("release inventory")))
	if err := cloudReleaseSumsHold(sums, cloudReleaseManifestName, manifest); err != nil {
		t.Fatal(err)
	}
}

// The manifest's digest under another name, other bytes under its name, and an empty manifest each refuse.
func TestCloudReleaseManifestSumRefusesMissingOrChangedArtifact(t *testing.T) {
	manifest := []byte(testCloudReleaseManifest)
	manifestHash := sha256.Sum256(manifest)
	for _, test := range []struct {
		name     string
		sums     []byte
		manifest []byte
	}{
		{name: "same digest under another name", sums: fmt.Appendf(nil, "%x  ur-release.json\n", manifestHash), manifest: manifest},
		{name: "same name with different bytes", sums: fmt.Appendf(nil, "%x  ur-cloud-images.json\n", manifestHash), manifest: []byte("other bytes")},
		{name: "empty artifact", sums: fmt.Appendf(nil, "%x  ur-cloud-images.json\n", sha256.Sum256(nil)), manifest: nil},
	} {
		if err := cloudReleaseSumsHold(test.sums, cloudReleaseManifestName, test.manifest); !errors.Is(err, errCloudReleaseManifestHash) {
			t.Errorf("%s: got %v, want manifest checksum refusal", test.name, err)
		}
	}
}

// Sums outside ursums' form refuse: a row twice, no final newline, one space, an uppercase digest, a path, rows out
// of order.
func TestCloudReleaseManifestSumRefusesMalformedInventory(t *testing.T) {
	manifest := []byte(testCloudReleaseManifest)
	manifestHash := sha256.Sum256(manifest)
	line := fmt.Sprintf("%x  ur-cloud-images.json\n", manifestHash)
	for _, test := range []struct {
		name string
		sums string
	}{
		{name: "duplicate manifest", sums: line + line},
		{name: "missing line terminator", sums: strings.TrimSuffix(line, "\n")},
		{name: "noncanonical spacing", sums: strings.Replace(line, "  ", " ", 1)},
		{name: "uppercase digest", sums: fmt.Sprintf("%X  ur-cloud-images.json\n", manifestHash)},
		{name: "noncanonical artifact name", sums: line + fmt.Sprintf("%x  ../ur-release.json\n", manifestHash)},
		{name: "out of order", sums: fmt.Sprintf("%x  ur-release.json\n", manifestHash) + line},
	} {
		if err := cloudReleaseSumsHold([]byte(test.sums), cloudReleaseManifestName, manifest); !errors.Is(err, errCloudReleaseManifestHash) {
			t.Errorf("%s: got %v, want manifest checksum refusal", test.name, err)
		}
	}
}

// The release every admission test starts from.
const testCloudReleaseVersion = "2026.12.16-1"

// ur-cloud-images.json as cloud-images' manifest tool writes it for release testCloudReleaseVersion, AWS's enclave
// image listing measurement for m6a.large at 2 vCPUs and another for m6a.xlarge at 4; two-space indented, one final
// newline.
func testCloudReleaseManifestText(measurement string) string {
	digest := func(fill string) string { return strings.Repeat(fill, 64) }
	return `{
  "format": 1,
  "version": "` + testCloudReleaseVersion + `",
  "sidecar_commit": "` + strings.Repeat("c", 40) + `",
  "images": [
    {
      "role": "enclave",
      "cloud": "aws",
      "os": "ubuntu-24.04",
      "sha256": "` + digest("1") + `",
      "aws_amis": [
        {
          "region": "eu-west-1",
          "name": "ur-enclave-` + testCloudReleaseVersion + `",
          "ami": "ami-0123456789abcdef0"
        }
      ],
      "snp_measurements": [
        {
          "machine_type": "m6a.large",
          "vcpus": 2,
          "vmm_type": "ec2",
          "measurement": "` + measurement + `",
          "firmware_sha256": "` + digest("f") + `",
          "tool": "sev-snp-measure 0.0.12 sha256:` + digest("e") + `"
        },
        {
          "machine_type": "m6a.xlarge",
          "vcpus": 4,
          "vmm_type": "ec2",
          "measurement": "` + strings.Repeat("44", 48) + `",
          "firmware_sha256": "` + digest("f") + `",
          "tool": "sev-snp-measure 0.0.12 sha256:` + digest("e") + `"
        }
      ]
    },
    {
      "role": "enclave",
      "cloud": "gcp",
      "os": "debian-13",
      "sha256": "` + digest("2") + `",
      "gcp": {
        "project": "ur-images-test",
        "name": "ur-enclave-2026-12-16-1",
        "family": "ur-enclave",
        "guest_os_features": [
          "GVNIC",
          "SEV_SNP_CAPABLE",
          "TDX_CAPABLE",
          "UEFI_COMPATIBLE",
          "VIRTIO_SCSI_MULTIQUEUE"
        ]
      }
    },
    {
      "role": "indexer",
      "cloud": "aws",
      "os": "debian-13",
      "sha256": "` + digest("3") + `",
      "aws_amis": [
        {
          "region": "us-east-2",
          "name": "ur-indexer-` + testCloudReleaseVersion + `",
          "ami": "ami-0fedcba9876543210"
        }
      ]
    },
    {
      "role": "indexer",
      "cloud": "gcp",
      "os": "debian-13",
      "sha256": "` + digest("4") + `",
      "gcp": {
        "project": "ur-images-test",
        "name": "ur-indexer-2026-12-16-1",
        "family": "ur-indexer",
        "guest_os_features": [
          "GVNIC",
          "UEFI_COMPATIBLE",
          "VIRTIO_SCSI_MULTIQUEUE"
        ]
      }
    }
  ],
  "template": {
    "name": "ur-cloud-aws-` + testCloudReleaseVersion + `.json",
    "sha256": "` + digest("5") + `",
    "bucket": "ur-templates-test",
    "region": "us-east-2",
    "key": "ur/` + testCloudReleaseVersion + `/ur-cloud-aws-` + testCloudReleaseVersion + `.json",
    "url": "https://ur-templates-test.s3.example/ur/` + testCloudReleaseVersion + `/ur-cloud-aws-` + testCloudReleaseVersion + `.json"
  }
}
`
}

// A release signed by both test keys: the sums listing the manifest, ur's Linux archive and one more artifact, in
// ursums' order.
type testCloudRelease struct {
	version    string
	ed25519Key ed25519.PrivateKey
	mldsaKey   *mldsa.PrivateKey
	files      *CloudReleaseFiles
	keys       *releasesig.Keys
}

// The SHA256SUMS.sigs lines of the keys that are given over message, the ML-DSA-87 one under context.
func testCloudReleaseSigs(t testing.TB, ed25519Key ed25519.PrivateKey, mldsaKey *mldsa.PrivateKey, context string, message []byte) []byte {
	t.Helper()
	lines := []releasesig.SigLine{}
	if ed25519Key != nil {
		lines = append(lines, releasesig.SigLine{
			Name:      releasesig.Ed25519Name,
			KeyId:     releasesig.KeyId(releasesig.Ed25519Name, ed25519Key.Public().(ed25519.PublicKey)),
			Signature: ed25519.Sign(ed25519Key, message),
		})
	}
	if mldsaKey != nil {
		signature, err := mldsaKey.Sign(nil, message, &mldsa.Options{Context: context})
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, releasesig.SigLine{
			Name:      releasesig.MlDsa87Name,
			KeyId:     releasesig.KeyId(releasesig.MlDsa87Name, mldsaKey.PublicKey().Bytes()),
			Signature: signature,
		})
	}
	return releasesig.RenderSigs(lines)
}

// The SHA256SUMS.sig of key over message.
func testCloudReleaseSig(key ed25519.PrivateKey, message []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, message)) + "\n")
}

// A release whose manifest is manifest, the sums signed by both keys.
func newTestCloudRelease(t testing.TB, manifest string) *testCloudRelease {
	t.Helper()
	return newTestCloudReleaseOf(t, testCloudReleaseVersion, manifest)
}

// newTestCloudRelease's release as version's.
func newTestCloudReleaseOf(t testing.TB, version string, manifest string) *testCloudRelease {
	t.Helper()
	ed25519Public, ed25519Key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	release := &testCloudRelease{
		version:    version,
		ed25519Key: ed25519Key,
		mldsaKey:   mldsaKey,
		keys:       &releasesig.Keys{Ed25519: []ed25519.PublicKey{ed25519Public}, MlDsa87: []*mldsa.PublicKey{mldsaKey.PublicKey()}},
	}
	release.sign(t, []byte(manifest))
	return release
}

// Writes the sums for manifest and signs them with both keys.
func (self *testCloudRelease) sign(t testing.TB, manifest []byte) {
	t.Helper()
	self.signWith(t, manifest, nil)
}

// sign with measurements as the release's enclave-measurements.json, no such file where it is nil.
func (self *testCloudRelease) signWith(t testing.TB, manifest []byte, measurements []byte) {
	t.Helper()
	sums := []byte{}
	if measurements != nil {
		sums = fmt.Appendf(sums, "%x  enclave-measurements.json\n", sha256.Sum256(measurements))
	}
	sums = fmt.Appendf(sums, "%x  ur-%s-linux-amd64.tar.gz\n%x  ur-cloud-images.json\n%x  ur_%s_amd64.deb\n",
		sha256.Sum256([]byte("archive")), self.version, sha256.Sum256(manifest), sha256.Sum256([]byte("deb")), self.version)
	self.files = self.signed(t, sums, manifest)
	self.files.Measurements = measurements
}

// testCloudReleaseManifestText as release version's.
func testCloudReleaseManifestOf(version string, measurement string) string {
	return strings.ReplaceAll(testCloudReleaseManifestText(measurement), testCloudReleaseVersion, version)
}

// enclave-measurements.json of that release: Google's enclave image measured on machineType at vcpus, with exactly what
// profile pins.
func testCloudReleaseMeasurements(t testing.TB, version string, profile *ComputePolicyProfile, machineType string, vcpus uint32) []byte {
	t.Helper()
	encoded, err := json.Marshal(&CloudReleaseMeasurements{
		Format: cloudReleaseMeasurementsFormat, Version: version, SidecarCommit: strings.Repeat("c", 40),
		Gcp: &CloudReleaseGcpMeasurements{
			ImageSha256: strings.Repeat("2", 64), PayloadRootSha256: profile.PayloadRootSha256,
			Machines: []*CloudReleaseGcpMachine{{
				MachineType: machineType, Vcpus: vcpus, Cpu: profile.Cpu, Replayed: profile.Replayed,
				Rtmr0: profile.Rtmr0, Rtmr1: profile.Rtmr1, Rtmr2: profile.Rtmr2, Rtmr3: profile.Rtmr3,
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// The signed files, under release's own keys, of the release whose version profile's guest is of, measured as
// testCloudReleaseMeasurements has it.
func (self *testCloudRelease) filesOf(t testing.TB, profile *ComputePolicyProfile, machineType string, vcpus uint32) *CloudReleaseFiles {
	t.Helper()
	release := *self
	release.version = profile.GuestVersion
	release.signWith(t, []byte(testCloudReleaseManifestOf(release.version, strings.Repeat("55", 48))),
		testCloudReleaseMeasurements(t, release.version, profile, machineType, vcpus))
	return release.files
}

// The files of manifest and sums, whatever they list, signed by both keys.
func (self *testCloudRelease) signed(t testing.TB, sums []byte, manifest []byte) *CloudReleaseFiles {
	t.Helper()
	return &CloudReleaseFiles{
		Sums:       sums,
		Signature:  testCloudReleaseSig(self.ed25519Key, sums),
		Signatures: testCloudReleaseSigs(t, self.ed25519Key, self.mldsaKey, releasesig.ReleaseContext, sums),
		Manifest:   manifest,
	}
}

// The release verifies under both keys and reads its manifest; it is refused, and nothing read, when either signature
// is missing, made by another key, over other sums or under another context, when a key is not given or of another
// kind, when both keys signed another app's sums or another version's, when the sums do not list the manifest's bytes,
// when a file is absent or past its bound, and when the manifest is another release's.
func TestCloudReleaseRefusesUnsignedOrMissing(t *testing.T) {
	measurement := strings.Repeat("55", 48)
	release := newTestCloudRelease(t, testCloudReleaseManifestText(measurement))
	manifest, err := VerifyCloudRelease(release.files, release.keys, testCloudReleaseVersion, nil)
	if err != nil {
		t.Fatal(err)
	}
	listed := manifest.AwsSnpMeasurement("m6a.large")
	if manifest.Version != testCloudReleaseVersion || listed == nil || listed.Vcpus != 2 || listed.Measurement != measurement ||
		manifest.AwsSnpMeasurement("m6a.2xlarge") != nil || manifest.Image("enclave", "gcp").Gcp.Family != "ur-enclave" {
		t.Fatalf("the manifest read %+v", manifest)
	}

	other := newTestCloudRelease(t, testCloudReleaseManifestText(measurement))
	weakMldsa, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	sums := release.files.Sums
	otherSums := append(bytes.Clone(sums), []byte("0000000000000000000000000000000000000000000000000000000000000000  zz.txt\n")...)
	sigs := func(ed25519Key ed25519.PrivateKey, mldsaKey *mldsa.PrivateKey, context string, message []byte) func(*CloudReleaseFiles, *releasesig.Keys) {
		return func(files *CloudReleaseFiles, keys *releasesig.Keys) {
			files.Signatures = testCloudReleaseSigs(t, ed25519Key, mldsaKey, context, message)
		}
	}
	for label, edit := range map[string]func(files *CloudReleaseFiles, keys *releasesig.Keys){
		"no SHA256SUMS.sigs":     func(files *CloudReleaseFiles, keys *releasesig.Keys) { files.Signatures = nil },
		"no SHA256SUMS.sig":      func(files *CloudReleaseFiles, keys *releasesig.Keys) { files.Signature = nil },
		"no ML-DSA-87 key":       func(files *CloudReleaseFiles, keys *releasesig.Keys) { keys.MlDsa87 = nil },
		"no Ed25519 key":         func(files *CloudReleaseFiles, keys *releasesig.Keys) { keys.Ed25519 = nil },
		"no ML-DSA-87 signature": sigs(release.ed25519Key, nil, "", sums),
		"an ML-DSA-65 key": func(files *CloudReleaseFiles, keys *releasesig.Keys) {
			keys.MlDsa87 = []*mldsa.PublicKey{weakMldsa.PublicKey()}
		},
		"an unreadable .sigs":       func(files *CloudReleaseFiles, keys *releasesig.Keys) { files.Signatures = []byte("signed\n") },
		"another ML-DSA key's":      sigs(release.ed25519Key, other.mldsaKey, releasesig.ReleaseContext, sums),
		"ML-DSA over other sums":    sigs(release.ed25519Key, release.mldsaKey, releasesig.ReleaseContext, otherSums),
		"ML-DSA in a wrong context": sigs(release.ed25519Key, release.mldsaKey, computeReleaseNamespace, sums),
		"another Ed25519 key's": func(files *CloudReleaseFiles, keys *releasesig.Keys) {
			files.Signature = testCloudReleaseSig(other.ed25519Key, sums)
		},
		"Ed25519 over other sums": func(files *CloudReleaseFiles, keys *releasesig.Keys) {
			files.Signature = testCloudReleaseSig(release.ed25519Key, otherSums)
		},
		"another app's sums": func(files *CloudReleaseFiles, keys *releasesig.Keys) {
			*files = *release.signed(t, fmt.Appendf(nil, "%x  ur-cloud-images.json\n%x  urnetwork-%s.dmg\n", sha256.Sum256(files.Manifest), sha256.Sum256(nil), testCloudReleaseVersion), files.Manifest)
		},
		"another version's sums": func(files *CloudReleaseFiles, keys *releasesig.Keys) {
			*files = *release.signed(t, bytes.ReplaceAll(sums, []byte(testCloudReleaseVersion), []byte("2026.12.17-1")), files.Manifest)
		},
		"sums both keys did not sign": func(files *CloudReleaseFiles, keys *releasesig.Keys) { files.Sums = otherSums },
		"a manifest the sums do not list": func(files *CloudReleaseFiles, keys *releasesig.Keys) {
			files.Manifest = []byte(testCloudReleaseManifestText(strings.Repeat("66", 48)))
		},
		"no manifest": func(files *CloudReleaseFiles, keys *releasesig.Keys) { files.Manifest = nil },
		"sums past their bound": func(files *CloudReleaseFiles, keys *releasesig.Keys) {
			files.Sums = bytes.Repeat([]byte{'0'}, DefaultAttestSettings().CloudReleaseSumsMaxByteCount+1)
		},
	} {
		files := *release.files
		keys := *release.keys
		edit(&files, &keys)
		if manifest, err := VerifyCloudRelease(&files, &keys, testCloudReleaseVersion, nil); err == nil || manifest != nil || !errors.Is(err, ErrCloudReleaseRefused) {
			t.Errorf("%s: %v, %v", label, manifest, err)
		}
	}
	if _, err := VerifyCloudRelease(release.files, release.keys, "2026.12.17-1", nil); !errors.Is(err, errCloudReleaseSignature) {
		t.Errorf("another release's sums: %v", err)
	}
	later := release.signed(t, bytes.ReplaceAll(sums, []byte(testCloudReleaseVersion), []byte("2026.12.17-1")), release.files.Manifest)
	if _, err := VerifyCloudRelease(later, release.keys, "2026.12.17-1", nil); !errors.Is(err, errCloudReleaseManifest) {
		t.Errorf("another release's manifest: %v", err)
	}
}

// The manifest is read strictly, as its tool writes it: a member this build does not know, bytes after it, another
// format, SEV-SNP measurements on any image but AWS's enclave image, an image listed twice or of an unknown role, a
// measurement that is not 48 bytes in lowercase hex, a machine type twice, a VMM type other than ec2, or no template
// each refuse it, signed or not.
func TestCloudReleaseManifestReadsItsToolsFormat(t *testing.T) {
	measurement := strings.Repeat("ab", 48)
	base := testCloudReleaseManifestText(measurement)
	if _, err := parseCloudReleaseManifest([]byte(base), testCloudReleaseVersion); err != nil {
		t.Fatal(err)
	}
	for label, text := range map[string]string{
		"an unknown member":      strings.Replace(base, `"format": 1,`, `"format": 1, "spare": 0,`, 1),
		"bytes after it":         base + "{}\n",
		"format 2":               strings.Replace(base, `"format": 1,`, `"format": 2,`, 1),
		"SEV-SNP on GCP's image": strings.Replace(base, `"os": "debian-13",`, `"os": "debian-13", "snp_measurements": [{"machine_type": "n2d.standard", "vcpus": 2, "vmm_type": "ec2", "measurement": "`+measurement+`", "firmware_sha256": "", "tool": ""}],`, 1),
		"an image twice": strings.Replace(base, `"role": "indexer",
      "cloud": "aws",`, `"role": "enclave",
      "cloud": "aws",`, 1),
		"an unknown role":          strings.Replace(base, `"role": "indexer"`, `"role": "builder"`, 1),
		"an uppercase measurement": strings.Replace(base, measurement, strings.ToUpper(measurement), 1),
		"a short measurement":      strings.Replace(base, measurement, measurement[:94], 1),
		"a machine type twice":     strings.Replace(base, `"machine_type": "m6a.xlarge"`, `"machine_type": "m6a.large"`, 1),
		"another VMM type":         strings.Replace(base, `"vmm_type": "ec2"`, `"vmm_type": "qemu"`, 1),
		"no vCPU count":            strings.Replace(base, `"vcpus": 2,`, `"vcpus": 0,`, 1),
		"no template": base[:strings.Index(base, `,
  "template"`)] + "\n}\n",
		"a digest that is not a SHA-256": strings.Replace(base, `"sha256": "`+strings.Repeat("1", 64), `"sha256": "`+strings.Repeat("1", 63), 1),
	} {
		if _, err := parseCloudReleaseManifest([]byte(text), testCloudReleaseVersion); !errors.Is(err, errCloudReleaseManifest) {
			t.Errorf("%s: %v", label, err)
		}
	}
}
