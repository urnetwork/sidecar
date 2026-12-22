//go:build !ios_extension && !sidecar_http

// A cloud enclave's release (cloud_release.go; DESIGN-COMPUTE §11.3, FS-145, FI-35; STORAGE-814 T70): SHA256SUMS under
// both release keys, the manifest the sums list, and the manifest's own format as cloud-images' manifest tool writes it
// (build/cloud/manifest, format 1), on test keys: an SSH test key standing in for the RSA release key and an ML-DSA-87
// key made here. The admission itself, on the SEV-SNP and TDX test worlds, is cloud_release_admit_test.go's.

package sidecar

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// The opaque payload from build/all/ursums' additional artifact fixture.
const testCloudReleaseManifest = "{\"fixture\":true}\n"

// The SSH-signed sums cover the manifest's exact bytes under its own name, beside other artifacts.
func TestCloudReleaseManifestSshCoversExactArtifact(t *testing.T) {
	key := testAttestKey(t, "cloud release")
	manifest := []byte(testCloudReleaseManifest)
	hash := sha256.Sum256(manifest)
	sums := fmt.Appendf(nil, "%x  copy.json\n%x  ur-cloud-images.json\n%x  ur-release.json\n",
		hash, hash, sha256.Sum256([]byte("release inventory")))
	signature := testAttestSign(t, key, computeReleaseNamespace, sums)
	if err := verifyCloudReleaseManifestSsh(sums, signature, manifest, []ssh.PublicKey{key.PublicKey()}); err != nil {
		t.Fatal(err)
	}
}

// Sums with no signature, sums the key did not sign, and no pinned key each refuse.
func TestCloudReleaseManifestSshRefusesUnsignedOrChangedSums(t *testing.T) {
	key := testAttestKey(t, "cloud release")
	manifest := []byte(testCloudReleaseManifest)
	sums := fmt.Appendf(nil, "%x  ur-cloud-images.json\n", sha256.Sum256(manifest))
	signature := testAttestSign(t, key, computeReleaseNamespace, sums)
	changed := fmt.Appendf(nil, "%x  ur-release.json\n", sha256.Sum256(manifest))
	pins := []ssh.PublicKey{key.PublicKey()}
	testComputeReleaseWantRefused(t, verifyCloudReleaseManifestSsh(sums, nil, manifest, pins), errComputeSshsigFormat)
	testComputeReleaseWantRefused(t, verifyCloudReleaseManifestSsh(changed, signature, manifest, pins), errComputeReleaseSignature)
	testComputeReleaseWantRefused(t, verifyCloudReleaseManifestSsh(sums, signature, manifest, nil), ErrComputeReleaseKeyAbsent)
}

// The manifest's digest under another name, other bytes under its name, and an empty manifest each refuse.
func TestCloudReleaseManifestSshRefusesMissingOrChangedArtifact(t *testing.T) {
	key := testAttestKey(t, "cloud release")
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
		signature := testAttestSign(t, key, computeReleaseNamespace, test.sums)
		if err := verifyCloudReleaseManifestSsh(test.sums, signature, test.manifest, []ssh.PublicKey{key.PublicKey()}); !errors.Is(err, errCloudReleaseManifestHash) {
			t.Errorf("%s: got %v, want manifest checksum refusal", test.name, err)
		}
	}
}

// Sums outside ursums' form refuse: a row twice, no final newline, one space, an uppercase digest, a path, rows out
// of order.
func TestCloudReleaseManifestSshRefusesMalformedInventory(t *testing.T) {
	key := testAttestKey(t, "cloud release")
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
		sums := []byte(test.sums)
		signature := testAttestSign(t, key, computeReleaseNamespace, sums)
		if err := verifyCloudReleaseManifestSsh(sums, signature, manifest, []ssh.PublicKey{key.PublicKey()}); !errors.Is(err, errCloudReleaseManifestHash) {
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

// A release signed by both test keys: the sums listing the manifest and one more artifact, ursums' order.
type testCloudRelease struct {
	sshKey   ssh.Signer
	mldsaKey *mldsa.PrivateKey
	files    *CloudReleaseFiles
	keys     *CloudReleaseKeys
}

// The SHA256SUMS.mldsa line of key over message.
func testCloudReleaseMldsaLine(t testing.TB, key *mldsa.PrivateKey, message []byte) []byte {
	t.Helper()
	signature, err := key.Sign(nil, message, &mldsa.Options{Context: computeReleaseNamespace})
	if err != nil {
		t.Fatal(err)
	}
	return []byte("ml-dsa-87 ur-release " + base64.StdEncoding.EncodeToString(signature) + "\n")
}

// A release whose manifest is manifest, the sums signed by both keys.
func newTestCloudRelease(t testing.TB, manifest string) *testCloudRelease {
	t.Helper()
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	release := &testCloudRelease{sshKey: testAttestKey(t, "cloud release"), mldsaKey: mldsaKey}
	release.keys = &CloudReleaseKeys{Ssh: []ssh.PublicKey{release.sshKey.PublicKey()}, Mldsa: mldsaKey.PublicKey()}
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
	sums = fmt.Appendf(sums, "%x  ur-cloud-images.json\n%x  ur_%s_amd64.deb\n", sha256.Sum256(manifest), sha256.Sum256([]byte("deb")), testCloudReleaseVersion)
	self.files = &CloudReleaseFiles{
		Sums:           sums,
		SshSignature:   testAttestSign(t, self.sshKey, computeReleaseNamespace, sums),
		MldsaSignature: testCloudReleaseMldsaLine(t, self.mldsaKey, sums),
		Manifest:       manifest,
		Measurements:   measurements,
	}
}

// The release verifies under both keys and reads its manifest; it is refused, and nothing read, when either signature
// is missing, made by another key, over other sums or under another context, when the ML-DSA key is not ML-DSA-87, when
// the sums do not list the manifest's bytes, when a file is absent or past its bound, and when the manifest is another
// release's.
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

	otherMldsa, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	weakMldsa, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	otherSums := append(bytes.Clone(release.files.Sums), []byte("0000000000000000000000000000000000000000000000000000000000000000  zz.txt\n")...)
	otherContext, err := release.mldsaKey.Sign(nil, release.files.Sums, &mldsa.Options{Context: ComputePolicyNamespace})
	if err != nil {
		t.Fatal(err)
	}
	for label, edit := range map[string]func(files *CloudReleaseFiles, keys *CloudReleaseKeys){
		"no ML-DSA-87 signature":  func(files *CloudReleaseFiles, keys *CloudReleaseKeys) { files.MldsaSignature = nil },
		"no SSH signature":        func(files *CloudReleaseFiles, keys *CloudReleaseKeys) { files.SshSignature = nil },
		"no ML-DSA-87 key pinned": func(files *CloudReleaseFiles, keys *CloudReleaseKeys) { keys.Mldsa = nil },
		"no SSH key pinned":       func(files *CloudReleaseFiles, keys *CloudReleaseKeys) { keys.Ssh = nil },
		"an ML-DSA-65 key":        func(files *CloudReleaseFiles, keys *CloudReleaseKeys) { keys.Mldsa = weakMldsa.PublicKey() },
		"an ML-DSA signature by another key": func(files *CloudReleaseFiles, keys *CloudReleaseKeys) {
			files.MldsaSignature = testCloudReleaseMldsaLine(t, otherMldsa, files.Sums)
		},
		"an ML-DSA signature over other sums": func(files *CloudReleaseFiles, keys *CloudReleaseKeys) {
			files.MldsaSignature = testCloudReleaseMldsaLine(t, release.mldsaKey, otherSums)
		},
		"an ML-DSA signature under another context": func(files *CloudReleaseFiles, keys *CloudReleaseKeys) {
			files.MldsaSignature = []byte("ml-dsa-87 ur-release " + base64.StdEncoding.EncodeToString(otherContext) + "\n")
		},
		"an ML-DSA line naming another context": func(files *CloudReleaseFiles, keys *CloudReleaseKeys) {
			files.MldsaSignature = bytes.Replace(files.MldsaSignature, []byte(" ur-release "), []byte(" ur-compute-policy "), 1)
		},
		"sums both keys did not sign": func(files *CloudReleaseFiles, keys *CloudReleaseKeys) { files.Sums = otherSums },
		"a manifest the sums do not list": func(files *CloudReleaseFiles, keys *CloudReleaseKeys) {
			files.Manifest = []byte(testCloudReleaseManifestText(strings.Repeat("66", 48)))
		},
		"no manifest": func(files *CloudReleaseFiles, keys *CloudReleaseKeys) { files.Manifest = nil },
		"sums past their bound": func(files *CloudReleaseFiles, keys *CloudReleaseKeys) {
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
	if _, err := VerifyCloudRelease(release.files, release.keys, "2026.12.17-1", nil); !errors.Is(err, errCloudReleaseManifest) {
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
