//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// The opaque payload from build/all/ursums' additional artifact fixture.
const testCloudReleaseManifest = "{\"fixture\":true}\n"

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

func TestCloudReleaseManifestSshRefusesMissingOrChangedArtifact(t *testing.T) {
	key := testAttestKey(t, "cloud release")
	manifest := []byte(testCloudReleaseManifest)
	manifestHash := sha256.Sum256(manifest)
	for _, test := range []struct {
		name     string
		sums     []byte
		manifest []byte
	}{
		{"same digest under another name", fmt.Appendf(nil, "%x  ur-release.json\n", manifestHash), manifest},
		{"same name with different bytes", fmt.Appendf(nil, "%x  ur-cloud-images.json\n", manifestHash), []byte("other bytes")},
		{"empty artifact", fmt.Appendf(nil, "%x  ur-cloud-images.json\n", sha256.Sum256(nil)), nil},
	} {
		signature := testAttestSign(t, key, computeReleaseNamespace, test.sums)
		if err := verifyCloudReleaseManifestSsh(test.sums, signature, test.manifest, []ssh.PublicKey{key.PublicKey()}); !errors.Is(err, errCloudReleaseManifestHash) {
			t.Errorf("%s: got %v, want manifest checksum refusal", test.name, err)
		}
	}
}

func TestCloudReleaseManifestSshRefusesMalformedInventory(t *testing.T) {
	key := testAttestKey(t, "cloud release")
	manifest := []byte(testCloudReleaseManifest)
	manifestHash := sha256.Sum256(manifest)
	line := fmt.Sprintf("%x  ur-cloud-images.json\n", manifestHash)
	for _, test := range []struct {
		name string
		sums string
	}{
		{"duplicate manifest", line + line},
		{"missing line terminator", strings.TrimSuffix(line, "\n")},
		{"noncanonical spacing", strings.Replace(line, "  ", " ", 1)},
		{"uppercase digest", fmt.Sprintf("%X  ur-cloud-images.json\n", manifestHash)},
		{"noncanonical artifact name", line + fmt.Sprintf("%x  ../ur-release.json\n", manifestHash)},
		{"out of order", fmt.Sprintf("%x  ur-release.json\n", manifestHash) + line},
	} {
		sums := []byte(test.sums)
		signature := testAttestSign(t, key, computeReleaseNamespace, sums)
		if err := verifyCloudReleaseManifestSsh(sums, signature, manifest, []ssh.PublicKey{key.PublicKey()}); !errors.Is(err, errCloudReleaseManifestHash) {
			t.Errorf("%s: got %v, want manifest checksum refusal", test.name, err)
		}
	}
}
