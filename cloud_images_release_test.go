//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// The device's half of a release's cloud images (STORAGE-814 T72, cloud-images; cloud_release.go's reader, T70;
// DESIGN-COMPUTE §11.3, §11.5, FS-145, FI-35). testdata/cloud/release/ur-cloud-images.json is what the image
// pipeline's manifest tool (build/cloud/manifest) writes for fixed inputs, and build/all's
// TestCloudImageManifestIsTheDevicesFixture holds it to that tool's output, so these tests read the pipeline's own
// format rather than a copy of it. Off the js leg, as the SEV-SNP test world is.

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// ur-cloud-images.json as the image pipeline wrote it for release testCloudReleaseVersion.
func testCloudImagesPipelineManifest(t *testing.T) []byte {
	t.Helper()
	manifest, err := os.ReadFile("testdata/cloud/release/ur-cloud-images.json")
	if err != nil {
		t.Fatal(err)
	}
	return manifest
}

// The first path of a release's cloud images on the device. The manifest the image pipeline wrote, listed in sums
// that both release keys signed, verifies. It holds an image for every cloud and kind the wizard offers, an AMI in
// every AWS region the offer runs a kind in, and an SEV-SNP measurement for each AWS shape the wizard creates, at that
// shape's vCPU count; its template url is one a quick-create link takes. Then an AWS m6a.large incarnation whose
// VLEK-signed report carries the manifest's measurement for that shape, which the policy's profile also holds, is
// admitted through the device's entry, labeled AP, and the same report as another shape the manifest measures
// differently is refused.
func TestCloudImagesReleaseAdmitsThePipelinesMeasurement(t *testing.T) {
	release := newTestCloudRelease(t, string(testCloudImagesPipelineManifest(t)))
	manifest, err := VerifyCloudRelease(release.files, release.keys, testCloudReleaseVersion, nil)
	if err != nil {
		t.Fatal(err)
	}

	settings := DefaultCloudSettings()
	for _, cloud := range []string{CloudGcp, CloudAws} {
		offer := settings.Clouds[cloud]
		if offer == nil {
			t.Fatalf("the wizard offers no %s", cloud)
		}
		for _, kind := range offer.Kinds {
			role := cloudReleaseRoleEnclave
			if kind == CloudKindIndexer {
				role = cloudReleaseRoleIndexer
			}
			image := manifest.Image(role, cloud)
			if image == nil {
				t.Errorf("the release has no %s image on %s for kind %s", role, cloud, kind)
				continue
			}
			if cloud == CloudGcp && (image.Gcp == nil || image.Gcp.Family != "ur-"+role) {
				t.Errorf("the release's %s image on %s names no image family ur-%s: %+v", role, cloud, role, image.Gcp)
			}
			if cloud != CloudAws {
				continue
			}
			regions := []string{}
			for _, ami := range image.AwsAmis {
				regions = append(regions, ami.Region)
			}
			for _, region := range offer.KindRegions[kind] {
				if !slices.Contains(regions, region) {
					t.Errorf("kind %s runs in %s, where the release has no %s AMI", kind, region, role)
				}
			}
		}
		if cloud != CloudAws {
			continue
		}
		for shape, machineType := range offer.ShapeMachineTypes {
			listed := manifest.AwsSnpMeasurement(machineType)
			if listed == nil || "cpu-"+strconv.FormatUint(uint64(listed.Vcpus), 10) != shape {
				t.Errorf("shape %s, %s, has no measurement at its vCPU count: %+v", shape, machineType, listed)
			}
		}
	}
	templateUrl, err := url.Parse(manifest.Template.Url)
	if err != nil || templateUrl.Scheme != "https" || templateUrl.Host == "" || templateUrl.Fragment != "" ||
		path.Base(templateUrl.Path) != manifest.Template.Name {
		t.Errorf("the template url %q is not one a quick-create link takes (%v)", manifest.Template.Url, err)
	}

	listed := manifest.AwsSnpMeasurement("m6a.large")
	measurement, err := hex.DecodeString(listed.Measurement)
	if err != nil {
		t.Fatal(err)
	}
	world := newTestCloudAwsWorld(t)
	world.report.Measurement = measurement
	world.profile.Measurement = listed.Measurement
	verified, err := VerifyCloudEnclaveEvidence(context.Background(), testCloudAwsArgs(world, release))
	if err != nil {
		t.Fatal(err)
	}
	if verified.Label != ComputeLabelAp || verified.Profile != world.profile || verified.ReleaseVersion != testCloudReleaseVersion ||
		verified.Snp == nil || verified.Snp.Signer != AttestSnpSignerVlek {
		t.Fatalf("the admission %+v", verified)
	}

	other := testCloudAwsArgs(world, release)
	other.MachineType, other.Vcpus = "m6a.xlarge", 4
	if verified, err := VerifyCloudEnclaveEvidence(context.Background(), other); verified != nil || !errors.Is(err, errCloudReleaseUnlisted) {
		t.Errorf("m6a.large's report as m6a.xlarge: %+v, %v", verified, err)
	}
}

// The release's measurement for each shape is the one the pipeline wrote for that shape alone: changing one byte of
// the manifest after the holders signed the sums refuses the whole release.
func TestCloudImagesReleaseRefusesAChangedPipelineManifest(t *testing.T) {
	manifest := testCloudImagesPipelineManifest(t)
	release := newTestCloudRelease(t, string(manifest))
	listed := `"machine_type": "m6a.large",`
	index := strings.Index(string(manifest), listed)
	if index < 0 {
		t.Fatal("the pipeline's manifest measures no m6a.large")
	}
	changed := slices.Clone(manifest)
	changed[index+len(listed)+len("\n          \"vcpus\": ")] = '4'
	files := *release.files
	files.Manifest = changed
	if parsed, err := VerifyCloudRelease(&files, release.keys, testCloudReleaseVersion, nil); parsed != nil || err == nil {
		t.Errorf("a manifest changed after signing read as %+v, %v", parsed, err)
	}
}
