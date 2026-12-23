# A cloud enclave's release: test inputs

STORAGE-814 T70 (cloud-attest); DESIGN-COMPUTE.md §11.3, §11.5, FS-145, FI-35; DESIGN.md §4.10.

No release file here is URnetwork's. `cloud_release_test.go` builds each release at test time from the files below,
and `cloud_images_release_test.go` reads the one file kept here:

- **SHA256SUMS.** Written in ursums' form: lowercase digest, two spaces, plain name, names in order.
- **Both signatures.** `SHA256SUMS.sig` is an SSHSIG under `ur-release`, made by an SSH test key that stands in for
  the RSA-4096 release key. `SHA256SUMS.mldsa` is the line `ml-dsa-87 ur-release <base64>`, made by an ML-DSA-87 key
  generated per test under FIPS 204 context `ur-release`, as cmd/ur-sign writes it.
- **ur-cloud-images.json.** Written in the canonical form of cloud-images' manifest tool (`build/cloud/manifest`,
  format 1): two-space indented JSON with one final newline, the four images in role-then-cloud order, AWS's enclave
  image listing SEV-SNP measurements for m6a.large (2 vCPUs) and m6a.xlarge (4).

The device reads the manifest strictly. Its member names, words and patterns are copied from the tool's
`cloudImages` types, so a change to the tool's format is a change here too.

## ur-cloud-images.json: the pipeline's own manifest

`ur-cloud-images.json` here is what the manifest tool (`build/cloud/manifest`, cloud-images, STORAGE-814 T72) writes
for release `2026.12.16-1` from fixed inputs: four stand-in raw disks, GCP images in a test project, AMIs in US East
(Ohio) and Europe (Ireland), the two regions `DefaultCloudSettings` offers AWS in, an SEV-SNP measurement for every
shape `build/cloud/aws-enclave-shapes.txt` lists (the stand-in measurer's SHA-384 over a stand-in firmware and the
vCPU count), and a stand-in template in a test bucket. No id, digest or measurement in it is URnetwork's.

build's `TestCloudImageManifestIsTheDevicesFixture` (build/all/cloud_image_contract_test.go) writes it again with the
real tool and requires these exact bytes, so the device's tests read the format the pipeline writes. After a
deliberate change to the tool's format or the shapes, regenerate it from the build checkout beside this one:

    cd build/all && UR_CLOUD_IMAGES_WRITE_FIXTURE=1 GOFLAGS=-trimpath=false go test -count=1 -run TestCloudImageManifestIsTheDevicesFixture .

`cloud_images_release_test.go` signs sums over it with the test keys, verifies it through `VerifyCloudRelease`, holds
it to the wizard's offer (an image for every cloud and kind, an AMI in every AWS region a kind runs in, a measurement
for every AWS shape at its vCPU count), and admits an AWS m6a.large incarnation whose report carries its m6a.large
measurement.

## enclave-measurements.json: the image on Google Cloud

The firmware measurement of a Google VM comes from Google's signed endorsement (QD-1538). The image's own registers,
RTMR0-3 on TDX and the vTPM's PCRs on SEV-SNP, are the release's to state, in `enclave-measurements.json`, format 2
(`cloud_release_measurements.go`; DESIGN-COMPUTE.md §11.7). `SHA256SUMS` lists it beside the manifest.

No release carries the file, and the build's local report of the same name is format 1, which the device refuses. Until
a release carries it, `VerifyCloudEnclaveEvidence` refuses every Google incarnation after verifying its evidence, which
TestCloudReleaseRefusesGoogleUntilImageMeasurementsShip checks. `cloud_enclave_release_test.go` signs releases that
carry one, with made-up registers.

Still to come from the build repository: the registers measured on real `n2d` and `c3` machines, for every machine type
the wizard offers, and Google's certificates.
