# A cloud enclave's release: test inputs

STORAGE-814 T70 (cloud-attest); DESIGN-COMPUTE.md §11.3, §11.5, FS-145, FI-35; DESIGN.md §4.10.

No release file here is URnetwork's. `cloud_release_test.go` builds each release at test time from the files below,
and `cloud_images_release_test.go` reads the one file kept here:

- **SHA256SUMS.** Written in ursums' form: lowercase digest, two spaces, plain name, names in order.
- **Both signatures.** `SHA256SUMS.sig` is an Ed25519 signature in base64 and `SHA256SUMS.sigs` holds an Ed25519 and
  an ML-DSA-87 one with their keys' ids, in the form of connect's releasesig. Both keys are made per test.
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

## What the release must hold before Google's enclaves pass

Format 1 lists AWS's SEV-SNP launch measurements alone. The firmware measurement of a Google VM comes from Google's
signed endorsement (QD-1538). The image's own registers (RTMR1-2 on TDX, the vTPM's PCRs on SEV-SNP) belong in
enc-m14-08's enclave measurement manifest, which no release carries yet. The device already reads RTMR1 and RTMR2 where
Google's enclave image lists them as `tdx_registers` (`rtmr1` and `rtmr2`, 48 bytes each in lowercase hex); no tool
writes that field yet. Until a release has it, `VerifyCloudEnclaveEvidence` refuses every Google incarnation after
verifying its evidence, and on SEV-SNP it does so with it too, since nothing here lists the vTPM's PCRs.
TestCloudReleaseRefusesGoogleUntilImageMeasurementsShip checks that refusal, and that a TDX release with the registers
passes by those very values alone.
