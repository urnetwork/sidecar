# A cloud enclave's release: test inputs

STORAGE-814 T70 (cloud-attest); DESIGN-COMPUTE.md §11.3, §11.5, FS-145, FI-35; DESIGN.md §4.10.

No release file here is URnetwork's. `cloud_release_test.go` builds each release at test time:

- **SHA256SUMS.** Written in ursums' form: lowercase digest, two spaces, plain name, names in order.
- **Both signatures.** `SHA256SUMS.sig` is an SSHSIG under `ur-release`, made by an SSH test key that stands in for
  the RSA-4096 release key. `SHA256SUMS.mldsa` is the line `ml-dsa-87 ur-release <base64>`, made by an ML-DSA-87 key
  generated per test under FIPS 204 context `ur-release`, as cmd/ur-sign writes it.
- **ur-cloud-images.json.** Written in the canonical form of cloud-images' manifest tool (`build/cloud/manifest`,
  format 1): two-space indented JSON with one final newline, the four images in role-then-cloud order, AWS's enclave
  image listing SEV-SNP measurements for m6a.large (2 vCPUs) and m6a.xlarge (4).

The device reads the manifest strictly. Its member names, words and patterns are copied from the tool's
`cloudImages` types, so a change to the tool's format is a change here too.

## What the release must hold before Google's enclaves pass

Format 1 lists AWS's SEV-SNP launch measurements alone. The firmware measurement of a Google VM comes from Google's
signed endorsement (QD-1538). The image's own registers (RTMR1-2 on TDX, the vTPM's PCRs on SEV-SNP) belong in
enc-m14-08's enclave measurement manifest, which no release carries yet. Until it does, `VerifyCloudEnclaveEvidence`
refuses every Google incarnation after verifying its evidence. TestCloudReleaseRefusesGoogleUntilImageMeasurementsShip
checks that refusal.
