# Google Cloud Confidential VM evidence: test inputs

STORAGE-814 T70 (cloud-attest); DESIGN-COMPUTE.md §11.3's Evidence row, D-ENC-20, FS-145; QD-1538, QD-1667.

No file here is Google's. `attest_gce_test.go` and `attest_gce_vtpm_test.go` build every input at test time:

- **Google's launch endorsement.** A stand-in root, intermediate and signer (RSA-2048), and `VMLaunchEndorsement`
  written field by field with protowire. The signer signs the serialized golden measurement with RSASSA-PSS over
  SHA-256, salt length equal to the hash.
- **The Shielded VM vTPM.** A stand-in EK/AK CA root and intermediate, and an AK certificate, ECDSA P-256 or RSA-2048.
  The quotes are `TPMS_ATTEST` and `TPMT_SIGNATURE` encoded by go-tpm, and the PCRs of the SHA-256 bank are extended as
  a TPM extends them.
- **The TDX quote and SEV-SNP report.** The TDX and SEV-SNP test worlds of `attest_tdx_test.go` and
  `attest_snp_test.go`.

## The field numbers, from Google's file

The numbers below are those of `proto/endorsement.proto` in https://github.com/google/gce-tcb-verifier, read on
2026-12-26 at its commit d0864f6603502d33983436707757e11c4d98b412 (2024-10-16). `attest_gce.go` has them as constants,
and `attest_gce_test.go` has its own copy, which it writes its endorsements with. Until that day the reader had `cert`
and `digest` the wrong way round, and the tests took their numbers from the reader, so they passed. No live endorsement
has been fetched or checked. A format that differs fails closed. Fields not listed are skipped whole.

| Message | Field | Number | Read as |
|---|---|---|---|
| `VMLaunchEndorsement` | `serialized_uefi_golden` | 1 | bytes, once |
| | `signature` | 2 | bytes, once |
| `VMGoldenMeasurement` | `timestamp` | 1 | `google.protobuf.Timestamp`, seconds at 1 |
| | `cert` | 4 | the signer's certificate, DER, once |
| | `digest` | 5 | the firmware's SHA-384, once |
| | `ca_bundle` | 6 | PEM certificates one after the other, the root first, as Google's file says; the same in DER is read too. Once |
| | `sev_snp` | 7 | `VMSevSnp`, once |
| | `tdx` | 8 | `VMTdx`, once |
| `VMSevSnp` | `measurements` | 2 | `map<uint32, bytes>`: vCPU count to a 48-byte launch measurement |
| `VMTdx` | `measurements` | 2 | repeated `Measurement`: `ram_gib` 1, `mrtd` 3 (48 bytes) |

The plan's other readings, unverified against a live endorsement:

- **Endorsement location.** Endorsements are published in Google's `gce_tcb_integrity` Cloud Storage bucket, as
  `ovmf_x64_csm/{tdx,sevsnp}/<measurement hex>.binarypb`. The bucket's address is the default of the
  `GceEndorsementUrl` setting, and `AttestGceEndorsementUrl` builds the object path.
- **Binding PCR.** The guest extends PCR 15 once with SHA-256(H), H the hash over the incarnation's five public fields,
  after the image's own events (QD-2043). The image, the policy's profile and the release's measurements name the same
  PCRs.
- **Attestation key.** `enclave_guest_vtpm.go` reads Google's key template and certificate from the NV indexes
  0x01c10003 and 0x01c10002 (ECDSA), then 0x01c10001 and 0x01c10000 (RSA), as go-tpm-tools documents them. No live
  Shielded VM was asked. `sidecartest/shieldedvtpm` answers the same commands in tests.
- **Initial PCR values.** Every replayed PCR starts at zeros, with no locality-3 start for PCR 0.

computetest's `FakeGce` (`sidecartest/computetest/tee_gce.go`) writes an endorsement, a vTPM and a signed release a second
time, with its own copy of the numbers above, for the schedules of `sidecartest/fault/fs145_google.go`.

## Before M8's exit

Record a real endorsement and a real vTPM quote from a c3 and an n2d VM in a test project (FS-145's T3 row). Commit
them here as vectors, and check each reading above against them.
