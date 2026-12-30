//go:build !ios_extension && !sidecar_http

// Cathedral's enclaves as offered, the device's words for them (DESIGN-COMPUTE §11.3, §2.8; the owner's decision of 27
// November 2026, design/reports/Cathedral enclave integration.md's "What the owner decided", confirmed in QD-1632;
// ENC-M14-23): a room in the one SEV-SNP guest VM of URnetwork's dedicated host, which URnetwork's account key and
// Cathedral can run commands inside, so it carries no TEE label and every card shows the owner's badge, and a device
// provisions one only after its sponsor acknowledged enclave:cathedral at its as-offered version (ENC-M14-08). The
// as-offered text itself is the signed policy's, which a device reads (§5.4): testdata/enclave/cathedral/disclosure.json
// is its draft for the policy's authors, version 2 of enclave:cathedral, whose version 1 described a gated TEE.

package sidecar

// The signed policy disclosure a sponsor acknowledges before provisioning.
const EnclaveCathedralDisclosureId = "enclave:" + EnclaveProviderCathedral

// The first version of that disclosure that describes the rooms as offered. Version 1 described a gated TEE, so no room
// is made on it.
const enclaveCathedralOfferedVersion uint32 = 2
