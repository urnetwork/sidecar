//go:build !ios_extension && !sidecar_http

// Cathedral's enclaves as offered, the device's words for them (DESIGN-COMPUTE §11.3, §2.8; the owner's decision of 27
// November 2026, design/reports/Cathedral enclave integration.md's "What the owner decided", CO-57 to be; QD-1632;
// ENC-M14-23): a room in the one SEV-SNP guest VM of URnetwork's dedicated host, which URnetwork's account key and
// Cathedral can run commands inside, so it carries no TEE label and every card shows the owner's badge, and a device
// provisions one only after its sponsor acknowledged enclave:cathedral at its as-offered version (ENC-M14-08). The
// as-offered text itself is the signed policy's, which a device reads (§5.4): testdata/enclave/cathedral/disclosure.json
// is its draft for the policy's authors, version 2 of enclave:cathedral, whose version 1 described a gated TEE.

package sidecar

// Cathedral's slug, its disclosure's id, and the badge every card of a Cathedral enclave shows in place of a TEE label
// (Q-CATH-8: the owner's words). Identifiers and the owner's text.
const (
	EnclaveProviderCathedral     = "cathedral"
	EnclaveCathedralDisclosureId = "enclave:" + EnclaveProviderCathedral
	EnclaveCathedralBadge        = "Cathedral: URnetwork and Cathedral can run commands inside"
)
