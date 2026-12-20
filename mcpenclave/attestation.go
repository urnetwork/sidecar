package mcpenclave

// What the enclave serves at /.well-known/ur-attestation on its own address (DESIGN-MCP.md §51.9, §51.15; AGENT-14),
// which `ur mcp --enclave` reads over the very connection it will carry the session on:
//
//	attested    on a provider whose incarnations attest one by one: the evidence on the checker's nonce, which binds
//	            the endpoint's TLS key, and in an agent-only network the network's keys, to the published measurement.
//	            The evidence's binding of the TLS key waits on H carrying it (DESIGN-COMPUTE §11.4 as change item 10
//	            amends it), so this build states no attested document: NewAttestedDocument is not offered, and a checker
//	            refuses one
//	cathedral   Cathedral as offered (§51.7; CO-161): no attestation of the room's own. The document says so, with
//	            the owner's badge, and states the room's TLS key and SSH host key, which a checker compares with the
//	            provisioning record (DESIGN-SECOND-PASS.md entry 28 item 5) and can check nothing past
//
// The document holds public keys and ids only: no token, no content and no address.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
)

// The document's version.
const AttestationDocumentVersion = 1

// The document's provider word for Cathedral as offered (sidecar.EnclaveProviderCathedral).
const AttestationProviderCathedral = "cathedral"

// See the file header. Hex for the hashes and keys.
type AttestationDocument struct {
	Version     int    `json:"version"`
	Provider    string `json:"provider"`
	NetworkId   string `json:"network_id"`
	EnclaveId   string `json:"enclave_id"`
	Incarnation uint64 `json:"incarnation"`
	// SHA-256 of the endpoint's TLS SubjectPublicKeyInfo.
	TlsSpkiSha256 string `json:"tls_spki_sha256"`
	// The room's SSH host key, ssh-ed25519's 32 bytes.
	SshHostKey string `json:"ssh_host_key,omitempty"`
	// The provider gives no evidence of this room's own, and the disclosure says what that means.
	NoAttestationOfItsOwn bool   `json:"no_attestation_of_its_own"`
	Disclosure            string `json:"disclosure,omitempty"`
}

// The disclosure a Cathedral room's document carries, in the owner's words (sidecar.EnclaveCathedralBadge) and the
// design's (§51.7).
const CathedralAttestationDisclosure = "Cathedral: URnetwork and Cathedral can run commands inside. " +
	"This room has no attestation of its own."

// An EvidenceSource for a Cathedral room: its document, the same for every request.
type CathedralAttestation struct {
	NetworkId   string
	EnclaveId   string
	Incarnation uint64
	TlsKey      *TlsKey
	SshHostKey  []byte
}

func (self *CathedralAttestation) Evidence(ctx context.Context) ([]byte, error) {
	if self.TlsKey == nil || self.NetworkId == "" || self.EnclaveId == "" || self.Incarnation == 0 {
		return nil, errors.New("no attestation document yet")
	}
	spki := self.TlsKey.SpkiSha256()
	return json.Marshal(&AttestationDocument{
		Version:               AttestationDocumentVersion,
		Provider:              AttestationProviderCathedral,
		NetworkId:             self.NetworkId,
		EnclaveId:             self.EnclaveId,
		Incarnation:           self.Incarnation,
		TlsSpkiSha256:         hex.EncodeToString(spki[:]),
		SshHostKey:            hex.EncodeToString(self.SshHostKey),
		NoAttestationOfItsOwn: true,
		Disclosure:            CathedralAttestationDisclosure,
	})
}

// Reads a document, refusing an unknown version and one with no TLS key.
func ParseAttestationDocument(data []byte) (*AttestationDocument, error) {
	document := &AttestationDocument{}
	if err := json.Unmarshal(data, document); err != nil {
		return nil, err
	}
	if document.Version != AttestationDocumentVersion {
		return nil, errors.New("an attestation document of another version")
	}
	if spki, err := hex.DecodeString(document.TlsSpkiSha256); err != nil || len(spki) != 32 {
		return nil, errors.New("an attestation document with no TLS key")
	}
	return document, nil
}
