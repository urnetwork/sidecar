package mcpbridge

// The bridge's evidence checks (DESIGN-MCP.md §51.9, §51.15; D-AG-11; AGENT-14, AGENT-26), by the provider the
// enclave's attestation document (mcpenclave.AttestationDocument) names:
//
//	cathedral   Cathedral as offered (§51.7; CO-161): the room has no attestation of its own, so nothing proves what
//	            runs in it. The bridge checks only what it can, that the room's enclave, incarnation, TLS key and SSH
//	            host key are the ones URnetwork provisioned (ProvisioningRecord; DESIGN-SECOND-PASS.md entry 28 item
//	            5), and says before carrying anything that it could check nothing past that: URnetwork and Cathedral
//	            can run commands inside
//	other       a provider whose incarnations attest one by one: its evidence must bind the endpoint's TLS key, which
//	            waits on H carrying it (DESIGN-COMPUTE §11.4 as change item 10 amends it), so this build refuses it
//	            rather than claim a check it can't make
//
// Never more than the check made: a document that claims an attestation on Cathedral, or one that doesn't match the
// record, ends the bridge before anything is carried.

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/mcpenclave"
)

// The network's MCP enclave as URnetwork provisioned it: the broker's record of its room, which the hosted MCP's
// enclave_status serves to the network's signed-in agent.
type ProvisionedEnclave struct {
	EnclaveId     string
	Incarnation   uint64
	TlsSpkiSha256 [32]byte
	SshHostKey    []byte
}

// Reads the provisioning record of a network's MCP enclave.
type ProvisioningRecord interface {
	ProvisionedEnclave(ctx context.Context, network string) (*ProvisionedEnclave, error)
}

var (
	ErrNotProvisioned       = errors.New("the enclave's keys are not the ones URnetwork provisioned")
	ErrAttestationNotYet    = errors.New("this build checks no attestation of a provider whose evidence binds the TLS key; nothing is carried")
	ErrCathedralClaimsProof = errors.New("a Cathedral room's document claims an attestation of its own, which Cathedral as offered has none of")
)

// What the bridge says before carrying a session to a Cathedral room: what it checked, and what it could not.
const CathedralBridgeDisclosure = "ur mcp --enclave: this MCP enclave runs on Cathedral as offered. " +
	"Cathedral: URnetwork and Cathedral can run commands inside, and the room has no attestation of its own. " +
	"The bridge checked only that the room's TLS key and SSH host key are the ones URnetwork provisioned; " +
	"it can't check what runs inside the room."

// The checks above, for one network. An EvidenceVerifier.
type DocumentVerifier struct {
	Network string
	Record  ProvisioningRecord
}

func (self *DocumentVerifier) VerifyEvidence(ctx context.Context, serverName string, evidence []byte) (*VerifiedEnclave, error) {
	document, err := mcpenclave.ParseAttestationDocument(evidence)
	if err != nil {
		return nil, err
	}
	if document.Provider != mcpenclave.AttestationProviderCathedral {
		return nil, fmt.Errorf("%w (%s)", ErrAttestationNotYet, document.Provider)
	}
	if !document.NoAttestationOfItsOwn {
		return nil, ErrCathedralClaimsProof
	}
	if self.Record == nil {
		return nil, ErrNotProvisioned
	}
	provisioned, err := self.Record.ProvisionedEnclave(ctx, self.Network)
	if err != nil || provisioned == nil {
		return nil, fmt.Errorf("%w: %v", ErrNotProvisioned, err)
	}
	spki, _ := hex.DecodeString(document.TlsSpkiSha256)
	sshHostKey, sshErr := hex.DecodeString(document.SshHostKey)
	if document.EnclaveId != provisioned.EnclaveId || document.Incarnation != provisioned.Incarnation ||
		!bytes.Equal(spki, provisioned.TlsSpkiSha256[:]) || sshErr != nil || len(provisioned.SshHostKey) == 0 ||
		!bytes.Equal(sshHostKey, provisioned.SshHostKey) {
		return nil, ErrNotProvisioned
	}
	return &VerifiedEnclave{
		TlsKeySha256:          provisioned.TlsSpkiSha256,
		NoAttestationOfItsOwn: true,
		Disclosure:            CathedralBridgeDisclosure,
	}, nil
}
