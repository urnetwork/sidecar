//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Session evidence is an independent challenge after the transport
// authenticates both registered public keys and before opening a channel
// (§12.6, QD-2054). Only the daemon handles the request and the answer.
// The host key is held to the configuration and to the provisioning
// record at every attach. §5.4 says which sessions evidence binds beside
// that (sshSessionBound; QD-1668, QD-1688).
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// An evidence answer is exactly field 1 with optional SEV-SNP field 6.
// Compare with a fresh projection so unknown and duplicate fields,
// keys, event logs and noncanonical lengths are refused.
func sshEnclaveEvidenceAnswer(body []byte, limits *EnclaveFormatSettings) (*protocol.EnclaveEvidenceAnswer, error) {
	if limits == nil || limits.EvidenceMaxByteCount <= 0 || len(body) == 0 {
		return nil, ErrEnclaveEvidenceInvalid
	}
	// Each bytes member has a one-byte tag and at most five bytes for
	// the length of a protobuf message. Bound the input before decoding.
	const overhead = 2 * (1 + 5)
	if int64(len(body)) > 2*int64(limits.EvidenceMaxByteCount)+overhead {
		return nil, ErrEnclaveEvidenceInvalid
	}
	answer := &protocol.EnclaveEvidenceAnswer{}
	if proto.Unmarshal(body, answer) != nil || len(answer.Evidence) == 0 ||
		len(answer.Evidence) > limits.EvidenceMaxByteCount || len(answer.CertificateTable) > limits.EvidenceMaxByteCount {
		return nil, ErrEnclaveEvidenceInvalid
	}
	canonical, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EnclaveEvidenceAnswer{
		Evidence: answer.Evidence, CertificateTable: answer.CertificateTable,
	})
	if err != nil || !bytes.Equal(canonical, body) {
		return nil, ErrEnclaveEvidenceInvalid
	}
	return answer, nil
}

// The independently verified state of exactly one provisioned machine.
type sshEnclaveInstance struct {
	id          Id
	network     Id
	device      Id
	incarnation uint64
	bootstrap   []byte
	keys        *protocol.EnclavePublicKeys
	// What the provisioning proved. Nil for a room at Cathedral as offered,
	// which gave no report, and in the enclave itself.
	result *protocol.AttestationResult
	// A room at a provider that shows no evidence of its own (Cathedral as offered, QD-1632): result is nil. What
	// identifies the host is its key alone, which must be both the one the sponsor's device saved as it provisioned the
	// room and the one the incarnation registered. Set from the sponsor's own signed settings, or by the room's guest of
	// itself, never from what a peer says.
	room bool
}

// The provider the provisioning record names. Only Cathedral's rooms
// are recorded without an attestation (sshEnclaveFromSettings).
func (self *sshEnclaveInstance) provider() string {
	if self.result == nil {
		return EnclaveProviderCathedral
	}
	return self.result.GetProvider()
}

// Validate the same admission, measured image, provider, key set and
// bootstrap saved at provisioning. Never treat a newer settings file
// or the SSH peer's own claim as proof of this host.
func (self *sshEnclaveInstance) check(limits *EnclaveFormatSettings) (*protocol.EnclaveBootstrap, error) {
	// a room holds no attestation, and none may be attached to it
	if self == nil || self.id == (Id{}) || self.network == (Id{}) || self.device == (Id{}) || self.incarnation == 0 ||
		self.keys == nil || self.room != (self.result == nil) || self.provider() == "" {
		return nil, ErrEnclaveEvidenceInvalid
	}
	bootstrap, err := ParseEnclaveBootstrap(self.bootstrap, limits)
	if err != nil || bootstrap.GetRole() != protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS ||
		!bytes.Equal(bootstrap.GetNetworkId(), self.network[:]) || !bytes.Equal(bootstrap.GetEnclaveId(), self.id[:]) ||
		bootstrap.GetIncarnation() != self.incarnation {
		return nil, ErrEnclaveEvidenceInvalid
	}
	// A record that names one of the person's clouds stands for a machine
	// whose boot data named that cloud too, never for a broker's.
	if cloud := bootstrap.GetCloud(); cloud != "" && cloud != self.provider() || cloud == "" && EnclaveCloudKnown(self.provider()) {
		return nil, ErrEnclaveEvidenceInvalid
	}
	hash, err := EnclavePublicKeysSha256(self.keys)
	if err != nil {
		return nil, ErrEnclaveEvidenceInvalid
	}
	if self.result != nil && (self.result.GetScheme() != string(AttestSchemeEnclave) || !enclaveNoUnknownFields(self.result) ||
		self.result.GetInstanceId() != EnclaveIncarnationInstanceId(bootstrap) || !bytes.Equal(self.result.GetKeySha256(), hash[:])) {
		return nil, ErrEnclaveEvidenceInvalid
	}
	return bootstrap, nil
}

// §5.4's attach column: whether fresh evidence binds a session on host.
// The person's own cloud needs none, since their account runs the machine
// their device verified when it was made. A room at Cathedral needs it as
// soon as its reports are available, from the room's own provisioning or
// by the newest policy, which then takes them for a session there. A room
// made before that has proved nothing to hold a report to, so it is
// refused until it is made again. Every other provider always needs it.
func (self *EnclaveVerifier) sshSessionBound(host *sshEnclaveInstance) (bool, error) {
	provider := host.provider()
	if EnclaveCloudKnown(provider) {
		return false, nil
	}
	if provider != EnclaveProviderCathedral || host.result != nil {
		return true, nil
	}
	policy, err := self.policy()
	if err != nil || policy == nil {
		return false, ErrEnclaveProviderRefused
	}
	entry := policy.Provider(EnclaveProviderCathedral)
	return entry != nil && slices.Contains(entry.Schemes, ComputePolicySchemeEnclaveSession), nil
}

// Check the original image again against current policy. The TEE's
// report data must cover this caller's nonce and this exchange hash.
// No session verification leaves a pass for a later connection.
func (self *EnclaveVerifier) verifySshSession(ctx context.Context, host *sshEnclaveInstance, nonce, exchange, body []byte) error {
	if self == nil || self.attest == nil || self.policy == nil || ctx.Err() != nil || len(exchange) == 0 || host == nil || host.room ||
		CheckEnclaveEvidenceRequest(&protocol.EnclaveEvidenceRequest{Nonce: nonce}, self.formats) != nil || self.spent(nonce) {
		return ErrEnclaveEvidenceInvalid
	}
	bootstrap, err := host.check(self.formats)
	if err != nil {
		return err
	}
	if host.result == nil {
		return ErrEnclaveEvidenceInvalid
	}
	answer, err := sshEnclaveEvidenceAnswer(body, self.formats)
	if err != nil || len(answer.CertificateTable) > 0 && host.result.GetCpu() != ComputePolicyCpuSnp {
		return ErrEnclaveEvidenceInvalid
	}
	policy, err := self.policy()
	if err != nil || policy == nil {
		return ErrEnclaveProviderRefused
	}
	provider := host.result.GetProvider()
	rules, err := enclaveEntryRules(policy, provider, self.clock.Now())
	if err != nil {
		return err
	}
	image, err := rules.Image(bootstrap.GetImageVersion())
	if err != nil || !slices.Contains(image.Cpus, host.result.GetCpu()) || !bytes.Equal(image.PayloadRootSha256, bootstrap.GetPayloadRootSha256()) {
		return ErrEnclaveProviderRefused
	}
	bootHash := EnclaveBootstrapSha256(host.bootstrap)
	instance := EnclaveIncarnationInstanceId(bootstrap)
	pass, err := self.attest.Verify(ctx, &AttestEvidence{
		Provider: provider, Cpu: host.result.GetCpu(), InstanceId: instance,
		Quote: answer.Evidence, CertificateTable: answer.CertificateTable,
	}, AttestSchemeEnclaveSession, &AttestExpected{
		Nonce: nonce, ExchangeHash: exchange, BootstrapSha256: bootHash[:],
	})
	if err != nil || pass == nil {
		return ErrEnclaveEvidenceInvalid
	}
	self.attest.Passes().Forget(provider, instance)
	var profile *ComputePolicyProfile
	switch {
	case pass.Tdx != nil:
		profile = pass.Tdx.Profile
	case pass.Snp != nil:
		profile = pass.Snp.Profile
	}
	if pass.Result == nil || pass.Scheme != AttestSchemeEnclaveSession || !pass.OneUse ||
		pass.KeySha256 != sha256.Sum256(exchange) || pass.Result.GetProvider() != provider ||
		pass.Result.GetInstanceId() != instance || pass.Result.GetCpu() != host.result.GetCpu() ||
		pass.Result.GetProfileId() != host.result.GetProfileId() || pass.Result.GetLabel() != host.result.GetLabel() ||
		rules.CheckProfile(profile, bootstrap) != nil || ctx.Err() != nil || !self.spend(nonce) {
		return ErrEnclaveEvidenceInvalid
	}
	return nil
}
