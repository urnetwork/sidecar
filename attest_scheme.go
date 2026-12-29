//go:build !ios_extension && !sidecar_http

// DESIGN-COMPUTE §5.5's binding schemes (R-ATTEST-2, D-ATTEST-3; ATTEST-M14-05): what each scheme puts in a quote's
// REPORTDATA or a report's REPORT_DATA, and the check the front door (attest_verifier.go) runs on a verified quote's
// body for it. The device recomputes every binding from values it holds itself and takes a key only from evidence
// that binds it; no scheme reads a value from the evidence it checks.
//
//	chutes-e2e-v1            [0:32] = SHA-256(n ‖ image ‖ SHA-256(chute id) ‖ SHA-256(config id) ‖ SHA-256(GPU evidence)
//	                         ‖ SHA-256(NVSwitch evidence)), n = SHA-256(nonce_hex ‖ e2e_pubkey_b64), which the GPUs'
//	                         reports answer; [32:64] = SHA-256(the per-VM TLS certificate's SPKI); the key bound is the
//	                         instance's ML-KEM-768 E2E key. It is the layout of Chutes' machine image 1.6.0 and later;
//	                         an earlier image's, n alone, is refused, since it covers neither the chute nor the GPUs
//	ur-enclave-v1            SHA-512("urnetwork-sidecar-v1/enclave-attest" ‖ 0x00 ‖ nonce ‖ SHA-256(B) ‖ H), and ‖ s
//	                         after H under setup over SSH, H = SHA-256(P ‖ SSH host key ‖ identity key ‖ ClientKey ‖
//	                         ReaderKey); the keys bound are the five, made in the VM (§11.7)
//	ur-enclave-session-v1    SHA-512("urnetwork-sidecar-v1/enclave-session" ‖ 0x00 ‖ nonce ‖ the SSH exchange hash); the
//	                         live SSH session is what it binds (§12.6)
//	ur-enclave-ssh-setup-v1  SHA-512("urnetwork-sidecar-v1/enclave-ssh-setup" ‖ 0x00 ‖ SHA-256(the installed SSH keys,
//	                         sorted) ‖ enclave id ‖ the SSH exchange hash); the setup session and the exact keys that
//	                         can enter the VM (§11.7's setup over SSH)
//
// The launch registers. A quote's MRCONFIGID and an SEV-SNP report's HOST_DATA are SHA-256(B) where the provider sets
// launch data (§11.7, EPC-1's second form), MRCONFIGID holding it in its first 32 bytes and zeros after; everywhere
// else they, and TDX's MROWNER and MROWNERCONFIG, which no scheme gives a meaning, are all zeros. That is this file's
// reading of §5.3's "MRCONFIGID, MROWNER and MROWNERCONFIG as the scheme says": a host-chosen value the design names no
// use for is refused rather than passed unread.
//
// Readings where §5.5 names an input without its bytes, each kept in the vectors of testdata/attest/scheme/:
//
//   - nonce_hex is the nonce's 64 lowercase hex characters, as Chutes' evidence URL carries it, and e2e_pubkey_b64 the
//     E2E key in standard base64 with padding; the image is the 32 bytes of its registry digest, and the ids and the two
//     evidence texts are hashed as the UTF-8 that the signed body carries (chutesai/sek8s, docs/tee-verification.md);
//   - H concatenates the five public keys as the enclave's evidence answer carries each (ENC's EnclavePublicKeys),
//     with nothing between them: each has a fixed size in its own encoding, which the answer's parser holds;
//   - "the installed SSH keys, sorted" are their SSH wire encodings (RFC 4253's public key blobs), sorted bytewise,
//     each written as an SSH string, its length in four bytes big-endian and then its bytes, so no two key sets hash
//     alike; a key listed twice is refused;
//   - the enclave id is its 16 bytes (ENC's EnclaveBootstrap), the exchange hash the session's as x/crypto/ssh gives it.
//
// Every function here is pure and safe for concurrent use.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
)

// One of §5.5's binding schemes, as the policy's providers line names it.
type AttestScheme string

const (
	// Chutes' per-instance evidence: the instance's E2E key and the per-VM TLS certificate (§5.3's wrapper).
	AttestSchemeChutesE2e AttestScheme = ComputePolicySchemeChutesE2e
	// An enclave's provisioning (§11.7's step 5).
	AttestSchemeEnclave AttestScheme = ComputePolicySchemeEnclave
	// Each attach to an enclave (§12.6).
	AttestSchemeEnclaveSession AttestScheme = ComputePolicySchemeEnclaveSession
	// The report the provider's measured SSH server makes under setup over SSH (§11.7).
	AttestSchemeEnclaveSshSetup AttestScheme = ComputePolicySchemeEnclaveSshSetup
)

// The schemes' domain labels: identifiers of the formats.
const (
	attestSchemeEnclaveLabel         = "urnetwork-sidecar-v1/enclave-attest"
	attestSchemeEnclaveSessionLabel  = "urnetwork-sidecar-v1/enclave-session"
	attestSchemeEnclaveSshSetupLabel = "urnetwork-sidecar-v1/enclave-ssh-setup"
)

// The size of a report's data, TDX's REPORTDATA and SEV-SNP's REPORT_DATA alike, and of the launch registers this file
// reads: identifiers of the formats.
const (
	attestReportDataByteCount = 64
	attestMrConfigIdByteCount = 48
	attestHostDataByteCount   = 32
)

// What a scheme's input refused: a nonce, key, hash or id missing or of the wrong size. A caller's error, never the
// evidence's.
var ErrAttestSchemeInput = errors.New("binding scheme input refused")

// The five public keys an enclave's evidence binds (§11.7's H), each in the encoding the enclave's evidence answer
// carries it (ENC's EnclavePublicKeys).
type AttestEnclaveKeys struct {
	// The one-use X-Wing provisioning key P.
	Provisioning []byte
	// The incarnation's SSH host key.
	SshHost []byte
	// The incarnation's identity key's 32-byte hash, as EnclavePublicKeys holds it (QD-1736).
	Identity []byte
	// Its ClientKey.
	Client []byte
	// Its X-Wing ReaderKey.
	Reader []byte
}

// H = SHA-256(P ‖ SSH host key ‖ identity key ‖ ClientKey ‖ ReaderKey). Every key must be given.
func AttestEnclaveKeysSha256(keys *AttestEnclaveKeys) ([sha256.Size]byte, error) {
	if keys == nil {
		return [sha256.Size]byte{}, fmt.Errorf("%w: no enclave keys", ErrAttestSchemeInput)
	}
	parts := [][]byte{keys.Provisioning, keys.SshHost, keys.Identity, keys.Client, keys.Reader}
	if slices.ContainsFunc(parts, func(part []byte) bool { return len(part) == 0 }) {
		return [sha256.Size]byte{}, fmt.Errorf("%w: an enclave key missing", ErrAttestSchemeInput)
	}
	hash := sha256.New()
	for _, part := range parts {
		hash.Write(part)
	}
	var out [sha256.Size]byte
	hash.Sum(out[:0])
	return out, nil
}

// SHA-256 of the installed SSH keys, sorted (the file header's reading): each key's wire encoding, sorted bytewise,
// each as an SSH string. At least one key; a key listed twice is refused.
func AttestSshInstalledKeysSha256(keys [][]byte) ([sha256.Size]byte, error) {
	if len(keys) == 0 {
		return [sha256.Size]byte{}, fmt.Errorf("%w: no installed SSH key", ErrAttestSchemeInput)
	}
	sorted := make([][]byte, 0, len(keys))
	for _, key := range keys {
		if len(key) == 0 {
			return [sha256.Size]byte{}, fmt.Errorf("%w: an empty SSH key", ErrAttestSchemeInput)
		}
		sorted = append(sorted, key)
	}
	slices.SortFunc(sorted, bytes.Compare)
	hash := sha256.New()
	for i, key := range sorted {
		if 0 < i && bytes.Equal(sorted[i-1], key) {
			return [sha256.Size]byte{}, fmt.Errorf("%w: an SSH key listed twice", ErrAttestSchemeInput)
		}
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(key)))
		hash.Write(length[:])
		hash.Write(key)
	}
	var out [sha256.Size]byte
	hash.Sum(out[:0])
	return out, nil
}

// ur-enclave-v1's report data: SHA-512(label ‖ 0x00 ‖ nonce ‖ bootstrapSha256 ‖ keysSha256), with setupSecret after
// keysSha256 under setup over SSH, nil otherwise. bootstrapSha256 is SHA-256(B) and keysSha256 H, 32 bytes each; a
// setup secret, where given, is 32 bytes (§11.7's s).
func AttestReportDataEnclave(nonce []byte, bootstrapSha256 []byte, keysSha256 []byte, setupSecret []byte) ([attestReportDataByteCount]byte, error) {
	if len(nonce) == 0 {
		return [attestReportDataByteCount]byte{}, fmt.Errorf("%w: no nonce", ErrAttestSchemeInput)
	}
	if len(bootstrapSha256) != sha256.Size || len(keysSha256) != sha256.Size {
		return [attestReportDataByteCount]byte{}, fmt.Errorf("%w: SHA-256(B) or H not 32 bytes", ErrAttestSchemeInput)
	}
	if setupSecret != nil && len(setupSecret) != sha256.Size {
		return [attestReportDataByteCount]byte{}, fmt.Errorf("%w: a setup secret not 32 bytes", ErrAttestSchemeInput)
	}
	return attestReportDataSha512(attestSchemeEnclaveLabel, nonce, bootstrapSha256, keysSha256, setupSecret), nil
}

// ur-enclave-session-v1's report data: SHA-512(label ‖ 0x00 ‖ nonce ‖ exchangeHash).
func AttestReportDataEnclaveSession(nonce []byte, exchangeHash []byte) ([attestReportDataByteCount]byte, error) {
	if len(nonce) == 0 || len(exchangeHash) == 0 {
		return [attestReportDataByteCount]byte{}, fmt.Errorf("%w: no nonce or exchange hash", ErrAttestSchemeInput)
	}
	return attestReportDataSha512(attestSchemeEnclaveSessionLabel, nonce, exchangeHash), nil
}

// ur-enclave-ssh-setup-v1's report data: SHA-512(label ‖ 0x00 ‖ installedKeysSha256 ‖ enclaveId ‖ exchangeHash),
// installedKeysSha256 AttestSshInstalledKeysSha256's.
func AttestReportDataEnclaveSshSetup(installedKeysSha256 []byte, enclaveId []byte, exchangeHash []byte) ([attestReportDataByteCount]byte, error) {
	if len(installedKeysSha256) != sha256.Size {
		return [attestReportDataByteCount]byte{}, fmt.Errorf("%w: the installed keys' hash not 32 bytes", ErrAttestSchemeInput)
	}
	if len(enclaveId) == 0 || len(exchangeHash) == 0 {
		return [attestReportDataByteCount]byte{}, fmt.Errorf("%w: no enclave id or exchange hash", ErrAttestSchemeInput)
	}
	return attestReportDataSha512(attestSchemeEnclaveSshSetupLabel, installedKeysSha256, enclaveId, exchangeHash), nil
}

// What a Chutes machine's quote covers beside the session (chutes-e2e-v1), as the machine's signed body carries it.
type AttestChutesWorkload struct {
	// The container's image, by its registry digest.
	ImageSha256 [sha256.Size]byte
	// The chute, the policy's provider model id for the model, and the launch configuration of this instance.
	ChuteId  string
	ConfigId string
	// The GPUs' and the NVSwitches' evidence, each the JSON text as the machine wrote it, "[]" for none.
	GpuEvidence      string
	NvswitchEvidence string
}

// chutes-e2e-v1's report data (the file header): the session, the workload and the per-VM certificate's SPKI hash.
func AttestReportDataChutesE2e(nonce []byte, e2ePublicKey []byte, workload *AttestChutesWorkload, certificateSpkiSha256 []byte) ([attestReportDataByteCount]byte, error) {
	if len(nonce) == 0 || len(e2ePublicKey) == 0 {
		return [attestReportDataByteCount]byte{}, fmt.Errorf("%w: no nonce or E2E key", ErrAttestSchemeInput)
	}
	if workload == nil || workload.ChuteId == "" || workload.ConfigId == "" || workload.GpuEvidence == "" || workload.NvswitchEvidence == "" {
		return [attestReportDataByteCount]byte{}, fmt.Errorf("%w: no workload, or a part of it missing", ErrAttestSchemeInput)
	}
	if len(certificateSpkiSha256) != sha256.Size {
		return [attestReportDataByteCount]byte{}, fmt.Errorf("%w: the certificate's SPKI hash not 32 bytes", ErrAttestSchemeInput)
	}
	hash, session := sha256.New(), attestChutesGpuNonce(nonce, e2ePublicKey)
	hash.Write(session[:])
	hash.Write(workload.ImageSha256[:])
	for _, text := range []string{workload.ChuteId, workload.ConfigId, workload.GpuEvidence, workload.NvswitchEvidence} {
		part := sha256.Sum256([]byte(text))
		hash.Write(part[:])
	}
	var out [attestReportDataByteCount]byte
	hash.Sum(out[:0])
	copy(out[sha256.Size:], certificateSpkiSha256)
	return out, nil
}

// The nonce chutes-e2e-v1's GPU and NVSwitch evidence answers: n = SHA-256(nonce_hex ‖ e2e_pubkey_b64).
func attestChutesGpuNonce(nonce []byte, e2ePublicKey []byte) [sha256.Size]byte {
	return sha256.Sum256([]byte(hex.EncodeToString(nonce) + base64.StdEncoding.EncodeToString(e2ePublicKey)))
}

// SHA-512 of label, a zero byte and parts in order.
func attestReportDataSha512(label string, parts ...[]byte) [attestReportDataByteCount]byte {
	hash := sha512.New()
	hash.Write([]byte(label))
	hash.Write([]byte{0})
	for _, part := range parts {
		hash.Write(part)
	}
	var out [attestReportDataByteCount]byte
	hash.Sum(out[:0])
	return out
}

// The launch registers a verified quote or report must hold (the file header): launchData, SHA-256(B) where the
// provider sets launch data, else nil for none.
type attestLaunchRegisters struct {
	launchData []byte
}

// TDX's: MRCONFIGID launchData then zeros, or all zeros; MROWNER and MROWNERCONFIG all zeros.
func (self *attestLaunchRegisters) checkTdx(claims *AttestTdxClaims) error {
	var want [attestMrConfigIdByteCount]byte
	copy(want[:], self.launchData)
	if claims.MrConfigId != want {
		if self.launchData != nil {
			return errors.New("MRCONFIGID is not SHA-256(B)")
		}
		return errors.New("MRCONFIGID is set where the scheme gives it no meaning")
	}
	if claims.MrOwner != [len(claims.MrOwner)]byte{} || claims.MrOwnerConfig != [len(claims.MrOwnerConfig)]byte{} {
		return errors.New("MROWNER or MROWNERCONFIG is set, which no scheme gives a meaning")
	}
	return nil
}

// SEV-SNP's: HOST_DATA launchData, or all zeros.
func (self *attestLaunchRegisters) checkSnp(claims *AttestSnpClaims) error {
	var want [attestHostDataByteCount]byte
	copy(want[:], self.launchData)
	if claims.HostData != want {
		if self.launchData != nil {
			return errors.New("HOST_DATA is not SHA-256(B)")
		}
		return errors.New("HOST_DATA is set where the scheme gives it no meaning")
	}
	return nil
}
