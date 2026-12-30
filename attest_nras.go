//go:build !ios_extension && !sidecar_http

// GPU evidence through NVIDIA's NRAS (DESIGN-COMPUTE §5.3's GPU verifier, Q-ATTEST-2 (a); R-ATTEST-1, D-ATTEST-1,
// D-ATTEST-10; ATTEST-M15-01). The device sends a machine's SPDM evidence to NRAS itself, through the evidence tunnel
// (§5.7), so NVIDIA sees URnetwork's address and not the person's, and verifies NRAS's signed answer under a key that
// chains to the NRAS root the policy pins (roots.nvidia_nras): the broker can neither forge a token nor swap the
// signing key, and a key is never taken from an answer alone. ATTEST-M15-02's local verifier replaces this where a
// provider's entry asks for it.
//
//	request   POST <NrasUrl>/v4/attest/gpu, and /v4/attest/switch where the machine gives reports of its NVSwitches:
//	          {"nonce": the scheme's GPU nonce in hex, "arch": the architecture of the profile's GPU model
//	          (GpuArchitectures), never the provider's word, or LS10, "evidence_list": each device's evidence and
//	          certificate as the provider gave them, "claims_version": "3.0", or "4.0" for cards whose reports have
//	          NVIDIA's header (attest_gpu_report.go), which NVIDIA judges from that version on}
//	keys      GET <NrasUrl>/.well-known/jwks.json: a key is used only once its x5c chain, leaf first, ends at a root
//	          the policy pins, every certificate within its validity, the leaf's key the JWK's own P-384 point
//	answer    [["JWT", the platform token], {"GPU-0": a token, ...}], each an ES384 JWS under such a key, by its kid; a
//	          switch's name is SWITCH-0
//	platform  iss NrasIssuer, x-nvidia-ver the claims version asked for, x-nvidia-overall-att-result true, eat_nonce the
//	          nonce, iat and nbf not ahead and exp not passed (NrasClockSkew either way), and submods naming each
//	          device's token by its SHA-256
//	device    each device's token, under the same rules of iss, nonce and time: measres success, its runtime
//	          measurements equal to the RIMs of its driver and VBIOS, or of a switch's BIOS; the report parsed, its
//	          signature verified, its nonce matched, its certificate chain valid with OCSP good and its FWID matched;
//	          each RIM fetched, schema-valid, signed, its certificate chain valid with OCSP good, its version matched and
//	          its measurements available; the architecture check passed; secboot true; dbgstat disabled; no attestation
//	          warning; and its serial (ueid) not in the policy's revoked.gpu_serials. In version 4.0 also the version
//	          itself, and OCSP's answers valid and fresh
//	count     exactly one token per item, as many cards as the policy names, and each device's serial once, so one
//	          card's evidence sent twice cannot stand for two
//
// CC mode. NRAS's claims name no confidential computing mode: DevTools and CC off are refused by measres success against
// the production RIMs with every RIM claim passing, since a GPU in either measures, and finds its RIMs, otherwise
// (NVIDIA's troubleshooting guide: a missing VBIOS RIM can mean DevTools mode). How the cards run together is in what
// they signed, which this device reads itself (attest_gpu_report.go). The names and the paths are those of NVIDIA's
// recorded answers of 2026-12-18 (chutesai/chutes-attest, tests/assets); nothing here has been run against the live
// service (QD-1233), and the whole path is disabled with the Chutes path until G-PROV-chutes.
//
// AttestNrasClient is safe for concurrent use: it keeps the key set it last fetched, under stateLock, and holds no
// lock across I/O.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// NRAS's API: its paths, its version and the answer's words, identifiers of NVIDIA's format.
const (
	attestNrasAttestPath    = "/v4/attest/gpu"
	attestNrasSwitchPath    = "/v4/attest/switch"
	attestNrasKeysPath      = "/.well-known/jwks.json"
	attestNrasClaimsVersion = "3.0"
	// For cards whose reports have NVIDIA's header.
	attestNrasClaimsVersionHeaded = "4.0"
	attestNrasTokenKind           = "JWT"
	attestNrasSwitchArchitecture  = "LS10"
	attestNrasAlgorithm           = "ES384"
	attestNrasDigestKind          = "DIGEST"
	attestNrasDigestSha256        = "SHA-256"
	// ES384's sizes: a P-384 coordinate, and a signature's r and s.
	attestNrasCoordinateByteCount = 48
	attestNrasSignatureByteCount  = 2 * attestNrasCoordinateByteCount
)

// The claims this file reads, by NRAS's names.
const (
	attestNrasClaimIssuer        = "iss"
	attestNrasClaimNonce         = "eat_nonce"
	attestNrasClaimIssuedAt      = "iat"
	attestNrasClaimNotBefore     = "nbf"
	attestNrasClaimExpires       = "exp"
	attestNrasClaimVersion       = "x-nvidia-ver"
	attestNrasClaimGpuVersion    = "x-nvidia-gpu-claims-version"
	attestNrasClaimOverallResult = "x-nvidia-overall-att-result"
	attestNrasClaimSubmodules    = "submods"
	attestNrasClaimMeasurements  = "measres"
	attestNrasClaimSecureBoot    = "secboot"
	attestNrasClaimDebug         = "dbgstat"
	attestNrasClaimSerial        = "ueid"
	attestNrasClaimChip          = "hwmodel"
	attestNrasClaimWarning       = "x-nvidia-attestation-warning"
	attestNrasClaimDriverVersion = "x-nvidia-gpu-driver-version"
	attestNrasClaimVbiosVersion  = "x-nvidia-gpu-vbios-version"
	attestNrasClaimSwitchVersion = "x-nvidia-switch-bios-version"
	attestNrasClaimCertStatus    = "x-nvidia-cert-status"
	attestNrasClaimOcspStatus    = "x-nvidia-cert-ocsp-status"
	attestNrasClaimOcspValid     = "x-nvidia-cert-ocsp-response-valid"
	attestNrasClaimOcspFresh     = "x-nvidia-cert-ocsp-nonce-matches"
	// The words their values must be.
	attestNrasMeasurementsSuccess = "success"
	attestNrasDebugDisabled       = "disabled"
	attestNrasCertValid           = "valid"
	attestNrasOcspGood            = "good"
)

// The GPU claims that must be true (the file header's device row).
var attestNrasGpuTrueClaims = []string{
	"x-nvidia-gpu-arch-check",
	"x-nvidia-gpu-attestation-report-parsed",
	"x-nvidia-gpu-attestation-report-nonce-match",
	"x-nvidia-gpu-attestation-report-signature-verified",
	"x-nvidia-gpu-attestation-report-cert-chain-fwid-match",
	"x-nvidia-gpu-driver-rim-fetched",
	"x-nvidia-gpu-driver-rim-schema-validated",
	"x-nvidia-gpu-driver-rim-signature-verified",
	"x-nvidia-gpu-driver-rim-version-match",
	"x-nvidia-gpu-driver-rim-measurements-available",
	"x-nvidia-gpu-vbios-rim-fetched",
	"x-nvidia-gpu-vbios-rim-schema-validated",
	"x-nvidia-gpu-vbios-rim-signature-verified",
	"x-nvidia-gpu-vbios-rim-version-match",
	"x-nvidia-gpu-vbios-rim-measurements-available",
	attestNrasClaimSecureBoot,
}

// The certificate chains whose status must be valid with OCSP good.
var attestNrasGpuChainClaims = []string{
	"x-nvidia-gpu-attestation-report-cert-chain",
	"x-nvidia-gpu-driver-rim-cert-chain",
	"x-nvidia-gpu-vbios-rim-cert-chain",
}

// An NVSwitch's, by the same rules.
var attestNrasSwitchTrueClaims = []string{
	"x-nvidia-switch-arch-check",
	"x-nvidia-switch-attestation-report-parsed",
	"x-nvidia-switch-attestation-report-nonce-match",
	"x-nvidia-switch-attestation-report-signature-verified",
	"x-nvidia-switch-attestation-report-cert-chain-fwid-match",
	"x-nvidia-switch-bios-rim-fetched",
	"x-nvidia-switch-bios-rim-schema-validated",
	"x-nvidia-switch-bios-rim-signature-verified",
	"x-nvidia-switch-bios-rim-version-match",
	"x-nvidia-switch-bios-rim-measurements-available",
	attestNrasClaimSecureBoot,
}

var attestNrasSwitchChainClaims = []string{
	"x-nvidia-switch-attestation-report-cert-chain",
	"x-nvidia-switch-bios-rim-cert-chain",
}

// One of NRAS's two routes: what it is asked and how its answer names a device.
type attestNrasLeg struct {
	// GPU or NVSwitch, for a refusal.
	device string
	path   string
	// A device's name in the answer, before its index.
	prefix string
	// What each token must hold (the file header's device row).
	trueClaims  []string
	chainClaims []string
	// Its driver's version and its VBIOS's or BIOS's, by their claims; no driver's for a switch.
	driverClaim string
	biosClaim   string
}

var (
	attestNrasGpuLeg = &attestNrasLeg{device: "GPU", path: attestNrasAttestPath, prefix: "GPU-", trueClaims: attestNrasGpuTrueClaims,
		chainClaims: attestNrasGpuChainClaims, driverClaim: attestNrasClaimDriverVersion, biosClaim: attestNrasClaimVbiosVersion}
	attestNrasSwitchLeg = &attestNrasLeg{device: "NVSwitch", path: attestNrasSwitchPath, prefix: "SWITCH-", trueClaims: attestNrasSwitchTrueClaims,
		chainClaims: attestNrasSwitchChainClaims, biosClaim: attestNrasClaimSwitchVersion}
)

// What NewAttestNrasClient builds on.
type AttestNrasClientArgs struct {
	// NRAS's host through the evidence tunnel: a Sidecar's AttestTunnel. Required.
	Dialer attestTlsDialer
	// nil: DefaultAttestSettings.
	Settings *AttestSettings
	// nil reads real time.
	Clock Clock
}

// See the file header.
type AttestNrasClient struct {
	dialer   attestTlsDialer
	settings *AttestSettings
	clock    Clock

	stateLock sync.Mutex
	keys      *attestNrasKeySet
	keysAt    time.Time
}

// A client over args.
func NewAttestNrasClient(args *AttestNrasClientArgs) (*AttestNrasClient, error) {
	if args == nil || args.Dialer == nil {
		return nil, errors.New("nras client: an evidence tunnel")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	return &AttestNrasClient{dialer: args.Dialer, settings: settings, clock: clockOrReal(args.Clock)}, nil
}

// NRAS's verdict on a machine's GPUs and NVSwitches, checked here (the file header).
func (self *AttestNrasClient) verifyGpus(ctx context.Context, args *attestGpuArgs) (*attestGpuVerdict, error) {
	profile := args.Profile
	arch, ok := self.settings.GpuArchitectures[profile.GpuModel]
	if !ok {
		return nil, fmt.Errorf("profile %s's GPU model %q has no architecture this build names", profile.Id, profile.GpuModel)
	}
	if len(args.Evidence.Items) != args.Count {
		return nil, fmt.Errorf("evidence of %d GPUs, where the policy names %d", len(args.Evidence.Items), args.Count)
	}
	version := attestNrasClaimsVersion
	if args.Headed {
		version = attestNrasClaimsVersionHeaded
	}
	verdict, err := &attestGpuVerdict{verifier: "nras"}, error(nil)
	if verdict.gpus, err = self.verifyLeg(ctx, attestNrasGpuLeg, arch, version, args.Evidence.Items, args); err != nil {
		return nil, err
	}
	for _, gpu := range verdict.gpus {
		gpu.Model = profile.GpuModel
	}
	if 0 < len(args.Evidence.Switches) {
		if verdict.switches, err = self.verifyLeg(ctx, attestNrasSwitchLeg, attestNrasSwitchArchitecture, attestNrasClaimsVersion, args.Evidence.Switches, args); err != nil {
			return nil, err
		}
	}
	return verdict, nil
}

// One route asked about items and its answer checked: each device's claims, in the items' order.
func (self *AttestNrasClient) verifyLeg(ctx context.Context, leg *attestNrasLeg, arch string, version string, items []*AttestGpuEvidenceItem, args *attestGpuArgs) ([]*AttestGpuClaims, error) {
	answer, err := self.attest(ctx, leg, &attestNrasRequestJson{Nonce: hex.EncodeToString(args.Nonce), Arch: arch, EvidenceList: items, ClaimsVersion: version})
	if err != nil {
		return nil, fmt.Errorf("nras: %w", err)
	}
	keys, err := self.keySet(ctx, false)
	if err != nil {
		return nil, fmt.Errorf("nras keys: %w", err)
	}
	tokenArgs := &attestNrasTokenArgs{Leg: leg, Version: version, Count: len(items), Answer: answer, Keys: keys, Policy: args.Policy, Nonce: args.Nonce,
		Now: args.Now, Settings: self.settings}
	claims, err := attestVerifyNrasToken(tokenArgs)
	if errors.Is(err, errAttestNrasKeyUnknown) {
		// NVIDIA may have rotated its key since the set was kept: fetch it once more
		if tokenArgs.Keys, err = self.keySet(ctx, true); err != nil {
			return nil, fmt.Errorf("nras keys: %w", err)
		}
		claims, err = attestVerifyNrasToken(tokenArgs)
	}
	if err != nil {
		return nil, err
	}
	return claims, nil
}

// The request NRAS takes.
type attestNrasRequestJson struct {
	Nonce         string                   `json:"nonce"`
	Arch          string                   `json:"arch"`
	EvidenceList  []*AttestGpuEvidenceItem `json:"evidence_list"`
	ClaimsVersion string                   `json:"claims_version"`
}

// An item as NRAS's evidence_list names its members.
func (self *AttestGpuEvidenceItem) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]string{"evidence": self.Evidence, "certificate": self.Certificate})
}

// POSTs asked to leg's route through the tunnel: NRAS's answer's bytes.
func (self *AttestNrasClient) attest(ctx context.Context, leg *attestNrasLeg, asked *attestNrasRequestJson) ([]byte, error) {
	body, err := json.Marshal(asked)
	if err != nil {
		return nil, err
	}
	target, err := self.url(leg.path)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	return attestTunnelDo(ctx, self.dialer, request, self.settings.NrasTimeout, self.settings.NrasAnswerMaxByteCount)
}

// The key set, kept for NrasKeysMaxAge, fetched again where refresh is true or it is older.
func (self *AttestNrasClient) keySet(ctx context.Context, refresh bool) (*attestNrasKeySet, error) {
	now := self.clock.Now()
	kept := func() *attestNrasKeySet {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.keys == nil || refresh || self.settings.NrasKeysMaxAge <= now.Sub(self.keysAt) {
			return nil
		}
		return self.keys
	}()
	if kept != nil {
		return kept, nil
	}
	target, err := self.url(attestNrasKeysPath)
	if err != nil {
		return nil, err
	}
	document, err := attestTunnelGet(ctx, self.dialer, target, self.settings.NrasTimeout, self.settings.NrasKeysMaxByteCount)
	if err != nil {
		return nil, err
	}
	keys, err := parseAttestNrasKeySet(document)
	if err != nil {
		return nil, err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.keys, self.keysAt = keys, now
	}()
	return keys, nil
}

// NrasUrl with path.
func (self *AttestNrasClient) url(path string) (string, error) {
	base, err := url.Parse(self.settings.NrasUrl)
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return "", errors.New("no https NRAS url in the settings")
	}
	return base.JoinPath(path).String(), nil
}

// NRAS's key set, as fetched: each key's id, its P-384 point and its certificate chain, unverified until used.
type attestNrasKeySet struct {
	keys []*attestNrasKey
}

// One key of the set.
type attestNrasKey struct {
	id     string
	public *ecdsa.PublicKey
	chain  []*x509.Certificate
}

// A JWK, as far as this file reads one.
type attestNrasJwkJson struct {
	Kty string   `json:"kty"`
	Crv string   `json:"crv"`
	Kid string   `json:"kid"`
	X   string   `json:"x"`
	Y   string   `json:"y"`
	X5c []string `json:"x5c"`
}

// Parses a JWKS: its P-384 keys that carry a certificate chain; any other key is skipped, never used.
func parseAttestNrasKeySet(document []byte) (*attestNrasKeySet, error) {
	set := &struct {
		Keys []*attestNrasJwkJson `json:"keys"`
	}{}
	if err := attestJsonOne(document, set); err != nil {
		return nil, fmt.Errorf("not a key set: %w", err)
	}
	keys := &attestNrasKeySet{}
	for _, jwk := range set.Keys {
		if jwk == nil || jwk.Kty != "EC" || jwk.Crv != "P-384" || jwk.Kid == "" || len(jwk.X5c) == 0 {
			continue
		}
		x, errX := base64.RawURLEncoding.DecodeString(jwk.X)
		y, errY := base64.RawURLEncoding.DecodeString(jwk.Y)
		if errX != nil || errY != nil || len(x) != attestNrasCoordinateByteCount || len(y) != attestNrasCoordinateByteCount {
			continue
		}
		public := &ecdsa.PublicKey{Curve: elliptic.P384(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		chain := []*x509.Certificate{}
		for _, encoded := range jwk.X5c {
			der, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				chain = nil
				break
			}
			certificate, err := x509.ParseCertificate(der)
			if err != nil {
				chain = nil
				break
			}
			chain = append(chain, certificate)
		}
		if chain == nil {
			continue
		}
		keys.keys = append(keys.keys, &attestNrasKey{id: jwk.Kid, public: public, chain: chain})
	}
	return keys, nil
}

// A token whose kid the key set does not hold.
var errAttestNrasKeyUnknown = errors.New("a token signed under a key the set does not hold")

// The key of id, once its chain ends at a root the policy pins at now (the file header's keys row).
func (self *attestNrasKeySet) verifiedKey(id string, policy *ComputePolicy, now time.Time) (*ecdsa.PublicKey, error) {
	index := slices.IndexFunc(self.keys, func(key *attestNrasKey) bool { return key.id == id })
	if index < 0 {
		return nil, errAttestNrasKeyUnknown
	}
	key := self.keys[index]
	leaf := key.chain[0]
	leafKey, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !leafKey.Equal(key.public) {
		return nil, errors.New("a key whose certificate holds another key")
	}
	roots := x509.NewCertPool()
	intermediates := x509.NewCertPool()
	pinned := false
	for _, certificate := range key.chain[1:] {
		if attestCertificatePinned(certificate, policy.Roots.NvidiaNras) {
			roots.AddCert(certificate)
			pinned = true
		} else {
			intermediates.AddCert(certificate)
		}
	}
	if !pinned {
		return nil, errors.New("a key whose chain ends at no root the policy pins for NRAS")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, fmt.Errorf("a key whose chain does not verify to the pinned root: %w", err)
	}
	return key.public, nil
}

// What attestVerifyNrasToken checks an answer against.
type attestNrasTokenArgs struct {
	// The route that answered, the claims version it was asked for and how many devices.
	Leg     *attestNrasLeg
	Version string
	Count   int
	// NRAS's answer as received.
	Answer []byte
	Keys   *attestNrasKeySet
	// The newest verified policy: the NRAS root and the revoked GPU serials.
	Policy *ComputePolicy
	// The nonce the evidence answers.
	Nonce    []byte
	Now      time.Time
	Settings *AttestSettings
}

// Verifies NRAS's answer (the file header's answer, platform, device and count rows): each device's claims, in order, or
// an error naming every check of a device that failed.
func attestVerifyNrasToken(args *attestNrasTokenArgs) ([]*AttestGpuClaims, error) {
	var answer []json.RawMessage
	if err := attestJsonOne(args.Answer, &answer); err != nil || len(answer) != 2 {
		return nil, errors.New("not NRAS's answer: two elements")
	}
	var platform []string
	if err := json.Unmarshal(answer[0], &platform); err != nil || len(platform) != 2 || platform[0] != attestNrasTokenKind {
		return nil, errors.New("not NRAS's answer: no platform token")
	}
	tokens := map[string]string{}
	if err := json.Unmarshal(answer[1], &tokens); err != nil {
		return nil, fmt.Errorf("not NRAS's answer: no %s tokens", args.Leg.device)
	}
	if len(tokens) != args.Count || args.Settings.GpuMaxCount < args.Count {
		return nil, fmt.Errorf("%d %s tokens, where the evidence is of %d", len(tokens), args.Leg.device, args.Count)
	}

	claims, err := attestNrasJws(platform[1], args)
	if err != nil {
		return nil, fmt.Errorf("the platform token: %w", err)
	}
	if !attestNrasClaimIs(claims, attestNrasClaimOverallResult, true) {
		return nil, errors.New("the platform token's overall result is not true")
	}
	if !attestNrasClaimIs(claims, attestNrasClaimVersion, args.Version) {
		return nil, fmt.Errorf("the platform token is not of claims version %s", args.Version)
	}
	submodules := map[string][]json.RawMessage{}
	if raw, ok := claims[attestNrasClaimSubmodules]; !ok || json.Unmarshal(raw, &submodules) != nil || len(submodules) != args.Count {
		return nil, errors.New("the platform token names other devices than the answer carries")
	}

	devices := []*AttestGpuClaims{}
	failures := []error{}
	serials := map[string]string{}
	for index := range args.Count {
		name := args.Leg.prefix + strconv.Itoa(index)
		token, ok := tokens[name]
		if !ok {
			failures = append(failures, fmt.Errorf("%s: no token", name))
			continue
		}
		digest := sha256.Sum256([]byte(token))
		if !attestNrasSubmoduleNames(submodules[name], digest) {
			failures = append(failures, fmt.Errorf("%s: its token is not the one the platform token names", name))
			continue
		}
		deviceClaims, err := attestNrasJws(token, args)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", name, err))
			continue
		}
		device, err := attestNrasDevice(deviceClaims, index, args)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", name, err))
			continue
		}
		if first, seen := serials[device.Serial]; seen {
			failures = append(failures, fmt.Errorf("%s: the serial %s already gave, so one %s stands there twice", name, first, args.Leg.device))
			continue
		}
		serials[device.Serial] = name
		devices = append(devices, device)
	}
	if 0 < len(failures) {
		return nil, errors.Join(failures...)
	}
	return devices, nil
}

// One device's token (the file header's device row): its claims, or every failed claim named.
func attestNrasDevice(claims map[string]json.RawMessage, index int, args *attestNrasTokenArgs) (*AttestGpuClaims, error) {
	failed := []string{}
	if !attestNrasClaimIs(claims, attestNrasClaimMeasurements, attestNrasMeasurementsSuccess) {
		failed = append(failed, attestNrasClaimMeasurements)
	}
	for _, name := range args.Leg.trueClaims {
		if !attestNrasClaimIs(claims, name, true) {
			failed = append(failed, name)
		}
	}
	for _, name := range args.Leg.chainClaims {
		chain := map[string]json.RawMessage{}
		if raw, ok := claims[name]; !ok || json.Unmarshal(raw, &chain) != nil ||
			!attestNrasClaimIs(chain, attestNrasClaimCertStatus, attestNrasCertValid) || !attestNrasClaimIs(chain, attestNrasClaimOcspStatus, attestNrasOcspGood) ||
			args.Version == attestNrasClaimsVersionHeaded && !(attestNrasClaimIs(chain, attestNrasClaimOcspValid, true) && attestNrasClaimIs(chain, attestNrasClaimOcspFresh, true)) {
			failed = append(failed, name)
		}
	}
	if args.Version == attestNrasClaimsVersionHeaded && !attestNrasClaimIs(claims, attestNrasClaimGpuVersion, args.Version) {
		failed = append(failed, attestNrasClaimGpuVersion)
	}
	if !attestNrasClaimIs(claims, attestNrasClaimDebug, attestNrasDebugDisabled) {
		failed = append(failed, attestNrasClaimDebug)
	}
	if raw, ok := claims[attestNrasClaimWarning]; ok && string(bytes.TrimSpace(raw)) != "null" {
		failed = append(failed, attestNrasClaimWarning)
	}
	serial := attestNrasClaimString(claims, attestNrasClaimSerial)
	switch {
	case serial == "":
		failed = append(failed, attestNrasClaimSerial)
	case args.Policy.GpuSerialRevoked(serial):
		failed = append(failed, "revoked serial")
	}
	if 0 < len(failed) {
		return nil, fmt.Errorf("refused at %s", strings.Join(failed, ", "))
	}
	// the certificate's name of the chip in some versions of the token, its first word in others
	chip, _, _ := strings.Cut(attestNrasClaimString(claims, attestNrasClaimChip), " ")
	return &AttestGpuClaims{
		Index:         index,
		Serial:        serial,
		DriverVersion: attestNrasClaimString(claims, args.Leg.driverClaim),
		VbiosVersion:  attestNrasClaimString(claims, args.Leg.biosClaim),
		chip:          chip,
	}, nil
}

// Whether a submodule entry, ["DIGEST", ["SHA-256", hex]], names digest.
func attestNrasSubmoduleNames(entry []json.RawMessage, digest [sha256.Size]byte) bool {
	if len(entry) != 2 {
		return false
	}
	kind := ""
	pair := []string{}
	if json.Unmarshal(entry[0], &kind) != nil || kind != attestNrasDigestKind || json.Unmarshal(entry[1], &pair) != nil || len(pair) != 2 {
		return false
	}
	return pair[0] == attestNrasDigestSha256 && pair[1] == hex.EncodeToString(digest[:])
}

// One compact JWS under a key of the set that chains to the pinned root, with the rules every NRAS token keeps: ES384,
// iss, the nonce and the time. Its claims, or why not.
func attestNrasJws(token string, args *attestNrasTokenArgs) (map[string]json.RawMessage, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a compact JWS")
	}
	header := &struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}{}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || attestJsonOne(headerBytes, header) != nil {
		return nil, errors.New("a header that does not decode")
	}
	if header.Alg != attestNrasAlgorithm {
		return nil, fmt.Errorf("signed with %q, where NRAS signs %s", header.Alg, attestNrasAlgorithm)
	}
	key, err := args.Keys.verifiedKey(header.Kid, args.Policy, args.Now)
	if err != nil {
		return nil, err
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(signature) != attestNrasSignatureByteCount {
		return nil, fmt.Errorf("a signature that is not ES384's %d bytes", attestNrasSignatureByteCount)
	}
	digest := sha512.Sum384([]byte(parts[0] + "." + parts[1]))
	r := new(big.Int).SetBytes(signature[:attestNrasCoordinateByteCount])
	s := new(big.Int).SetBytes(signature[attestNrasCoordinateByteCount:])
	if !ecdsa.Verify(key, digest[:], r, s) {
		return nil, errors.New("a signature that does not verify under the pinned chain's key")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("a payload that does not decode")
	}
	claims := map[string]json.RawMessage{}
	if err := attestJsonOne(payload, &claims); err != nil {
		return nil, errors.New("claims that do not decode")
	}
	if attestNrasClaimString(claims, attestNrasClaimIssuer) != args.Settings.NrasIssuer {
		return nil, errors.New("another issuer than NRAS")
	}
	if attestNrasClaimString(claims, attestNrasClaimNonce) != hex.EncodeToString(args.Nonce) {
		return nil, errors.New("another nonce than the evidence answers")
	}
	skew := args.Settings.NrasClockSkew
	expires, ok := attestNrasClaimTime(claims, attestNrasClaimExpires)
	if !ok || !args.Now.Before(expires.Add(skew)) {
		return nil, errors.New("expired, or no expiry")
	}
	for _, name := range []string{attestNrasClaimIssuedAt, attestNrasClaimNotBefore} {
		if at, ok := attestNrasClaimTime(claims, name); ok && args.Now.Add(skew).Before(at) {
			return nil, fmt.Errorf("its %s ahead of this device's clock", name)
		}
	}
	return claims, nil
}

// Whether claim name holds exactly want: a bool or a string.
func attestNrasClaimIs[T bool | string](claims map[string]json.RawMessage, name string, want T) bool {
	raw, ok := claims[name]
	if !ok {
		return false
	}
	var value T
	return json.Unmarshal(raw, &value) == nil && value == want
}

// Claim name as a string, empty where it is none.
func attestNrasClaimString(claims map[string]json.RawMessage, name string) string {
	value := ""
	if raw, ok := claims[name]; ok && json.Unmarshal(raw, &value) == nil {
		return value
	}
	return ""
}

// Claim name as a NumericDate, whole seconds.
func attestNrasClaimTime(claims map[string]json.RawMessage, name string) (time.Time, bool) {
	raw, ok := claims[name]
	if !ok {
		return time.Time{}, false
	}
	var seconds int64
	if json.Unmarshal(raw, &seconds) != nil || seconds <= 0 {
		return time.Time{}, false
	}
	return time.Unix(seconds, 0), true
}
