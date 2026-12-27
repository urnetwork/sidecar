//go:build !ios_extension && !sidecar_http

// Chutes' per-instance evidence, scheme chutes-e2e-v1 (DESIGN-COMPUTE §5.3's wrapper, §5.5; R-ATTEST-1, R-ATTEST-2,
// R-PROV-2, D-ATTEST-3, D-ATTEST-6, IC-1; ATTEST-M15-01). The device reads GET <ChutesEvidenceUrl>/chutes/<chute_id>/
// evidence?nonce=<64 hex> itself, for the chute_id the newest verified policy binds to the catalog model, over its own
// TLS through the evidence tunnel (§5.7), which the broker relays byte for byte and cannot read or alter; it uses only
// instance ids in that answer, and never takes an instance or a key from the broker without the evidence that binds it
// (the relay gap teep documented). Each instance's entry is checked:
//
//	certificate     the per-VM certificate chains to Chutes' VM root CA, a certificate of the entry's chain whose SHA-256
//	                the provider's roots in the policy pin (sek8s-vm-root-ca), each within its validity; its key is RSA
//	                of ChutesRsaMinBitCount bits or more
//	body_signature  the RSA PKCS #1 v1.5 signature over the attested body, SHA-256, verifies under that certificate
//	body            the attested body carries this device's nonce, and its quote is the entry's quote
//
// and then the front door (attest_verifier.go) verifies the body's TDX quote (ATTEST-M14-01) with REPORTDATA[0:32] =
// SHA-256(nonce_hex ‖ e2e_pubkey_b64) for the E2E key the broker's prepare gave and REPORTDATA[32:64] = SHA-256 of the
// certificate's SPKI, and the body's GPU evidence through NRAS (attest_nras.go).
//
// The answer's shape, as research_notes' chutes_sn64.md recorded it on 2026-11-23: evidence[], each entry's
// instance_id, tee_type, quote, gpu_evidence, certificate, signature and attested_body, beside failed_instance_ids and
// excluded_instance_ids. Readings where the record gives no encoding, each refusing on doubt: quote, signature and
// attested_body in standard base64; certificate in PEM, the leaf first, carrying the root its chain ends at; the
// attested body JSON, {"evidence": {"tdx_quote": base64, "nvtrust_evidence": [{"evidence", "certificate"}, ...]},
// "nonce": hex}; and the signature over the attested body's bytes as decoded, as the attestation proxy's X-Signature
// signs the body it relays. Members the device does not read are ignored, since the answer is Chutes' API, not
// URnetwork's format; every member it reads is required at its type. Only tee_type tdx is read: Chutes' SEV-SNP
// evidence, announced and not yet served (§4.4), is refused until its body is known.
//
// The whole path is disabled until G-PROV-chutes (QD-1233, compute-plan-adapters-before-commitment): the production
// policy lists no Chutes profile, so no user's device passes Chutes' evidence before the gate, and nothing here has
// been run against the live API.
//
// Everything here is safe for concurrent use; a parsed answer is read-only.

package sidecar

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"
)

// Chutes' tee_type words this build reads: identifiers of Chutes' API.
const attestChutesTeeTypeTdx = "tdx"

// What refused Chutes' answer before any instance's checks: not the shape this file reads, past its bounds, or an
// answer the device could not read.
var ErrAttestChutesEvidence = errors.New("chutes evidence refused")

// What the device reads an evidence host through: its own TLS, inside the evidence tunnel (AttestTunnel.DialTls), so
// the provider sees URnetwork's address and the broker only bytes. Implementations are safe for concurrent use.
type attestTlsDialer interface {
	DialTls(ctx context.Context, address string) (*tls.Conn, error)
}

// Chutes' evidence answer for one chute, as the device read it (the file header). Read-only once parsed.
type AttestChutesEvidence struct {
	// The chute the device asked for, the policy's provider model id for the model; empty for the broker's beacon
	// fetch, whose evidence names no chute (§5.6).
	ChuteId string
	// Each instance's entry, in the answer's order.
	Instances []*AttestChutesInstance
	// What Chutes reported it could not attest or left out, kept for the caller's message.
	FailedInstanceIds   []string
	ExcludedInstanceIds []string
}

// The entry of instance id, or nil where the answer has none.
func (self *AttestChutesEvidence) Instance(id string) *AttestChutesInstance {
	for _, instance := range self.Instances {
		if instance.InstanceId == id {
			return instance
		}
	}
	return nil
}

// Every instance id the answer holds, in its order.
func (self *AttestChutesEvidence) InstanceIds() []string {
	ids := make([]string, 0, len(self.Instances))
	for _, instance := range self.Instances {
		ids = append(ids, instance.InstanceId)
	}
	return ids
}

// One instance's entry. Read-only once parsed.
type AttestChutesInstance struct {
	InstanceId string
	// tdx.
	Cpu string
	// The quote the signed body carries.
	Quote []byte
	// The per-VM certificate chain, leaf first.
	Certificates []*x509.Certificate
	// The RSA signature over AttestedBody.
	Signature []byte
	// The body as signed, decoded.
	AttestedBody []byte
	// The nonce the signed body carries, as written.
	BodyNonce string
	// The quote outside the body, where the entry carries one, which must be the body's.
	AnswerQuote []byte
	// The GPUs' evidence the signed body carries, nil for none, an empty list included.
	Gpus *AttestGpuEvidence
}

// The answer's JSON, as far as the device reads it.
type attestChutesAnswerJson struct {
	Evidence            []json.RawMessage `json:"evidence"`
	FailedInstanceIds   []string          `json:"failed_instance_ids"`
	ExcludedInstanceIds []string          `json:"excluded_instance_ids"`
}

// One entry's JSON.
type attestChutesInstanceJson struct {
	InstanceId   *string `json:"instance_id"`
	TeeType      *string `json:"tee_type"`
	Quote        *string `json:"quote"`
	Certificate  *string `json:"certificate"`
	Signature    *string `json:"signature"`
	AttestedBody *string `json:"attested_body"`
}

// The attested body's JSON.
type attestChutesBodyJson struct {
	Evidence *struct {
		TdxQuote        *string           `json:"tdx_quote"`
		NvtrustEvidence []json.RawMessage `json:"nvtrust_evidence"`
	} `json:"evidence"`
	Nonce *string `json:"nonce"`
}

// One GPU's evidence in the body.
type attestChutesGpuJson struct {
	Evidence    *string `json:"evidence"`
	Certificate *string `json:"certificate"`
}

// Parses Chutes' answer for chuteId (empty for a beacon fetch) within settings' bounds: every entry or none.
func ParseAttestChutesEvidence(document []byte, chuteId string, settings *AttestSettings) (*AttestChutesEvidence, error) {
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	refuse := func(format string, args ...any) (*AttestChutesEvidence, error) {
		return nil, fmt.Errorf("%w: %s", ErrAttestChutesEvidence, fmt.Sprintf(format, args...))
	}
	if len(document) == 0 || settings.ChutesEvidenceMaxByteCount < len(document) {
		return refuse("an answer of %d bytes, where at most %d are read", len(document), settings.ChutesEvidenceMaxByteCount)
	}
	answer := &attestChutesAnswerJson{}
	if err := attestJsonOne(document, answer); err != nil {
		return refuse("not an evidence answer: %s", err)
	}
	if answer.Evidence == nil {
		return refuse("no evidence list")
	}
	if settings.ChutesEvidenceInstanceMaxCount < len(answer.Evidence) {
		return refuse("%d instances, where at most %d are read", len(answer.Evidence), settings.ChutesEvidenceInstanceMaxCount)
	}
	evidence := &AttestChutesEvidence{
		ChuteId:             chuteId,
		FailedInstanceIds:   answer.FailedInstanceIds,
		ExcludedInstanceIds: answer.ExcludedInstanceIds,
	}
	for i, raw := range answer.Evidence {
		instance, err := parseAttestChutesInstance(raw, settings)
		if err != nil {
			return refuse("entry %d: %s", i, err)
		}
		if evidence.Instance(instance.InstanceId) != nil {
			return refuse("instance %q listed twice", instance.InstanceId)
		}
		evidence.Instances = append(evidence.Instances, instance)
	}
	return evidence, nil
}

// Parses one instance's evidence as the broker's beacon fetch relays it (ComputeProvider.Evidence's document): Chutes'
// per-instance answer, either one entry or an answer of exactly one, which names no chute (§5.6).
func ParseAttestChutesInstanceEvidence(document []byte, settings *AttestSettings) (*AttestChutesEvidence, error) {
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	probe := map[string]json.RawMessage{}
	if len(document) == 0 || settings.ChutesEvidenceMaxByteCount < len(document) || json.Unmarshal(document, &probe) != nil {
		return nil, fmt.Errorf("%w: not one instance's evidence", ErrAttestChutesEvidence)
	}
	if _, listed := probe["evidence"]; listed {
		evidence, err := ParseAttestChutesEvidence(document, "", settings)
		if err != nil {
			return nil, err
		}
		if len(evidence.Instances) != 1 {
			return nil, fmt.Errorf("%w: %d instances in one instance's evidence", ErrAttestChutesEvidence, len(evidence.Instances))
		}
		return evidence, nil
	}
	instance, err := parseAttestChutesInstance(document, settings)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrAttestChutesEvidence, err)
	}
	return &AttestChutesEvidence{Instances: []*AttestChutesInstance{instance}}, nil
}

// One entry, its signed body decoded and read.
func parseAttestChutesInstance(raw []byte, settings *AttestSettings) (*AttestChutesInstance, error) {
	entry := &attestChutesInstanceJson{}
	if err := attestJsonOne(raw, entry); err != nil {
		return nil, err
	}
	if entry.InstanceId == nil || *entry.InstanceId == "" || settings.ChutesInstanceIdMaxByteCount < len(*entry.InstanceId) {
		return nil, errors.New("no instance id, or one past its bound")
	}
	if entry.TeeType == nil || entry.Certificate == nil || entry.Signature == nil || entry.AttestedBody == nil {
		return nil, fmt.Errorf("instance %q: a member missing", *entry.InstanceId)
	}
	if *entry.TeeType != attestChutesTeeTypeTdx {
		return nil, fmt.Errorf("instance %q: tee_type %q, which this build does not read", *entry.InstanceId, *entry.TeeType)
	}
	instance := &AttestChutesInstance{InstanceId: *entry.InstanceId, Cpu: ComputePolicyCpuTdx}
	var err error
	if instance.Signature, err = base64.StdEncoding.DecodeString(*entry.Signature); err != nil {
		return nil, fmt.Errorf("instance %q: its signature is not base64", instance.InstanceId)
	}
	if instance.AttestedBody, err = base64.StdEncoding.DecodeString(*entry.AttestedBody); err != nil {
		return nil, fmt.Errorf("instance %q: its attested body is not base64", instance.InstanceId)
	}
	if entry.Quote != nil {
		if instance.AnswerQuote, err = base64.StdEncoding.DecodeString(*entry.Quote); err != nil {
			return nil, fmt.Errorf("instance %q: its quote is not base64", instance.InstanceId)
		}
	}
	if settings.ChutesCertificateMaxByteCount < len(*entry.Certificate) {
		return nil, fmt.Errorf("instance %q: a certificate past %d bytes", instance.InstanceId, settings.ChutesCertificateMaxByteCount)
	}
	rest := []byte(*entry.Certificate)
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("instance %q: a PEM block that is no certificate", instance.InstanceId)
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("instance %q: a certificate that does not parse", instance.InstanceId)
		}
		instance.Certificates = append(instance.Certificates, certificate)
	}
	if len(instance.Certificates) == 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("instance %q: its certificate is not PEM certificates alone", instance.InstanceId)
	}

	body := &attestChutesBodyJson{}
	if err := attestJsonOne(instance.AttestedBody, body); err != nil {
		return nil, fmt.Errorf("instance %q: its attested body: %s", instance.InstanceId, err)
	}
	if body.Nonce == nil || body.Evidence == nil || body.Evidence.TdxQuote == nil {
		return nil, fmt.Errorf("instance %q: its attested body lacks the nonce or the quote", instance.InstanceId)
	}
	instance.BodyNonce = *body.Nonce
	if instance.Quote, err = base64.StdEncoding.DecodeString(*body.Evidence.TdxQuote); err != nil {
		return nil, fmt.Errorf("instance %q: the body's quote is not base64", instance.InstanceId)
	}
	if 0 < len(body.Evidence.NvtrustEvidence) {
		if settings.GpuMaxCount < len(body.Evidence.NvtrustEvidence) {
			return nil, fmt.Errorf("instance %q: %d GPUs, where at most %d are read", instance.InstanceId, len(body.Evidence.NvtrustEvidence), settings.GpuMaxCount)
		}
		gpus := &AttestGpuEvidence{}
		for _, raw := range body.Evidence.NvtrustEvidence {
			gpu := &attestChutesGpuJson{}
			if err := attestJsonOne(raw, gpu); err != nil || gpu.Evidence == nil || gpu.Certificate == nil || *gpu.Evidence == "" || *gpu.Certificate == "" {
				return nil, fmt.Errorf("instance %q: a GPU's evidence or certificate missing", instance.InstanceId)
			}
			gpus.Items = append(gpus.Items, &AttestGpuEvidenceItem{Evidence: *gpu.Evidence, Certificate: *gpu.Certificate})
		}
		instance.Gpus = gpus
	}
	return instance, nil
}

// One JSON value into target, the answers' of Chutes and NRAS: exactly one, nothing after it.
func attestJsonOne(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the value")
	}
	return nil
}

// What attestVerifyChutesInstance checks one entry against.
type attestChutesArgs struct {
	Instance *AttestChutesInstance
	// The TEE provider the policy names for the model, whose roots pin Chutes' VM root CA.
	Provider *ComputePolicyProvider
	// The nonce the device asked with, or the beacon nonce it derived.
	Nonce []byte
	// This device's time.
	Now      time.Time
	Settings *AttestSettings
}

// The wrapper's checks of one entry (the file header): the certificate's SPKI hash, which REPORTDATA[32:64] must equal,
// or every failure among the certificate, the body's signature and the body. The certificate's checks and the body's
// run whatever the other found, so a refusal names each.
func attestVerifyChutesInstance(args *attestChutesArgs) ([sha256.Size]byte, []*AttestFailure) {
	failures := []*AttestFailure{}
	fail := func(check string, format string, values ...any) {
		failures = append(failures, &AttestFailure{Check: check, Err: fmt.Errorf(format, values...)})
	}
	instance := args.Instance
	leaf := instance.Certificates[0]
	spkiSha256 := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)

	// the chain, to a root the provider's pins name, at this device's time
	roots := x509.NewCertPool()
	intermediates := x509.NewCertPool()
	pinned := false
	for _, certificate := range instance.Certificates[1:] {
		if attestCertificatePinned(certificate, attestChutesRootPins(args.Provider)) {
			roots.AddCert(certificate)
			pinned = true
		} else {
			intermediates.AddCert(certificate)
		}
	}
	key, rsaKey := leaf.PublicKey.(*rsa.PublicKey)
	switch {
	case !pinned:
		fail(AttestCheckCertificate, "the certificate's chain carries no root the policy pins for %s", args.Provider.Id)
	default:
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			CurrentTime:   args.Now,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}); err != nil {
			fail(AttestCheckCertificate, "the certificate does not chain to the pinned VM root: %s", err)
		}
	}
	if !rsaKey || key.N.BitLen() < args.Settings.ChutesRsaMinBitCount {
		fail(AttestCheckCertificate, "the certificate's key is not RSA of %d bits or more", args.Settings.ChutesRsaMinBitCount)
	} else {
		digest := sha256.Sum256(instance.AttestedBody)
		if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], instance.Signature); err != nil {
			fail(AttestCheckBodySignature, "the signature over the attested body does not verify under the certificate")
		}
	}

	// the body: this device's nonce, and the quote verified the answer's
	if instance.BodyNonce != hex.EncodeToString(args.Nonce) {
		fail(AttestCheckBody, "the attested body carries another nonce than this device's")
	}
	if instance.AnswerQuote != nil && !bytes.Equal(instance.AnswerQuote, instance.Quote) {
		fail(AttestCheckBody, "the answer's quote is not the one its signed body carries")
	}
	return spkiSha256, failures
}

// The SHA-256 pins of the provider's own roots (§5.4's providers line), sek8s-vm-root-ca's among them.
func attestChutesRootPins(provider *ComputePolicyProvider) []string {
	pins := []string{}
	for _, root := range provider.Roots {
		pins = append(pins, root.Sha256)
	}
	return pins
}

// Reads Chutes' evidence for the model's chute with nonce, over this device's own TLS through dialer (the file header):
// the chute is the one the newest verified policy pins for model under provider, never one a server names.
func (self *AttestVerifier) ReadChutesEvidence(ctx context.Context, providerId string, model string, nonce []byte) (*AttestChutesEvidence, error) {
	if self.dialer == nil {
		return nil, fmt.Errorf("%w: this verifier has no evidence tunnel", ErrAttestChutesEvidence)
	}
	policy, err := self.policy()
	if err != nil || policy == nil {
		return nil, fmt.Errorf("%w: no current compute policy", ErrAttestChutesEvidence)
	}
	provider := policy.Provider(providerId)
	if provider == nil || !slices.Contains(provider.Schemes, string(AttestSchemeChutesE2e)) {
		return nil, fmt.Errorf("%w: the policy gives %q no chutes-e2e-v1", ErrAttestChutesEvidence, providerId)
	}
	chuteId := provider.ProviderModelId(model)
	if chuteId == "" {
		return nil, fmt.Errorf("%w: the policy pins no chute for model %q", ErrAttestChutesEvidence, model)
	}
	if len(nonce) != self.settings.NonceByteCount {
		return nil, fmt.Errorf("%w: a nonce of %d bytes, where the device draws %d", ErrAttestChutesEvidence, len(nonce), self.settings.NonceByteCount)
	}
	base, err := url.Parse(self.settings.ChutesEvidenceUrl)
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return nil, fmt.Errorf("%w: no https evidence url in the settings", ErrAttestChutesEvidence)
	}
	target := base.JoinPath("chutes", chuteId, "evidence")
	target.RawQuery = url.Values{"nonce": []string{hex.EncodeToString(nonce)}}.Encode()
	document, err := attestTunnelGet(ctx, self.dialer, target.String(), self.settings.ChutesEvidenceTimeout, self.settings.ChutesEvidenceMaxByteCount)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAttestChutesEvidence, err)
	}
	return ParseAttestChutesEvidence(document, chuteId, self.settings)
}

// An HTTP/1.1 client whose every connection is dialer's own TLS, inside the evidence tunnel: no redirect followed, no
// connection kept, no proxy, no Origin header.
func attestTunnelHttpClient(dialer attestTlsDialer) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialTLSContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
				return dialer.DialTls(ctx, address)
			},
			Proxy:             nil,
			DisableKeepAlives: true,
		},
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// GETs target through dialer within timeout (non-positive: the caller's context alone), answering the body of a 200
// of at most maxByteCount bytes.
func attestTunnelGet(ctx context.Context, dialer attestTlsDialer, target string, timeout time.Duration, maxByteCount int) ([]byte, error) {
	request, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	return attestTunnelDo(ctx, dialer, request, timeout, maxByteCount)
}

// An answer other than a 200 from a host inside the evidence tunnel, with the time it asks the device to wait, zero for
// none.
type attestHostRefusal struct {
	status     int
	retryAfter time.Duration
}

// The status alone, never the body, which the host writes.
func (self *attestHostRefusal) Error() string {
	return fmt.Sprintf("the host answered %d", self.status)
}

// Sends request through dialer within timeout, answering the body of a 200 of at most maxByteCount bytes and any
// other answer as an *attestHostRefusal.
func attestTunnelDo(ctx context.Context, dialer attestTlsDialer, request *http.Request, timeout time.Duration, maxByteCount int) ([]byte, error) {
	if 0 < timeout {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	response, err := attestTunnelHttpClient(dialer).Do(request.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		refusal := &attestHostRefusal{status: response.StatusCode}
		// a count no duration holds names no time
		if seconds, err := strconv.ParseInt(response.Header.Get("Retry-After"), 10, 64); err == nil && 0 < seconds &&
			seconds <= math.MaxInt64/int64(time.Second) {
			refusal.retryAfter = time.Duration(seconds) * time.Second
		}
		return nil, refusal
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(maxByteCount)+1))
	if err != nil {
		return nil, err
	}
	if maxByteCount < len(body) {
		return nil, fmt.Errorf("an answer past %d bytes", maxByteCount)
	}
	return body, nil
}
