//go:build !ios_extension && !sidecar_http

// Chutes' per-instance evidence, scheme chutes-e2e-v1 (DESIGN-COMPUTE §5.3's wrapper, §5.5; R-ATTEST-1, R-ATTEST-2,
// R-PROV-2, D-ATTEST-3, D-ATTEST-6, IC-1; ATTEST-M15-01). The device reads GET <ChutesEvidenceUrl>/chutes/<chute_id>/
// evidence?nonce=<64 hex> itself, for the chute_id the newest verified policy binds to the catalog model, over its own
// TLS through the evidence tunnel (§5.7), which the broker relays byte for byte and cannot read or alter; it uses only
// instance ids in that answer, and never takes an instance or a key from the broker without the evidence that binds it
// (the relay gap teep documented). Each instance's entry is checked:
//
//	certificate     the per-VM certificate's key is RSA of ChutesRsaMinBitCount bits or more
//	body_signature  the RSA PKCS #1 v1.5 signature over the attested body, SHA-256, verifies under that certificate
//	body            the attested body carries this device's nonce, and its quote is the entry's quote
//	model           the body's workload names the chute that the policy pins for the model
//
// and then the front door (attest_verifier.go) verifies the body's TDX quote (ATTEST-M14-01) with REPORTDATA[0:32] over
// n, the container's image, the chute, its launch configuration and the two texts of GPU and NVSwitch evidence
// (attest_scheme.go), n = SHA-256(nonce_hex ‖ e2e_pubkey_b64) for the E2E key the broker's prepare gave, and
// REPORTDATA[32:64] = SHA-256 of the certificate's SPKI; and the body's GPU evidence, whose reports answer n
// (attest_gpu_report.go), through NRAS (attest_nras.go).
//
// The answer's shape is the one of Chutes' machine image 1.6.0 and later, by its public source (chutesai/sek8s,
// docs/tee-verification.md) and an answer recorded on 2026-12-18 (chutesai/chutes-attest, tests/assets): evidence[], each
// entry's instance_id, tee_type, quote, certificate, signature and attested_body, beside failed_instance_ids and
// excluded_instance_ids. Quote, certificate, signature and attested_body are standard base64, the certificate one in DER.
// The attested body is JSON, {"evidence": {"quote": base64, "gpu_evidence": text, "nvswitch_evidence": text, "workload":
// {"image_digest": "sha256:<hex>", "chute_id", "config_id"}}, "nonce": hex}, each evidence text a JSON list of
// {"evidence", "certificate"}, [] for none. The entry repeats the body's members outside the signature; they are not
// read. Members the device does not know are ignored, since the answer is Chutes' API, not URnetwork's format; every
// member it reads is required at its type. An image before 1.6.0 gives no workload and is refused: its quote covers
// neither the chute nor the GPUs. Only tee_type tdx is read: Chutes' SEV-SNP evidence is refused (owner decision 1685).
//
// The certificate. Chutes' machines make a CA of their own at every start, delete its key and send one certificate alone
// (chutesai/sek8s, docs/specs/root-ca.md), so there is no root that a policy could pin (owner decision 1704). What makes
// the certificate the machine's is the quote: the processor signed the hash of its key for this device's nonce, and the
// measurements are of the software that made it. Its issuer and its dates say nothing beside that and are not read.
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
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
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
	// The per-VM certificate, unverified until the quote's hash of its key is.
	Certificate *x509.Certificate
	// The RSA signature over AttestedBody.
	Signature []byte
	// The body as signed, decoded.
	AttestedBody []byte
	// The nonce the signed body carries, as written.
	BodyNonce string
	// What the quote covers beside the session: the container's image, the chute, its configuration and the evidence.
	Workload *AttestChutesWorkload
	// The quote outside the body, where the entry carries one, which must be the body's.
	AnswerQuote []byte
	// The GPUs' and NVSwitches' evidence, read from the workload's texts; nil where the machine gave no GPU's.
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
		Quote            *string `json:"quote"`
		GpuEvidence      *string `json:"gpu_evidence"`
		NvswitchEvidence *string `json:"nvswitch_evidence"`
		Workload         *struct {
			ImageDigest *string `json:"image_digest"`
			ChuteId     *string `json:"chute_id"`
			ConfigId    *string `json:"config_id"`
		} `json:"workload"`
	} `json:"evidence"`
	Nonce *string `json:"nonce"`
}

// One GPU's or NVSwitch's evidence in the body.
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
	if instance.Certificate, err = parseAttestChutesCertificate(*entry.Certificate); err != nil {
		return nil, fmt.Errorf("instance %q: %w", instance.InstanceId, err)
	}

	body := &attestChutesBodyJson{}
	if err := attestJsonOne(instance.AttestedBody, body); err != nil {
		return nil, fmt.Errorf("instance %q: its attested body: %s", instance.InstanceId, err)
	}
	if body.Nonce == nil || body.Evidence == nil || body.Evidence.Quote == nil {
		return nil, fmt.Errorf("instance %q: its attested body lacks the nonce or the quote", instance.InstanceId)
	}
	instance.BodyNonce = *body.Nonce
	if instance.Quote, err = base64.StdEncoding.DecodeString(*body.Evidence.Quote); err != nil {
		return nil, fmt.Errorf("instance %q: the body's quote is not base64", instance.InstanceId)
	}
	workload := body.Evidence.Workload
	if workload == nil || body.Evidence.GpuEvidence == nil || body.Evidence.NvswitchEvidence == nil {
		return nil, fmt.Errorf("instance %q: its proof covers neither its model nor its GPUs, as those of Chutes' machine images before 1.6.0", instance.InstanceId)
	}
	if workload.ImageDigest == nil || workload.ChuteId == nil || workload.ConfigId == nil || *workload.ChuteId == "" || *workload.ConfigId == "" ||
		settings.ChutesInstanceIdMaxByteCount < len(*workload.ChuteId) || settings.ChutesInstanceIdMaxByteCount < len(*workload.ConfigId) {
		return nil, fmt.Errorf("instance %q: its workload lacks the image, the chute or the configuration, or one is past its bound", instance.InstanceId)
	}
	imageHex, named := strings.CutPrefix(*workload.ImageDigest, "sha256:")
	image, err := hex.DecodeString(imageHex)
	if !named || err != nil || len(image) != sha256.Size {
		return nil, fmt.Errorf("instance %q: its image is not named by a SHA-256", instance.InstanceId)
	}
	instance.Workload = &AttestChutesWorkload{
		ImageSha256:      [sha256.Size]byte(image),
		ChuteId:          *workload.ChuteId,
		ConfigId:         *workload.ConfigId,
		GpuEvidence:      *body.Evidence.GpuEvidence,
		NvswitchEvidence: *body.Evidence.NvswitchEvidence,
	}
	if instance.Gpus, err = instance.Workload.gpus(settings); err != nil {
		return nil, fmt.Errorf("instance %q: %w", instance.InstanceId, err)
	}
	return instance, nil
}

// The certificate that an entry carries, one in DER, in base64.
func parseAttestChutesCertificate(text string) (*x509.Certificate, error) {
	der, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return nil, errors.New("its certificate is not base64")
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, errors.New("its certificate does not parse")
	}
	return certificate, nil
}

// The GPUs' and NVSwitches' evidence in the texts that the quote covers, nil where they list no GPU.
func (self *AttestChutesWorkload) gpus(settings *AttestSettings) (*AttestGpuEvidence, error) {
	read := func(kind string, text string) ([]*AttestGpuEvidenceItem, error) {
		listed := []*attestChutesGpuJson{}
		if err := attestJsonOne([]byte(text), &listed); err != nil || listed == nil {
			return nil, fmt.Errorf("its %s evidence is not a list", kind)
		}
		if settings.GpuMaxCount < len(listed) {
			return nil, fmt.Errorf("%d %ss, where at most %d are read", len(listed), kind, settings.GpuMaxCount)
		}
		items := []*AttestGpuEvidenceItem{}
		for _, device := range listed {
			if device == nil || device.Evidence == nil || device.Certificate == nil || *device.Evidence == "" || *device.Certificate == "" {
				return nil, fmt.Errorf("a %s's evidence or certificate missing", kind)
			}
			items = append(items, &AttestGpuEvidenceItem{Evidence: *device.Evidence, Certificate: *device.Certificate})
		}
		return items, nil
	}
	gpus, err := read("GPU", self.GpuEvidence)
	if err != nil {
		return nil, err
	}
	switches, err := read("NVSwitch", self.NvswitchEvidence)
	if err != nil {
		return nil, err
	}
	if len(gpus) == 0 {
		if 0 < len(switches) {
			return nil, errors.New("NVSwitches' evidence without a GPU's")
		}
		return nil, nil
	}
	return &AttestGpuEvidence{Items: gpus, Switches: switches}, nil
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
	// The nonce the device asked with, or the beacon nonce it derived.
	Nonce    []byte
	Settings *AttestSettings
}

// The wrapper's checks of one entry (the file header): the certificate's SPKI hash, which REPORTDATA[32:64] must equal,
// and every failure among the certificate, the body's signature and the body. The certificate's check and the body's
// run whatever the other found, so a refusal names each.
func attestVerifyChutesInstance(args *attestChutesArgs) ([sha256.Size]byte, []*AttestFailure) {
	failures := []*AttestFailure{}
	fail := func(check string, format string, values ...any) {
		failures = append(failures, &AttestFailure{Check: check, Err: fmt.Errorf(format, values...)})
	}
	instance := args.Instance
	spkiSha256 := sha256.Sum256(instance.Certificate.RawSubjectPublicKeyInfo)

	key, rsaKey := instance.Certificate.PublicKey.(*rsa.PublicKey)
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
