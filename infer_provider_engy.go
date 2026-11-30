//go:build !ios_extension && !sidecar_http

// engy's device half (DESIGN-COMPUTE §4.4's engy row, §4.6, §6.4, §6.6; R-PROV-7, D-PROV-5, D-PROV-6, Q-PROV-6;
// PROV-M12-02): what the direct path needs of engy's OpenAI-compatible API (SN53), on the shape infer_provider_openai.go
// writes and reads, and engy's signed receipt, whose format both halves read (InferEngyReceipt).
//
//	efforts   §6.3's words onto engy's reasoning_effort: off as none, which turns thinking off, the rest as
//	          themselves; engy translates each level per model and takes every one on every model
//	body      the policy's provider id for the model, provider.zdr where the policy's map requires zero retention
//	          (every engy model but the one without zero-retention workers, qwen3.6-35b-a3b on 2026-11-23, Q-PROV-6),
//	          the caller value in user; an entry the policy gives upstreams is refused, since engy routes to none
//	stream    the shared reader, with engy's receipt as the SSE comment ": engy-receipt <receipt>"; a stream closed
//	          early costs nothing at engy, so the end carries no usage of its own then and engy's record settles it
//	receipt   engy-receipt v2: base64url of its JSON, a dot, the hex Ed25519 signature over that JSON's bytes; held
//	          to the call's own body hash, its route and status, and to the policy's entry: the model it names one the
//	          map gives the entry, served.zdr true where the map requires zero retention, else model_refused naming
//	          the receipt (§6.6). Its signature is checked under the key it names (engy_key), which holds its fields to
//	          one signer; who that signer is rests on the device's TLS session to the host the policy pins, as every
//	          byte of the answer does, and the broker checks the same receipt again under the keys G-PROV-engy
//	          recorded (computeservice's VerifyReceipt; question prov-m12-02-engy-receipt-key)
//
// The receipt's fields, the stream's shape and the effort words are engy's documented API as the research notes read it
// on 2026-11-23 (all_inference_providers.md §2); none is verified against engy's live service (QD-1233, D-CPHASE-2):
// whether engy signs receipts on btauth/1 requests at all is one of G-PROV-engy's asks.
//
// A half holds no state, so it is safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
)

// engy's slug (§6.3).
const inferEngyProvider = "engy"

// engy's receipt: its kind and version, the SSE comment it rides behind, and the status it is given on. Identifiers of
// engy's format.
const (
	InferEngyReceiptKind    = "engy-receipt"
	InferEngyReceiptVersion = 2
	inferEngyReceiptComment = "engy-receipt"
)

// Registers engy's half.
func init() {
	registerInferProviderHalf(inferEngyProvider, func(settings *InferSettings) (InferProviderHalf, error) {
		half, err := newInferProviderEngy(DefaultInferProviderOpenAiSettings(), DefaultInferEngySettings())
		if err != nil {
			return nil, err
		}
		return half, nil
	})
}

// What engy's two halves both read of its formats: the receipt's bound and the gamma it prices charges in.
type InferEngySettings struct {
	// The longest receipt either half reads, in bytes: 64 KiB, some fifty times a receipt's size, so a forwarded or
	// streamed receipt cannot be made to take more. A longer one is refused. It must be positive.
	ReceiptMaxByteCount int
	// What one gamma buys at engy, in nano-USD of engy credit: engy credits $1 a gamma plus 5% (its service document,
	// read 2026-11-23), so 1,050,000,000, as G-PROV-engy records it (§4.4, D-PROV-4). A receipt's or record's charge in
	// micro-USD becomes nano-gamma by it. It must be positive.
	GammaNanoUsd int64
}

// The defaults, the only place one is set.
func DefaultInferEngySettings() *InferEngySettings {
	return &InferEngySettings{
		ReceiptMaxByteCount: 64 * 1024,
		GammaNanoUsd:        1_050_000_000,
	}
}

// An error for settings no half may run under: a bound or the gamma not positive.
func (self *InferEngySettings) Validate() error {
	if self == nil || self.ReceiptMaxByteCount <= 0 || self.GammaNanoUsd <= 0 {
		return errors.New("engy: the receipt's bound and the gamma's value must be positive")
	}
	return nil
}

// engy's half. See the file header.
type inferProviderEngy struct {
	openAi *InferProviderOpenAiSettings
	engy   *InferEngySettings
}

var _ InferProviderHalf = (*inferProviderEngy)(nil)

// engy's half over its settings, refused where they are not whole.
func newInferProviderEngy(openAi *InferProviderOpenAiSettings, engy *InferEngySettings) (*inferProviderEngy, error) {
	if err := inferOpenAiValidate(openAi); err != nil {
		return nil, err
	}
	if err := engy.Validate(); err != nil {
		return nil, err
	}
	return &inferProviderEngy{openAi: openAi, engy: engy}, nil
}

// An error for OpenAI-shaped settings no half may run under: a bound not positive.
func inferOpenAiValidate(settings *InferProviderOpenAiSettings) error {
	if settings == nil || settings.StreamEventMaxByteCount <= 0 || settings.ErrorBodyMaxByteCount <= 0 ||
		settings.ToolCallMaxCount <= 0 || settings.ToolCallArgumentsMaxByteCount <= 0 {
		return errors.New("openai-shaped half: every bound must be positive")
	}
	return nil
}

// engy's slug.
func (self *inferProviderEngy) Provider() string {
	return inferEngyProvider
}

// §6.3's efforts onto engy's reasoning_effort, a fresh map: off is engy's none, which turns thinking off; engy takes
// every level on every model and maps it onto the model's own.
func (self *inferProviderEngy) Efforts() map[InferEffort]string {
	return map[InferEffort]string{
		InferEffortOff:     "none",
		InferEffortMinimal: "minimal",
		InferEffortLow:     "low",
		InferEffortMedium:  "medium",
		InferEffortHigh:    "high",
		InferEffortXhigh:   "xhigh",
		InferEffortMax:     "max",
	}
}

// engy's body: the shared one with provider.zdr where the policy requires zero retention. An entry the policy gives
// upstreams is refused: engy routes to none, so such an entry is no engy entry.
func (self *inferProviderEngy) BuildRequest(args *InferProviderRequestArgs) (*InferProviderRequest, error) {
	if args != nil && 0 < len(args.Upstreams) {
		return nil, inferOpenAiRefused("the policy names upstreams for an engy model, and engy routes to none")
	}
	body, err := inferOpenAiRequestBody(args)
	if err != nil {
		return nil, err
	}
	if args.ZeroRetention {
		body.Provider = &inferOpenAiRouting{Zdr: true}
	}
	return inferOpenAiRequest(body, nil)
}

// The shared reader, engy's receipt riding its comment.
func (self *inferProviderEngy) ReadStream(ctx context.Context, answer *InferProviderAnswer, emit InferEmit) (*InferProviderStreamEnd, error) {
	return inferOpenAiReadStream(ctx, answer, emit, self.openAi, inferEngyReceiptComment)
}

// The receipt held to the call and the policy's entry (the file header's receipt row): model_refused naming what
// failed, with what the receipt vouched for where it read.
func (self *inferProviderEngy) CheckReceipt(args *InferProviderReceiptArgs) (*InferProviderReceipt, error) {
	if args == nil {
		return nil, inferOpenAiRefused("no receipt to check")
	}
	receipt, err := InferEngyReceiptRead(args.Receipt, self.engy)
	if err != nil {
		return nil, inferOpenAiRefused("engy's receipt does not read")
	}
	named := receipt.NamedKey()
	if named == nil || !receipt.SignedBy(named) {
		return nil, inferOpenAiRefused("engy's receipt is not signed by the key it names")
	}
	if !receipt.Covers(args.BodyHash) {
		return nil, inferOpenAiRefused("engy's receipt covers another request's body")
	}
	if receipt.Status != http.StatusOK || receipt.Path != InferProviderChatCompletionsPath {
		return nil, inferOpenAiRefused("engy's receipt is for another route or status")
	}
	if receipt.Model == "" || receipt.Usage == nil {
		return nil, inferOpenAiRefused("engy's receipt names no model or usage")
	}
	charge, err := receipt.ChargeNanoGamma(self.engy)
	if err != nil {
		return nil, inferOpenAiRefused("engy's receipt states a charge that does not read")
	}
	vouched := &InferProviderReceipt{
		ServedModelId:   receipt.Model,
		ZeroRetention:   receipt.Served.Zdr,
		Usage:           receipt.Usage.Counts(),
		ChargeNanoGamma: charge,
	}
	if err := inferProviderCheckReceiptModel(vouched, args.Model); err != nil {
		return vouched, err
	}
	return vouched, nil
}

// None: engy is a direct provider.
func (self *inferProviderEngy) Envelope() InferProviderEnvelope {
	return nil
}

// engy's signed receipt of one call, engy-receipt v2, as read: the bytes the signature covers and the fields that
// bind the call. Fields engy adds that neither half reads (caller, key_id's meaning) ride in Payload alone.
type InferEngyReceipt struct {
	// The token's JSON, the bytes Signature covers.
	Payload []byte `json:"-"`
	// The Ed25519 signature over Payload.
	Signature []byte `json:"-"`

	Version int    `json:"v"`
	Kind    string `json:"kind"`
	// The hex of the key engy signed with.
	EngyKey string `json:"engy_key"`
	// When engy signed, in Unix milliseconds.
	TimeMs int64 `json:"time"`
	// The call's path and engy's status for it.
	Path   string `json:"path"`
	Status int    `json:"status"`
	// The hex SHA-256 of the request body engy received, and of the response bytes it returned.
	ReqSha256  string `json:"req_sha256"`
	RespSha256 string `json:"resp_sha256"`
	// engy's id for the call, and the model that served it.
	RequestId string `json:"request_id"`
	Model     string `json:"model"`
	// The usage engy billed, and its charge in micro-USD of engy credit.
	Usage        *InferOpenAiUsage `json:"usage"`
	ChargedMicro int64             `json:"charged_micro"`
	KeyId        string            `json:"key_id"`
	// Whether every worker that received the prompt, retries included, keeps no data.
	Served InferEngyReceiptServed `json:"served"`
}

// A receipt's served block.
type InferEngyReceiptServed struct {
	Zdr bool `json:"zdr"`
}

// What reading a receipt refuses.
var ErrInferEngyReceipt = errors.New("engy receipt refused")

// receipt as engy writes it, base64url of its JSON, a dot, the hex Ed25519 signature: refused where it is longer than
// the settings allow, not two parts, its signature not 64 bytes of hex, or its JSON not engy-receipt v2. Nothing is
// verified here: SignedBy and Covers say what holds.
func InferEngyReceiptRead(receipt []byte, settings *InferEngySettings) (*InferEngyReceipt, error) {
	if settings == nil || settings.ReceiptMaxByteCount < len(receipt) {
		return nil, fmt.Errorf("%w: past its bound", ErrInferEngyReceipt)
	}
	token, signatureHex, found := strings.Cut(strings.TrimSpace(string(receipt)), ".")
	if !found || token == "" {
		return nil, fmt.Errorf("%w: not a token and a signature", ErrInferEngyReceipt)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(token, "="))
	if err != nil {
		return nil, fmt.Errorf("%w: a token that is not base64url", ErrInferEngyReceipt)
	}
	signature, err := hex.DecodeString(signatureHex)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: a signature that is not %d bytes of hex", ErrInferEngyReceipt, ed25519.SignatureSize)
	}
	parsed := &InferEngyReceipt{}
	if err := json.Unmarshal(payload, parsed); err != nil {
		return nil, fmt.Errorf("%w: JSON that does not read", ErrInferEngyReceipt)
	}
	if parsed.Kind != InferEngyReceiptKind || parsed.Version != InferEngyReceiptVersion {
		return nil, fmt.Errorf("%w: not %s v%d", ErrInferEngyReceipt, InferEngyReceiptKind, InferEngyReceiptVersion)
	}
	parsed.Payload = payload
	parsed.Signature = signature
	return parsed, nil
}

// Whether its signature checks under key.
func (self *InferEngyReceipt) SignedBy(key ed25519.PublicKey) bool {
	return len(key) == ed25519.PublicKeySize && ed25519.Verify(key, self.Payload, self.Signature)
}

// The key it names, or nil where engy_key is not 32 bytes of hex.
func (self *InferEngyReceipt) NamedKey() ed25519.PublicKey {
	key, err := hex.DecodeString(self.EngyKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(key)
}

// Whether it covers the request whose body's SHA-256 is bodySha256.
func (self *InferEngyReceipt) Covers(bodySha256 []byte) bool {
	want, err := hex.DecodeString(self.ReqSha256)
	return err == nil && len(bodySha256) == len(want) && 0 < len(want) && subtle.ConstantTimeCompare(want, bodySha256) == 1
}

// Its charge in nano-gamma at the settings' gamma, rounded up.
func (self *InferEngyReceipt) ChargeNanoGamma(settings *InferEngySettings) (int64, error) {
	return InferEngyNanoGamma(self.ChargedMicro, settings)
}

// micro-USD of engy credit as nano-gamma at the settings' gamma, rounded up so no charge reads smaller than engy's:
// microUsd × 1000 × 10^9 / GammaNanoUsd. Refused for a negative amount or one past int64.
func InferEngyNanoGamma(microUsd int64, settings *InferEngySettings) (int64, error) {
	if microUsd < 0 || settings == nil || settings.GammaNanoUsd <= 0 {
		return 0, fmt.Errorf("%w: a negative charge or a gamma of no value", ErrInferEngyReceipt)
	}
	numerator := new(big.Int).Mul(big.NewInt(microUsd), big.NewInt(1000*1_000_000_000))
	quotient, remainder := new(big.Int).QuoRem(numerator, big.NewInt(settings.GammaNanoUsd), new(big.Int))
	if remainder.Sign() != 0 {
		quotient.Add(quotient, big.NewInt(1))
	}
	if !quotient.IsInt64() {
		return 0, fmt.Errorf("%w: a charge past int64", ErrInferEngyReceipt)
	}
	return quotient.Int64(), nil
}
