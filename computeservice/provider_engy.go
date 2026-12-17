// engy's server half (DESIGN-COMPUTE §4.4's engy row, §4.6, §4.7's G-PROV-engy, §6.6, §9.6, §10.4; R-PROV-4, R-PROV-7,
// D-PROV-5, D-PROV-6, D-PROV-7, N1, N2, Q-PROV-6; PROV-M12-02): engy (SN53), the first provider without a TEE, on the
// direct path, through its documented API at the host the policy pins (provider_direct.go):
//
//	Catalog        GET /v1/models, public: each model priced per million tokens by a token price (a model priced
//	               otherwise, such as a video model by the second, is no chat model and is left out), its dollars
//	               in engy's gamma at the gamma's value its gate recorded ($1.05, sidecar.InferEngySettings), never
//	               a constant; its efforts the reasoning levels it lists, every one of §6.3's where it lists none,
//	               since engy takes each level on every model; labeled none. A model that does not read refuses the
//	               whole read, so no costlier model is ever left out of the worst case §6.6's exposure rule reads
//	DirectTarget   the policy's entry alone, POST /v1/chat/completions (computeDirectTargetFromPolicy); an entry the
//	               policy gives upstreams is refused, since engy routes to none
//	DirectUsage    GET /v1/usage?nonce=<btauth/1 nonce> or ?body_sha256=<hex>, signed by K_P: unknown, in progress or
//	               finished (N2), a request engy refused or never served unknown; finished, the tokens and charge
//	               engy billed, a stream closed early billed nothing, so its counts are none (§6.6)
//	VerifyReceipt  engy-receipt v2 (sidecar.InferEngyReceipt) under one of the keys G-PROV-engy recorded in engy's
//	               section of compute-providers.yml (receipt_keys, hex Ed25519 keys; question
//	               prov-m12-02-engy-receipt-key), held to the body hash the broker kept, the chat route and status
//	               200: the usage and charge it vouches for, its served model and served.zdr. With no key recorded,
//	               every receipt is refused, so settlement falls to the usage lookup
//	Payment        the netuid, service hotkey and API-key hotkey this deployment's settings hold (D-PROV-4)
//	Balance        GET /gamma/balance?hotkey=<K_P>, public: URnetwork's balance at engy
//	VM calls       not offered
//
// The routes, their query names and their answers' JSON are engy's documented API as the research notes read it on
// 2026-11-23 (all_inference_providers.md §2), and the usage lookup by nonce or body hash is G-PROV-engy's ask in the
// shape computetest's fake reads it (CTEST-M12-06); none is verified against engy's live service (QD-1233, D-CPHASE-2).
// The adapter registers here and serves only where a deployment enables it and its compute_provider row reads gated,
// which no default does: engy is out of the catalog until G-PROV-engy passes.
//
// Safe for concurrent use.

package computeservice

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
)

// engy's routes and their query names: identifiers of its API.
const (
	computeEngyModelsPath  = "/v1/models"
	computeEngyUsagePath   = "/v1/usage"
	computeEngyBalancePath = "/gamma/balance"
	computeEngyQueryNonce  = "nonce"
	computeEngyQueryBody   = "body_sha256"
	computeEngyQueryHotkey = "hotkey"
)

// The usage lookup's states, as engy's record writes them (N2).
const (
	computeEngyStateUnknown    = "unknown"
	computeEngyStateInProgress = "in_progress"
	computeEngyStateFinished   = "finished"
)

// engy's adapter's settings.
type ComputeEngySettings struct {
	// The bounds its reads take.
	Direct *ComputeDirectProviderSettings
	// engy's formats, which its device half reads too: the receipt's bound and the gamma's value.
	Engy *sidecar.InferEngySettings
}

// The defaults, the only place one is set.
func DefaultComputeEngySettings() *ComputeEngySettings {
	return &ComputeEngySettings{
		Direct: DefaultComputeDirectProviderSettings(),
		Engy:   sidecar.DefaultInferEngySettings(),
	}
}

// Registers engy's adapter.
func init() {
	registerComputeProvider(ComputeProviderIdEngy, func(args *ComputeProviderArgs) (ComputeProvider, error) {
		provider, err := newEngyProvider(args, DefaultComputeEngySettings())
		if err != nil {
			return nil, err
		}
		return provider, nil
	})
}

// engy's adapter. See the file header.
type engyProvider struct {
	ComputeProviderBase
	args     *ComputeProviderArgs
	settings *ComputeEngySettings
	reach    *computeDirectProviderReach
}

var _ ComputeProvider = (*engyProvider)(nil)

// engy's adapter over args and settings, refused where the settings are not whole. It does no I/O.
func newEngyProvider(args *ComputeProviderArgs, settings *ComputeEngySettings) (*engyProvider, error) {
	if args == nil || args.Settings == nil || settings == nil {
		return nil, errors.New("engy: no args or settings")
	}
	if err := settings.Direct.Validate(); err != nil {
		return nil, err
	}
	if err := settings.Engy.Validate(); err != nil {
		return nil, err
	}
	built := *args
	built.Id = ComputeProviderIdEngy
	if built.Clock == nil {
		built.Clock = sidecar.RealClock{}
	}
	return &engyProvider{
		ComputeProviderBase: ComputeProviderBase{ProviderId: ComputeProviderIdEngy},
		args:                &built,
		settings:            settings,
		reach:               newComputeDirectProviderReach(&built),
	}, nil
}

// engy's model list, as far as the adapter reads it: an OpenAI-style list whose entries carry engy's fields.
type computeEngyModelList struct {
	Data []*computeEngyModel `json:"data"`
}

// One entry of engy's list.
type computeEngyModel struct {
	Id                       string              `json:"id"`
	ContextLength            int64               `json:"context_length"`
	MaxOutputTokens          int64               `json:"max_output_tokens"`
	Pricing                  *computeEngyPricing `json:"pricing"`
	ReasoningEfforts         []string            `json:"reasoning_efforts"`
	SupportsTools            bool                `json:"supports_tools"`
	SupportsStructuredOutput bool                `json:"supports_structured_output"`
	InputModalities          []string            `json:"input_modalities"`
	License                  string              `json:"license"`
}

// A model's prices, in dollars per million tokens.
type computeEngyPricing struct {
	Input       *computeDirectDecimal `json:"input"`
	CachedInput *computeDirectDecimal `json:"cached_input"`
	Output      *computeDirectDecimal `json:"output"`
}

// See ComputeProvider: the file header's Catalog row.
func (self *engyProvider) Catalog(ctx context.Context) (*ComputeProviderCatalog, error) {
	answer, err := self.reach.get(ctx, computeEngyModelsPath, nil, false, self.settings.Direct.CatalogAnswerMaxByteCount)
	if err != nil {
		return nil, err
	}
	list := &computeEngyModelList{}
	if err := self.reach.decode(answer, list); err != nil {
		return nil, err
	}
	gammaNanoUsd := self.settings.Engy.GammaNanoUsd
	catalog := &ComputeProviderCatalog{Provider: ComputeProviderIdEngy, GammaNanoUsd: gammaNanoUsd, Models: []*ComputeProviderModel{}}
	for _, listed := range list.Data {
		if listed == nil || listed.Id == "" {
			return nil, fmt.Errorf("%w: engy: a model without an id", errComputeDirectProvider)
		}
		pricing := listed.Pricing
		if pricing == nil || (pricing.Input == nil && pricing.Output == nil) {
			// priced in no tokens: no chat model (engy's video models are priced by the second)
			continue
		}
		price := func(decimal *computeDirectDecimal) (int64, error) {
			if decimal == nil {
				return 0, fmt.Errorf("%w: engy: %s lacks a price", errComputeDirectProvider, listed.Id)
			}
			nanoUsd, err := decimal.nanoUsd()
			if err != nil {
				return 0, fmt.Errorf("engy: %s: %w", listed.Id, err)
			}
			return computeDirectNanoGamma(nanoUsd, gammaNanoUsd)
		}
		input, err := price(pricing.Input)
		if err != nil {
			return nil, err
		}
		output, err := price(pricing.Output)
		if err != nil {
			return nil, err
		}
		// a cache engy does not price is billed as input, never as free
		cached := input
		if pricing.CachedInput != nil {
			if cached, err = price(pricing.CachedInput); err != nil {
				return nil, err
			}
		}
		if listed.ContextLength <= 0 {
			return nil, fmt.Errorf("%w: engy: %s states no context window", errComputeDirectProvider, listed.Id)
		}
		// an answer engy bounds by nothing smaller is bounded by the window
		maxOutput := listed.MaxOutputTokens
		if maxOutput <= 0 || listed.ContextLength < maxOutput {
			maxOutput = listed.ContextLength
		}
		efforts := computeDirectEfforts(listed.ReasoningEfforts)
		if len(listed.ReasoningEfforts) == 0 {
			// engy takes every level on every model, mapping each onto the model's own
			efforts = slices.Clone(computeCatalogEffortOrder)
		}
		if len(efforts) == 0 {
			return nil, fmt.Errorf("%w: engy: %s lists no effort §6.3 names", errComputeDirectProvider, listed.Id)
		}
		catalog.Models = append(catalog.Models, &ComputeProviderModel{
			ModelId:                        listed.Id,
			Label:                          sidecar.ComputeLabelNone,
			Efforts:                        efforts,
			ContextWindow:                  listed.ContextLength,
			MaxOutput:                      maxOutput,
			Tools:                          listed.SupportsTools,
			StructuredOutput:               listed.SupportsStructuredOutput,
			Modalities:                     computeDirectModalities(listed.InputModalities),
			License:                        listed.License,
			InputNanoGammaPerMillion:       input,
			OutputNanoGammaPerMillion:      output,
			CachedInputNanoGammaPerMillion: cached,
		})
	}
	return catalog, nil
}

// See ComputeProvider: the policy's entry for model, on the chat route; refused where the policy names upstreams for
// it, which engy cannot honor.
func (self *engyProvider) DirectTarget(modelId string) (*ComputeDirectTarget, error) {
	var policy *sidecar.ComputePolicy
	if self.args.Policy != nil {
		policy = self.args.Policy()
	}
	target, err := computeDirectTargetFromPolicy(policy, ComputeProviderIdEngy, modelId, sidecar.InferProviderChatCompletionsMethod, sidecar.InferProviderChatCompletionsPath)
	if err != nil {
		return nil, err
	}
	if 0 < len(target.Upstreams) {
		return nil, fmt.Errorf("engy: the policy names upstreams for %q, and engy routes to none", modelId)
	}
	return target, nil
}

// engy's usage record, as its lookup answers it.
type computeEngyRecord struct {
	State        string                         `json:"state"`
	RequestId    string                         `json:"request_id"`
	Model        string                         `json:"model"`
	Usage        *sidecar.InferOpenAiUsage      `json:"usage"`
	ChargedMicro int64                          `json:"charged_micro"`
	Served       sidecar.InferEngyReceiptServed `json:"served"`
}

// See ComputeProvider: the file header's DirectUsage row. nonce is the btauth/1 nonce in decimal Unix nanoseconds, as
// the broker keys its calls by it; with none, bodyHash, the body's SHA-256. An answer that does not read, or a lookup
// engy fails, is an error, which the broker reads as the lookup failing: the call stays pending, neither charged nor
// released (§6.6).
func (self *engyProvider) DirectUsage(ctx context.Context, nonce []byte, bodyHash []byte) (*ComputeUsage, error) {
	query := url.Values{}
	switch {
	case 0 < len(nonce):
		parsed, err := strconv.ParseInt(string(nonce), 10, 64)
		if err != nil || parsed <= 0 || strconv.FormatInt(parsed, 10) != string(nonce) {
			return nil, fmt.Errorf("%w: engy: a nonce that is no decimal Unix time", errComputeDirectProvider)
		}
		query.Set(computeEngyQueryNonce, string(nonce))
	case len(bodyHash) == sha256.Size:
		query.Set(computeEngyQueryBody, hex.EncodeToString(bodyHash))
	default:
		return nil, fmt.Errorf("%w: engy: a lookup by neither a nonce nor a body hash", errComputeDirectProvider)
	}
	answer, err := self.reach.get(ctx, computeEngyUsagePath, query, true, self.settings.Direct.RecordAnswerMaxByteCount)
	if err != nil {
		return nil, err
	}
	record := &computeEngyRecord{}
	if err := self.reach.decode(answer, record); err != nil {
		return nil, err
	}
	switch record.State {
	case computeEngyStateUnknown:
		return &ComputeUsage{State: ComputeUsageUnknown}, nil
	case computeEngyStateInProgress:
		return &ComputeUsage{State: ComputeUsageInProgress, ModelId: record.Model, RequestId: record.RequestId}, nil
	case computeEngyStateFinished:
	default:
		return nil, fmt.Errorf("%w: engy: a lookup in a state N2 does not name", errComputeDirectProvider)
	}
	if record.Model == "" || record.Usage == nil {
		return nil, fmt.Errorf("%w: engy: a finished record without its model and usage", errComputeDirectProvider)
	}
	charge, err := sidecar.InferEngyNanoGamma(record.ChargedMicro, self.settings.Engy)
	if err != nil {
		return nil, fmt.Errorf("engy: %w", err)
	}
	usage := &ComputeUsage{
		State:           ComputeUsageFinished,
		ModelId:         record.Model,
		ChargeNanoGamma: charge,
		ZeroRetention:   record.Served.Zdr,
		RequestId:       record.RequestId,
	}
	// the counts are what engy bills, and engy bills nothing for a stream closed early (§6.6): a finished record at no
	// charge carries no counts, so no settlement charges for tokens engy never billed
	if 0 < record.ChargedMicro {
		computeDirectUsageCounts(record.Usage, usage)
	}
	return usage, nil
}

// engy's section of compute-providers.yml.
type computeEngyCredentials struct {
	// The hex Ed25519 keys G-PROV-engy recorded as engy's receipt keys.
	ReceiptKeys []string `yaml:"receipt_keys"`
}

// The receipt keys engy's section lists: refused where it does not read, lists none, more than the bound, or one that
// is not 32 bytes of hex. A local read of the block's file, no network.
func (self *engyProvider) receiptKeys() ([]ed25519.PublicKey, error) {
	if self.args.Credentials == nil {
		return nil, errors.New("engy: this block holds no credentials, so no receipt key is recorded")
	}
	section, err := self.args.Credentials()
	if err != nil {
		return nil, err
	}
	credentials := &computeEngyCredentials{}
	decoder := yaml.NewDecoder(strings.NewReader(string(section)))
	decoder.KnownFields(true)
	if err := decoder.Decode(credentials); err != nil {
		// never the error's text, which may quote the file
		return nil, errors.New("engy: its section of compute-providers.yml is not its form")
	}
	if len(credentials.ReceiptKeys) == 0 {
		return nil, errors.New("engy: no receipt key is recorded, so no receipt verifies")
	}
	if self.settings.Direct.ReceiptKeyMaxCount < len(credentials.ReceiptKeys) {
		return nil, fmt.Errorf("engy: more than %d receipt keys are recorded", self.settings.Direct.ReceiptKeyMaxCount)
	}
	keys := make([]ed25519.PublicKey, 0, len(credentials.ReceiptKeys))
	for _, text := range credentials.ReceiptKeys {
		key, err := hex.DecodeString(strings.TrimSpace(text))
		if err != nil || len(key) != ed25519.PublicKeySize {
			return nil, errors.New("engy: a recorded receipt key is not 32 bytes of hex")
		}
		keys = append(keys, ed25519.PublicKey(key))
	}
	return keys, nil
}

// See ComputeProvider: the file header's VerifyReceipt row.
func (self *engyProvider) VerifyReceipt(receipt []byte, bodyHash []byte) (*ComputeUsage, error) {
	keys, err := self.receiptKeys()
	if err != nil {
		return nil, err
	}
	parsed, err := sidecar.InferEngyReceiptRead(receipt, self.settings.Engy)
	if err != nil {
		return nil, fmt.Errorf("engy: %w", err)
	}
	var signer ed25519.PublicKey
	for _, key := range keys {
		if parsed.SignedBy(key) {
			signer = key
			break
		}
	}
	switch {
	case signer == nil:
		return nil, errors.New("engy: the receipt is signed by no key G-PROV-engy recorded")
	case parsed.EngyKey != "" && parsed.EngyKey != hex.EncodeToString(signer):
		return nil, errors.New("engy: the receipt names another key than the one it is signed by")
	case len(bodyHash) != sha256.Size || !parsed.Covers(bodyHash):
		return nil, errors.New("engy: the receipt covers another request's body")
	case parsed.Status != http.StatusOK || parsed.Path != sidecar.InferProviderChatCompletionsPath:
		return nil, errors.New("engy: the receipt is for another route or status")
	case parsed.Model == "" || parsed.Usage == nil:
		return nil, errors.New("engy: the receipt names no model or usage")
	}
	charge, err := parsed.ChargeNanoGamma(self.settings.Engy)
	if err != nil {
		return nil, fmt.Errorf("engy: %w", err)
	}
	usage := &ComputeUsage{
		State:           ComputeUsageFinished,
		ModelId:         parsed.Model,
		ChargeNanoGamma: charge,
		ZeroRetention:   parsed.Served.Zdr,
		RequestId:       parsed.RequestId,
	}
	computeDirectUsageCounts(parsed.Usage, usage)
	return usage, nil
}

// See ComputeProvider: this deployment's payment setup for engy.
func (self *engyProvider) Payment() ComputeProviderPayment {
	return self.args.Settings.Payment(ComputeProviderIdEngy)
}

// engy's public balance answer.
type computeEngyBalance struct {
	Hotkey       string `json:"hotkey"`
	BalanceMicro *int64 `json:"balance_micro"`
}

// See ComputeProvider: the file header's Balance row, for the API-key hotkey this deployment's payment names.
func (self *engyProvider) Balance(ctx context.Context) (operator.NanoCents, error) {
	hotkey := self.Payment().ApiKeyHotkey
	if hotkey == "" {
		return 0, errors.New("engy: this deployment names no API-key hotkey for it")
	}
	answer, err := self.reach.get(ctx, computeEngyBalancePath, url.Values{computeEngyQueryHotkey: []string{hotkey}}, false, self.settings.Direct.RecordAnswerMaxByteCount)
	if err != nil {
		return 0, err
	}
	balance := &computeEngyBalance{}
	if err := self.reach.decode(answer, balance); err != nil {
		return 0, err
	}
	if balance.Hotkey != hotkey {
		return 0, errors.New("engy: the balance answered is another hotkey's")
	}
	// A zero or overdrawn balance is a reading only when one complete answer names the amount.
	if balance.BalanceMicro == nil || !json.Valid(answer.body) {
		return 0, errors.New("engy: incomplete or malformed balance answer")
	}
	micro := *balance.BalanceMicro
	if micro < math.MinInt64/1000 || math.MaxInt64/1000 < micro {
		return 0, errors.New("engy: a balance past what nano-USD holds")
	}
	return micro * 1000, nil
}
