// SayGM's server half (DESIGN-COMPUTE §4.4's SayGM row, §4.6, §4.7's G-PROV-saygm, §6.3, §6.6, §10.4; R-PROV-4,
// R-PROV-7, D-PROV-5, D-PROV-6, D-PROV-7, Q-PROV-7, Q-PROV-8, Q-PROV-9, Q-PROV-10; PROV-M12-03): SayGM (SN28), a gateway
// without a verifiable TEE past its own, on the direct path, through its documented API at the host the policy pins
// (provider_direct.go). It fails closed until SayGM ships the two features its gate needs:
//
//	Catalog        GET /v1/models, public: only the models the policy's direct line lists by their provider ids and
//	               routes (their upstreams pinned, no zero retention asked), so its frontier models stay out (Q-PROV-7)
//	               whatever SayGM lists; every one labeled none, its -tee
//	               ones included (Q-PROV-8), the normalizer dropping the mark from the name; priced at its list price,
//	               the most a request is charged, since SayGM's price varies by request (§6.3), its dollars in SayGM's
//	               gamma at the value its gate recorded ($1, ComputeSaygmSettings); a model with no list price is left
//	               out, its price unbounded; its efforts the levels it lists, off alone where it lists none
//	DirectTarget   the policy's entry alone, POST /v1/chat/completions, refused where the policy pins no upstream for
//	               the model (its route comes from the pinned upstreams alone) or requires zero retention of it, which
//	               SayGM offers no flag for
//	DirectUsage,   refused, ErrComputeSaygmUnsettled: SayGM documents neither a receipt per response signed by its
//	VerifyReceipt  gateway's attested key nor a usage listing for URnetwork's hotkey carrying the btauth/1 nonce or the
//	               body hash, and its public settlement records, keyed by its own request id alone, bind no request to
//	               its buyer (N2, Q-PROV-10). No SayGM call can settle, so the registry never builds the adapter
//	               (constructSaygmProvider), however its gate status is set: a modified client could otherwise cite a
//	               cheaper request as its own, or buy on URnetwork's hotkey a model the policy excludes, since SayGM
//	               enforces no allowlist and btauth/1 does not sign X-GM-Providers (G-PROV-saygm)
//	Payment        the netuid, service hotkey and API-key hotkey this deployment's settings hold (D-PROV-4)
//	Balance        GET /balance?hotkey=<K_P>, signed by K_P: URnetwork's balance at SayGM. Only its totals: never a
//	               stand-in for per-request usage, and never one hotkey per network (Q-PROV-9's answer (a))
//	VM calls       not offered
//
// The routes and their answers' JSON are SayGM's documented API as the research notes read it on 2026-11-23
// (all_inference_providers.md §3, saygm_gamma_terms.md), unverified against its live gateway (QD-1233, D-CPHASE-2).
//
// Safe for concurrent use.

package computeservice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"slices"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
)

// SayGM's routes and their query names: identifiers of its API.
const (
	computeSaygmModelsPath  = "/v1/models"
	computeSaygmBalancePath = "/balance"
	computeSaygmQueryHotkey = "hotkey"
)

// What SayGM's settlement answers until it signs usage per request (Q-PROV-10): not offered, so nothing settles a SayGM
// call and the registry builds no SayGM adapter.
var ErrComputeSaygmUnsettled = fmt.Errorf("%w: SayGM signs no receipt per response and lists no usage by btauth/1 nonce or body hash, so no SayGM call can settle (G-PROV-saygm, Q-PROV-10)", ErrComputeNotOffered)

// SayGM's adapter's settings.
type ComputeSaygmSettings struct {
	// The bounds its reads take.
	Direct *ComputeDirectProviderSettings
	// What one gamma buys at SayGM, in nano-USD of SayGM credit: SayGM credits $1 a gamma (its guide, read
	// 2026-11-23), so 1,000,000,000, as G-PROV-saygm records it (§4.4, D-PROV-4). It must be positive.
	GammaNanoUsd int64
}

// The defaults, the only place one is set.
func DefaultComputeSaygmSettings() *ComputeSaygmSettings {
	return &ComputeSaygmSettings{
		Direct:       DefaultComputeDirectProviderSettings(),
		GammaNanoUsd: 1_000_000_000,
	}
}

// Registers SayGM's adapter.
func init() {
	registerComputeProvider(ComputeProviderIdSaygm, constructSaygmProvider)
}

// The registry's constructor: refused while SayGM's calls cannot settle, which in this build is always, so a registry
// never serves SayGM, its catalog, its targets or its balance, whatever its row reads.
func constructSaygmProvider(args *ComputeProviderArgs) (ComputeProvider, error) {
	provider, err := newSaygmProvider(args, DefaultComputeSaygmSettings())
	if err != nil {
		return nil, err
	}
	if err := provider.settles(); err != nil {
		return nil, err
	}
	return provider, nil
}

// SayGM's adapter. See the file header.
type saygmProvider struct {
	ComputeProviderBase
	args     *ComputeProviderArgs
	settings *ComputeSaygmSettings
	reach    *computeDirectProviderReach
}

var _ ComputeProvider = (*saygmProvider)(nil)

// SayGM's adapter over args and settings, refused where the settings are not whole. It does no I/O, and builds
// whether or not SayGM's calls can settle: the registry's constructor holds that.
func newSaygmProvider(args *ComputeProviderArgs, settings *ComputeSaygmSettings) (*saygmProvider, error) {
	if args == nil || args.Settings == nil || settings == nil {
		return nil, errors.New("saygm: no args or settings")
	}
	if err := settings.Direct.Validate(); err != nil {
		return nil, err
	}
	if settings.GammaNanoUsd <= 0 {
		return nil, errors.New("saygm: the gamma's value must be positive")
	}
	built := *args
	built.Id = ComputeProviderIdSaygm
	if built.Clock == nil {
		built.Clock = sidecar.RealClock{}
	}
	return &saygmProvider{
		ComputeProviderBase: ComputeProviderBase{ProviderId: ComputeProviderIdSaygm},
		args:                &built,
		settings:            settings,
		reach:               newComputeDirectProviderReach(&built),
	}, nil
}

// Whether SayGM's calls can settle: never in this build (the file header's settlement row). When SayGM documents a
// receipt per response under its gateway's attested key, or a usage listing by btauth/1 nonce or body hash, this,
// DirectUsage and VerifyReceipt read it, and the adapter builds.
func (self *saygmProvider) settles() error {
	return ErrComputeSaygmUnsettled
}

// SayGM's model list, as far as the adapter reads it.
type computeSaygmModelList struct {
	Data []*computeSaygmModel `json:"data"`
}

// One entry of SayGM's list.
type computeSaygmModel struct {
	Id              string `json:"id"`
	ContextLength   int64  `json:"context_length"`
	MaxOutputTokens int64  `json:"max_output_tokens"`
	// The price now, the cheapest eligible offer, and its range, whose ceiling is the list price no request passes.
	Pricing                  *computeSaygmRates      `json:"pricing"`
	PriceRange               *computeSaygmPriceRange `json:"price_range"`
	ReasoningEfforts         []string                `json:"reasoning_efforts"`
	SupportsTools            bool                    `json:"supports_tools"`
	SupportsStructuredOutput bool                    `json:"supports_structured_output"`
	InputModalities          []string                `json:"input_modalities"`
	License                  string                  `json:"license"`
}

// Rates in nano-USD per million tokens, integers, as SayGM writes them.
type computeSaygmRates struct {
	InputNanoUsdPerMillion       *int64 `json:"input_ndollars_per_million"`
	OutputNanoUsdPerMillion      *int64 `json:"output_ndollars_per_million"`
	CachedInputNanoUsdPerMillion *int64 `json:"cached_input_ndollars_per_million"`
}

type computeSaygmPriceRange struct {
	Ceiling *computeSaygmRates `json:"ceiling"`
}

// See ComputeProvider: the file header's Catalog row.
func (self *saygmProvider) Catalog(ctx context.Context) (*ComputeProviderCatalog, error) {
	direct, err := self.reach.policyDirect()
	if err != nil {
		return nil, err
	}
	// a model the policy lists and routes: its upstreams pinned, and no zero retention asked of it, which SayGM cannot
	// give, since DirectTarget and the device's half refuse every other
	allowed := map[string]bool{}
	for _, model := range direct.Models {
		if model != nil && model.ProviderModelId != "" && 0 < len(model.Upstreams) && !model.ZeroRetention {
			allowed[model.ProviderModelId] = true
		}
	}
	answer, err := self.reach.get(ctx, computeSaygmModelsPath, nil, false, self.settings.Direct.CatalogAnswerMaxByteCount)
	if err != nil {
		return nil, err
	}
	list := &computeSaygmModelList{}
	if err := self.reach.decode(answer, list); err != nil {
		return nil, err
	}
	catalog := &ComputeProviderCatalog{Provider: ComputeProviderIdSaygm, GammaNanoUsd: self.settings.GammaNanoUsd, Models: []*ComputeProviderModel{}}
	for _, listed := range list.Data {
		if listed == nil || !allowed[listed.Id] {
			// the policy lists the models URnetwork may resell; SayGM's frontier models are none of them (Q-PROV-7)
			continue
		}
		if slices.ContainsFunc(catalog.Models, func(model *ComputeProviderModel) bool { return model.ModelId == listed.Id }) {
			return nil, fmt.Errorf("%w: saygm: %s listed twice", errComputeDirectProvider, listed.Id)
		}
		if listed.PriceRange == nil || listed.PriceRange.Ceiling == nil {
			// a price SayGM bounds by no list price could pass any catalog price
			continue
		}
		ceiling := listed.PriceRange.Ceiling
		price := func(nanoUsd *int64) (int64, error) {
			if nanoUsd == nil {
				return 0, fmt.Errorf("%w: saygm: %s lacks a list price", errComputeDirectProvider, listed.Id)
			}
			return computeDirectNanoGamma(*nanoUsd, self.settings.GammaNanoUsd)
		}
		input, err := price(ceiling.InputNanoUsdPerMillion)
		if err != nil {
			return nil, err
		}
		output, err := price(ceiling.OutputNanoUsdPerMillion)
		if err != nil {
			return nil, err
		}
		// a cache SayGM does not price is billed as input, never as free
		cached := input
		if ceiling.CachedInputNanoUsdPerMillion != nil {
			if cached, err = price(ceiling.CachedInputNanoUsdPerMillion); err != nil {
				return nil, err
			}
		}
		if listed.ContextLength <= 0 {
			return nil, fmt.Errorf("%w: saygm: %s states no context window", errComputeDirectProvider, listed.Id)
		}
		maxOutput := listed.MaxOutputTokens
		if maxOutput <= 0 || listed.ContextLength < maxOutput {
			maxOutput = listed.ContextLength
		}
		// SayGM documents no way to turn reasoning off: a model listing no levels takes off alone, which sends none
		efforts := computeDirectEfforts(listed.ReasoningEfforts)
		if len(efforts) == 0 {
			efforts = []sidecar.InferEffort{sidecar.InferEffortOff}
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
			PriceVaries:                    true,
		})
	}
	return catalog, nil
}

// See ComputeProvider: the policy's entry for model, on the chat route, with the upstreams it pins; refused where it
// pins none or requires zero retention.
func (self *saygmProvider) DirectTarget(modelId string) (*ComputeDirectTarget, error) {
	var policy *sidecar.ComputePolicy
	if self.args.Policy != nil {
		policy = self.args.Policy()
	}
	target, err := computeDirectTargetFromPolicy(policy, ComputeProviderIdSaygm, modelId, sidecar.InferProviderChatCompletionsMethod, sidecar.InferProviderChatCompletionsPath)
	if err != nil {
		return nil, err
	}
	switch {
	case len(target.Upstreams) == 0:
		return nil, fmt.Errorf("saygm: the policy pins no upstream for %q, so no route is allowed", modelId)
	case target.ZeroRetention:
		return nil, fmt.Errorf("saygm: the policy requires zero retention of %q, and SayGM offers no such flag", modelId)
	}
	return target, nil
}

// Refused: ErrComputeSaygmUnsettled (the file header's settlement row).
func (self *saygmProvider) DirectUsage(ctx context.Context, nonce []byte, bodyHash []byte) (*ComputeUsage, error) {
	return nil, ErrComputeSaygmUnsettled
}

// Refused: ErrComputeSaygmUnsettled (the file header's settlement row).
func (self *saygmProvider) VerifyReceipt(receipt []byte, bodyHash []byte) (*ComputeUsage, error) {
	return nil, ErrComputeSaygmUnsettled
}

// See ComputeProvider: this deployment's payment setup for SayGM.
func (self *saygmProvider) Payment() ComputeProviderPayment {
	return self.args.Settings.Payment(ComputeProviderIdSaygm)
}

// SayGM's signed balance answer.
type computeSaygmBalance struct {
	Hotkey       string `json:"hotkey"`
	BalanceMicro *int64 `json:"balance_micro"`
}

// See ComputeProvider: the file header's Balance row. The hotkey is K_P, as its signer holds it, which must be the
// API-key hotkey this deployment's payment names, where it names one.
func (self *saygmProvider) Balance(ctx context.Context) (operator.NanoCents, error) {
	signer := self.args.HotkeySigner
	if signer == nil {
		return 0, errors.New("saygm: no K_P signer, so no balance is read")
	}
	hotkey, err := signer.Hotkey(ComputeProviderIdSaygm)
	if err != nil || hotkey == nil || hotkey.Ss58 == "" {
		return 0, errors.New("saygm: no K_P for SayGM")
	}
	if named := self.Payment().ApiKeyHotkey; named != "" && named != hotkey.Ss58 {
		return 0, errors.New("saygm: K_P is not the API-key hotkey this deployment's payment names")
	}
	answer, err := self.reach.get(ctx, computeSaygmBalancePath, url.Values{computeSaygmQueryHotkey: []string{hotkey.Ss58}}, true, self.settings.Direct.RecordAnswerMaxByteCount)
	if err != nil {
		return 0, err
	}
	balance := &computeSaygmBalance{}
	if err := self.reach.decode(answer, balance); err != nil {
		return 0, err
	}
	if balance.Hotkey != hotkey.Ss58 {
		return 0, errors.New("saygm: the balance answered is another hotkey's")
	}
	// A zero or overdrawn balance is a reading only when one complete answer names the amount.
	if balance.BalanceMicro == nil || !json.Valid(answer.body) {
		return 0, errors.New("saygm: incomplete or malformed balance answer")
	}
	micro := *balance.BalanceMicro
	if micro < math.MinInt64/1000 || math.MaxInt64/1000 < micro {
		return 0, errors.New("saygm: a balance past what nano-USD holds")
	}
	return micro * 1000, nil
}
