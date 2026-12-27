// Chutes' catalog read (DESIGN-COMPUTE §4.4's Chutes row, §6.3, §9.6, D-TIER-34): GET ModelsUrl, public and sent with
// no key, as the hourly price read asks it. What it takes of the answer:
//
//	chutes    a model Chutes marks confidential_compute whose chute_id the newest signed policy pins, and no other,
//	          offered under that chute_id. Its own name goes beside it (ComputeProviderModel.Name), so the catalog
//	          build lists it only where the name and the chute are the policy's pair: a chute that Chutes gives
//	          another model leaves the list
//	prices    pricing's prompt, completion and input_cache_read, in dollars per million tokens. Where the entry also
//	          has price's dollar members, each has to say the same, so a unit changed in one of them sells nothing.
//	          A cache without a price is billed as input
//	limits    context_length and max_output_length, never max_model_len, which is the engine's and can be longer
//	features  tools, structured_outputs, and reasoning, whose efforts are the four that Chutes' device half can send
//	          (infer_provider_chutes.go's efforts row)
//	instances how many instances of the chute are active, §4.3's count (E7), from Chutes' second public answer, read with
//	          no key too. A count that did not read leaves the models' prices standing with no count, which changes no
//	          model's mark (broker_catalog_instances.go)
//
// A pinned entry without what a sale needs is left out alone, the others standing. An answer that isn't the list, that
// lists nothing or that lists a pinned chute twice is refused whole, and the last read stands (§4.7).
//
// The members are those of the answer of 2026-06-18 as chutesai/chutes-agent-toolkit publishes it
// (data/chutes-models.json). Nothing published gives the count's members: ComputeChutesInstancesNames holds those, empty
// until a capture of the live answer gives them (G-PROV-chutes), and until then no count is asked for. This adapter has
// not met the live API (QD-1233).

package computeservice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// Chutes' public model list (§6.3).
const computeChutesModelsUrl = "https://llm.chutes.ai/v1/models"

// Chutes bills in dollars, one gamma worth one of them (QD-2020).
const computeChutesGammaNanoUsd = int64(1_000_000_000)

// The words of supported_features the catalog reads.
const (
	computeChutesFeatureTools            = "tools"
	computeChutesFeatureStructuredOutput = "structured_outputs"
	computeChutesFeatureReasoning        = "reasoning"
)

// Chutes' model list as far as the adapter reads it.
type computeChutesModelList struct {
	Data []*computeChutesModel `json:"data"`
}

// One entry of the list.
type computeChutesModel struct {
	Id                  string                `json:"id"`
	ChuteId             string                `json:"chute_id"`
	ConfidentialCompute bool                  `json:"confidential_compute"`
	ContextLength       int64                 `json:"context_length"`
	MaxOutputLength     int64                 `json:"max_output_length"`
	InputModalities     []string              `json:"input_modalities"`
	SupportedFeatures   []string              `json:"supported_features"`
	Pricing             *computeChutesPricing `json:"pricing"`
	Price               *computeChutesPrice   `json:"price"`
}

// A model's prices in dollars per million tokens.
type computeChutesPricing struct {
	Prompt         *computeDirectDecimal `json:"prompt"`
	Completion     *computeDirectDecimal `json:"completion"`
	InputCacheRead *computeDirectDecimal `json:"input_cache_read"`
}

// The same prices, each in dollars and in TAO, of which only the dollars are read.
type computeChutesPrice struct {
	Input          *computeChutesPriceAmount `json:"input"`
	Output         *computeChutesPriceAmount `json:"output"`
	InputCacheRead *computeChutesPriceAmount `json:"input_cache_read"`
}

type computeChutesPriceAmount struct {
	Usd *computeDirectDecimal `json:"usd"`
}

// One price in nano-gamma per million tokens, held to its second statement where the entry has one.
func computeChutesPriceOf(price *computeDirectDecimal, second *computeChutesPriceAmount) (int64, error) {
	if price == nil {
		return 0, fmt.Errorf("%w: no price", errComputeChutesProvider)
	}
	nanoUsd, err := price.nanoUsd()
	if err != nil {
		return 0, err
	}
	if second != nil && second.Usd != nil {
		if stated, err := second.Usd.nanoUsd(); err != nil || stated != nanoUsd {
			return 0, fmt.Errorf("%w: two prices that differ", errComputeChutesProvider)
		}
	}
	return computeDirectNanoGamma(nanoUsd, computeChutesGammaNanoUsd)
}

// What the entry offers under the pinned chute, or an error where it lacks what a sale needs.
func (self *computeChutesModel) offer(chuteId string) (*ComputeProviderModel, error) {
	if self.Id == "" || self.ContextLength <= 0 || self.Pricing == nil {
		return nil, fmt.Errorf("%w: a model without its id, context window or prices", errComputeChutesProvider)
	}
	price := self.Price
	if price == nil {
		price = &computeChutesPrice{}
	}
	input, err := computeChutesPriceOf(self.Pricing.Prompt, price.Input)
	if err != nil {
		return nil, err
	}
	output, err := computeChutesPriceOf(self.Pricing.Completion, price.Output)
	if err != nil {
		return nil, err
	}
	if input <= 0 || output <= 0 {
		return nil, fmt.Errorf("%w: a model priced at nothing", errComputeChutesProvider)
	}
	cached := input
	if self.Pricing.InputCacheRead != nil {
		if cached, err = computeChutesPriceOf(self.Pricing.InputCacheRead, price.InputCacheRead); err != nil {
			return nil, err
		}
	}
	// an answer Chutes bounds by nothing smaller is bounded by the window
	maxOutput := self.MaxOutputLength
	if maxOutput <= 0 || self.ContextLength < maxOutput {
		maxOutput = self.ContextLength
	}
	efforts := []sidecar.InferEffort{sidecar.InferEffortOff}
	if slices.Contains(self.SupportedFeatures, computeChutesFeatureReasoning) {
		efforts = append(efforts, sidecar.InferEffortLow, sidecar.InferEffortMedium, sidecar.InferEffortHigh)
	}
	return &ComputeProviderModel{
		ModelId:                        chuteId,
		Name:                           self.Id,
		Label:                          sidecar.ComputeLabelAp,
		ServingCodeUnmeasured:          true,
		Efforts:                        efforts,
		ContextWindow:                  self.ContextLength,
		MaxOutput:                      maxOutput,
		Tools:                          slices.Contains(self.SupportedFeatures, computeChutesFeatureTools),
		StructuredOutput:               slices.Contains(self.SupportedFeatures, computeChutesFeatureStructuredOutput),
		Modalities:                     computeDirectModalities(self.InputModalities),
		InputNanoGammaPerMillion:       input,
		OutputNanoGammaPerMillion:      output,
		CachedInputNanoGammaPerMillion: cached,
	}, nil
}

// An error for a list's address that isn't a whole https URL, or for no bound on its answer.
func (self *ComputeChutesProviderSettings) validateCatalog() error {
	target, err := url.Parse(self.ModelsUrl)
	if err != nil || target.Scheme != "https" || target.Host == "" || target.User != nil {
		return errors.New("chutes: the model list needs an https address")
	}
	if self.CatalogMaxByteCount <= 0 {
		return errors.New("chutes: the model list needs a positive bound")
	}
	return nil
}

// See ComputeProvider, and the file header.
func (self *chutesProvider) Catalog(ctx context.Context) (*ComputeProviderCatalog, error) {
	line, err := self.policyLine()
	if err != nil {
		return nil, err
	}
	list, err := self.modelList(ctx)
	if err != nil {
		return nil, err
	}
	catalog := &ComputeProviderCatalog{
		Provider: ComputeProviderIdChutes, GammaNanoUsd: computeChutesGammaNanoUsd, Models: []*ComputeProviderModel{},
	}
	seen := map[string]bool{}
	for _, listed := range list.Data {
		if listed == nil || !listed.ConfidentialCompute {
			continue
		}
		pinned := slices.IndexFunc(line.Models, func(model *sidecar.ComputePolicyModel) bool {
			return model != nil && model.ProviderModelId != "" && strings.EqualFold(model.ProviderModelId, listed.ChuteId)
		})
		if pinned < 0 {
			continue
		}
		chuteId := line.Models[pinned].ProviderModelId
		if seen[chuteId] {
			return nil, fmt.Errorf("%w: the list names a pinned chute twice", errComputeChutesProvider)
		}
		seen[chuteId] = true
		if offer, err := listed.offer(chuteId); err == nil {
			catalog.Models = append(catalog.Models, offer)
		}
	}
	if self.settings.Instances.Names.confirmed() {
		counts, err := self.instanceCounts(ctx)
		if err != nil {
			if log := self.args.Log; log != nil {
				log.Warningf("[compute] Chutes' models are priced without a count of their instances: %v", err)
			}
			return catalog, nil
		}
		for _, model := range catalog.Models {
			model.Capacity, model.CapacityKnown = counts[strings.ToLower(model.ModelId)]
		}
	}
	return catalog, nil
}

// One read of the list, following no redirect. No error carries the transport's text.
func (self *chutesProvider) modelList(ctx context.Context) (*computeChutesModelList, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, self.settings.ModelsUrl, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: the model list's address makes no request", errComputeChutesProvider)
	}
	request.Header.Set("Accept", computeChutesListType)
	response, err := self.reach.httpClient.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: the model list did not answer", errComputeChutesProvider)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: the model list answered %d", errComputeChutesProvider, response.StatusCode)
	}
	document, err := io.ReadAll(io.LimitReader(response.Body, int64(self.settings.CatalogMaxByteCount)+1))
	if err != nil || self.settings.CatalogMaxByteCount < len(document) {
		return nil, fmt.Errorf("%w: the model list is unread or past its bound", errComputeChutesProvider)
	}
	list := &computeChutesModelList{}
	if json.Unmarshal(document, list) != nil || len(list.Data) == 0 {
		return nil, fmt.Errorf("%w: the answer is not Chutes' model list", errComputeChutesProvider)
	}
	return list, nil
}

// The path of an answer that is itself what is asked for.
const computeChutesWholeAnswer = "."

// The names in Chutes' count of instances that no recorded reading gives. Each is a path of JSON member names joined by
// dots.
type ComputeChutesInstancesNames struct {
	// The list of chutes, "." where the answer is the list itself, and in one of its entries the chute_id and the count
	// of active instances.
	Chutes        string
	ChuteId       string
	InstanceCount string
}

// Whether a capture confirmed every name.
func (self *ComputeChutesInstancesNames) confirmed() bool {
	return self.Chutes != "" && self.ChuteId != "" && self.InstanceCount != ""
}

// The settings of the count of each chute's instances.
type ComputeChutesInstancesSettings struct {
	// Chutes' public address of the count, read with no key.
	Url string
	// What a capture confirms. Empty by default: no count is asked for.
	Names ComputeChutesInstancesNames
	// The longest answer read, in bytes: 4 MiB. A longer one is refused.
	AnswerMaxByteCount int
	// How long the read may take: 20 s, so it ends within the hour's CatalogReadTimeout.
	ReadTimeout time.Duration
}

// The defaults, the only place one is set.
func DefaultComputeChutesInstancesSettings() *ComputeChutesInstancesSettings {
	return &ComputeChutesInstancesSettings{
		Url:                "https://api.chutes.ai/chutes/utilization",
		AnswerMaxByteCount: 4 * 1024 * 1024,
		ReadTimeout:        20 * time.Second,
	}
}

// An error for settings no count could be read under. An unconfirmed name is not one: the models are priced without it.
func (self *ComputeChutesInstancesSettings) Validate() error {
	if self == nil || self.AnswerMaxByteCount <= 0 || self.AnswerMaxByteCount == math.MaxInt || self.ReadTimeout <= 0 {
		return errors.New("chutes: the count of instances requires positive bounds")
	}
	if target, err := url.Parse(self.Url); err != nil || target.Scheme != "https" || target.Host == "" || target.User != nil {
		return errors.New("chutes: the count of instances requires an https address")
	}
	return nil
}

// What path names in value, false where a member is missing, null or in no object.
func computeChutesMember(value json.RawMessage, path string) (json.RawMessage, bool) {
	if path != computeChutesWholeAnswer {
		for _, name := range strings.Split(path, ".") {
			members := map[string]json.RawMessage{}
			if json.Unmarshal(value, &members) != nil {
				return nil, false
			}
			value = members[name]
		}
	}
	return value, len(value) != 0 && string(value) != "null"
}

// path's text in value, empty where it holds none.
func computeChutesText(value json.RawMessage, path string) string {
	text := ""
	if member, ok := computeChutesMember(value, path); !ok || json.Unmarshal(member, &text) != nil {
		return ""
	}
	return text
}

// The active instances of each chute the count names, by its chute_id in lower case. A chute with no whole count, or named twice, is left
// out, so nothing is said of it.
func (self *chutesProvider) instanceCounts(ctx context.Context) (map[string]int64, error) {
	names := &self.settings.Instances.Names
	target, err := url.Parse(self.settings.Instances.Url)
	if err != nil {
		return nil, errors.New("no address")
	}
	document, err := self.publicAnswer(ctx, target, self.settings.Instances.ReadTimeout, self.settings.Instances.AnswerMaxByteCount)
	if err != nil {
		return nil, err
	}
	member, ok := computeChutesMember(document, names.Chutes)
	entries := []json.RawMessage{}
	if !ok || json.Unmarshal(member, &entries) != nil {
		return nil, errors.New("the count is not Chutes' answer")
	}
	counts := make(map[string]int64, len(entries))
	named := make(map[string]bool, len(entries))
	for _, entry := range entries {
		chuteId := strings.ToLower(computeChutesText(entry, names.ChuteId))
		if chuteId == "" {
			continue
		}
		if named[chuteId] {
			delete(counts, chuteId)
			continue
		}
		named[chuteId] = true
		count := int64(0)
		if member, ok := computeChutesMember(entry, names.InstanceCount); ok && json.Unmarshal(member, &count) == nil && 0 <= count {
			counts[chuteId] = count
		}
	}
	return counts, nil
}
