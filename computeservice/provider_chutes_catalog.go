// Chutes' catalog read (DESIGN-COMPUTE §4.3's E7 and Chutes' read, §6.3, §48.12; D-TIER-34): its public list of models
// and prices and its public count of each chute's instances, which compute_provider_prices takes each hour. Both are
// read without URnetwork's key, so the taskworker, which holds none, reads them.
//
//	models     each entry the list marks confidential_compute, by its chute_id and under the name the list's id gives
//	           (§6.3); a standard model is never listed, since its provider reads the prompt (D-TEEP-4). Its context,
//	           longest answer and features as the list states them, its prices in dollars a million tokens, and the
//	           label AP, Chutes' serving code being unmeasured (§4.5)
//	instances  how many instances of the chute are active, E7's count. A count that did not read leaves the models'
//	           prices standing with no count, which changes no model's mark
//
// The list decides nothing about who reads a prompt: a row enters the catalog only where the signed policy pins that
// name to that chute_id, and takes its label from there.
//
// research_notes' reading of 2026-11-23 records the two addresses and the names id, confidential_compute,
// context_length, max_output_length and supported_features. It records what the chute id, the prices and the instance
// count are, but not their names: ComputeChutesCatalogNames holds those, empty until a capture of the live answers
// gives them (G-PROV-chutes). Until then the read refuses, so the hour keeps the last one. Nothing here has met Chutes'
// live API (QD-1233).

package computeservice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// Why no catalog of Chutes is read: a name no capture confirms.
var errComputeChutesCatalogUnconfirmed = errors.New("no capture of Chutes' live answers confirms a name the catalog read needs")

// The features of supported_features the catalog lists.
const (
	computeChutesFeatureTools            = "tools"
	computeChutesFeatureStructuredOutput = "structured_outputs"
	computeChutesFeatureReasoning        = "reasoning"
)

// The path of an answer that is itself what is asked for.
const computeChutesWholeAnswer = "."

// The names in Chutes' two answers that no recorded reading gives. Each is a path of JSON member names joined by dots.
type ComputeChutesCatalogNames struct {
	// In an entry of the model list: the chute_id, and the prices of a million input, output and cached input tokens
	// in dollars. An entry with no cached price is priced as input there, never as free.
	ChuteId          string
	InputPrice       string
	OutputPrice      string
	CachedInputPrice string
	// In the instances answer: the list of chutes, "." where the answer is the list itself, and in one of its entries
	// the chute_id and the count of active instances.
	Chutes        string
	CountChuteId  string
	InstanceCount string
}

// The catalog read's settings.
type ComputeChutesCatalogSettings struct {
	// Chutes' public addresses, read with no key: its model list, and its count of each chute's instances.
	ModelsUrl    string
	InstancesUrl string
	// What a capture confirms. Empty by default: the read refuses.
	Names ComputeChutesCatalogNames
	// The efforts a model whose features include reasoning takes, beside off. None by default, since no recorded
	// reading says which levels Chutes takes; every model then lists off alone.
	ReasoningEfforts []sidecar.InferEffort
	// One gamma in nano-USD of Chutes credit: 1,000,000,000, since the list is priced in dollars, which the read turns
	// into gamma and the build back at the same value. It must be positive.
	GammaNanoUsd int64
	// The longest answer read, in bytes: 4 MiB, over a hundred times the list of 20 models. A longer one is refused.
	AnswerMaxByteCount int
	// How long one of the two reads may take: 20 s, so both end within the hour's CatalogReadTimeout.
	ReadTimeout time.Duration
}

// The defaults, the only place one is set.
func DefaultComputeChutesCatalogSettings() *ComputeChutesCatalogSettings {
	return &ComputeChutesCatalogSettings{
		ModelsUrl:          "https://llm.chutes.ai/v1/models",
		InstancesUrl:       "https://api.chutes.ai/chutes/utilization",
		GammaNanoUsd:       1_000_000_000,
		AnswerMaxByteCount: 4 * 1024 * 1024,
		ReadTimeout:        20 * time.Second,
	}
}

// An error for settings no catalog could be read under. An unconfirmed name is not one: the adapter builds without it,
// and only Catalog refuses.
func (self *ComputeChutesCatalogSettings) Validate() error {
	if self == nil || self.GammaNanoUsd <= 0 || self.AnswerMaxByteCount <= 0 || self.AnswerMaxByteCount == math.MaxInt || self.ReadTimeout <= 0 {
		return errors.New("chutes: the catalog read requires positive bounds and a gamma's value")
	}
	for _, address := range []string{self.ModelsUrl, self.InstancesUrl} {
		if target, err := url.Parse(address); err != nil || target.Scheme != "https" || target.Host == "" || target.User != nil {
			return errors.New("chutes: the catalog read requires https addresses")
		}
	}
	if slices.ContainsFunc(self.ReasoningEfforts, func(effort sidecar.InferEffort) bool { return !effort.Valid() }) {
		return errors.New("chutes: a reasoning effort none of §6.3's")
	}
	return nil
}

// errComputeChutesCatalogUnconfirmed with the first name still empty, or nil.
func (self *ComputeChutesCatalogNames) confirmed() error {
	for _, name := range []struct {
		of   string
		path string
	}{
		{of: "a model's chute_id", path: self.ChuteId},
		{of: "a model's input price", path: self.InputPrice},
		{of: "a model's output price", path: self.OutputPrice},
		{of: "a model's cached input price", path: self.CachedInputPrice},
		{of: "the instances answer's list", path: self.Chutes},
		{of: "a counted chute's chute_id", path: self.CountChuteId},
		{of: "a chute's active instances", path: self.InstanceCount},
	} {
		if name.path == "" {
			return fmt.Errorf("%w: %s", errComputeChutesCatalogUnconfirmed, name.of)
		}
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

// The model list, its entries kept as sent for the names a capture confirms.
type computeChutesModelList struct {
	Data []json.RawMessage `json:"data"`
}

// One entry of the model list, under the names the reading of 2026-11-23 records.
type computeChutesModel struct {
	Id                  string   `json:"id"`
	ConfidentialCompute bool     `json:"confidential_compute"`
	ContextLength       int64    `json:"context_length"`
	MaxOutputLength     int64    `json:"max_output_length"`
	SupportedFeatures   []string `json:"supported_features"`
}

// See ComputeProvider and the file header: refused whole where the list, or one of its confidential models, does not
// read, so the hour keeps the last read rather than drop a model for a fault of the answer.
func (self *chutesProvider) Catalog(ctx context.Context) (*ComputeProviderCatalog, error) {
	settings := self.settings.Catalog
	if err := settings.Names.confirmed(); err != nil {
		return nil, fmt.Errorf("%w: %w", errComputeChutesProvider, err)
	}
	document, err := self.catalogAnswer(ctx, settings.ModelsUrl)
	if err != nil {
		return nil, fmt.Errorf("%w: the model list: %w", errComputeChutesProvider, err)
	}
	list := &computeChutesModelList{}
	if json.Unmarshal(document, list) != nil || list.Data == nil {
		return nil, fmt.Errorf("%w: the model list is not Chutes' answer", errComputeChutesProvider)
	}
	catalog := &ComputeProviderCatalog{Provider: ComputeProviderIdChutes, GammaNanoUsd: settings.GammaNanoUsd, Models: []*ComputeProviderModel{}}
	for _, entry := range list.Data {
		model, err := settings.model(entry)
		if err != nil {
			return nil, fmt.Errorf("%w: the model list: %w", errComputeChutesProvider, err)
		}
		if model != nil {
			catalog.Models = append(catalog.Models, model)
		}
	}
	counts, err := self.instanceCounts(ctx)
	if err != nil {
		if log := self.args.Log; log != nil {
			log.Warningf("[compute] Chutes' models are priced without a count of their instances: %v", err)
		}
		return catalog, nil
	}
	for _, model := range catalog.Models {
		model.Capacity, model.CapacityKnown = counts[model.ModelId]
	}
	return catalog, nil
}

// One entry of the model list as the catalog takes it; nil for a standard model.
func (self *ComputeChutesCatalogSettings) model(entry json.RawMessage) (*ComputeProviderModel, error) {
	listed := &computeChutesModel{}
	if json.Unmarshal(entry, listed) != nil || listed.Id == "" {
		return nil, errors.New("an entry without its id")
	}
	if !listed.ConfidentialCompute {
		return nil, nil
	}
	chuteId := computeChutesText(entry, self.Names.ChuteId)
	if chuteId == "" {
		return nil, fmt.Errorf("%s names no chute", listed.Id)
	}
	if listed.ContextLength <= 0 {
		return nil, fmt.Errorf("%s states no context window", listed.Id)
	}
	price := func(path string) (int64, error) {
		member, ok := computeChutesMember(entry, path)
		if !ok {
			return 0, fmt.Errorf("%s lacks a price", listed.Id)
		}
		dollars := &computeDirectDecimal{}
		if err := json.Unmarshal(member, dollars); err != nil {
			return 0, fmt.Errorf("%s: %w", listed.Id, err)
		}
		nanoUsd, err := dollars.nanoUsd()
		if err != nil {
			return 0, fmt.Errorf("%s: %w", listed.Id, err)
		}
		return computeDirectNanoGamma(nanoUsd, self.GammaNanoUsd)
	}
	input, err := price(self.Names.InputPrice)
	if err != nil {
		return nil, err
	}
	output, err := price(self.Names.OutputPrice)
	if err != nil {
		return nil, err
	}
	// a cache Chutes does not price is billed as input, never as free
	cached := input
	if _, priced := computeChutesMember(entry, self.Names.CachedInputPrice); priced {
		if cached, err = price(self.Names.CachedInputPrice); err != nil {
			return nil, err
		}
	}
	// an answer the list bounds by nothing smaller is bounded by the window
	maxOutput := listed.MaxOutputLength
	if maxOutput <= 0 || listed.ContextLength < maxOutput {
		maxOutput = listed.ContextLength
	}
	efforts := []sidecar.InferEffort{sidecar.InferEffortOff}
	if slices.Contains(listed.SupportedFeatures, computeChutesFeatureReasoning) {
		for _, effort := range computeCatalogEffortOrder {
			if effort != sidecar.InferEffortOff && slices.Contains(self.ReasoningEfforts, effort) {
				efforts = append(efforts, effort)
			}
		}
	}
	return &ComputeProviderModel{
		ModelId:                        chuteId,
		Name:                           listed.Id,
		Label:                          sidecar.ComputeLabelAp,
		ServingCodeUnmeasured:          true,
		Efforts:                        efforts,
		ContextWindow:                  listed.ContextLength,
		MaxOutput:                      maxOutput,
		Tools:                          slices.Contains(listed.SupportedFeatures, computeChutesFeatureTools),
		StructuredOutput:               slices.Contains(listed.SupportedFeatures, computeChutesFeatureStructuredOutput),
		Modalities:                     []sidecar.InferModality{sidecar.InferModalityText},
		InputNanoGammaPerMillion:       input,
		OutputNanoGammaPerMillion:      output,
		CachedInputNanoGammaPerMillion: cached,
	}, nil
}

// The active instances of each chute the count names, by chute_id. A chute with no whole count, or named twice, is left
// out, so nothing is said of it.
func (self *chutesProvider) instanceCounts(ctx context.Context) (map[string]int64, error) {
	names := &self.settings.Catalog.Names
	document, err := self.catalogAnswer(ctx, self.settings.Catalog.InstancesUrl)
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
		chuteId := computeChutesText(entry, names.CountChuteId)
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

// One of the two public answers, whole.
func (self *chutesProvider) catalogAnswer(ctx context.Context, address string) ([]byte, error) {
	target, err := url.Parse(address)
	if err != nil {
		return nil, errors.New("no address")
	}
	return self.publicAnswer(ctx, target, self.settings.Catalog.ReadTimeout, self.settings.Catalog.AnswerMaxByteCount)
}
