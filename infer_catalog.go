//go:build !ios_extension && !sidecar_http

// The catalog (DESIGN-COMPUTE §6.3, R-INFER-1, D-INFER-1, CO-11): one list of every model this device may use, local or
// remote, in a TEE or not, each with its label, and of the search endpoints, the same for the Harness, the gateway and
// every agent either launches. Its local entries come from the release manifest (infer_manifest.go), judged against
// this device's capabilities; its remote entries, the broker's catalog joined with the signed policy, are joined in
// later (Join; INFER-M12-01), and so are the search endpoints (§21).
//
// An entry is one model: its provider, its model part and the efforts it takes, so its canonical names are
// <provider>-<model>-<effort>, one an effort, and its alias <provider>-<model> where its model part does not end in an
// effort word (infer_name.go). Resolve is the only way a name becomes a model: it reads the name's one reading, finds
// its entry, and settles the effort: a full name's own, which wins over the request's (Q-INFER-5), never one the
// model does not list, and an alias's from the request's, mapped to the nearest the model lists, else the model's
// default. A name no entry answers is unknown; the parse alone never makes a name exist.
//
// The catalog shows only what this device may use, and says why not of the rest: a local entry the device lacks the
// memory, the speed, a build or an accelerator for is listed unavailable with the reason, which Resolve answers with, and
// so is an entry the person's or the network's limits refuse (Limit, Refuse); a platform with no engine build lists no
// local entry at all, saying so (§6.5). A filter or floor that leaves no remote entry usable keeps the local ones and
// says why no remote one is offered.
//
// Traps it keeps: no catalog holds two entries of one name, or one model twice, so a catalog that would is refused
// whole; no remote entry calls itself local; and nothing here reads a disclosure's text, which CTRUST renders from the
// signed policy: an entry carries its disclosure's id alone.
//
// A catalog is never changed once built: every method returns copies, so it is safe for concurrent use.

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// What serves an entry (§6.3).
type InferCatalogKind string

const (
	// The local engine on this device (§6.5).
	InferCatalogKindLocal InferCatalogKind = "local"
	// A TEE provider, through the broker, end to end encrypted to an instance the device verified (§6.6).
	InferCatalogKindTee InferCatalogKind = "tee"
	// A provider without a TEE, called from the device with the broker's per-request signature (§6.6).
	InferCatalogKindDirect InferCatalogKind = "direct"
	// A person's own connected subscription. No broker or price applies.
	InferCatalogKindPlan InferCatalogKind = "plan"
	// A person's own provider API key (DESIGN-THIRD-PASS §56). No broker applies, and the provider charges the person.
	InferCatalogKindKey InferCatalogKind = "key"
	// A search endpoint, not a model (§21).
	InferCatalogKindSearch InferCatalogKind = "search"
)

// Whether the person's own account at the provider answers, a plan's or a key's: URnetwork holds and charges nothing
// for it, only the person's own yes covers it, and nothing chooses it for them.
func (self InferCatalogKind) personal() bool {
	return self == InferCatalogKindPlan || self == InferCatalogKindKey
}

// A signed model's optional bench results (§31.8). The zero value always
// takes the strength's defaults. A comparable value binds every option to the
// verified pin without mutable maps or pointers shared by catalog copies.
type InferAmplifiers struct {
	TeacherPack        HarnessTeacherPack `json:"teacher_pack,omitzero"`
	TunedPrompt        string             `json:"tuned_prompt,omitempty"`
	InjectionExecuted  uint64             `json:"injection_executed,omitempty"`
	InjectionIgnored   uint64             `json:"injection_ignored,omitempty"`
	InjectionRefused   uint64             `json:"injection_refused,omitempty"`
	InjectionIncapable uint64             `json:"injection_incapable,omitempty"`
	EditFormat         string             `json:"edit_format,omitempty"`
	WorkingBudget      int64              `json:"working_budget,omitempty"`
	Compaction         string             `json:"compaction,omitempty"`
	MeterShare         bool               `json:"meter_share,omitempty"`
	TimingHint         bool               `json:"timing_hint,omitempty"`
	ParallelAttempts   int64              `json:"parallel_attempts,omitempty"`
	SuggestedMentor    string             `json:"suggested_mentor,omitempty"`
	MentorGainPoints   int64              `json:"mentor_gain_points,omitempty"`
	MentorCostNanoUsd  uint64             `json:"mentor_cost_nano_usd,omitempty"`
}

// A measured setting cannot silently fall through to a different policy.
func (self InferAmplifiers) valid(window int64, efforts []InferEffort) bool {
	if pack := self.TeacherPack.content(); pack != nil && !slices.Contains(efforts, pack.Effort) {
		return false
	}
	if len(self.TunedPrompt) > DefaultInferSettings().TeacherByteCount {
		return false
	}
	switch self.EditFormat {
	case "", "edit", "apply_patch", "write":
	default:
		return false
	}
	switch self.Compaction {
	case "", "both", "clear":
	default:
		return false
	}
	return self.WorkingBudget >= 0 && self.WorkingBudget <= window &&
		(self.ParallelAttempts == 0 || self.ParallelAttempts >= 2 && self.ParallelAttempts <= 4)
}

// How the Harness runs a model (§7.4), as measured by the Harness bench.
type HarnessStrength string

const (
	HarnessStrengthStrong HarnessStrength = "strong"
	HarnessStrengthWeak   HarnessStrength = "weak"
)

// The two old spellings are confined to old signed rows and journal entries.
type legacyHarnessStrength string

// Refuse an empty or unknown value even when the legacy field is present only once.
func (self *legacyHarnessStrength) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return err
	}
	if text != "guided" && text != "lean" {
		return errors.New("unknown legacy harness strength")
	}
	*self = legacyHarnessStrength(text)
	return nil
}

// A legacy row always named a measurement. New rows can omit the default, but cannot claim a different
// strength without a measurement. A local release has no frontier mark.
func inferHarnessStrength(strength HarnessStrength, measured bool, measuredOn string, frontier bool, legacy legacyHarnessStrength) (HarnessStrength, bool, bool) {
	if legacy != "" {
		if strength != "" || measured || measuredOn != "" || frontier {
			return "", false, false
		}
		switch legacy {
		case "lean":
			return HarnessStrengthWeak, true, true
		case "guided":
			return HarnessStrengthStrong, true, true
		default:
			return "", false, false
		}
	}
	if measured {
		if measuredOn != "" {
			if _, err := time.Parse(time.DateOnly, measuredOn); err != nil {
				return "", false, false
			}
		}
		return strength, true, strength.valid()
	}
	initial := HarnessStrengthStrong
	if frontier {
		initial = HarnessStrengthWeak
	}
	return initial, false, measuredOn == "" && (strength == "" || strength == initial)
}

// Whether the value names a strength.
func (self HarnessStrength) valid() bool {
	return self == HarnessStrengthStrong || self == HarnessStrengthWeak
}

// The strength a model runs, with strong as the default.
func (self HarnessStrength) effective() HarnessStrength {
	if self == HarnessStrengthWeak {
		return self
	}
	return HarnessStrengthStrong
}

// A present strength must name one of the two values. An omitted field keeps its zero value for encoding.
func (self *HarnessStrength) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return err
	}
	strength := HarnessStrength(text)
	if !strength.valid() {
		return errors.New("the harness strength must be strong or weak")
	}
	*self = strength
	return nil
}

// The device classes §6.5's defaults name.
type InferDeviceClass string

const (
	InferDeviceClassPhone   InferDeviceClass = "phone"
	InferDeviceClassLaptop  InferDeviceClass = "laptop"
	InferDeviceClassDesktop InferDeviceClass = "desktop"
)

// The disclosure id prefixes of §2.8: inference:<provider> and search:<engine>.
const (
	inferDisclosurePrefix  = "inference:"
	searchDisclosurePrefix = "search:"
)

// A binary gigabyte, for the memory a reason names.
const inferGibByteCount = 1024 * 1024 * 1024

var (
	// A set of entries no catalog may hold: one not whole, two of one name or model, or a joined entry that calls
	// itself local. The message names the first fault.
	ErrInferCatalogInvalid = errors.New("catalog refused")
	// A name the grammar reads but no entry answers.
	ErrInferModelUnknown = errors.New("no such model in the catalog")
	// A full name whose effort its model does not list; the router never sends a model one (§6.4).
	ErrInferEffortUnlisted = errors.New("the model does not take that effort")
	// A model this device may not use, the message saying why (§6.3).
	ErrInferModelUnavailable = errors.New("model unavailable")
)

// What a device can run a local model on: its platform, class, memory and accelerators. ur's desktops read it from
// their OS (INFER-M11-04) and the apps from their host's Capabilities (INFER-M11-06).
type InferDeviceCapabilities struct {
	// GOOS/GOARCH, with ios/arm64 and android/arm64 for the phones.
	Platform string `json:"platform"`
	// Which of §6.5's defaults applies.
	Class InferDeviceClass `json:"class"`
	// Its memory, in bytes; non-positive when unknown, which leaves every local model unavailable.
	MemoryByteCount int64 `json:"memory_byte_count"`
	// Whether the memory is unified, shared by CPU and GPU, as on Apple silicon (§6.5's largest default).
	UnifiedMemory bool `json:"unified_memory"`
	// How fast its processor reads its memory, in bytes a second, as measured on it (infer_engine_speed.go); 0 when not
	// measured, which finds no model too slow for it.
	MemoryBytesPerSecond int64 `json:"memory_bytes_per_second,omitempty"`
	// Whether it is an x86-64 processor without AVX, as some of 2020 still are; false where it wasn't looked for.
	LacksAvx bool `json:"lacks_avx,omitempty"`
	// What it can run a model on beyond its CPU, which every device has.
	Accelerators []InferAccelerator `json:"accelerators"`
}

// Whether the device was sold with at least byteCount of memory. A system keeps part of its memory for itself and for its
// graphics and reports the rest: a laptop of 16 GiB says 15.4 or less and a phone of 6 GiB about 5.5. A floor names what a
// device is sold with, so what it reports may lie below it by the settings' DeviceMemoryHeldFraction.
func (self *InferDeviceCapabilities) holdsMemory(byteCount int64, settings *InferSettings) bool {
	held := min(max(settings.DeviceMemoryHeldFraction, 0), 1)
	return byteCount-int64(float64(byteCount)*held) <= self.MemoryByteCount
}

// A copy sharing nothing.
func (self *InferDeviceCapabilities) clone() *InferDeviceCapabilities {
	if self == nil {
		return nil
	}
	clone := *self
	clone.Accelerators = slices.Clone(self.Accelerators)
	return &clone
}

// A local entry's own fields (§6.3): its files for this device's platform, its memory floor, its accelerators and its
// measured decode rates.
type InferLocalModel struct {
	// The manifest's files that serve this device's platform; a build per accelerator where there are several.
	Files []*InferManifestModelFile `json:"files"`
	// The least memory a device that runs it is sold with, in bytes.
	MinMemoryByteCount int64 `json:"min_memory_byte_count"`
	// What it runs on.
	Accelerators []InferAccelerator `json:"accelerators"`
	// Decode rates measured on reference devices, on what this device has too.
	DecodeRates []*InferDecodeRate `json:"decode_rates,omitempty"`
}

// A copy sharing nothing. A nil file or rate stays nil, for the entry's check to refuse, since an entry is copied
// before it is checked.
func (self *InferLocalModel) clone() *InferLocalModel {
	clone := *self
	clone.Files = make([]*InferManifestModelFile, len(self.Files))
	for i, file := range self.Files {
		if file == nil {
			continue
		}
		fileClone := *file
		fileClone.Platforms = slices.Clone(file.Platforms)
		clone.Files[i] = &fileClone
	}
	clone.Accelerators = slices.Clone(self.Accelerators)
	clone.DecodeRates = make([]*InferDecodeRate, len(self.DecodeRates))
	for i, rate := range self.DecodeRates {
		if rate == nil {
			continue
		}
		rateClone := *rate
		clone.DecodeRates[i] = &rateClone
	}
	return &clone
}

// A remote entry's own fields (§6.3), which the broker's catalog and the signed policy fill (INFER-M12-01): the
// provider's own id for the model, the network's three prices, and for a TEE label the policy profiles it may run on
// and whether the TEE's evidence leaves the provider's serving code unmeasured (§4.5).
type InferRemoteModel struct {
	FirstTokenP95 *InferFirstTokenTimes `json:"first_token_p95_ms,omitempty"`
	// Only the current verified policy supplies this identity.
	Weights string `json:"weights,omitempty"`
	// Published offers. Before steering, the device checks the seller's own price.
	Tiers []InferOfferTier `json:"tiers,omitempty"`
	// The holder shown before this call's evidence is checked.
	Holder string `json:"holder,omitempty"`
	// The seller's region claim, never proof of residence.
	RegionClaim string `json:"region_claim,omitempty"`
	// The provider's own id for the model, as the policy pins it (Chutes: its chute_id's model).
	ProviderModelId string `json:"provider_model_id"`
	// The network's prices per million tokens, in nano-USD (model.NanoCents' unit, §9.6).
	InputNanoUsdPerMillion       int64 `json:"input_nano_usd_per_million"`
	OutputNanoUsdPerMillion      int64 `json:"output_nano_usd_per_million"`
	CachedInputNanoUsdPerMillion int64 `json:"cached_input_nano_usd_per_million"`
	// For a TEE label, the ids of the policy profiles it may run on (§5.4).
	Profiles []string `json:"profiles,omitempty"`
	// For a TEE label, set where §4.5 says the provider's serving code is not measured, which every surface shows as
	// "serving code measured: no".
	ServingCodeUnmeasured bool `json:"serving_code_unmeasured,omitempty"`
	// The model's prompt cache, its write prices among it (entry 25 §50.11; infer_catalog_cache.go); nil where the
	// catalog says nothing of one.
	Cache *InferRemoteCache `json:"cache,omitempty"`
}

// A copy sharing nothing.
func (self *InferRemoteModel) clone() *InferRemoteModel {
	clone := *self
	clone.Profiles = slices.Clone(self.Profiles)
	clone.Tiers = slices.Clone(self.Tiers)
	clone.Cache = self.Cache.clone()
	if self.FirstTokenP95 != nil {
		times := *self.FirstTokenP95
		clone.FirstTokenP95 = &times
	}
	return &clone
}

// A search endpoint's own fields (§21): its kind, search/<engine>/<kind>'s last part, and its price.
type InferSearchEndpoint struct {
	// The endpoint's mode, such as fast.
	Kind string `json:"kind"`
	// The price per search, in nano-USD.
	NanoUsdPerSearch int64 `json:"nano_usd_per_search"`
}

// The exact signed selection behind a joined remote entry. Immutable and shared by the entry's copies.
type inferCatalogPolicyModel struct {
	family          string
	weights         string
	policy          *ComputePolicy
	provider        string
	model           string
	kind            InferCatalogKind
	label           ComputeLabel
	providerModelId string
	harnessStrength HarnessStrength
	harnessSettings *HarnessModelSettings
	defaultEffort   InferEffort
	providerEffort  InferEffort
	measured        bool
	measuredOn      string
	frontier        bool
	amplifiers      InferAmplifiers
	benchCache      []InferBenchCache
	probe           *HarnessProbe
}

// One entry of §6.3's catalog: a model, or a search endpoint.
type InferCatalogEntry struct {
	// The maker's model line (§49.9), shared across deployments of the same weights. Unknown on older pins.
	Family string `json:"family,omitempty"`

	// Only the owner's plan source can attach a login to an entry.
	plan       *planSelection
	PlanName   string `json:"plan_name,omitempty"`
	ModelsAtMs int64  `json:"models_at_ms,omitempty"`
	// Only the owner's own store can attach a key to an entry (provider_key_models.go), and what its row says of it.
	key *providerKeySelection
	Key *InferKeyModel `json:"key,omitempty"`
	// The provider's slug: local for this device's models, a remote provider's, or a search endpoint's engine.
	Provider string `json:"provider"`
	// The model part of its names; empty for a search endpoint.
	Model string `json:"model,omitempty"`
	// What serves it.
	Kind InferCatalogKind `json:"kind"`
	// Its label (§4.3): local for a local entry, A1, A2 or AP for a TEE one, none for a direct one or a search.
	Label ComputeLabel `json:"label"`
	// The efforts it takes, off alone where it has no reasoning.
	Efforts []InferEffort `json:"efforts,omitempty"`
	// The effort an alias asked for none in particular runs at (Q-INFER-5), one of Efforts.
	DefaultEffort InferEffort `json:"default_effort,omitempty"`
	// Its context window, in tokens.
	ContextWindow int64 `json:"context_window,omitempty"`
	// The most tokens one answer holds.
	MaxOutput int64 `json:"max_output,omitempty"`
	// Whether it calls tools.
	Tools bool `json:"tools"`
	// The tokens a request's tool schemas and the skill may take (§7.4): its window over the settings'
	// ToolBudgetWindowDivisor, a quarter. The catalog sets it from the window, whatever an entry given to it held.
	ToolBudget int64 `json:"tool_budget,omitempty"`
	// The effective Harness strength from the release manifest or verified compute policy. Empty for a search endpoint.
	HarnessStrength HarnessStrength `json:"harness,omitempty"`
	// The bench measurements for this exact model pin (§42.9).
	HarnessSettings *HarnessModelSettings `json:"harness_settings,omitempty"`
	// A signed measurement overrides the frontier default. A missing date denotes a legacy measurement.
	Measured   bool   `json:"measured,omitempty"`
	MeasuredOn string `json:"measured_on,omitempty"`
	// Only the signed policy can mark a closed, top-tier model.
	Frontier bool `json:"frontier,omitempty"`
	// Measured amplifier settings travel with the signed row.
	Amplifiers InferAmplifiers `json:"amplifiers,omitzero"`
	// Token counts from the signed Harness bench, per task type and strength (§50.5).
	BenchCache []InferBenchCache `json:"bench_cache,omitempty"`
	// The Harness probe's newest result here (§31.4), nil where nobody probed it. A failure holds Harness runs back.
	Probe *HarnessProbe `json:"probe,omitempty"`
	// Whether it gives structured output.
	StructuredOutput bool `json:"structured_output"`
	// What it takes in.
	Modalities []InferModality `json:"modalities,omitempty"`
	// Its weights' license.
	License string `json:"license,omitempty"`
	// A local entry's own fields.
	Local *InferLocalModel `json:"local,omitempty"`
	// A remote entry's own fields.
	Remote *InferRemoteModel `json:"remote,omitempty"`
	// A search endpoint's own fields.
	Search *InferSearchEndpoint `json:"search,omitempty"`
	// Why this device may not use it; empty when it may.
	Unavailable string `json:"unavailable,omitempty"`
	// Unavailable only for want of a connection: it is a remote model, and the person's settings can't be read now.
	NeedsConnection bool `json:"needs_connection,omitempty"`
	// The signed remote selection. Never part of a catalog's JSON.
	policyModel *inferCatalogPolicyModel
	// The rule of the router's check that refused it, where a list refused it (limit). The person's lists show it
	// (InferModelsEntry), and by the tiers' rule a surface names the switch.
	refusedBy ComputeModelRule
}

// A copy with its own model fields. The signed selection, when present, is immutable and shared.
func (self *InferCatalogEntry) clone() *InferCatalogEntry {
	clone := *self
	clone.BenchCache = slices.Clone(self.BenchCache)
	clone.Probe = self.Probe.clone()
	clone.Efforts = slices.Clone(self.Efforts)
	clone.HarnessSettings = self.HarnessSettings.clone()
	clone.Modalities = slices.Clone(self.Modalities)
	if self.Local != nil {
		clone.Local = self.Local.clone()
	}
	if self.Remote != nil {
		clone.Remote = self.Remote.clone()
	}
	clone.Key = self.Key.clone()
	if self.Search != nil {
		searchClone := *self.Search
		clone.Search = &searchClone
	}
	return &clone
}

// Whether the entry still matches the signed selection. A caller can edit the model fields of a copied entry.
func (self *InferCatalogEntry) matchesPolicyModel() bool {
	signed := self.policyModel
	return signed != nil && self.Remote != nil && self.Provider == signed.provider && self.Model == signed.model &&
		self.Kind == signed.kind && self.Label == signed.label && self.Remote.ProviderModelId == signed.providerModelId &&
		self.Remote.Weights == signed.weights && self.Family == signed.family && self.HarnessStrength == signed.harnessStrength && self.Measured == signed.measured &&
		self.MeasuredOn == signed.measuredOn && self.Frontier == signed.frontier && self.HarnessSettings.same(signed.harnessSettings) && self.DefaultEffort == signed.defaultEffort && self.Amplifiers == signed.amplifiers && slices.Equal(self.BenchCache, signed.benchCache) &&
		self.Probe.same(signed.probe)
}

// Discard every unverified claim, including the source of the strength.
func (self *InferCatalogEntry) clearHarnessStrength() {
	self.HarnessStrength = HarnessStrengthStrong
	self.Family = ""
	self.Measured = false
	self.MeasuredOn = ""
	self.Frontier = false
	if self.policyModel != nil && self.policyModel.harnessSettings != nil {
		self.DefaultEffort = self.policyModel.providerEffort
	}
	self.Amplifiers = InferAmplifiers{}
	self.HarnessSettings = nil
	self.BenchCache = nil
	self.Probe = nil
	self.policyModel = nil
}

// Whether a remote entry's pin and strength must be resolved again under the current policy.
func (self *InferCatalogEntry) policyChanged(policy *ComputePolicy) bool {
	signed := self.policyModel
	if signed == nil || signed.policy == policy {
		return false
	}
	return policy == nil || len(policy.signature) == 0 || signed.policy.Version != policy.Version ||
		!bytes.Equal(signed.policy.document, policy.document)
}

// The canonical name of the model at effort, <provider>-<model>-<effort>; empty for a search endpoint.
func (self *InferCatalogEntry) Name(effort InferEffort) string {
	if self.Kind == InferCatalogKindSearch {
		return ""
	}
	return (&InferModelName{Provider: self.Provider, Model: self.Model, Effort: effort}).String()
}

// Its canonical names, one for each effort it lists, in its order; none for a search endpoint.
func (self *InferCatalogEntry) Names() []string {
	if self.Kind == InferCatalogKindSearch {
		return []string{}
	}
	names := make([]string, len(self.Efforts))
	for i, effort := range self.Efforts {
		names[i] = self.Name(effort)
	}
	return names
}

// Its alias, <provider>-<model>; empty for a search endpoint, and for a model whose model part ends in an effort
// word, which takes no alias (§6.3).
func (self *InferCatalogEntry) Alias() string {
	if self.Kind == InferCatalogKindSearch {
		return ""
	}
	if last := strings.LastIndexByte(self.Model, '-'); 0 <= last && InferEffort(self.Model[last+1:]).Valid() {
		return ""
	}
	if InferEffort(self.Model).Valid() {
		return ""
	}
	return self.Provider + "-" + self.Model
}

// A search endpoint's id, search/<engine>/<kind>; empty for a model.
func (self *InferCatalogEntry) SearchId() string {
	if self.Kind != InferCatalogKindSearch || self.Search == nil {
		return ""
	}
	return (&InferSearchId{Engine: self.Provider, Kind: self.Search.Kind}).String()
}

// The id of the disclosure whose summary line shows beside it (§2.8): inference:<provider> for a model, local's
// among them, and search:<engine> for a search endpoint. CTRUST renders the text from the signed policy.
func (self *InferCatalogEntry) DisclosureId() string {
	if self.Kind == InferCatalogKindPlan {
		return PlanDisclosureId(self.Provider)
	}
	if self.Kind == InferCatalogKindKey && self.Key != nil {
		return providerKeyDisclosurePrefix + self.Key.Provider
	}
	if self.Kind == InferCatalogKindSearch {
		return searchDisclosurePrefix + self.Provider
	}
	return inferDisclosurePrefix + self.Provider
}

// Empty when the entry is whole, else its first fault, the entry named only once its name parts are known to be in
// the grammar.
func (self *InferCatalogEntry) fault(settings *InferSettings) string {
	if self.Kind == InferCatalogKindSearch {
		if self.Amplifiers != (InferAmplifiers{}) || self.Probe != nil || self.Search == nil || self.Local != nil || self.Remote != nil || self.Model != "" || self.Family != "" || self.HarnessSettings != nil || self.HarnessStrength != "" || self.Measured || self.MeasuredOn != "" || self.Frontier {
			return "a search entry with other than a search's fields"
		}
		id := self.SearchId()
		if _, err := InferParseSearchId(id, settings); err != nil {
			return "a search entry whose id is not search/<engine>/<kind>"
		}
		if self.Label != ComputeLabelNone || self.Search.NanoUsdPerSearch < 0 {
			return "the search entry " + id + " with a label other than none or a negative price"
		}
		return ""
	}
	if !inferValidProvider(self.Provider) {
		return "an entry whose provider is not a slug"
	}
	if self.Family != "" && (inferModelPartFault(self.Family) != "" || len(self.Family) > settings.NameMaxByteCount) {
		return "invalid model family"
	}
	if fault := inferModelPartFault(self.Model); fault != "" {
		return "an entry with " + fault
	}
	// bounded before any message names it
	if settings.NameMaxByteCount < len(self.Provider)+len(self.Model)+1 {
		return fmt.Sprintf("an entry whose name passes %d bytes", settings.NameMaxByteCount)
	}
	name := self.Provider + "-" + self.Model
	if (self.Kind == InferCatalogKindKey) != ProviderKeySlug(self.Provider) || (self.Kind == InferCatalogKindKey) != (self.key != nil && self.Key != nil) {
		// a name that ends its provider in key says that the person's own key pays, and no other entry may say it
		return "the entry " + name + " mixing a person's own key with another kind"
	}
	switch self.Kind {
	case InferCatalogKindLocal:
		if self.Provider != computeLocalProvider || self.Label != ComputeLabelLocal || self.Local == nil ||
			self.Remote != nil || self.Search != nil {
			return "the local entry " + name + " without the local provider, label and fields alone"
		}
	case InferCatalogKindPlan:
		if !planLoginIdKnown(self.Provider) || self.plan == nil || self.Label != ComputeLabelNone || self.Local != nil || self.Remote != nil || self.Search != nil || inferDropTeeMarks(self.Model) != self.Model {
			return "an invalid personal plan model"
		}
	case InferCatalogKindKey:
		if self.Label != ComputeLabelNone || self.plan != nil || self.Local != nil || self.Remote != nil || self.Search != nil || inferDropTeeMarks(self.Model) != self.Model {
			return "an invalid model of a person's own key"
		}
	case InferCatalogKindTee, InferCatalogKindDirect:
		labelFits := (self.Kind == InferCatalogKindTee && self.Label.Tee()) ||
			(self.Kind == InferCatalogKindDirect && self.Label == ComputeLabelNone)
		if self.Provider == computeLocalProvider || self.Label == ComputeLabelLocal {
			// nothing remote may pass for a model on this device
			return "the remote entry " + name + " calling itself local"
		}
		if !labelFits || self.Remote == nil || self.Local != nil || self.Search != nil {
			return "the remote entry " + name + " without a label its kind allows and remote fields alone"
		}
		if self.Label == ComputeLabelNone && inferDropTeeMarks(self.Model) != self.Model {
			// no name claims what its label denies (D-INFER-1, Q-PROV-8), whatever the broker's catalog says
			return "the entry " + name + " labeled none with a TEE mark in its name"
		}
		if self.Remote.InputNanoUsdPerMillion < 0 || self.Remote.OutputNanoUsdPerMillion < 0 ||
			self.Remote.CachedInputNanoUsdPerMillion < 0 {
			return "the remote entry " + name + " with a negative price"
		}
		if fault := self.Remote.Cache.fault(settings); fault != "" {
			return "the remote entry " + name + " with " + fault
		}
	default:
		return "the entry " + name + " of an unknown kind"
	}
	if !self.Amplifiers.valid(self.ContextWindow, self.Efforts) {
		return "the entry " + name + " with invalid amplifier settings"
	}
	if self.HarnessStrength != "" && !self.HarnessStrength.valid() {
		return "the entry " + name + " with an unknown harness strength"
	}
	if len(self.Efforts) == 0 {
		return "the entry " + name + " with no effort"
	}
	for i, effort := range self.Efforts {
		if !effort.Valid() || slices.Contains(self.Efforts[:i], effort) {
			return "the entry " + name + " with an unknown or repeated effort"
		}
		if settings.NameMaxByteCount < len(self.Name(effort)) {
			return fmt.Sprintf("the entry %s with a name longer than %d bytes", name, settings.NameMaxByteCount)
		}
	}
	if !slices.Contains(self.Efforts, self.DefaultEffort) {
		return "the entry " + name + " with a default effort it does not list"
	}
	if self.ContextWindow <= 0 || self.MaxOutput <= 0 || self.ContextWindow < self.MaxOutput {
		return "the entry " + name + " whose window and output are not positive, the output within the window"
	}
	if !slices.Contains(self.Modalities, InferModalityText) {
		return "the entry " + name + " with no text modality"
	}
	for i, modality := range self.Modalities {
		if !slices.Contains(inferModalities, modality) || slices.Contains(self.Modalities[:i], modality) {
			return "the entry " + name + " with an unknown or repeated modality"
		}
	}
	return ""
}

// Why a device lists no model of its own, for an app to say in the person's language; LocalUnavailable has the words for
// a log. Empty where it lists one.
type InferLocalNone string

const (
	// this build has no engine for a device of this kind, or no model for it
	InferLocalNoneUnsupported InferLocalNone = "unsupported"
	// the engine's program is not where the app or ur has it: what is installed is not whole
	InferLocalNoneEngineMissing InferLocalNone = "engine_missing"
	// the system cannot confine the engine, so none runs (R-INFER-2)
	InferLocalNoneSystem InferLocalNone = "system"
	// what the device can run did not read, now
	InferLocalNoneUnread InferLocalNone = "unread"
)

// Which reason an engine's Capabilities refused for.
func inferLocalNoneOf(err error) InferLocalNone {
	switch {
	case errors.Is(err, ErrInferEngineMissing):
		return InferLocalNoneEngineMissing
	case errors.Is(err, ErrInferEngineUnconfined):
		return InferLocalNoneSystem
	case errors.Is(err, errInferEngineNotRunnable):
		return InferLocalNoneUnsupported
	}
	return InferLocalNoneUnread
}

// The catalog this device sees. Built by NewInferCatalog, NewInferLocalCatalog or Join, and never changed after.
type InferCatalog struct {
	entries []*InferCatalogEntry
	// the device its local entries were judged for; nil for a catalog with no device
	device *InferDeviceCapabilities
	// why it lists no local entry, or empty, and which of InferLocalNone's reasons that is
	localUnavailable string
	localNone        InferLocalNone
	// why it offers no remote entry, or empty
	remoteUnavailable string
	// whether that is because the remote catalog didn't read, and the rules its models were refused by (infer_no_model.go)
	remoteUnread  bool
	remoteRefused []string
	// the tiers that were off as the list was limited
	tiersOff []ModelTier
	settings *InferSettings
	// every canonical name, alias and search id, to the entry it names
	nameEntries map[string]*InferCatalogEntry
	// each model's entry, by <provider>-<model>
	modelEntries map[string]*InferCatalogEntry
}

// A catalog of remote entries and search endpoints, with no device and no local entry: each entry copied, checked
// whole, and its tool budget set from its window. Refused with ErrInferCatalogInvalid, whole, if any entry is not
// whole, is local, since only the release manifest names a model on a device (NewInferLocalCatalog), or two share a
// name or a model (§6.3).
func NewInferCatalog(entries []*InferCatalogEntry, settings *InferSettings) (*InferCatalog, error) {
	if err := inferRefuseLocalEntries(entries); err != nil {
		return nil, err
	}
	return newInferCatalog(entries, nil, "", settings)
}

// ErrInferCatalogInvalid where an entry given from outside the release manifest calls itself local.
func inferRefuseLocalEntries(entries []*InferCatalogEntry) error {
	for _, entry := range entries {
		if entry != nil && (entry.Kind == InferCatalogKindPlan || planLoginIdKnown(entry.Provider) || entry.Provider == PlanIdGoogle || entry.plan != nil || entry.PlanName != "" || entry.ModelsAtMs != 0) {
			return fmt.Errorf("%w: a plan model outside the person's login", ErrInferCatalogInvalid)
		}
		if entry != nil && (entry.Kind == InferCatalogKindKey || ProviderKeySlug(entry.Provider) || entry.key != nil || entry.Key != nil) {
			return fmt.Errorf("%w: a model of a person's own key outside their own store", ErrInferCatalogInvalid)
		}
		if entry != nil && (entry.Kind == InferCatalogKindLocal || entry.Label == ComputeLabelLocal ||
			entry.Provider == computeLocalProvider) {
			return fmt.Errorf("%w: an entry from outside the release manifest calls itself local", ErrInferCatalogInvalid)
		}
	}
	return nil
}

// The catalog over entries, for device.
func newInferCatalog(entries []*InferCatalogEntry, device *InferDeviceCapabilities, localUnavailable string, settings *InferSettings) (*InferCatalog, error) {
	catalog := &InferCatalog{
		entries:          make([]*InferCatalogEntry, 0, len(entries)),
		localUnavailable: localUnavailable,
		settings:         settings,
		nameEntries:      map[string]*InferCatalogEntry{},
		modelEntries:     map[string]*InferCatalogEntry{},
	}
	if device != nil {
		catalog.device = device.clone()
	}
	name := func(name string, entry *InferCatalogEntry) error {
		if _, ok := catalog.nameEntries[name]; ok {
			return fmt.Errorf("%w: two entries named %s", ErrInferCatalogInvalid, name)
		}
		catalog.nameEntries[name] = entry
		return nil
	}
	for _, given := range entries {
		if given == nil {
			return nil, fmt.Errorf("%w: an empty entry", ErrInferCatalogInvalid)
		}
		entry := given.clone()
		if fault := entry.fault(settings); fault != "" {
			return nil, fmt.Errorf("%w: %s", ErrInferCatalogInvalid, fault)
		}
		if entry.Kind == InferCatalogKindSearch {
			if err := name(entry.SearchId(), entry); err != nil {
				return nil, err
			}
			catalog.entries = append(catalog.entries, entry)
			continue
		}
		entry.HarnessStrength = entry.HarnessStrength.effective()
		if entry.remote() && !entry.matchesPolicyModel() && !entry.matchesPlanStrength() {
			entry.clearHarnessStrength()
		}
		if !entry.HarnessSettings.valid() || !entry.HarnessSettings.supports(entry.Efforts) {
			return nil, fmt.Errorf("%w: invalid harness settings", ErrInferCatalogInvalid)
		}
		if entry.HarnessSettings != nil && entry.HarnessSettings.Effort != "" {
			entry.DefaultEffort = entry.HarnessSettings.Effort
		}
		entry.ToolBudget = 0
		if 0 < settings.ToolBudgetWindowDivisor {
			entry.ToolBudget = entry.ContextWindow / settings.ToolBudgetWindowDivisor
		}
		model := entry.Provider + "-" + entry.Model
		if _, ok := catalog.modelEntries[model]; ok {
			return nil, fmt.Errorf("%w: the model %s twice", ErrInferCatalogInvalid, model)
		}
		catalog.modelEntries[model] = entry
		for _, effort := range entry.Efforts {
			if err := name(entry.Name(effort), entry); err != nil {
				return nil, err
			}
		}
		if alias := entry.Alias(); alias != "" {
			if err := name(alias, entry); err != nil {
				return nil, err
			}
		}
		catalog.entries = append(catalog.entries, entry)
	}
	return catalog, nil
}

// The local view (§6.3, §6.5): manifest's models as this device sees them, each listed unavailable, with the reason,
// where the device lacks the memory, is too slow (infer_engine_speed.go), or has no build for its platform or no
// accelerator the model runs on. A platform the manifest pins no engine for, a device whose platform is unknown, or a
// manifest with no model lists no local entry, and LocalUnavailable says which. A manifest that is not whole is refused,
// however it was made, with ErrInferManifestInvalid. A browser tab lists each model as one the person's computers run.
func NewInferLocalCatalog(manifest *InferManifest, device *InferDeviceCapabilities, settings *InferSettings) (*InferCatalog, error) {
	if manifest == nil {
		return nil, fmt.Errorf("%w: no manifest", ErrInferCatalogInvalid)
	}
	if err := manifest.validate(settings); err != nil {
		return nil, err
	}
	localUnavailable := ""
	switch {
	case len(manifest.Models) == 0:
		localUnavailable = "this build's release manifest lists no local model"
	case device == nil || device.Platform == "":
		localUnavailable = "this device's platform is unknown"
	case device.Platform != inferBrowserPlatform && manifest.Engine(device.Platform) == nil:
		localUnavailable = "no local engine is built for " + device.Platform + ", which gets remote models only"
	}
	if localUnavailable != "" {
		catalog, err := newInferCatalog(nil, device, localUnavailable, settings)
		if err != nil {
			return nil, err
		}
		catalog.localNone = InferLocalNoneUnsupported
		if device == nil || device.Platform == "" {
			catalog.localNone = InferLocalNoneUnread
		}
		return catalog, nil
	}
	// every device has a CPU, whatever else it lists
	deviceAccelerators := slices.Clone(device.Accelerators)
	if !slices.Contains(deviceAccelerators, InferAcceleratorCpu) {
		deviceAccelerators = append(deviceAccelerators, InferAcceleratorCpu)
	}
	entries := make([]*InferCatalogEntry, 0, len(manifest.Models))
	for _, model := range manifest.Models {
		files := []*InferManifestModelFile{}
		for _, file := range model.Files {
			if file.servesPlatform(device.Platform) {
				files = append(files, file)
			}
		}
		runnable := slices.ContainsFunc(files, func(file *InferManifestModelFile) bool {
			if file.Accelerator != "" {
				return slices.Contains(deviceAccelerators, file.Accelerator)
			}
			return slices.ContainsFunc(model.Accelerators, func(accelerator InferAccelerator) bool {
				return slices.Contains(deviceAccelerators, accelerator)
			})
		})
		unavailable := ""
		switch {
		case device.Platform == inferBrowserPlatform:
			unavailable = inferBrowserUnavailable
		case device.MemoryByteCount <= 0:
			unavailable = "this device's memory is unknown"
		case !device.holdsMemory(model.MinMemoryByteCount, settings):
			unavailable = fmt.Sprintf("it needs %.1f GiB of memory, and this device has %.1f GiB",
				float64(model.MinMemoryByteCount)/inferGibByteCount, float64(device.MemoryByteCount)/inferGibByteCount)
		case device.LacksAvx && manifest.Engine(device.Platform).NeedsAvx:
			unavailable = "it needs a processor with AVX, which this device's lacks"
		case device.tooSlowFor(model.DecodeByteCount, settings):
			unavailable = device.tooSlowReason(model.DecodeByteCount)
		case len(files) == 0:
			unavailable = "no build of it serves this device's platform"
		case !runnable:
			unavailable = "no build of it runs on this device's accelerators"
		}
		// a rate measured on what this device lacks, a GPU's on a device that runs on its CPU alone, promises too much
		decodeRates := []*InferDecodeRate{}
		for _, rate := range model.DecodeRates {
			if rate != nil && slices.Contains(deviceAccelerators, rate.Accelerator) {
				decodeRates = append(decodeRates, rate)
			}
		}
		strength, measured, _ := inferHarnessStrength(model.HarnessStrength, model.Measured, model.MeasuredOn, false, model.LegacyHarness)
		// newInferCatalog copies each entry, so the catalog shares none of the manifest's slices
		entries = append(entries, &InferCatalogEntry{
			Family:          model.Family,
			Provider:        computeLocalProvider,
			Model:           model.Model,
			Kind:            InferCatalogKindLocal,
			Label:           ComputeLabelLocal,
			Efforts:         model.Efforts,
			DefaultEffort:   model.DefaultEffort,
			ContextWindow:   model.ContextWindow,
			MaxOutput:       model.MaxOutput,
			Tools:           model.Tools,
			HarnessStrength: strength, Measured: measured, MeasuredOn: model.MeasuredOn, HarnessSettings: model.HarnessSettings.clone(),
			Amplifiers:       model.Amplifiers,
			StructuredOutput: model.StructuredOutput,
			Modalities:       model.Modalities,
			License:          model.License,
			Local: &InferLocalModel{
				Files:              files,
				MinMemoryByteCount: model.MinMemoryByteCount,
				Accelerators:       model.Accelerators,
				DecodeRates:        decodeRates,
			},
			Unavailable: unavailable,
		})
	}
	return newInferCatalog(entries, device, "", settings)
}

// This catalog with entries added, its device and local view kept: how the remote catalog and the search endpoints
// join the local view (INFER-M12-01). Refused with ErrInferCatalogInvalid, whole, if an added entry is local, since
// only the release manifest names a model on this device, or the result would hold a name or a model twice.
func (self *InferCatalog) Join(entries []*InferCatalogEntry) (*InferCatalog, error) {
	if err := inferRefuseLocalEntries(entries); err != nil {
		return nil, err
	}
	joined, err := newInferCatalog(slices.Concat(self.entries, entries), self.device, self.localUnavailable, self.settings)
	if err != nil {
		return nil, err
	}
	joined.localNone = self.localNone
	return joined, nil
}

// Every entry, in order: copies.
func (self *InferCatalog) Entries() []*InferCatalogEntry {
	entries := make([]*InferCatalogEntry, len(self.entries))
	for i, entry := range self.entries {
		entries[i] = entry.clone()
	}
	return entries
}

// The device its local entries were judged for, a copy; nil for a catalog built with none.
func (self *InferCatalog) Device() *InferDeviceCapabilities {
	if self.device == nil {
		return nil
	}
	return self.device.clone()
}

// Why it lists no local entry: no build for the platform, no model in the manifest, an unknown device. Empty when it
// lists some, available or not.
func (self *InferCatalog) LocalUnavailable() string {
	return self.localUnavailable
}

// Which reason LocalUnavailable is, empty where it says none.
func (self *InferCatalog) LocalNone() InferLocalNone {
	return self.localNone
}

// Why it offers no remote entry, where a filter or floor left none. Empty otherwise.
func (self *InferCatalog) RemoteUnavailable() string {
	return self.remoteUnavailable
}

// A name the catalog resolved for a call.
type InferCatalogResolution struct {
	// The model's entry, a copy.
	Entry *InferCatalogEntry
	// The effort the call runs at: the name's own, or for an alias the request's mapped to the nearest the model
	// lists, else the model's default. Always one the model lists.
	Effort InferEffort
	// The canonical name the call runs under, with that effort, which the record and the badge name.
	Name string
	// Whether the name asked was an alias.
	Alias bool
}

// The model name names, and the effort a call to it runs at (§6.3, Q-INFER-5). A full name's effort wins over
// requestEffort, the request's reasoning parameter, and must be one the model lists; an alias takes requestEffort
// mapped to the nearest the model lists, the lower of two equally near, or the model's default where the request asks
// none in particular. Refuses a name outside the grammar (ErrInferModelNameInvalid), one no entry answers
// (ErrInferModelUnknown), a full name's unlisted effort (ErrInferEffortUnlisted), an alias's request effort that is
// no word of §6.3's (ErrInferEffortUnknown), and a model this device may not use (ErrInferModelUnavailable, with the
// entry's reason). A search id is no model name, and is refused as one.
func (self *InferCatalog) Resolve(name string, requestEffort string) (*InferCatalogResolution, error) {
	parsed, err := InferParseModelName(name, self.settings)
	if err != nil {
		return nil, err
	}
	model := parsed.Provider + "-" + parsed.Model
	entry, ok := self.modelEntries[model]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrInferModelUnknown, parsed.String())
	}
	effort := parsed.Effort
	if parsed.IsAlias() {
		asked, err := ParseInferRequestEffort(requestEffort)
		if err != nil {
			return nil, err
		}
		effort = entry.DefaultEffort
		if asked != "" {
			effort = inferNearestEffort(asked, entry.Efforts)
		}
	} else if !slices.Contains(entry.Efforts, effort) {
		return nil, fmt.Errorf("%w: %s takes no effort %s", ErrInferEffortUnlisted, model, effort)
	}
	if entry.Unavailable != "" {
		return nil, fmt.Errorf("%w: %s: %s", ErrInferModelUnavailable, model, entry.Unavailable)
	}
	return &InferCatalogResolution{
		Entry:  entry.clone(),
		Effort: effort,
		Name:   entry.Name(effort),
		Alias:  parsed.IsAlias(),
	}, nil
}

// The search endpoint id names (§21), a copy, refusing an id outside search/<engine>/<kind>
// (ErrInferSearchIdInvalid) and one the catalog does not list (ErrInferModelUnknown). A model name is no search id.
func (self *InferCatalog) SearchEndpoint(id string) (*InferCatalogEntry, error) {
	parsed, err := InferParseSearchId(id, self.settings)
	if err != nil {
		return nil, err
	}
	entry, ok := self.nameEntries[parsed.String()]
	if !ok || entry.Kind != InferCatalogKindSearch {
		return nil, fmt.Errorf("%w: %s", ErrInferModelUnknown, parsed.String())
	}
	return entry.clone(), nil
}

// The local model §6.5's defaults recommend for this device, by its class and memory, and its entry, a copy: the
// first of the settings' LocalDefaults whose classes hold the device's, whose memory floor it meets, unified where
// that is asked, and whose name resolves to a local entry the device may use. An empty name where none fits, or the
// catalog has no device, so the bot tab offers credit and a remote model instead (§15.4).
func (self *InferCatalog) Recommended() (string, *InferCatalogEntry) {
	return self.localDefault(false)
}

// Keep the fitting device model visible in the picker after a policy change.
// Only Recommended returns the model eligible for a new run.
func (self *InferCatalog) localDefault(includeUnavailable bool) (string, *InferCatalogEntry) {
	device := self.device
	if device == nil {
		return "", nil
	}
	for _, localDefault := range self.settings.LocalDefaults {
		if localDefault == nil || !slices.Contains(localDefault.DeviceClasses, device.Class) ||
			!device.holdsMemory(localDefault.MinMemoryByteCount, self.settings) ||
			(localDefault.UnifiedMemory && !device.UnifiedMemory) {
			continue
		}
		if includeUnavailable {
			if entry := self.nameEntries[localDefault.Name]; entry != nil && entry.Kind == InferCatalogKindLocal {
				return localDefault.Name, entry.clone()
			}
		}
		resolution, err := self.Resolve(localDefault.Name, "")
		if err != nil || resolution.Entry.Kind != InferCatalogKindLocal {
			continue
		}
		return resolution.Name, resolution.Entry
	}
	return "", nil
}

// What a list of the catalog shows: its own filters, ur models' --local, --tee and --provider and the picker's TEE
// switch (§6.3, §15.1), which hide what they leave out. The person's and the network's limits do not hide a model
// but list it unavailable with the reason (Limit, Refuse).
type InferCatalogFilter struct {
	// Local entries alone.
	LocalOnly bool
	// The floor, providers and tee_only a remote entry must pass to be shown, a local one passing any
	// (ComputeAssurance.Admits): --tee is tee_only, --provider a providers list of one. Nil shows every remote entry.
	// Search endpoints are no inference, and pass.
	Assurance *ComputeAssurance
}

// Whether the entry is a remote model.
func (self *InferCatalogEntry) remote() bool {
	return self.Kind == InferCatalogKindTee || self.Kind == InferCatalogKindDirect || self.Kind.personal()
}

// The entries filter shows, the catalog's device and local view with them. Where the catalog held a remote entry and
// the filter shows none, RemoteUnavailable says why, and the local entries stay (§6.3).
func (self *InferCatalog) Filter(filter *InferCatalogFilter) *InferCatalog {
	if filter == nil {
		filter = &InferCatalogFilter{}
	}
	remoteHeld := false
	remoteKept := false
	catalog := self.derive(func(entry *InferCatalogEntry) *InferCatalogEntry {
		remoteHeld = remoteHeld || entry.remote()
		switch {
		case filter.LocalOnly && entry.Kind != InferCatalogKindLocal:
			return nil
		case entry.Kind != InferCatalogKindSearch && filter.Assurance != nil &&
			!filter.Assurance.Admits(entry.Provider, entry.Label):
			return nil
		}
		remoteKept = remoteKept || entry.remote()
		return entry
	})
	if remoteHeld && !remoteKept {
		if filter.LocalOnly {
			catalog.remoteUnavailable = "the list holds local models alone"
		} else {
			catalog.remoteUnavailable = filter.Assurance.remoteRefusal()
		}
	}
	return catalog
}

// This catalog with every entry refusal gives a reason for listed unavailable with that reason, an entry already
// unavailable keeping its own: how the person's and the network's limits, the policy and budgets show in the list
// (§6.3, §16.4), each entry they refuse listed with why rather than hidden, and never run, since Resolve refuses it.
// refusal sees a copy, and answers empty for an entry it leaves usable. Where no remote entry stays usable while one
// was, RemoteUnavailable becomes remoteUnavailable, why no remote model is offered.
func (self *InferCatalog) Refuse(refusal func(entry *InferCatalogEntry) string, remoteUnavailable string) *InferCatalog {
	remoteUsable := false
	remoteStaysUsable := false
	catalog := self.derive(func(entry *InferCatalogEntry) *InferCatalogEntry {
		if entry.Unavailable != "" {
			return entry
		}
		remoteUsable = remoteUsable || entry.remote()
		reason := refusal(entry.clone())
		if reason == "" {
			remoteStaysUsable = remoteStaysUsable || entry.remote()
			return entry
		}
		refused := entry.clone()
		refused.Unavailable = reason
		return refused
	})
	if remoteUsable && !remoteStaysUsable {
		catalog.remoteUnavailable = remoteUnavailable
	}
	return catalog
}

// This catalog with every model the floor, the person's tee_only or the providers list refuses listed unavailable
// with the reason (§6.3, §16.4): a local model passes whatever they say, and search endpoints are no inference.
func (self *InferCatalog) Limit(assurance *ComputeAssurance) *InferCatalog {
	return self.Refuse(func(entry *InferCatalogEntry) string {
		if entry.Kind == InferCatalogKindSearch {
			return ""
		}
		return assurance.Refusal(entry.Provider, entry.Label)
	}, assurance.remoteRefusal())
}

// A catalog of this one's entries, each replaced by what replace returns for it, or left out where that is nil, its
// device and reasons kept. A replacement is the entry itself or a copy with the same names, so the indexes carry
// over. A catalog never changes an entry it holds, so catalogs share the entries not replaced.
func (self *InferCatalog) derive(replace func(entry *InferCatalogEntry) *InferCatalogEntry) *InferCatalog {
	catalog := &InferCatalog{
		entries:           []*InferCatalogEntry{},
		device:            self.device,
		localUnavailable:  self.localUnavailable,
		localNone:         self.localNone,
		remoteUnavailable: self.remoteUnavailable,
		remoteUnread:      self.remoteUnread,
		remoteRefused:     self.remoteRefused,
		tiersOff:          self.tiersOff,
		settings:          self.settings,
		nameEntries:       map[string]*InferCatalogEntry{},
		modelEntries:      map[string]*InferCatalogEntry{},
	}
	replacements := map[*InferCatalogEntry]*InferCatalogEntry{}
	for _, entry := range self.entries {
		if replacement := replace(entry); replacement != nil {
			replacements[entry] = replacement
			catalog.entries = append(catalog.entries, replacement)
		}
	}
	for name, entry := range self.nameEntries {
		if replacement, ok := replacements[entry]; ok {
			catalog.nameEntries[name] = replacement
		}
	}
	for model, entry := range self.modelEntries {
		if replacement, ok := replacements[entry]; ok {
			catalog.modelEntries[model] = replacement
		}
	}
	return catalog
}

// The catalog as JSON: its entries, and why it lists no local or remote entry where it says.
func (self *InferCatalog) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Entries           []*InferCatalogEntry `json:"entries"`
		LocalUnavailable  string               `json:"local_unavailable,omitempty"`
		RemoteUnavailable string               `json:"remote_unavailable,omitempty"`
	}{
		Entries:           self.entries,
		LocalUnavailable:  self.localUnavailable,
		RemoteUnavailable: self.remoteUnavailable,
	})
}
