//go:build !ios_extension && !sidecar_http

// The person's view of the catalog (DESIGN-COMPUTE §6.3, §15.1, §15.3; INFER-M11-08, INFER-M11-09): what `ur models`
// prints, an app's Models().Catalog answers and the Bot tab's model pill and model choice bind (DESIGN-UI.md's T
// screens): every model this device and policy see, by canonical name, each with its label, its efforts, whether this
// device may use it and why not, its provider's disclosure line from the newest verified policy, and for a local model
// whether its file is pulled, and the local model §6.5's defaults recommend. The same JSON on every backend: the daemon's
// models.list answers it for a remote-mode app as the local core does in process.
//
// Except for explicitly unsigned session offers, every name is the catalog's, which the release manifest and the signed policy vouch for (the router's checks refuse
// any remote model the policy does not cover); a disclosure line is the signed policy's text. Search endpoints have
// their own section while the verified policy's search line and the provider's disclosure are present. A function of
// its arguments, so safe for concurrent use.

package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/connect"
)

// What a list of models shows: `ur models`' --local, --tee and --provider, and the picker's TEE switch (§6.3, §15.1).
type InferModelsFilter struct {
	// Only tasks on the member’s existing sessions, never an inference endpoint.
	Harness bool `json:"harness,omitempty"`
	// An explicit task requests the picker alongside the ordinary listing.
	Task string `json:"task,omitempty"`
	All  bool   `json:"all,omitempty"`
	// Optional totals for the task being placed. No prompt or history text.
	TaskEstimate *InferTaskEstimate `json:"task_estimate,omitempty"`
	// Local models alone.
	Local bool `json:"local,omitempty"`
	// Models in a TEE, and local ones: the person's tee_only as a filter.
	Tee bool `json:"tee,omitempty"`
	// One provider's models, and local ones; empty for every provider.
	Provider string `json:"provider,omitempty"`
	// With the person's own tuned settings beside the release's, which takes a read of their vault.
	Tuned bool `json:"tuned,omitempty"`

	// For the choice of a reviewer (selectDeliveryReviewer): without what never reviews, the models of a harness's own sessions and of
	// plans that nobody signed in to, whose rules take reads of the vault.
	reviewer bool
	// By the picks that this device last read where the store doesn't answer (inferPicks).
	onDevice bool
}

// A local model's file on this device, for the list.
type InferModelsLocal struct {
	// The file this device's engine would load, its size in bytes, and how far it is on this device.
	File      string             `json:"file"`
	ByteCount int64              `json:"byte_count"`
	State     InferPullFileState `json:"state"`
	// The volume lacks the room for what is left of the file, so a pull would stop before it began.
	NoSpace bool `json:"no_space,omitempty"`
	// The least memory it runs in, in bytes.
	MinMemoryByteCount int64 `json:"min_memory_byte_count"`
	// Decode rates measured on reference devices.
	DecodeRates []*InferDecodeRate `json:"decode_rates,omitempty"`
}

// One model, as the person's lists show it.
type InferModelsEntry struct {
	// The maker's model line (§49.9), shared across deployments of the same weights. Unknown on older pins.
	Family string `json:"family,omitempty"`

	// Present only for a task on a particular session.
	Attached *AttachedModelChoice `json:"attached,omitempty"`
	// A conservative catalog description. A completed call uses its own receipt.
	HolderLine string `json:"holder_line,omitempty"`
	// What the check of its machines can't show, or their mode leaves open (attest_gpu_notes.go). Every list and card
	// of the model carries these texts.
	GpuNotes []AttestGpuNote `json:"gpu_notes,omitempty"`
	// Offer the switch only for several sellers pinned to the same weights.
	SellerEligible bool `json:"seller_eligible,omitempty"`
	// The sellers a run could start at and what they ask, where there are at least two.
	Sellers *InferModelsSellers `json:"sellers,omitempty"`
	// The router's check that refused this model or task (§6.4). No member globs or host errors enter the listing.
	RefusedBy ComputeModelRule `json:"refused_by,omitempty"`
	// The projected price in nano-USD per solved task when a caller supplied totals.
	SolvedTaskNanoUsd *float64 `json:"solved_task_nano_usd,omitempty"`
	// A subscription has no price. The timestamp lets the picker show the age of a kept list.
	PlanName   string `json:"plan_name,omitempty"`
	ModelsAtMs int64  `json:"models_at_ms,omitempty"`
	// What a person's own provider key adds (DESIGN-THIRD-PASS §56.5): whose it is, who reads, and its price, null for
	// "price unknown".
	Key *InferKeyModel `json:"key,omitempty"`
	// The canonical name at the model's default effort, which a picker shows, and every canonical name it answers.
	Name  string   `json:"name"`
	Names []string `json:"names"`
	// <provider>-<model>, where the model takes one (§6.3).
	Alias    string           `json:"alias,omitempty"`
	Provider string           `json:"provider"`
	Kind     InferCatalogKind `json:"kind"`
	Label    ComputeLabel     `json:"label"`
	// Its pill: who can read what it is sent (§59.2).
	Tier    ModelTier     `json:"tier"`
	Efforts []InferEffort `json:"efforts"`
	// The effort an alias runs at where the request names none.
	DefaultEffort   InferEffort     `json:"default_effort"`
	ContextWindow   int64           `json:"context_window"`
	MaxOutput       int64           `json:"max_output"`
	Tools           bool            `json:"tools"`
	HarnessStrength HarnessStrength `json:"harness,omitempty"`
	// The bench measurements for this exact model pin (§42.9).
	HarnessSettings *HarnessModelSettings `json:"harness_settings,omitempty"`
	// The person's own settings over them (§55.6), and why they don't count where they don't. Only where the filter asks.
	Tuned *HarnessTunedView `json:"tuned,omitempty"`
	// A signed measurement overrides the frontier default. A missing date denotes a legacy measurement.
	Measured   bool   `json:"measured"`
	MeasuredOn string `json:"measured_on,omitempty"`
	// Only the signed policy can mark a closed, top-tier model.
	Frontier bool `json:"frontier,omitempty"`
	// Measured amplifier settings travel with the signed row.
	Amplifiers       InferAmplifiers `json:"amplifiers,omitzero"`
	StructuredOutput bool            `json:"structured_output"`
	Modalities       []InferModality `json:"modalities"`
	License          string          `json:"license,omitempty"`
	// Token counts from the signed Harness bench, per task type and strength (§50.5).
	BenchCache []InferBenchCache `json:"bench_cache,omitempty"`
	// The Harness probe's newest result there, from the signed policy alone (§31.4). A model that failed it stays usable to
	// a call that is no Harness run's, so the failure is no reason in Unavailable.
	Probe *HarnessProbe `json:"probe,omitempty"`
	// Why this device may not use it; empty when it may (§6.3).
	Unavailable string `json:"unavailable,omitempty"`
	// Unavailable only for want of a connection, which the app says in its own words.
	NeedsConnection bool `json:"needs_connection,omitempty"`
	// Its provider's disclosure (§2.8), and that disclosure's one line from the newest verified policy, empty where the
	// policy has none.
	DisclosureId   string `json:"disclosure_id"`
	DisclosureLine string `json:"disclosure_line,omitempty"`
	// A local model's file on this device.
	Local *InferModelsLocal `json:"local,omitempty"`
	// A remote model's prices and its TEE's caveat.
	Remote *InferRemoteModel `json:"remote,omitempty"`
	// Its use waits for the tiers' page alone, never for a question of its own.
	onPage bool
	// Whether a signed source vouches for its name and label: the release manifest for a local model, the newest
	// verified policy for a remote one, and for a plan's in the picker the release's own table. Any other's shows only
	// between the untrusted-data markers.
	Signed bool `json:"signed"`
	// The plan whose sign-in brings the model, for a picker's offer (planOffers).
	connect string
}

// One catalog search endpoint with its price and the verified policy's disclosure summary.
type InferModelsSearchEntry struct {
	Name     string       `json:"name"`
	Provider string       `json:"provider"`
	Label    ComputeLabel `json:"label"`
	// Its engine's pill (ComputePolicy.SearchTier): every engine reads the questions it answers.
	Tier ModelTier `json:"tier"`
	// The catalog price, in USD as an exact decimal number.
	UsdPerSearch json.Number `json:"usd_per_search"`
	// The English summary of search:<provider> from the verified policy.
	Disclosure string `json:"disclosure"`
}

// The person's list of models and, where offered, search endpoints.
type InferModelsListing struct {
	// The device model may still be shown greyed after a team restriction.
	deviceModel string
	Picker      *InferPicker        `json:"picker,omitempty"`
	Entries     []*InferModelsEntry `json:"entries"`
	// The least expensive eligible TEE at the estimated cache hit rate.
	TaskPlacement string `json:"task_placement,omitempty"`
	// The local model §6.5's defaults recommend for this device, empty for none, which the Bot tab offers to pull.
	Recommended string `json:"recommended,omitempty"`
	// Why the list holds no local model, or no remote one, where it says.
	LocalUnavailable string `json:"local_unavailable,omitempty"`
	// Which reason LocalUnavailable is, for an app to say in the person's language.
	LocalNone         InferLocalNone `json:"local_none,omitempty"`
	RemoteUnavailable string         `json:"remote_unavailable,omitempty"`
	// The tiers that are off, by the person's switch or their network's. Rows of one are refused by tier.
	TiersOff []ModelTier `json:"tiers_off,omitempty"`
	// Set where the person has no model at all: why, and what gives them one (infer_no_model.go).
	NoModel *InferNoModel `json:"no_model,omitempty"`
	// Endpoints with a price and a matching disclosure under the current search policy.
	Search []InferModelsSearchEntry `json:"search,omitempty"`
	// The device the local entries were judged for, nil for none known.
	device *InferDeviceCapabilities
	// Models only a login the person has not made would bring, refused with why, for the picker alone (planOffers).
	planOffers []*InferModelsEntry
}

// The summary line of the disclosure id in policy, its first locale's, English: empty where there is none. A key's is this
// build's or the policy's newer one, and needs no policy.
func inferDisclosureLine(policy *ComputePolicy, id string) string {
	disclosure := computeDisclosureEntryOf(policy, id)
	if disclosure == nil || len(disclosure.Locales) == 0 {
		return ""
	}
	return disclosure.Locales[0].Summary
}

// The listing of catalog filtered by filter, its disclosure lines from policy, nil for none, and its local models'
// files from pull, nil to leave their state absent. The search line is read with the default web search settings.
func InferModelsListingOf(catalog *InferCatalog, filter *InferModelsFilter, policy *ComputePolicy, pull *InferPull) *InferModelsListing {
	return inferModelsListingOf(catalog, filter, policy, pull, nil)
}

// The listing using this Sidecar's web search settings when supplied.
func inferModelsListingOf(catalog *InferCatalog, filter *InferModelsFilter, policy *ComputePolicy, pull *InferPull, searchSettings *WebSearchSettings) *InferModelsListing {
	if filter == nil {
		filter = &InferModelsFilter{}
	}
	recommended, _ := catalog.Recommended()
	catalogFilter := &InferCatalogFilter{LocalOnly: filter.Local}
	if filter.Tee || filter.Provider != "" {
		assurance := DefaultComputeAssurance()
		assurance.TeeOnly = filter.Tee
		if filter.Provider != "" {
			assurance.Providers = []string{filter.Provider}
		}
		catalogFilter.Assurance = assurance
	}
	filtered := catalog.Filter(catalogFilter)
	device := filtered.Device()
	listing := &InferModelsListing{
		device:            device,
		Entries:           []*InferModelsEntry{},
		Recommended:       recommended,
		LocalUnavailable:  filtered.LocalUnavailable(),
		LocalNone:         filtered.LocalNone(),
		RemoteUnavailable: filtered.RemoteUnavailable(),
		TiersOff:          slices.Clone(catalog.tiersOff),
	}
	placement, _ := filtered.PlaceForTask(filter.TaskEstimate)
	for _, entry := range filtered.Entries() {
		if entry.Kind == InferCatalogKindSearch {
			continue
		}
		listed := &InferModelsEntry{
			HolderLine: InferCatalogHolderLine(entry.Label, entry.Remote),
			GpuNotes:   inferGpuNotes(policy, entry),
			Family:     entry.Family,
			PlanName:   entry.PlanName, ModelsAtMs: entry.ModelsAtMs, Key: entry.Key.clone(),
			Name:            entry.Name(entry.DefaultEffort),
			Names:           entry.Names(),
			Alias:           entry.Alias(),
			Provider:        entry.Provider,
			Kind:            entry.Kind,
			Label:           entry.Label,
			Tier:            modelTierOf(policy, entry),
			onPage:          policy.tiersPage() != nil,
			RefusedBy:       entry.refusedBy,
			Efforts:         slices.Clone(entry.Efforts),
			DefaultEffort:   entry.DefaultEffort,
			ContextWindow:   entry.ContextWindow,
			MaxOutput:       entry.MaxOutput,
			Tools:           entry.Tools,
			HarnessSettings: entry.HarnessSettings.clone(), HarnessStrength: entry.HarnessStrength, Measured: entry.Measured, MeasuredOn: entry.MeasuredOn, Frontier: entry.Frontier,
			Amplifiers:       entry.Amplifiers,
			StructuredOutput: entry.StructuredOutput,
			Modalities:       slices.Clone(entry.Modalities),
			License:          entry.License,
			Unavailable:      entry.Unavailable,
			NeedsConnection:  entry.NeedsConnection,
			DisclosureId:     entry.DisclosureId(),
			DisclosureLine:   inferDisclosureLine(policy, entry.DisclosureId()),
			Remote:           entry.Remote,
			Signed:           entry.Kind == InferCatalogKindLocal,
		}
		if entry.policyChanged(policy) {
			listed.HarnessSettings = nil
			listed.HarnessStrength = HarnessStrengthStrong
			listed.Measured, listed.MeasuredOn, listed.Frontier = false, "", false
			listed.Amplifiers = InferAmplifiers{}
			listed.Family = ""
			if listed.Unavailable == "" {
				listed.Unavailable = inferPolicyChangedMessage
			}
		} else if entry.remote() && policy != nil {
			listed.Signed = entry.matchesPolicyModel()
			if listed.Signed {
				listed.BenchCache = slices.Clone(entry.BenchCache)
				listed.Probe = entry.Probe.clone()
				listed.SellerEligible = inferTeeMultipleSellers(entry, policy)
			}
		}
		if entry.Kind == InferCatalogKindLocal && entry.Local != nil {
			local := &InferModelsLocal{
				State:              InferPullFileAbsent,
				MinMemoryByteCount: entry.Local.MinMemoryByteCount,
				DecodeRates:        entry.Local.DecodeRates,
			}
			if device != nil {
				if file, _, err := inferLocalModelFile(entry, device); err == nil {
					local.File = file.Name
					local.ByteCount = file.ByteCount
					if pull != nil {
						local.State = pull.FileState(file)
						local.NoSpace = local.State != InferPullFileWhole && !pull.download.HasRoom(file)
					}
				}
			}
			listed.Local = local
		}
		if price, ok := listed.ProjectedSolvedTaskNanoUsd(filter.TaskEstimate); ok {
			listed.SolvedTaskNanoUsd = &price
		}
		if placement != nil && listed.Signed && listed.Unavailable == "" && listed.Name == placement.Name(placement.DefaultEffort) {
			listing.TaskPlacement = listed.Name
		}
		listing.Entries = append(listing.Entries, listed)
	}
	listing.Search = inferModelsSearchEntries(filtered, policy, searchSettings)
	return listing
}

// The search section joined with the verified policy's search line and provider disclosures.
func inferModelsSearchEntries(catalog *InferCatalog, policy *ComputePolicy, settings *WebSearchSettings) []InferModelsSearchEntry {
	if policy == nil || len(policy.signature) == 0 || len(policy.Search) == 0 {
		return nil
	}
	if settings == nil {
		settings = DefaultWebSearchSettings()
	}
	if _, err := ParseWebSearchPolicyLine(policy.Search, settings); err != nil {
		return nil
	}
	var search []InferModelsSearchEntry
	for _, entry := range catalog.entries {
		if entry.Kind != InferCatalogKindSearch || entry.Unavailable != "" || entry.Search == nil || entry.Search.NanoUsdPerSearch <= 0 {
			continue
		}
		disclosure := inferDisclosureLine(policy, entry.DisclosureId())
		if disclosure == "" {
			continue
		}
		search = append(search, InferModelsSearchEntry{
			Name:         entry.SearchId(),
			Provider:     entry.Provider,
			Label:        entry.Label,
			Tier:         policy.SearchTier(entry.Provider),
			UsdPerSearch: inferModelsSearchPrice(entry.Search.NanoUsdPerSearch),
			Disclosure:   disclosure,
		})
	}
	return search
}

// A positive catalog price as an exact decimal JSON number in USD.
func inferModelsSearchPrice(nanoUsd int64) json.Number {
	const nanoUsdPerUsd = 1_000_000_000
	price := fmt.Sprintf("%d", nanoUsd/nanoUsdPerUsd)
	if fraction := nanoUsd % nanoUsdPerUsd; fraction != 0 {
		price += "." + strings.TrimRight(fmt.Sprintf("%09d", fraction), "0")
	}
	return json.Number(price)
}

// The newest verified compute policy, nil while none is current.
func (self *Sidecar) inferCurrentPolicy() *ComputePolicy {
	gate, err := self.ComputePolicyGate()
	if err != nil {
		return nil
	}
	policy, err := gate.PolicyCurrent()
	if err != nil {
		return nil
	}
	return policy
}

// This Sidecar's list of models (§6.3, §15.1, §15.3): its router's catalog, as the checks list it, filtered, with the
// newest verified policy's disclosure lines and, where pull is not nil, each local model's file state. TEE rows
// must still have their signed selection and a current profile after projection. A list with a pull offers this device's
// models for download, so the local engine is tried first (inferTriedEngine). A list for a task type is a person's
// look at the picker, which no service learns of (§40.17): it reads their repos as this device holds them (evs_look.go).
func (self *Sidecar) InferModels(ctx context.Context, filter *InferModelsFilter, pull *InferPull) (*InferModelsListing, error) {
	if filter != nil && filter.Task != "" {
		again := *filter
		ctx = withEvsLook(ctx, func(ctx context.Context) {
			connect.HandleError(func() { self.reviewedInferModels(ctx, &again, nil) })
		})
	}
	return self.reviewedInferModels(ctx, filter, pull)
}

// inferModels with the reviewer beside its picker.
func (self *Sidecar) reviewedInferModels(ctx context.Context, filter *InferModelsFilter, pull *InferPull) (*InferModelsListing, error) {
	listing, err := self.inferModels(ctx, filter, pull)
	if err == nil && listing.Picker != nil {
		listing.Picker.Reviewer = self.pickerReviewer(ctx, listing.Picker)
	}
	return listing, err
}

// InferModels without the reviewer beside the picker, whose own choice reads this list.
func (self *Sidecar) inferModels(ctx context.Context, filter *InferModelsFilter, pull *InferPull) (*InferModelsListing, error) {
	router, err := self.InferRouter()
	if err != nil {
		return nil, err
	}
	if local, ok := router.(*inferRouter); ok && pull != nil {
		local.tryLocalEngine(ctx)
	}
	catalog, err := router.Catalog(ctx)
	if err != nil {
		return nil, err
	}
	listing := inferModelsListingOf(catalog, filter, self.inferCurrentPolicy(), pull, self.settings.WebSearch)
	self.publishInferModelsTEE(catalog, filter, listing)
	isForReviewer := filter != nil && filter.reviewer
	if !isForReviewer {
		self.appendAttachedModels(ctx, filter, listing)
	}
	self.addInferNoModel(ctx, catalog, filter, listing, pull)
	if filter != nil && filter.Tuned {
		self.addHarnessTuned(ctx, catalog, listing)
	}
	if filter != nil && filter.Task != "" {
		table, err := self.pickerTable()
		if err != nil {
			return nil, err
		}
		picks, err := self.inferPicks(ctx, filter.onDevice)
		if err != nil {
			return nil, err
		}
		listing.deviceModel, _ = catalog.localDefault(true)
		table.vouchPlans(listing)
		if !isForReviewer {
			listing.planOffers = self.planOffers(ctx, table)
		}
		if filter.TaskEstimate == nil {
			listing.placeTask(table, PickerTask(filter.Task))
		}
		listing.Picker, err = BuildInferPicker(listing, table, PickerTask(filter.Task), filter.All, picks[filter.Task])
		if err != nil {
			return nil, err
		}
	}
	return listing, nil
}

// Limits the projected TEE rows to the current signed selection and profiles, including after local file reads.
// The aggregate reason can describe a TEE row outside the requested filter, so check the unfiltered catalog.
func (self *Sidecar) publishInferModelsTEE(catalog *InferCatalog, filter *InferModelsFilter, listing *InferModelsListing) {
	if !slices.ContainsFunc(catalog.entries, func(entry *InferCatalogEntry) bool {
		return entry.Kind == InferCatalogKindTee
	}) {
		return
	}
	policy, now := self.inferModelsPublicationPolicy()
	profilesByName := map[string][]string{}
	withheld := false
	for _, entry := range catalog.entries {
		if entry.Kind != InferCatalogKindTee {
			continue
		}
		profiles := inferModelsPublicationProfiles(entry, policy, now)
		if len(profiles) == 0 {
			withheld = true
			continue
		}
		profilesByName[entry.Name(entry.DefaultEffort)] = profiles
	}
	listing.Entries = slices.DeleteFunc(listing.Entries, func(row *InferModelsEntry) bool {
		if row.Kind != InferCatalogKindTee {
			return false
		}
		profiles := profilesByName[row.Name]
		if !row.Signed || len(profiles) == 0 {
			withheld = true
			return true
		}
		if len(profiles) != len(row.Remote.Profiles) {
			row.Remote = row.Remote.clone()
			row.Remote.Profiles = profiles
		}
		return false
	})
	if infer, err := sidecarComputeComponent[sidecarInfer](self, computeInferComponentName); err == nil {
		infer.addSellers(listing, catalog, policy, self.settings.Infer, now)
	}
	if !withheld || (filter != nil && filter.Local) {
		return
	}
	listing.RemoteUnavailable = "no remote model is currently available"
	for _, row := range listing.Entries {
		if (row.Kind == InferCatalogKindTee || row.Kind == InferCatalogKindDirect || row.Kind.personal()) && row.Unavailable == "" {
			listing.RemoteUnavailable = ""
			return
		}
	}
}

// Observes the effective signed policy for publication after the store's lazy read and clock have returned. A
// verified newer version holds an older one even while the newer document is unavailable.
func (self *Sidecar) inferModelsPublicationPolicy() (*ComputePolicy, time.Time) {
	gate, err := self.ComputePolicyGate()
	if err != nil || gate == nil {
		return nil, time.Time{}
	}
	now, _ := gate.store.judged()
	state := gate.store.snapshot()
	if current, err := self.ComputePolicyGate(); err != nil || current != gate {
		return nil, now
	}
	if now.Before(state.clockFloor) {
		now = state.clockFloor
	}
	policy := state.newest
	if now.IsZero() || policy == nil || len(policy.signature) == 0 || policy.Version < state.highestSeen ||
		!now.Before(gate.policyNotAfter(policy, state.acceptedMs)) {
		return nil, now
	}
	return policy, now
}

// The joined profile IDs that the same signed provider and model selection still authorize at publication.
func inferModelsPublicationProfiles(entry *InferCatalogEntry, policy *ComputePolicy, now time.Time) []string {
	if policy == nil || !entry.matchesPolicyModel() || entry.policyChanged(policy) {
		return nil
	}
	provider := policy.Provider(entry.Provider)
	if provider == nil || provider.Label != entry.Label ||
		(provider.Label != ComputeLabelA1 && provider.Label != ComputeLabelAp) ||
		provider.ProviderModelId(entry.Model) != entry.Remote.ProviderModelId ||
		entry.Remote.ServingCodeUnmeasured != (provider.Label == ComputeLabelAp) {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(entry.Remote.Profiles), func(id string) bool {
		profile := provider.Profile(id)
		return profile == nil || policy.ProfileRevoked(id) || !now.Before(time.UnixMilli(profile.ExpiresMs))
	})
}

// The person's models key as the lists show it (§16.4): models.settings's and models.set's answer, an app's
// Models().Settings.
type InferModelsSettings struct {
	// Retention is part of the member harness config beside the models key.
	CacheLonger     string `json:"cache_longer,omitempty"`
	CacheLongerLine string `json:"cache_longer_line,omitempty"`
	// An older daemon cannot confirm even an empty restriction.
	Placement bool `json:"placement,omitempty"`
	// Show a verified network floor apart from the member's own choices.
	NetworkResidency json.RawMessage `json:"network_residency,omitempty"`
	// Exact model names and this member's residency restriction, if any.
	AnySeller  []string            `json:"any_seller,omitempty"`
	Residency  json.RawMessage     `json:"residency,omitempty"`
	Picks      map[string]string   `json:"picks,omitempty"`
	Default    string              `json:"default,omitempty"`
	Alternates map[string][]string `json:"alternates,omitempty"`
	// The globs every model must match one of; null for every model, [] for none.
	Allow []string `json:"allow"`
	// The privacy tiers that are on, never none (§59.5).
	Tiers []ModelTier `json:"tiers"`
	// The tiers the network leaves on, nil where it sets none off.
	NetworkTiers []ModelTier `json:"network_tiers,omitempty"`
	// Not private is off: for a reader from before Tiers.
	TeeOnly bool `json:"tee_only"`
	// The current reason a non-gateway harness cannot read through MCP. A display hint only, never a grant.
	McpReadRule ComputeModelRule `json:"mcp_read_rule,omitempty"`
	SignInMail  string           `json:"sign_in_mail"`
	// mcp_mail as the daemon acts on it: false where the person turned it off and where the key does not read
	// (QD-1658).
	McpMail bool `json:"mcp_mail"`
	// The one engine web searches may ask, brave or parallel, or auto (decision 1498).
	SearchEngine string `json:"search_engine"`
	// The engines the network leaves on, nil where it names none.
	NetworkSearchEngines []string `json:"network_search_engines,omitempty"`
	// The engines that no search asks whatever SearchEngine says, each with its privacy tier, which is off for the person
	// or the network; only as this device read it.
	SearchEnginesOff map[string]ModelTier `json:"search_engines_off,omitempty"`
	// The explicit model egress choices, keyed by provider or default (§30.8).
	Egress map[string]ModelEgress `json:"egress,omitempty"`
	// Each harness's tiers, harness to tier to canonical name.
	Harness map[string]map[string]string `json:"harness,omitempty"`
	// Each agent label's default model.
	Agents map[string]string `json:"agents,omitempty"`
	// The key does not read: every model is refused under allow, the closed reading (§16.4).
	Unreadable bool     `json:"unreadable,omitempty"`
	Reason     string   `json:"reason,omitempty"`
	Warnings   []string `json:"warnings,omitempty"`
	// Every model waits until the person confirms these settings, shown at the strictest of what was read
	// (HarnessModelsKeyRead.ToConfirm).
	ToConfirm bool `json:"to_confirm,omitempty"`
	// The devices whose settings aren't used since they count no longer, and the settings of this page that the person
	// hasn't confirmed since (models_member_unconfirmed.go).
	PassedOver  []*MemberHarnessConfigPassedOver  `json:"passed_over,omitempty"`
	Unconfirmed []*MemberHarnessConfigUnconfirmed `json:"unconfirmed,omitempty"`
}

// The settings key holds, with read's verdict where it was read.
func InferModelsSettingsOf(key *HarnessModelsKey, read *HarnessModelsKeyRead) *InferModelsSettings {
	settings := &InferModelsSettings{
		Picks:      maps.Clone(key.Picks),
		Placement:  read == nil || !read.Unreadable,
		AnySeller:  slices.Clone(key.AnySeller),
		Residency:  json.RawMessage(key.Residency),
		Default:    key.Default,
		Alternates: key.Alternates,
		Allow:      key.Allow,
		Tiers:      key.TiersOn(),
		TeeOnly:    !slices.Contains(key.TiersOn(), ModelTierNotPrivate),
		SignInMail: string(key.SignInMailMode()),
		McpMail:    key.McpMailOn() && (read == nil || !read.Unreadable),
		Egress:     key.Egress,
		Harness:    key.Harness,

		SearchEngine: cmp.Or(key.SearchEngine, WebSearchEngineAuto),
	}
	if read != nil && read.Config != nil {
		settings.CacheLonger = harnessCacheLongerMode(read.Config)
		settings.CacheLongerLine = HarnessCacheLongerLine
		settings.PassedOver = read.Config.PassedOverDevices
		for _, entry := range read.Config.Unconfirmed {
			path := strings.Split(entry.Name, ".")
			if path[0] == harnessModelsKeyName || path[0] == "harness" {
				settings.Unconfirmed = append(settings.Unconfirmed, entry)
			}
		}
	}
	if 0 < len(key.Agents) {
		settings.Agents = map[string]string{}
		for label, agent := range key.Agents {
			settings.Agents[label] = agent.Default
		}
	}
	if read != nil {
		settings.Unreadable, settings.ToConfirm = read.Unreadable, read.ToConfirm
		settings.Reason = read.Reason
		settings.Warnings = read.Warnings
	}
	return settings
}

// One explicit choice of egress for a remote provider or for the default.
type InferModelEgressChange struct {
	Provider string      `json:"provider"`
	Choice   ModelEgress `json:"choice"`
}

// Checks the same provider and choice syntax as the stored models key. The key's writer holds the change to its
// settings' bounds too (checkHarnessModelsKey), which a caller with no settings, ur's own check before it asks, cannot.
func (self *InferModelEgressChange) Check() error {
	return checkModelEgressSyntax(self.Provider, self.Choice)
}

// A change to the person's models key (§16.4), ur models set's and an app's Models().SetSettings: each set field
// changes, each nil or empty one stays.
type InferModelsChange struct {
	// Empty choice removes one task's pick. Omitted tasks are unchanged.
	Picks           map[string]string `json:"picks,omitempty"`
	AcknowledgePair bool              `json:"acknowledge_pair,omitempty"`
	// Replace the exact set from the app, or enable a single model in ur.
	AnySeller    *[]string `json:"any_seller,omitempty"`
	AddSeller    string    `json:"add_seller,omitempty"`
	RemoveSeller string    `json:"remove_seller,omitempty"`
	// A country list or a named mode, including anywhere to remove the narrowing.
	Residency json.RawMessage `json:"residency,omitempty"`
	// A single confirmation changes this retention setting alone.
	CacheLonger *string `json:"cache_longer,omitempty"`
	// The default model, a canonical name; empty removes it.
	Default *string `json:"default,omitempty"`
	// Replace a model's list of approved providers. An empty list removes that model's alternates.
	Alternates map[string][]string `json:"alternates,omitempty"`
	// The privacy tiers on from now, all of them; at least one.
	Tiers *[]ModelTier `json:"tiers,omitempty"`
	// Turns Not private off or on: from before Tiers.
	TeeOnly *bool `json:"tee_only,omitempty"`
	// withhold or allow.
	SignInMail *string `json:"sign_in_mail,omitempty"`
	// Whether MCP sessions may read mail and calendars (QD-1658).
	McpMail *bool `json:"mcp_mail,omitempty"`
	// auto, or the one engine web searches may ask, brave or parallel.
	SearchEngine *string `json:"search_engine,omitempty"`
	// The globs allowed; [] allows none.
	Allow *[]string `json:"allow,omitempty"`
	// A choice for one provider or the default, merged with other choices.
	Egress *InferModelEgressChange `json:"egress,omitempty"`
	// A harness's tier's model: all three, or none.
	Harness string `json:"harness,omitempty"`
	Tier    string `json:"tier,omitempty"`
	Model   string `json:"model,omitempty"`
}

// Whether the change changes nothing.
func (self *InferModelsChange) Empty() bool {
	return self.CacheLonger == nil && self.AnySeller == nil && self.RemoveSeller == "" && self.AddSeller == "" && self.Residency == nil &&
		len(self.Picks) == 0 && self.Default == nil && len(self.Alternates) == 0 && self.Tiers == nil && self.TeeOnly == nil && self.SignInMail == nil && self.McpMail == nil && self.Allow == nil &&
		self.SearchEngine == nil &&
		self.Egress == nil && self.Harness == "" && self.Tier == "" && self.Model == ""
}

// Applies the change to key; CACL's writer checks the key whole after.
func (self *InferModelsChange) Apply(key *HarnessModelsKey) error {
	if self.CacheLonger != nil {
		return ErrModelsKeyInvalid
	}
	if err := self.checkPicks(); err != nil {
		return err
	}
	for task, id := range self.Picks {
		if id == "" {
			delete(key.Picks, task)
			continue
		}
		if key.Picks == nil {
			key.Picks = map[string]string{}
		}
		key.Picks[task] = id
	}
	if self.RemoveSeller != "" {
		if self.AddSeller != "" || self.AnySeller != nil {
			return ErrModelsKeyInvalid
		}
		key.AnySeller = slices.DeleteFunc(slices.Clone(key.AnySeller), func(name string) bool {
			return name == self.RemoveSeller
		})
	}
	if self.AnySeller != nil {
		if self.AddSeller != "" {
			return ErrModelsKeyInvalid
		}
		key.AnySeller = slices.Clone(*self.AnySeller)
	}
	if self.AddSeller != "" && !slices.Contains(key.AnySeller, self.AddSeller) {
		key.AnySeller = append(slices.Clone(key.AnySeller), self.AddSeller)
	}
	if self.Residency != nil {
		value, err := readComputeResidency(self.Residency)
		if err != nil {
			return ErrModelsKeyInvalid
		}
		key.Residency = value
	}
	if egress := self.Egress; egress != nil {
		if err := egress.Check(); err != nil {
			return err
		}
		if key.Egress == nil {
			key.Egress = map[string]ModelEgress{}
		}
		key.Egress[egress.Provider] = egress.Choice
	}
	for name, alternates := range self.Alternates {
		if alternates == nil {
			return fmt.Errorf("%w: a model's alternates must be a list", ErrModelsKeyInvalid)
		}
		if len(alternates) == 0 {
			delete(key.Alternates, name)
			continue
		}
		if key.Alternates == nil {
			key.Alternates = map[string][]string{}
		}
		key.Alternates[name] = slices.Clone(alternates)
	}
	if self.Default != nil {
		key.Default = *self.Default
	}
	if self.TeeOnly != nil {
		key.TeeOnly = *self.TeeOnly
		if !key.TeeOnly && key.Tiers != nil {
			key.Tiers = modelTiersSetting(append(key.Tiers, ModelTierNotPrivate))
		}
	}
	if self.Tiers != nil {
		if len(*self.Tiers) == 0 || slices.ContainsFunc(*self.Tiers, func(tier ModelTier) bool { return !tier.Valid() }) {
			return fmt.Errorf("%w: at least one tier stays on, of enterprise, light and not_private", ErrModelsKeyInvalid)
		}
		// the switch replaces the older setting
		key.Tiers, key.TeeOnly = modelTiersSetting(*self.Tiers), false
	}
	if self.SignInMail != nil {
		key.SignInMail = HarnessSignInMail(*self.SignInMail)
	}
	if self.McpMail != nil {
		on := *self.McpMail
		key.McpMail = &on
	}
	if self.SearchEngine != nil {
		switch engine := *self.SearchEngine; {
		case engine == WebSearchEngineAuto:
			key.SearchEngine = ""
		case slices.Contains(WebSearchEngines, engine):
			key.SearchEngine = engine
		default:
			return fmt.Errorf("%w: search_engine is auto, %s", ErrModelsKeyInvalid, strings.Join(WebSearchEngines, " or "))
		}
	}
	if self.Allow != nil {
		key.Allow = append([]string{}, *self.Allow...)
	}
	switch {
	case self.Harness == "" && self.Tier == "" && self.Model == "":
	case self.Harness == "" || self.Tier == "" || self.Model == "":
		return fmt.Errorf("%w: a harness's tier takes the harness, the tier and the model", ErrModelsKeyInvalid)
	default:
		if key.Harness == nil {
			key.Harness = map[string]map[string]string{}
		}
		if key.Harness[self.Harness] == nil {
			key.Harness[self.Harness] = map[string]string{}
		}
		key.Harness[self.Harness][self.Tier] = self.Model
	}
	return nil
}

// A placement edit requires affirmative support and the exact written
// choice. Neither an empty response nor an ignored field is success.
func (self *InferModelsChange) CheckPlacementReply(reply *InferModelsSettings) error {
	if self.Residency == nil && self.RemoveSeller == "" && self.AddSeller == "" && self.AnySeller == nil {
		return nil
	}
	if reply == nil || !reply.Placement || reply.Unreadable {
		return ErrModelsKeyInvalid
	}
	if self.Residency != nil {
		choice, err := readComputeResidency(self.Residency)
		if err != nil || string(choice) != string(reply.Residency) {
			return ErrComputeResidency
		}
	}
	if self.RemoveSeller != "" && slices.Contains(reply.AnySeller, self.RemoveSeller) ||
		self.AddSeller != "" && !slices.Contains(reply.AnySeller, self.AddSeller) ||
		self.AnySeller != nil && !slices.Equal(reply.AnySeller, *self.AnySeller) {
		return ErrModelsKeyInvalid
	}
	return nil
}

// The person's pick for each task. onDevice takes the settings as this device last read them where the store doesn't answer
// (ModelsKeyOnDevice): a pick only marks a row, and whether a model may be used is its own check's to say, a remote one's by a read of
// the vault.
func (self *Sidecar) inferPicks(ctx context.Context, onDevice bool) (map[string]string, error) {
	readKey := self.ModelsKey
	if onDevice {
		readKey = self.ModelsKeyOnDevice
	}
	read, err := readKey(ctx)
	if err != nil {
		return nil, err
	}
	return read.Key.Picks, nil
}

// The person's models key as this device reads it now (§16.4).
func (self *Sidecar) InferModelsSettings(ctx context.Context) (*InferModelsSettings, error) {
	identity := self.Identity()
	read, err := self.ModelsKey(ctx)
	if err != nil {
		return nil, err
	}
	settings := InferModelsSettingsOf(read.Key, read)
	if view, err := self.ComputePolicy(); err == nil {
		network := view.NetworkModels()
		settings.NetworkResidency, settings.NetworkTiers = json.RawMessage(network.Residency), network.Tiers
		settings.NetworkSearchEngines = view.Search().Engines
	}
	settings.SearchEnginesOff = self.searchEnginesOff(ctx)
	settings.McpReadRule, _ = self.currentMcpReadRule(identity, read)
	return settings, nil
}

// The engines that no search asks for their privacy tier, off for the person or the network (§59.5), nil where the
// policy or the settings don't read, which no search passes either.
func (self *Sidecar) searchEnginesOff(ctx context.Context) map[string]ModelTier {
	policy := self.inferCurrentPolicy()
	if policy == nil || len(policy.Search) == 0 {
		return nil
	}
	gate, err := self.modelTierGate(ctx)
	if err != nil {
		return nil
	}
	off := map[string]ModelTier{}
	for _, engine := range WebSearchEngines {
		if tier := policy.SearchTier(engine); gate.AllowsSearch(tier) != nil {
			off[engine] = tier
		}
	}
	return off
}

// The settings the change says a value for, which are answered by it though the value is the one that counts already.
func (self *InferModelsChange) answers() []string {
	names := []string{}
	for _, field := range []struct {
		name  string
		isSet bool
	}{
		{name: harnessModelsFieldAnySeller, isSet: self.AnySeller != nil},
		{name: harnessModelsFieldResidency, isSet: self.Residency != nil},
		{name: harnessModelsFieldTiers, isSet: self.Tiers != nil || self.TeeOnly != nil},
		{name: harnessModelsFieldTeeOnly, isSet: self.Tiers != nil || self.TeeOnly != nil},
		{name: harnessModelsFieldSignInMail, isSet: self.SignInMail != nil},
		{name: harnessModelsFieldMcpMail, isSet: self.McpMail != nil},
		{name: harnessModelsFieldSearch, isSet: self.SearchEngine != nil},
		{name: harnessModelsFieldAllow, isSet: self.Allow != nil},
	} {
		if field.isSet {
			names = append(names, harnessModelsKeyName+"."+field.name)
		}
	}
	return names
}

// Changes the person's models key by change: their own act, confirmed on /dev/tty or in an app's UI, which the
// callers vouch for (ur daemon's models.set, a Confirm method refused under a harness; an app's SetSettings), written
// through CACL's writer (Sidecar.SetModelsKey) and never from a run, a tool or MCP. Answers the key as written.
func (self *Sidecar) InferSetModels(ctx context.Context, change *InferModelsChange) (*InferModelsSettings, error) {
	if change == nil || change.Empty() {
		return nil, fmt.Errorf("%w: no change", ErrModelsKeyInvalid)
	}
	if mode := change.CacheLonger; mode != nil {
		rest := *change
		rest.CacheLonger = nil
		if !rest.Empty() {
			return nil, ErrModelsKeyInvalid
		}
		if err := self.SetHarnessCacheLonger(ctx, *mode, &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}); err != nil {
			return nil, err
		}
		return self.InferModelsSettings(ctx)
	}
	if err := self.validateModelPicks(ctx, change); err != nil {
		return nil, err
	}
	apply := change.Apply
	if 0 < len(change.Alternates) {
		checked, err := self.inferAlternateChange(ctx, change)
		if err != nil {
			return nil, err
		}
		apply = checked
	}
	content, err := json.Marshal(change)
	if err != nil {
		return nil, err
	}
	saving := &harnessSaving{save: HarnessSaveModels, content: content, facts: inferModelsFacts(change)}
	written, err := self.SetModelsKey(ctx, (&MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed, Answers: change.answers()}).of(saving), apply)
	if err != nil {
		return nil, err
	}
	return InferModelsSettingsOf(written, nil), nil
}
