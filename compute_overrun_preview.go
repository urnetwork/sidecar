//go:build !ios_extension && !sidecar_http

// The device previews the direct policy edit against its own verified policy,
// named routes and current catalog. Neither the broker nor the caller supplies
// a destination. The preview stays local to the device and its controller.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
)

// One canonical model and effort. A null destination explicitly means stop.
type ComputeProviderMove struct {
	Model       string  `json:"model"`
	Destination *string `json:"destination"`
}

// A missing destination is an incomplete preview, even when the model stops.
func (self *ComputeProviderMove) UnmarshalJSON(data []byte) error {
	var fields struct {
		Model       string          `json:"model"`
		Destination json.RawMessage `json:"destination"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if fields.Destination == nil {
		return ErrComputeProviderChoice
	}
	var destination *string
	if err := json.Unmarshal(fields.Destination, &destination); err != nil {
		return err
	}
	*self = ComputeProviderMove{Model: fields.Model, Destination: destination}
	return nil
}

// The independent list of source models prevents a partial set of moves
// from being mistaken for a complete impact statement.
type ComputeProviderStopPreview struct {
	PolicyRevision string                `json:"policy_revision"`
	Models         []string              `json:"models"`
	Moves          []ComputeProviderMove `json:"moves"`
}

// A consumer can confirm this preview only if every source has one unambiguous
// outcome in the same order, without aliases or routes back to the provider.
func (self *ComputeProviderStopPreview) Complete(provider string) bool {
	if self == nil || !computeDirectProvider(provider) || len(self.Models) == 0 || len(self.Models) != len(self.Moves) || len(self.PolicyRevision) != hex.EncodedLen(sha256.Size) {
		return false
	}
	if _, err := hex.DecodeString(self.PolicyRevision); err != nil {
		return false
	}
	settings := DefaultInferSettings()
	for i, move := range self.Moves {
		parsed, err := InferParseModelName(move.Model, settings)
		if err != nil || parsed.IsAlias() || parsed.Provider != provider || parsed.String() != move.Model || self.Models[i] != move.Model || i > 0 && self.Models[i-1] >= move.Model {
			return false
		}
		if move.Destination != nil && (!computeDirectProvider(*move.Destination) || *move.Destination == provider) {
			return false
		}
	}
	return true
}

// A route is eligible only through the shared dispatcher's alternate checks.
// A router without alternate support stops the affected models.
type computeAlternateRouter interface {
	nextAlternate(context.Context, *InferCatalogResolution, []string) *InferCatalogResolution
}

// An observation binds the confirmation to a verified device and config tip,
// the signed remote policy, catalog revision, routing inputs and actual moves.
type computeStopObservation struct {
	NetworkId      Id
	SidecarId      Id
	ConfigVersion  uint64
	ConfigChain    [sha256.Size]byte
	PolicyVersion  uint64
	CatalogVersion uint64
	Models         *ComputeNetworkModels
	Choices        *HarnessModelsKey
}

// Construct a complete disposition table for every effort of every model the
// signed provider lists. Any missing or stale source makes Stop unavailable, and the error says which.
func (self *computeStopObservation) preview(ctx context.Context, provider string, policy *ComputePolicy, catalog *InferCatalog, router computeAlternateRouter) (*ComputeProviderStopPreview, error) {
	direct := policy.DirectProvider(provider)
	if direct == nil || len(direct.Models) == 0 {
		return nil, fmt.Errorf("the signed policy lists no model of %s", provider)
	}
	names := []string{}
	for _, model := range direct.Models {
		entry := catalog.modelEntries[provider+"-"+model.Model]
		if entry == nil || entry.Kind != InferCatalogKindDirect || entry.Unavailable != "" || !entry.matchesPolicyModel() || entry.policyChanged(policy) || entry.Remote.ProviderModelId != model.ProviderModelId || len(entry.Efforts) == 0 {
			return nil, fmt.Errorf("the catalog does not list %s-%s as the signed policy does", provider, model.Model)
		}
		names = append(names, entry.Names()...)
	}
	slices.Sort(names)
	preview := &ComputeProviderStopPreview{Models: names}
	gate := NewComputeModelGate(self.Models, &HarnessModelsKeyRead{Key: self.Choices}, catalog.settings)
	for _, name := range names {
		primary, err := catalog.Resolve(name, "")
		if err != nil || primary.Alias {
			return nil, fmt.Errorf("the catalog gives %s no single model: %v", name, err)
		}
		move := ComputeProviderMove{Model: name}
		if router != nil {
			if target := router.nextAlternate(ctx, primary, nil); target != nil {
				other, err := catalog.Resolve(target.Name, "")
				if err != nil || other.Alias || other.Entry.Kind != InferCatalogKindDirect || other.Entry.Model != primary.Entry.Model || other.Effort != primary.Effort || !other.Entry.matchesPolicyModel() || other.Entry.policyChanged(policy) || gate.Allows(other.Name, other.Entry.Label) != nil {
					return nil, fmt.Errorf("the alternate for %s is not one the person may use", name)
				}
				move.Destination = &other.Entry.Provider
			}
		}
		preview.Moves = append(preview.Moves, move)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	data, err := json.Marshal(struct {
		Source   *computeStopObservation
		Provider string
		Moves    []ComputeProviderMove
	}{Source: self, Provider: provider, Moves: preview.Moves})
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(data)
	preview.PolicyRevision = hex.EncodeToString(digest[:])
	if !preview.Complete(provider) {
		return nil, fmt.Errorf("the moves of %s's models are not complete", provider)
	}
	return preview, nil
}

// The network's signed log took an entry while the previews were read.
var errComputeConfigMoved = errors.New("the network's settings changed as they were read")

// Sets the previews of view's providers at the settings at answers, or answers its error. Stop is refused without a
// preview, so where a person who may answer gets none the device's log says what is missing. An entry that lands in
// the signed log meanwhile, an agent's enrollment say, retires the read and not what the person was shown, so the
// previews are read again where the log then ends. ctx bounds the reads, and a stop still has to match its preview.
func (self *Sidecar) computeProviderPreviews(ctx context.Context, view *ComputeOverrunsView, at func() (*ConfigState, *ConfigHeadTip, error)) error {
	for {
		state, tip, err := at()
		if err != nil {
			return err
		}
		err = self.readProviderPreviews(ctx, view, state, tip)
		if errors.Is(err, errComputeConfigMoved) && ctx.Err() == nil {
			continue
		}
		if err != nil && view.CanAnswer && 0 < len(view.Providers) {
			self.log.Infof("[compute]a provider can't be stopped from here yet: %s", err)
		}
		return nil
	}
}

// Read one unfiltered catalog. Paused models still need a complete preview.
// Only signed, usable hardware entries can appear in the separate hardware list.
// Sets the previews that could be read, and says why one could not be.
func (self *Sidecar) readProviderPreviews(ctx context.Context, view *ComputeOverrunsView, state *ConfigState, tip *ConfigHeadTip) error {
	infer, err := sidecarComputeComponent[sidecarInfer](self, computeInferComponentName)
	if err != nil || infer == nil || infer.router == nil {
		return fmt.Errorf("the device has no model router: %v", err)
	}
	router := infer.router
	checker, ok := router.checker.(*inferSourceChecker)
	if !ok {
		return errors.New("the router checks no signed source")
	}
	source, ok := router.remoteCatalog.(interface {
		Version(context.Context) (uint64, error)
	})
	if !ok {
		return errors.New("the router has no remote catalog")
	}
	version, err := source.Version(ctx)
	if err != nil || version == 0 {
		return fmt.Errorf("the catalog did not read: %v", err)
	}
	catalog := router.brokerCatalog(ctx)
	facts := checker.read(ctx, true)
	if unavailable := catalog.RemoteUnavailable(); unavailable != "" {
		return fmt.Errorf("the catalog has no remote model: %s", unavailable)
	}
	if facts.policyErr != nil || facts.policy == nil || len(facts.policy.signature) == 0 {
		return fmt.Errorf("no signed compute policy stands: %v", facts.policyErr)
	}
	if facts.networkErr != nil || facts.network == nil {
		return fmt.Errorf("the network's model rules did not read: %v", facts.networkErr)
	}
	if facts.keyErr != nil || facts.key == nil || facts.key.Unreadable || facts.key.Key == nil {
		return fmt.Errorf("the person's model settings did not read: %v", facts.keyErr)
	}
	hardware := []string{}
	gate := NewComputeModelGate(facts.network, facts.key, router.settings)
	for _, entry := range catalog.entries {
		if entry.Kind != InferCatalogKindTee || !entry.Label.Tee() || entry.Unavailable != "" || !entry.matchesPolicyModel() || entry.policyChanged(facts.policy) || slices.Contains(hardware, entry.Provider) {
			continue
		}
		for _, name := range entry.Names() {
			if gate.Allows(name, entry.Label) == nil && gate.AllowsTier(modelTierOf(facts.policy, entry)) == nil {
				hardware = append(hardware, entry.Provider)
				break
			}
		}
	}
	slices.Sort(hardware)
	identity := self.Identity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	var missing error
	previews := map[string]*ComputeProviderStopPreview{}
	switch {
	case !view.CanAnswer:
	case state == nil || tip == nil || state.NetworkId() != identity.NetworkId || !tip.SupportsExactHead:
		missing = errors.New("the network's settings can't be written from this device now")
	default:
		base := state.Base()
		if base == nil || base.GetConfigVersion() != tip.Version || !slices.Equal(base.GetConfigHeadSha256(), tip.Chain[:]) {
			missing = fmt.Errorf("the device follows the network's settings at version %d, and they are at %d", base.GetConfigVersion(), tip.Version)
		} else {
			observation := &computeStopObservation{
				NetworkId: identity.NetworkId, SidecarId: identity.SidecarId,
				ConfigVersion: tip.Version, ConfigChain: tip.Chain,
				PolicyVersion: facts.policy.Version, CatalogVersion: version,
				Models: facts.network, Choices: facts.key.Key,
			}
			alternate, _ := any(router).(computeAlternateRouter)
			for _, p := range view.Providers {
				if p.State == "stopped" {
					continue
				}
				preview, err := observation.preview(ctx, p.Provider, facts.policy, catalog, alternate)
				if err != nil {
					missing = errors.Join(missing, err)
				}
				previews[p.Provider] = preview
			}
		}
	}
	current, err := source.Version(ctx)
	if err != nil || current != version || ctx.Err() != nil {
		return errors.New("the catalog changed as it was read")
	}
	latest := checker.read(ctx, true)
	if latest.policyErr != nil || latest.policy == nil || latest.policy.Version != facts.policy.Version ||
		latest.networkErr != nil || latest.keyErr != nil || latest.key == nil || latest.key.Unreadable ||
		!reflect.DeepEqual(latest.network, facts.network) || !reflect.DeepEqual(latest.key.Key, facts.key.Key) {
		return errors.New("the model rules changed as they were read")
	}
	latestState, _, err := self.computePolicySnapshot()
	if err != nil || latestState == nil || state == nil {
		return fmt.Errorf("the network's settings did not read: %v", err)
	}
	if state.n != latestState.n || state.chain != latestState.chain {
		return errComputeConfigMoved
	}
	view.VerifiedHardware = hardware
	for _, p := range view.Providers {
		p.StopPreview = previews[p.Provider]
	}
	return missing
}
