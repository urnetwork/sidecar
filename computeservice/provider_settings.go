// The providers' settings (DESIGN-COMPUTE §4.6, §4.7, QD-702): which adapters this deployment enables in which env,
// each provider's payment setup as read at its gate (D-PROV-4), and every bound the registry, the store and the
// hourly price read hold, each a field set only by DefaultComputeProviderSettings. The engine carries them as
// ComputeEngineSettings.Providers, so an engine whose settings would run the reference provider in production refuses
// to start (D-ENC-2, CO-21). Identifiers stay constants: the slugs, codes and gate names (provider.go) and the kinds of
// deployment below.
//
// A settings value is read, never changed, once a registry or engine holds it: a caller changes its own copy first.

package computeservice

import (
	"fmt"
	"slices"
	"time"
)

// What kind of deployment an env is, which decides where the reference provider may run (D-ENC-2).
type ComputeDeploymentKind string

// The design's words for them (§11.3, §19.2). Identifiers.
const (
	ComputeDeploymentDevelopment ComputeDeploymentKind = "development"
	ComputeDeploymentCi          ComputeDeploymentKind = "ci"
	ComputeDeploymentStaging     ComputeDeploymentKind = "staging"
	ComputeDeploymentProduction  ComputeDeploymentKind = "production"
)

// Every kind, and the kinds the reference provider may run in: development, CI and staging, never production, since it
// meets no gamma rule and serves no user (§11.3, CO-21).
var (
	computeDeploymentKinds          = []ComputeDeploymentKind{ComputeDeploymentDevelopment, ComputeDeploymentCi, ComputeDeploymentStaging, ComputeDeploymentProduction}
	computeReferenceDeploymentKinds = []ComputeDeploymentKind{ComputeDeploymentDevelopment, ComputeDeploymentCi, ComputeDeploymentStaging}
)

// The providers' tunables and switches.
type ComputeProviderSettings struct {
	// Chutes' confirmed adapter facts and gamma account, as compute_gamma.yml gives them (WithTreasury). Nil leaves
	// them unconfirmed, so its adapter does not build.
	Chutes *ComputeChutesProviderSettings
	// The env this engine or job serves, as WARP_ENV names it, which its host sets. Empty names no env, and so reads
	// as production and enables no adapter.
	Environment string
	// Each env's kind, by its WARP_ENV name: local is development, and the private test stack's CI runs as it; canary
	// is staging. An env the map does not name is production, so a new or misspelt env enables nothing production may
	// not run.
	EnvironmentKinds map[string]ComputeDeploymentKind
	// The envs each provider's adapter is enabled in, by slug. A provider the map does not name, or names with no env,
	// is enabled nowhere: every Bittensor provider by default, until its gate passes and a release enables it (§4.7,
	// compute-plan-adapters-before-commitment). Cathedral is enabled in main, which sells its rooms as offered (§11.3,
	// CO-143, owner decision 1211), and so is Chutes (CO-83, CO-97), whose adapter builds only with what
	// compute_gamma.yml confirms. The reference provider may name only envs of the development, CI and staging kinds;
	// by default it is enabled in local alone. Enabled is not serving: an adapter serves only while its
	// compute_provider row reads gated too, and a room starts only under a signed policy that pins its host and image.
	ProviderEnvironments map[ComputeProviderId][]string
	// Each provider's payment setup, by slug, as read at its gate (D-PROV-4) from compute_gamma.yml (§10.5): gamma's
	// triples, and the prepaid accounts an operator tops up by hand (QD-1637), which GammaTreasuryConfig.Payments
	// gives. None by default, so an adapter reports no payment until a deployment sets one.
	Payments map[ComputeProviderId]*ComputeProviderPayment
	// How long the registry serves the statuses it read from compute_provider before it reads them again: 30 s, so a
	// suspension or a failed gate reaches every broker and job within half a minute. A read that fails past it refuses
	// every provider, never enables one (§4.7). Non-positive reads them for every question.
	StatusMaxAge time.Duration
	// How long one adapter's catalog read may take at the hourly read: 60 s. A provider slower than it is skipped for
	// the hour, its last read standing, and the others are read regardless (§4.7: one failing does not stop the rest).
	// It must be positive.
	CatalogReadTimeout time.Duration
	// The most models and shapes one catalog read may hold: 1024, some fifteen times the largest provider catalog of
	// 2026-11-23 (67 models), so a hostile answer bounds the work and the rows it writes. A larger read is refused
	// whole.
	CatalogMaxEntryCount int
	// The longest model or shape id a catalog read may hold, in bytes: 256, as InferSettings bounds a provider's model
	// id on the device. A longer id refuses the read whole, never cut.
	CatalogIdMaxByteCount int
	// G-PROV-any's interval: 90 days (§4.7). `sidecarctl compute provider ls` shows a re-check due past it; a missed
	// re-check takes no provider out by itself, only a failed one does.
	GateRecheckInterval time.Duration
	// From when a pass of the own gate or of G-PROV-any of a provider with anonymous holders needs its written commitment
	// on its hosts' places (D-TEE-6). Zero, the default, asks for none: URnetwork asks its sellers after launch (Q-TEE-5),
	// and the release that follows sets the date.
	PlacesCommitmentTime time.Time
	// The most entries a provider's history keeps, newest last: 256, more than sixty years of 90-day re-checks. Older
	// ones are dropped at the next write.
	HistoryMaxCount int
	// The longest operator name, evidence reference, reason or note one history entry holds, in bytes: 1024. A longer
	// one is refused, never cut.
	HistoryTextMaxByteCount int
	// The largest compute-providers.yml the registry reads, in bytes: 1 MiB, room for many providers' keys. A larger
	// file hands no adapter its credentials.
	CredentialsFileMaxByteCount int
}

// The defaults, the only place one is set.
func DefaultComputeProviderSettings() *ComputeProviderSettings {
	return &ComputeProviderSettings{
		Environment: "",
		EnvironmentKinds: map[string]ComputeDeploymentKind{
			"local":  ComputeDeploymentDevelopment,
			"canary": ComputeDeploymentStaging,
		},
		ProviderEnvironments: map[ComputeProviderId][]string{
			ComputeProviderIdCathedral: {"main"},
			ComputeProviderIdChutes:    {"main"},
			ComputeProviderIdReference: {"local"},
		},
		Payments:                    map[ComputeProviderId]*ComputeProviderPayment{},
		StatusMaxAge:                30 * time.Second,
		CatalogReadTimeout:          60 * time.Second,
		CatalogMaxEntryCount:        1024,
		CatalogIdMaxByteCount:       256,
		GateRecheckInterval:         90 * 24 * time.Hour,
		HistoryMaxCount:             256,
		HistoryTextMaxByteCount:     1024,
		CredentialsFileMaxByteCount: 1024 * 1024,
	}
}

// The kind of env: the map's, else production.
func (self *ComputeProviderSettings) EnvironmentKind(env string) ComputeDeploymentKind {
	if kind, ok := self.EnvironmentKinds[env]; ok && env != "" {
		return kind
	}
	return ComputeDeploymentProduction
}

// Whether this deployment enables id's adapter in its env: the env named, the provider's envs holding it, and, for the
// reference provider, the env a development, CI or staging one.
func (self *ComputeProviderSettings) Enabled(id ComputeProviderId) bool {
	if self.Environment == "" || !slices.Contains(self.ProviderEnvironments[id], self.Environment) {
		return false
	}
	if id == ComputeProviderIdReference && !slices.Contains(computeReferenceDeploymentKinds, self.EnvironmentKind(self.Environment)) {
		return false
	}
	kind, known := ComputeProviderKindOf(id)
	return known && !computeProviderKindAdapterless(kind)
}

// Whether a pass id's gates record at at needs its written commitment on its hosts' places.
func (self *ComputeProviderSettings) placesCommitmentAsked(id ComputeProviderId, at time.Time) bool {
	spec := computeProviderSpecOf(id)
	return spec != nil && spec.anonymousHolders && !self.PlacesCommitmentTime.IsZero() && !at.Before(self.PlacesCommitmentTime)
}

// id's payment setup, a copy, or none.
func (self *ComputeProviderSettings) Payment(id ComputeProviderId) ComputeProviderPayment {
	if payment := self.Payments[id]; payment != nil {
		return *payment
	}
	return ComputeProviderPayment{Method: ComputeProviderPaymentNone}
}

// A copy with what compute_gamma.yml says: each listed provider's payment and, where it lists Chutes in gamma, Chutes'
// account and the facts a real call has confirmed. A nil config changes nothing. The file is checked where it is
// parsed, and Chutes' own members by its adapter, so a wrong one closes Chutes alone.
func (self *ComputeProviderSettings) WithTreasury(config *GammaTreasuryConfig) *ComputeProviderSettings {
	settings := *self
	if config == nil {
		return &settings
	}
	settings.Payments = config.Payments()
	listed := config.Provider(ComputeProviderIdChutes)
	if listed == nil || listed.Triple == nil {
		return &settings
	}
	chutes := DefaultComputeChutesProviderSettings()
	if self.Chutes != nil {
		chutesCopy := *self.Chutes
		chutes = &chutesCopy
	}
	tee := DefaultComputeChutesTeeSettings()
	if chutes.Tee != nil {
		*tee = *chutes.Tee
	}
	tee.Usage, tee.InvocationIdHeader = listed.Usage, listed.InvocationIdHeader
	chutes.Gamma, chutes.UsdcFallback, chutes.Tee = config, false, tee
	settings.Chutes = chutes
	return &settings
}

// An error for settings no registry may run under: an unknown kind or slug, an adapter enabled for web search, which
// has none, the reference provider enabled in an env that is not development, CI or staging, a payment its method
// does not take (ComputeProviderPayment.Validate: gamma's whole triple, a prepaid account with no hotkey), or a bound
// that is not positive.
func (self *ComputeProviderSettings) Validate() error {
	for env, kind := range self.EnvironmentKinds {
		if env == "" || !slices.Contains(computeDeploymentKinds, kind) {
			return fmt.Errorf("compute providers: the env %q has the kind %q, which is none of development, ci, staging and production", env, kind)
		}
	}
	for id, envs := range self.ProviderEnvironments {
		kind, known := ComputeProviderKindOf(id)
		if !known {
			return fmt.Errorf("compute providers: %q is no provider this build knows", id)
		}
		if computeProviderKindAdapterless(kind) && 0 < len(envs) {
			return fmt.Errorf("compute providers: %s is reached by no adapter, so none is enabled", id)
		}
		if id != ComputeProviderIdReference {
			continue
		}
		for _, env := range envs {
			if !slices.Contains(computeReferenceDeploymentKinds, self.EnvironmentKind(env)) {
				return fmt.Errorf("compute providers: the reference provider is enabled in %q, a production env; it serves development, CI and staging alone (D-ENC-2, CO-21)", env)
			}
		}
	}
	for id, payment := range self.Payments {
		if _, known := ComputeProviderCodeOf(id); !known {
			return fmt.Errorf("compute providers: a payment for %q, which is no provider this build knows", id)
		}
		if payment == nil {
			return fmt.Errorf("compute providers: %s's payment has no known method", id)
		}
		if payment.Method == ComputeProviderPaymentDirect && id != ComputeProviderIdChutes {
			return fmt.Errorf("compute providers: the K-112 fallback cannot pay %s", id)
		}
		if err := payment.Validate(); err != nil {
			return fmt.Errorf("compute providers: %s's payment: %w", id, err)
		}
	}
	if self.CatalogReadTimeout <= 0 || self.GateRecheckInterval <= 0 {
		return fmt.Errorf("compute providers: the catalog read's timeout and G-PROV-any's interval must be positive")
	}
	if self.CatalogMaxEntryCount <= 0 || self.CatalogIdMaxByteCount <= 0 || self.HistoryMaxCount <= 0 ||
		self.HistoryTextMaxByteCount <= 0 || self.CredentialsFileMaxByteCount <= 0 {
		return fmt.Errorf("compute providers: every count and size bound must be positive")
	}
	return nil
}
