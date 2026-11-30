// The broker's tunables (QD-702): every limit, interval and bound INFER's broker routes and jobs read, each a field set
// only by DefaultComputeBrokerSettings, which ComputeEngineSettings.Broker carries. The catalog's are INFER-M12-01's,
// the direct authorization's and the settlement tag's INFER-M12-04's; the settle and dispute bounds join from their own
// tasks. Identifiers (route names, refusal codes, section names, btauth/1's lines) stay constants in their files.

package computeservice

import (
	"fmt"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// The broker's tunables.
type ComputeBrokerSettings struct {
	// §6.3's version rule. How long a published catalog stands before compute_provider_prices rebuilds it from the
	// newest prices, adding the models providers added and repricing every one: 24 hours. Between rebuilds an hourly
	// read only takes out, at once, a model whose cost passed its price or whose provider stopped offering it (§4.5).
	// Non-positive rebuilds at every read.
	CatalogRebuildInterval time.Duration
	// How long the version before the current one is still taken after a newer one is published: 24 hours (§6.3).
	// Past it a request naming it is refused catalog_stale, as one naming any older version is at once. Non-positive
	// takes the current version alone.
	CatalogPreviousGrace time.Duration
	// How long an engine answers from the newest versions it read before reading them again: 30 s, so a version the
	// hourly job publishes reaches every broker instance within it while a burst of devices reads Postgres once. A
	// request naming a version newer than the newest held reads again at once. Non-positive reads at every request.
	CatalogCacheMaxAge time.Duration
	// The largest version a build publishes, in bytes of its deterministic protobuf: 4 MiB, room for thousands of
	// models where the launch providers list under a hundred. A build past it publishes nothing, and the version that
	// stands keeps standing. A format limit the device's InferSettings.RemoteCatalogMaxByteCount reads at the same
	// default.
	CatalogAnswerMaxByteCount int
	// The most models one version lists: 4096, the bound InferSettings.ProviderModelIdMaxCount puts on one provider's
	// ids. A build past it publishes nothing.
	CatalogModelMaxCount int
	// The ledger's price rule (§9.6): the markup and the steps a retail price rounds up to, BAL's, so the catalog prices
	// at the markup the ledger charges. nil: model.DefaultComputeLedgerSettings.
	Ledger *model.ComputeLedgerSettings
	// §6.3's name grammar, whose bounds the device reads at the same defaults: the authorization parses a request's
	// canonical name under it. nil: sidecar.DefaultInferSettings.
	Infer *sidecar.InferSettings

	// §6.6's direct authorization (INFER-M12-04; broker_authorize.go). How far a direct call's nonce may be from the
	// broker's clock, either way: 1 s (§6.6). A nonce further off is refused invalid, reason nonce, and the device
	// proposes another from the clock the refusal carries. Positive.
	DirectNonceMaxSkew time.Duration
	// How long a nonce K_P signed is refused again: 15 s (§6.6), past the provider's window and its skew, so devices
	// sharing K_P never collide and none can stockpile a signature. Positive.
	DirectNonceReuseWindow time.Duration
	// The provider's btauth/1 window from a nonce: 10 s, the guide's and engy's max age. Past it the provider takes the
	// nonce no more, so a retry of the request is signed once the provider's lookup answers the earlier nonce unknown
	// (§6.6); before it the retry waits, held. Positive.
	DirectProviderWindow time.Duration
	// How long the body's hash is kept by nonce in {cmpd_<k_p>}: 10 minutes (§6.6), past the call's 9-minute bound, and
	// never longer whatever is pending: settlement then goes by nonce. Positive.
	DirectHashTtl time.Duration
	// How long a direct call's record by nonce (its operation key, network, sidecar and request id) and its request's
	// newest nonce are kept in {cmpd_<k_p>}: 1 hour, compute-1's longest life of a hold in Redis, so settlement by nonce
	// finds the hold once the hash is gone (INFER-M12-05). Positive.
	DirectCallTtl time.Duration
	// How long a provider whose usage lookup failed gets no new direct call: 1 minute, the interval compute_direct_settle
	// asks again at (§6.6), after which the next lookup decides. Positive.
	DirectLookupFailingHold time.Duration
	// How long one usage lookup a retry asks may take: 10 s. Past it the lookup counts as failing. Positive.
	DirectLookupTimeout time.Duration
	// The retry time a direct authorization's capacity refusal names where nothing else gives one: 30 s. Positive.
	DirectCapacityRetryAfter time.Duration
	// The settlement tag's keys (§6.6): how long one epoch's key tags before the next takes over: 30 days, the design's
	// "rotated monthly". Positive, in whole seconds.
	SettlementKeyRotation time.Duration
	// How long past its epoch's end a tag still checks: 48 hours (§6.6), past a pending call's 24 hours. Positive.
	SettlementKeyRetiredGrace time.Duration
	// How long the vault's key file is used before it is read again: 5 minutes, so a key the vault replaces reaches every
	// broker within it. Positive.
	SettlementKeyReadInterval time.Duration
	// The largest key file read, in bytes: 64 KiB, far past one base64 key. Positive.
	SettlementKeyFileMaxByteCount int
}

// The defaults, the only place one is set.
func DefaultComputeBrokerSettings() *ComputeBrokerSettings {
	return &ComputeBrokerSettings{
		CatalogRebuildInterval:    24 * time.Hour,
		CatalogPreviousGrace:      24 * time.Hour,
		CatalogCacheMaxAge:        30 * time.Second,
		CatalogAnswerMaxByteCount: 4 * 1024 * 1024,
		CatalogModelMaxCount:      4096,
		Ledger:                    model.DefaultComputeLedgerSettings(),
		Infer:                     sidecar.DefaultInferSettings(),

		DirectNonceMaxSkew:            1 * time.Second,
		DirectNonceReuseWindow:        15 * time.Second,
		DirectProviderWindow:          10 * time.Second,
		DirectHashTtl:                 10 * time.Minute,
		DirectCallTtl:                 1 * time.Hour,
		DirectLookupFailingHold:       1 * time.Minute,
		DirectLookupTimeout:           10 * time.Second,
		DirectCapacityRetryAfter:      30 * time.Second,
		SettlementKeyRotation:         30 * 24 * time.Hour,
		SettlementKeyRetiredGrace:     48 * time.Hour,
		SettlementKeyReadInterval:     5 * time.Minute,
		SettlementKeyFileMaxByteCount: 64 * 1024,
	}
}

// The ledger's price rule, the defaults where none is set.
func (self *ComputeBrokerSettings) ledger() *model.ComputeLedgerSettings {
	if self.Ledger == nil {
		return model.DefaultComputeLedgerSettings()
	}
	return self.Ledger
}

// The name grammar's settings, the defaults where none is set.
func (self *ComputeBrokerSettings) infer() *sidecar.InferSettings {
	if self.Infer == nil {
		return sidecar.DefaultInferSettings()
	}
	return self.Infer
}

// An error for settings no catalog could be published under.
func (self *ComputeBrokerSettings) Validate() error {
	switch {
	case self.CatalogAnswerMaxByteCount <= 0:
		return fmt.Errorf("compute broker: the catalog bound %d is not positive", self.CatalogAnswerMaxByteCount)
	case self.CatalogModelMaxCount <= 0:
		return fmt.Errorf("compute broker: the catalog's model bound %d is not positive", self.CatalogModelMaxCount)
	}
	ledger := self.ledger()
	if ledger.MarkupNumerator <= 0 || ledger.MarkupDenominator <= 0 || ledger.TokenPriceStepNanoUsd <= 0 {
		return fmt.Errorf("compute broker: the markup and the token price step are positive")
	}
	for _, duration := range []struct {
		name  string
		value time.Duration
	}{
		{name: "DirectNonceMaxSkew", value: self.DirectNonceMaxSkew},
		{name: "DirectNonceReuseWindow", value: self.DirectNonceReuseWindow},
		{name: "DirectProviderWindow", value: self.DirectProviderWindow},
		{name: "DirectHashTtl", value: self.DirectHashTtl},
		{name: "DirectCallTtl", value: self.DirectCallTtl},
		{name: "DirectLookupFailingHold", value: self.DirectLookupFailingHold},
		{name: "DirectLookupTimeout", value: self.DirectLookupTimeout},
		{name: "DirectCapacityRetryAfter", value: self.DirectCapacityRetryAfter},
		{name: "SettlementKeyRetiredGrace", value: self.SettlementKeyRetiredGrace},
		{name: "SettlementKeyReadInterval", value: self.SettlementKeyReadInterval},
	} {
		if duration.value <= 0 {
			return fmt.Errorf("compute broker: %s %s is not positive", duration.name, duration.value)
		}
	}
	switch {
	case self.SettlementKeyRotation < time.Second || self.SettlementKeyRotation%time.Second != 0:
		return fmt.Errorf("compute broker: the settlement key's rotation %s is not whole seconds", self.SettlementKeyRotation)
	case self.SettlementKeyFileMaxByteCount <= 0:
		return fmt.Errorf("compute broker: the settlement key file's bound %d is not positive", self.SettlementKeyFileMaxByteCount)
	case self.DirectNonceReuseWindow < self.DirectProviderWindow:
		// a nonce the provider could still take must stay refused here, or it could be signed twice
		return fmt.Errorf("compute broker: the nonce reuse window %s is shorter than the provider's %s", self.DirectNonceReuseWindow, self.DirectProviderWindow)
	case self.DirectHashTtl < self.DirectProviderWindow:
		return fmt.Errorf("compute broker: the hash's life %s is shorter than the provider's window %s", self.DirectHashTtl, self.DirectProviderWindow)
	}
	return nil
}
