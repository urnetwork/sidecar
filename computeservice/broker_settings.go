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
	// §6.3's version rule. How long a full build stands before compute_provider_prices rebuilds the catalog from the
	// newest prices, adding the models providers added and repricing every one: 24 hours. Between rebuilds an hourly
	// read only takes out, at once, a model whose cost passed its price or whose provider stopped offering it (§4.5).
	// Non-positive rebuilds at every read.
	CatalogRebuildInterval time.Duration
	// How long a provider whose catalog doesn't read keeps its models at the prices they stand at, from its last good
	// read: 48 hours, so one failed read at the daily rebuild takes nothing out, and a price the provider may have
	// raised unseen is not sold for longer. Past it every model of the provider's leaves the catalog until it reads
	// again. Non-positive keeps none through a rebuild.
	CatalogStandingMaxAge time.Duration
	// How long the version before the current one is still taken after a newer one is published: 24 hours (§6.3).
	// Past it a request naming it is refused catalog_stale, as one naming any older version is at once. Non-positive
	// takes the current version alone.
	CatalogPreviousGrace time.Duration
	// How long an engine answers from the newest versions it read before reading them again: 30 s, so a version the
	// hourly job publishes reaches every broker instance within it while a burst of devices reads Postgres once. A
	// request naming a version newer than the newest held reads again at once. Non-positive reads at every request.
	CatalogCacheMaxAge time.Duration
	// How many of the newest versions an engine reads and holds: 2, the current one and the one before it, which
	// CatalogPreviousGrace takes (§6.3's rule, so a protocol value). 1 holds the current one alone, as a non-positive
	// CatalogPreviousGrace takes it. Positive.
	CatalogVersionsHeld int
	// The largest version a build publishes, in bytes of its deterministic protobuf: 4 MiB, room for thousands of
	// models where the launch providers list under a hundred. A build past it publishes nothing, and the version that
	// stands keeps standing. A format limit the device's InferSettings.RemoteCatalogMaxByteCount reads at the same
	// default.
	CatalogAnswerMaxByteCount int
	// The most models one version lists: 4096, the bound InferSettings.ProviderModelIdMaxCount puts on one provider's
	// ids. A build past it publishes nothing.
	CatalogModelMaxCount int
	// The fewest instances a TEE model needs to take new work: 2, §4.3's E7. A provider's catalog that counts fewer
	// leaves the model listed and unavailable with that reason (broker_catalog_instances.go). Positive.
	CatalogModelMinInstanceCount int64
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

	// §6.6's settlement of direct calls (INFER-M12-05; broker_settle.go, broker_direct_settle.go). How long past the
	// provider's window a call its lookup answers unknown is released at no charge: 1 minute (§6.6), so a body still
	// arriving at the window's end is not released while it is served. Before it, unknown keeps the hold. Positive.
	DirectUnknownGrace time.Duration
	// How long from its nonce a call no lookup has answered stays pending, neither charged nor released, before it is
	// released at no charge, its cost URnetwork's: 24 hours (§6.6, §9.7), by the last run of compute_direct_settle within
	// it, DirectSettleRetryAfter before its end at most. A pending call's entry in {cmpp_<k_p>} lives as long. Positive.
	DirectPendingMaxAge time.Duration
	// The retry time a pending settlement answers the device: 1 minute, compute_direct_settle's interval, at which the
	// broker asks the provider again itself. Positive.
	DirectSettleRetryAfter time.Duration
	// How many of the newest catalog versions a settlement reads to find the one its call named: 48, two days of the
	// hourly prune's versions, past a call's 24 hours. A call whose version is older settles by the provider's own
	// charge times the markup, as one outside the catalog does. Positive.
	DirectSettleCatalogVersionMaxCount int
	// The most calls of one K_P a run of compute_direct_settle reads, in flight and pending each: 10,000, many minutes
	// of a provider's calls, so one run's work is bounded however many are open; the rest wait for the next run.
	// Positive.
	DirectSettleBatchMaxCount int
	// §6.6's receipt rule, with QD-1475's guard (infer-m12-05-receipt-failure-counts): a provider whose receipts fail the
	// policy's check (a served model the entry does not map to, zero retention not shown where the map requires it) in
	// more than this share of a UTC day's settled calls, in basis points, from at least DirectReceiptFailureNetworkMinCount
	// networks, leaves the catalog until a person reviews it: 50, the design's 0.5%. Non-positive takes a provider out at
	// its first failed receipt that the networks' minimum lets count.
	DirectReceiptFailureBasisPoints int64
	// The most failed receipts one network counts toward its provider's day: 10 a UTC day, as §6.7 caps a network's
	// disputes, so a modified client cannot take a provider out alone (QD-1475). Each failed receipt still alarms.
	// Positive.
	DirectReceiptFailureNetworkDayMaxCount int64
	// The fewest networks whose failed receipts the day's count must hold before the provider is taken out: 3, as §6.7's
	// page asks of disputes (QD-1475). Below 1 counts as 1.
	DirectReceiptFailureNetworkMinCount int64
	// How long a UTC day's receipt counts of a K_P are kept: 48 hours, past the day they count. Positive.
	DirectReceiptCountTtl time.Duration
	// The operator a provider's suspension for failed receipts is recorded by in compute_provider's history (§14.10):
	// the broker's own name, which a person's resumption after the review answers.
	DirectReceiptSuspendBy string

	// §5.6's beacon nonces (ATTEST-M15-03; broker_beacon.go). Whether the broker fetches beacon evidence at all: off,
	// since per-device nonces serve until M15 (Q-ATTEST-1 (c)) and the Chutes path waits for G-PROV-chutes; a deployment
	// turns it on there. Off, every beacon request is refused.
	BeaconEnabled bool
	// One window: 2 minutes (§5.6). The broker fetches each instance's evidence once per window, bound to the window's
	// beacon nonce, and serves that fetch to every device. Positive.
	BeaconWindow time.Duration
	// drand's relays, each a base url the chain's rounds are read from as <url>/<chain hash>/public/latest, the chain
	// hash and the chain's key being the root's (Attest): drand's own and Cloudflare's. A relay is only a source of
	// bytes, since every round is verified under the pinned key. Hosts are settings.
	BeaconDrandUrls []string
	// The largest round a relay's answer may be, in bytes: 4 KiB, a reading, a round's JSON being under 300.
	BeaconRoundMaxByteCount int
	// The largest evidence document one fetch may keep, in bytes: 1 MiB, a reading, one instance's quote and eight
	// GPUs' SPDM evidence with room. Larger is refused.
	BeaconEvidenceMaxByteCount int
	// How long one fetch, a round's or an instance's evidence, may take: 10 s, a reading. Positive.
	BeaconFetchTimeout time.Duration
	// How long a fetch that failed is answered with its failure before it is asked again: 10 s, a reading, so a burst of
	// devices costs a failing provider or relay one request (connect/CODESTYLE.md's retry budget). Positive.
	BeaconFailureHold time.Duration
	// The most instances one window holds a fetch for: 4096, a reading. Past it a new instance is refused unavailable.
	// Positive.
	BeaconEntryMaxCount int
	// The beacon chain the rounds are verified under, the device's own pin: nil, sidecar.DefaultAttestSettings.
	Attest *sidecar.AttestSettings
}

// The defaults, the only place one is set.
func DefaultComputeBrokerSettings() *ComputeBrokerSettings {
	return &ComputeBrokerSettings{
		CatalogRebuildInterval:       24 * time.Hour,
		CatalogStandingMaxAge:        48 * time.Hour,
		CatalogPreviousGrace:         24 * time.Hour,
		CatalogCacheMaxAge:           30 * time.Second,
		CatalogVersionsHeld:          2,
		CatalogAnswerMaxByteCount:    4 * 1024 * 1024,
		CatalogModelMaxCount:         4096,
		CatalogModelMinInstanceCount: 2,
		Ledger:                       model.DefaultComputeLedgerSettings(),
		Infer:                        sidecar.DefaultInferSettings(),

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

		DirectUnknownGrace:                     1 * time.Minute,
		DirectPendingMaxAge:                    24 * time.Hour,
		DirectSettleRetryAfter:                 1 * time.Minute,
		DirectSettleCatalogVersionMaxCount:     48,
		DirectSettleBatchMaxCount:              10_000,
		DirectReceiptFailureBasisPoints:        50,
		DirectReceiptFailureNetworkDayMaxCount: 10,
		DirectReceiptFailureNetworkMinCount:    3,
		DirectReceiptCountTtl:                  48 * time.Hour,
		DirectReceiptSuspendBy:                 "compute_direct_settle",

		BeaconEnabled:              false,
		BeaconWindow:               2 * time.Minute,
		BeaconDrandUrls:            []string{"https://api.drand.sh", "https://api2.drand.sh", "https://api3.drand.sh", "https://drand.cloudflare.com"},
		BeaconRoundMaxByteCount:    4 * 1024,
		BeaconEvidenceMaxByteCount: 1024 * 1024,
		BeaconFetchTimeout:         10 * time.Second,
		BeaconFailureHold:          10 * time.Second,
		BeaconEntryMaxCount:        4096,
		Attest:                     sidecar.DefaultAttestSettings(),
	}
}

// The beacon chain's settings, the defaults where none are set.
func (self *ComputeBrokerSettings) attest() *sidecar.AttestSettings {
	if self.Attest == nil {
		return sidecar.DefaultAttestSettings()
	}
	return self.Attest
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
	case self.CatalogModelMinInstanceCount <= 0:
		return fmt.Errorf("compute broker: the instances a model needs %d is not positive", self.CatalogModelMinInstanceCount)
	case self.CatalogVersionsHeld <= 0:
		return fmt.Errorf("compute broker: the catalog versions held %d is not positive", self.CatalogVersionsHeld)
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
		{name: "DirectUnknownGrace", value: self.DirectUnknownGrace},
		{name: "DirectPendingMaxAge", value: self.DirectPendingMaxAge},
		{name: "DirectSettleRetryAfter", value: self.DirectSettleRetryAfter},
		{name: "DirectReceiptCountTtl", value: self.DirectReceiptCountTtl},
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
	case self.DirectSettleCatalogVersionMaxCount <= 0 || self.DirectSettleBatchMaxCount <= 0 || self.DirectReceiptFailureNetworkDayMaxCount <= 0:
		return fmt.Errorf("compute broker: the settlement's version, batch and receipt bounds are positive")
	case self.DirectReceiptSuspendBy == "":
		return fmt.Errorf("compute broker: a receipt suspension names its operator")
	}
	return nil
}
