// compute_gamma.yml, how this environment pays each provider (DESIGN-COMPUTE §10.4, §10.5, §10.10; D-PROV-4; QD-1636,
// QD-1637; GAMMA-M12-01, PROV-M12-05): one file in config/<env>/, set at each provider's gate and read again at every
// re-check, which server reads and hands here as bytes. It names
//
//	mint_coldkey    the compute mint coldkey: it owns every deposit and is the one address the venue's address book
//	                whitelists for TAO withdrawals (§10.5), so the venues' withdrawal address and the coldkey are one
//	                field; required where any provider is paid in gamma
//	providers       by slug, each provider's payment:
//	  method          gamma, paid by gamma's top-up: TAO bought, minted into the provider's deposit and spent whole at
//	                  its service in one sitting (GAMMA-M12-07); or manual, a prepaid account at the provider under
//	                  URnetwork's API key, which an operator tops up by card, TAO or USDC when the balance check pages and
//	                  records with one command (GAMMA-M12-12), the landed ApiKey method (PROV-M12-05). The method also
//	                  names the balance check's page and the top-up's target (GammaTreasurySettings.Bounds, QD-1776): by
//	                  default under 3 days of the provider's forecast and up to 7 for gamma, under 5 and up to 14 for
//	                  manual
//	  netuid          the provider's subnet; for manual, optional, kept for the day its subnet takes gamma
//	  service_hotkey  gamma's S_P, from the provider's published service document
//	  api_key_hotkey  gamma's K_P, URnetwork's API-key hotkey at the provider, one per provider and environment
//	                  (D-GAMMA-1)
//	  floor_usd       the provider's floor, whole dollars a day: at least a day of its largest shape for one enclave, or
//	                  of a busy network's inference, so a new provider and a GPU enclave bigger than its history start
//	                  covered (§10.4); every listed provider has one, so none forecasts zero
//	  call_max_usd    gamma alone, whole dollars: the most K_P's signer signs for one call, and for one UTC day. Without
//	  day_max_usd     both, the signer signs no call of the provider, only its reads
//	  network_open_percent
//	                  with the limits: how much of day_max_usd the open calls of one network may hold, each at the most
//	                  it can cost, 1 to 100; without it, NetworkOpenPercent's 5. One call of a network always goes
//	                  through, and the next waits until one has ended (owner decision 1266)
//	  usage           Chutes alone: how it tells what a call used, once a real call has shown it: stream, the token counts
//	                  Chutes puts into the answer's stream when asked. Without it, Chutes stays closed
//	  invocation_id_header
//	                  Chutes alone: the header its answers carry a call's id in, where they carry one
//
// A triple (N, K_P, S_P) the file does not list is never minted to or spent from (§10.5): CheckTriple is the one test.
// A manual provider names no hotkey, since its credential is its API key in vault (compute-providers.yml), and the
// reference provider and web search's gateway are listed nowhere here: the first is paid by no one, the second by
// SRCH's payer (§21.8). The file holds no secret: hotkeys and coldkeys are public on chain (compute-7).
//
// Chutes' last two are kept as written and checked by its adapter (ComputeChutesTeeSettings.Validate), so a wrong one
// closes Chutes and nothing else.
//
// A parsed config is read, never changed: safe for concurrent reads.

package computeservice

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"

	"gopkg.in/yaml.v3"
)

// The file's name in config/<env>/.
const GammaTreasuryConfigFileName = "compute_gamma.yml"

// The methods' words in the file. Identifiers.
const (
	gammaTreasuryMethodGamma  = "gamma"
	gammaTreasuryMethodManual = "manual"
)

// A provider's gamma triple (§10.4, §10.5): its subnet N, its service hotkey S_P and URnetwork's API-key hotkey K_P.
type GammaProviderTriple struct {
	Provider      ComputeProviderId
	Netuid        uint32
	ServiceHotkey GammaAccountId
	ApiKeyHotkey  GammaAccountId
}

// One provider's payment as compute_gamma.yml lists it.
type GammaTreasuryProvider struct {
	Provider ComputeProviderId
	// Gamma or ApiKey, which this file calls manual.
	Method ComputeProviderPaymentMethod
	// Gamma's triple; nil for a manual provider.
	Triple *GammaProviderTriple
	// A manual provider's subnet, kept for the day it takes gamma; 0 for none. A gamma provider's is its triple's.
	Netuid uint32
	// Its floor, in nano-USD a day.
	FloorNanoUsd int64
	// The most K_P's signer signs for one call and for one UTC day, in nano-USD; 0 for a file that sets none.
	CallMaxNanoUsd int64
	DayMaxNanoUsd  int64
	// The most one network's open calls may hold of the day, in nano-USD; 0 where no limits stand.
	NetworkOpenMaxNanoUsd int64
	// Chutes' own, as written: how it tells what a call used, and the header with a call's id.
	Usage              string
	InvocationIdHeader string
}

// compute_gamma.yml, parsed and checked. See the file header.
type GammaTreasuryConfig struct {
	watchEndpoints      []string
	mintColdkey         *GammaAccountId
	providerIdProviders map[ComputeProviderId]*GammaTreasuryProvider
}

// The file's form.
type gammaTreasuryConfigFile struct {
	WatchEndpoints []string                               `yaml:"watch_endpoints"`
	MintColdkey    string                                 `yaml:"mint_coldkey"`
	Providers      map[string]*gammaTreasuryProviderEntry `yaml:"providers"`
}

type gammaTreasuryProviderEntry struct {
	Method        string `yaml:"method"`
	Netuid        uint32 `yaml:"netuid"`
	ServiceHotkey string `yaml:"service_hotkey"`
	ApiKeyHotkey  string `yaml:"api_key_hotkey"`
	FloorUsd      int64  `yaml:"floor_usd"`

	CallMaxUsd         int64  `yaml:"call_max_usd"`
	DayMaxUsd          int64  `yaml:"day_max_usd"`
	NetworkOpenPercent *int64 `yaml:"network_open_percent"`
	Usage              string `yaml:"usage"`
	InvocationIdHeader string `yaml:"invocation_id_header"`
}

// What a config that does not check refuses with.
var ErrGammaTreasuryConfig = errors.New("compute_gamma.yml refused")

// Parses and checks compute_gamma.yml. It refuses a file past the settings' size, of another form, with a field it does
// not know or a second document, a provider this build does not know or one the treasury pays nothing (the reference
// provider, web search's gateway), more providers than the settings' bound, a method it does not know, a gamma provider
// without its whole triple or with a hotkey that is not an SS58 account, a K_P another provider or the mint coldkey
// shares, S_P and K_P one account, a manual provider naming a hotkey, a floor that is not a positive number of whole
// dollars within the settings' bound, a signer's limit without the other, past that bound or a day's below a call's, a
// network's share without them or outside 1 to 100, another provider with Chutes' members, and a gamma provider with no mint coldkey to own its deposit.
func ParseGammaTreasuryConfig(data []byte, settings *GammaTreasurySettings) (*GammaTreasuryConfig, error) {
	if settings == nil {
		settings = DefaultGammaTreasurySettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	if settings.ConfigMaxByteCount < len(data) {
		return nil, fmt.Errorf("%w: the file is past %d bytes", ErrGammaTreasuryConfig, settings.ConfigMaxByteCount)
	}
	file := &gammaTreasuryConfigFile{}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(file); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrGammaTreasuryConfig, err)
	}
	if err := decoder.Decode(&gammaTreasuryConfigFile{}); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: the file holds a second document", ErrGammaTreasuryConfig)
	}
	if settings.ConfigProviderMaxCount < len(file.Providers) {
		return nil, fmt.Errorf("%w: more than %d providers", ErrGammaTreasuryConfig, settings.ConfigProviderMaxCount)
	}

	config := &GammaTreasuryConfig{watchEndpoints: slices.Clone(file.WatchEndpoints), providerIdProviders: map[ComputeProviderId]*GammaTreasuryProvider{}}
	if file.MintColdkey != "" {
		mintColdkey, err := ParseGammaAccountId(file.MintColdkey)
		if err != nil {
			return nil, fmt.Errorf("%w: mint_coldkey: %w", ErrGammaTreasuryConfig, err)
		}
		config.mintColdkey = &mintColdkey
	}
	apiKeyHotkeyProviderIds := map[GammaAccountId]ComputeProviderId{}
	// in slug order, so a file refused for two reasons always names the same one
	for _, slug := range slices.Sorted(maps.Keys(file.Providers)) {
		entry := file.Providers[slug]
		id := ComputeProviderId(slug)
		kind, known := ComputeProviderKindOf(id)
		switch {
		case !known:
			return nil, fmt.Errorf("%w: %q is no provider this build knows", ErrGammaTreasuryConfig, slug)
		case computeProviderKindAdapterless(kind) || id == ComputeProviderIdReference:
			return nil, fmt.Errorf("%w: %s is paid nothing through the treasury", ErrGammaTreasuryConfig, id)
		case entry == nil:
			return nil, fmt.Errorf("%w: %s lists no payment", ErrGammaTreasuryConfig, id)
		case entry.FloorUsd <= 0 || settings.FloorMaxUsd < entry.FloorUsd:
			return nil, fmt.Errorf("%w: %s's floor must be from $1 to $%d a day", ErrGammaTreasuryConfig, id, settings.FloorMaxUsd)
		case math.MaxUint16 < entry.Netuid:
			// the chain's NetUid is a u16
			return nil, fmt.Errorf("%w: %s's netuid %d is no subnet", ErrGammaTreasuryConfig, id, entry.Netuid)
		case entry.CallMaxUsd < 0 || entry.DayMaxUsd < entry.CallMaxUsd || settings.FloorMaxUsd < entry.DayMaxUsd ||
			(entry.CallMaxUsd == 0) != (entry.DayMaxUsd == 0):
			return nil, fmt.Errorf("%w: %s's call_max_usd and day_max_usd come together, from $1 to $%d, the day's no less than the call's", ErrGammaTreasuryConfig, id, settings.FloorMaxUsd)
		case entry.NetworkOpenPercent != nil && (entry.DayMaxUsd == 0 || *entry.NetworkOpenPercent < 1 || 100 < *entry.NetworkOpenPercent):
			return nil, fmt.Errorf("%w: %s's network_open_percent is from 1 to 100, of its day_max_usd", ErrGammaTreasuryConfig, id)
		case id != ComputeProviderIdChutes && (entry.Usage != "" || entry.InvocationIdHeader != ""):
			return nil, fmt.Errorf("%w: usage and invocation_id_header are Chutes' alone, not %s's", ErrGammaTreasuryConfig, id)
		}
		provider := &GammaTreasuryProvider{
			Provider:           id,
			FloorNanoUsd:       entry.FloorUsd * int64(GammaUnitsPerGamma),
			CallMaxNanoUsd:     entry.CallMaxUsd * int64(GammaUnitsPerGamma),
			DayMaxNanoUsd:      entry.DayMaxUsd * int64(GammaUnitsPerGamma),
			Usage:              entry.Usage,
			InvocationIdHeader: entry.InvocationIdHeader,
		}
		networkOpenPercent := settings.NetworkOpenPercent
		if entry.NetworkOpenPercent != nil {
			networkOpenPercent = *entry.NetworkOpenPercent
		}
		// divided first: a whole dollar of nano-USD is a multiple of 100
		provider.NetworkOpenMaxNanoUsd = provider.DayMaxNanoUsd / 100 * networkOpenPercent
		switch entry.Method {
		case gammaTreasuryMethodGamma:
			if entry.Netuid == 0 {
				return nil, fmt.Errorf("%w: %s is paid in gamma on no subnet", ErrGammaTreasuryConfig, id)
			}
			serviceHotkey, err := ParseGammaAccountId(entry.ServiceHotkey)
			if err != nil {
				return nil, fmt.Errorf("%w: %s's service_hotkey: %w", ErrGammaTreasuryConfig, id, err)
			}
			apiKeyHotkey, err := ParseGammaAccountId(entry.ApiKeyHotkey)
			if err != nil {
				return nil, fmt.Errorf("%w: %s's api_key_hotkey: %w", ErrGammaTreasuryConfig, id, err)
			}
			if serviceHotkey == apiKeyHotkey {
				return nil, fmt.Errorf("%w: %s's service and API-key hotkeys are one account", ErrGammaTreasuryConfig, id)
			}
			if other, shared := apiKeyHotkeyProviderIds[apiKeyHotkey]; shared {
				return nil, fmt.Errorf("%w: %s and %s share an API-key hotkey, which is one a provider and environment (D-GAMMA-1)", ErrGammaTreasuryConfig, other, id)
			}
			apiKeyHotkeyProviderIds[apiKeyHotkey] = id
			provider.Method = ComputeProviderPaymentGamma
			provider.Netuid = entry.Netuid
			provider.Triple = &GammaProviderTriple{Provider: id, Netuid: entry.Netuid, ServiceHotkey: serviceHotkey, ApiKeyHotkey: apiKeyHotkey}
		case gammaTreasuryMethodManual:
			if entry.ServiceHotkey != "" || entry.ApiKeyHotkey != "" {
				return nil, fmt.Errorf("%w: %s is paid by hand, so it names no hotkey", ErrGammaTreasuryConfig, id)
			}
			if entry.CallMaxUsd != 0 {
				return nil, fmt.Errorf("%w: %s is paid by hand, so no signer's limits stand for it", ErrGammaTreasuryConfig, id)
			}
			provider.Method = ComputeProviderPaymentApiKey
			provider.Netuid = entry.Netuid
		default:
			return nil, fmt.Errorf("%w: %s's method %q is neither gamma nor manual", ErrGammaTreasuryConfig, id, entry.Method)
		}
		config.providerIdProviders[id] = provider
	}
	if 0 < len(apiKeyHotkeyProviderIds) && config.mintColdkey == nil {
		return nil, fmt.Errorf("%w: a provider is paid in gamma, and no mint_coldkey owns its deposit", ErrGammaTreasuryConfig)
	}
	if config.mintColdkey != nil {
		if id, shared := apiKeyHotkeyProviderIds[*config.mintColdkey]; shared {
			return nil, fmt.Errorf("%w: %s's API-key hotkey is the mint coldkey", ErrGammaTreasuryConfig, id)
		}
	}
	return config, nil
}

// The mint coldkey, false where the file names none.
func (self *GammaTreasuryConfig) MintColdkey() (GammaAccountId, bool) {
	if self.mintColdkey == nil {
		return GammaAccountId{}, false
	}
	return *self.mintColdkey, true
}

// The providers the file lists, in code order.
func (self *GammaTreasuryConfig) Providers() []ComputeProviderId {
	ids := []ComputeProviderId{}
	for _, id := range ComputeProviderIds() {
		if _, listed := self.providerIdProviders[id]; listed {
			ids = append(ids, id)
		}
	}
	return ids
}

// id's payment as the file lists it, a copy; nil for a provider it does not list.
func (self *GammaTreasuryConfig) Provider(id ComputeProviderId) *GammaTreasuryProvider {
	provider, listed := self.providerIdProviders[id]
	if !listed {
		return nil
	}
	providerCopy := *provider
	if provider.Triple != nil {
		triple := *provider.Triple
		providerCopy.Triple = &triple
	}
	return &providerCopy
}

// id's floor in nano-USD a day; 0 for a provider the file does not list.
func (self *GammaTreasuryConfig) Floor(id ComputeProviderId) int64 {
	if provider, listed := self.providerIdProviders[id]; listed {
		return provider.FloorNanoUsd
	}
	return 0
}

// id's gamma triple: refused for a provider the file does not list and for one it pays by hand, which no mint reaches.
func (self *GammaTreasuryConfig) Triple(id ComputeProviderId) (*GammaProviderTriple, error) {
	provider, listed := self.providerIdProviders[id]
	switch {
	case !listed:
		return nil, fmt.Errorf("%w: compute_gamma.yml does not list %s", ErrGammaTreasuryConfig, id)
	case provider.Triple == nil:
		return nil, fmt.Errorf("%w: %s is paid by hand, not in gamma", ErrGammaTreasuryConfig, id)
	}
	triple := *provider.Triple
	return &triple, nil
}

// Nil where triple is exactly one the file lists, provider, subnet, S_P and K_P alike; else an error, and nothing is
// minted to that deposit or spent from it (§10.5).
func (self *GammaTreasuryConfig) CheckTriple(triple *GammaProviderTriple) error {
	if triple == nil {
		return fmt.Errorf("%w: no triple", ErrGammaTreasuryConfig)
	}
	listed, err := self.Triple(triple.Provider)
	if err != nil {
		return err
	}
	if *listed != *triple {
		return fmt.Errorf("%w: compute_gamma.yml lists no such triple for %s", ErrGammaTreasuryConfig, triple.Provider)
	}
	return nil
}

// Each listed provider's payment setup, for ComputeProviderSettings.Payments: gamma's triple in its SS58 words, a manual
// provider's ApiKey method with its subnet alone.
func (self *GammaTreasuryConfig) Payments() map[ComputeProviderId]*ComputeProviderPayment {
	payments := map[ComputeProviderId]*ComputeProviderPayment{}
	for id, provider := range self.providerIdProviders {
		payment := &ComputeProviderPayment{Method: provider.Method, Netuid: provider.Netuid}
		if provider.Triple != nil {
			payment.ServiceHotkey = provider.Triple.ServiceHotkey.Ss58()
			payment.ApiKeyHotkey = provider.Triple.ApiKeyHotkey.Ss58()
		}
		payments[id] = payment
	}
	return payments
}

// The worker's public read-only RPC endpoints. No private file or signing authority belongs to the watch.
func (self *GammaTreasuryConfig) WatchEndpoints() []string { return slices.Clone(self.watchEndpoints) }
