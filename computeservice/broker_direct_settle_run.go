// compute_direct_settle in a process (DESIGN-COMPUTE §14.5, §6.6): built only where this deployment enables a provider
// that is called directly, a device's own connection carrying the call and the provider's usage lookup settling it.
// Those are engy and SayGM. Neither is enabled in any env until it has agreed in writing (§4.7), so until then there is
// no call to settle and no run, and the env that enables one has the run from its next start, with no other change.
//
// The providers' hotkeys are compute_gamma.yml's public addresses: this holds no key and signs nothing.
package computeservice

import (
	"context"
	"errors"
	"net/http"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
)

// The providers whose adapter answers a direct call's usage by its nonce (ComputeProvider.DirectUsage).
var computeDirectProviderIds = []ComputeProviderId{ComputeProviderIdEngy, ComputeProviderIdSaygm}

// Whether settings enable a provider that is called directly.
func ComputeDirectProviderOpen(settings *ComputeProviderSettings) bool {
	for _, id := range computeDirectProviderIds {
		if settings.Enabled(id) {
			return true
		}
	}
	return false
}

// What a run is built over.
type ComputeDirectSettleRunArgs struct {
	// The process's Env, with its Redis and Db. Required.
	Env operator.Env
	// The newest verified policy, nil for none: ComputePolicyHolder.Policy. Required.
	Policy func() *sidecar.ComputePolicy
	// Which providers this environment enables, and how the treasury pays them. Required.
	Providers *ComputeProviderSettings
	Config    *GammaTreasuryConfig
	// One of the process's vault files by name: compute-providers.yml alone is asked for, at each call that needs it.
	SecretFile func(name string) ([]byte, error)
	// nil: a client of the standard transport.
	HttpClient *http.Client
	// nil: the wall clock and no log.
	Clock sidecar.Clock
	Log   sidecar.Logger

	// A test's adapters and their statuses, in place of the registered ones and the database's.
	testRegistrations []*computeProviderRegistration
	testStatuses      computeProviderStatusSource
}

// One run of compute_direct_settle, for work.InstallComputeDirectSettle.
func NewComputeDirectSettleRun(args *ComputeDirectSettleRunArgs) (func(context.Context) error, error) {
	if args == nil || args.Env == nil || args.Policy == nil || args.Providers == nil {
		return nil, errors.New("compute_direct_settle: an Env, a policy and the providers' settings")
	}
	if args.Config == nil {
		return nil, errors.New("compute_direct_settle: no treasury names the providers' hotkeys")
	}
	registry, err := NewComputeProviderRegistry(&ComputeProviderRegistryArgs{
		Settings: args.Providers, Db: args.Env.Db, Policy: args.Policy, SecretFile: args.SecretFile, HttpClient: args.HttpClient,
		Clock: args.Clock, Log: args.Log, testRegistrations: args.testRegistrations, testStatuses: args.testStatuses,
	})
	if err != nil {
		return nil, err
	}
	job, err := NewComputeDirectSettleJob(&ComputeDirectSettleJobArgs{
		Env: args.Env, Providers: registry, Hotkeys: &computeTreasuryHotkeys{config: args.Config}, Log: args.Log,
	})
	if err != nil {
		return nil, err
	}
	return job.Run, nil
}

// Each provider's K_P as compute_gamma.yml lists it: an address, never its key, and no scheme, which only a signer needs.
type computeTreasuryHotkeys struct {
	config *GammaTreasuryConfig
}

// See ComputeHotkeySource.
func (self *computeTreasuryHotkeys) Hotkey(provider ComputeProviderId) (*ComputeHotkey, error) {
	triple, err := self.config.Triple(provider)
	if err != nil {
		return nil, err
	}
	return &ComputeHotkey{Ss58: triple.ApiKeyHotkey.Ss58(), PublicKey: triple.ApiKeyHotkey[:]}, nil
}
