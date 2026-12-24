// compute_provider_prices as a taskworker runs it (DESIGN-COMPUTE §4.7, §9.4, §14.5): the hourly job over the process's
// own registry, database and newest signed policy. What it stores and publishes is what people are charged by, so it
// does nothing at all without a policy: no read is stored and no version published, and the versions and prices that
// stand stay as they are. The job's own rules hold otherwise (broker_catalog.go): a provider whose catalog doesn't read
// keeps its last stored read, never a price of 0, and of two workers' versions one is published.
package computeservice

import (
	"context"
	"errors"
	"net/http"
	"sync"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
)

// The process holds no compute policy yet, so this hour's prices wait. The job is tried again on its schedule's backoff.
var ErrComputePricesNoPolicy = errors.New("compute_provider_prices: no compute policy is held, so no price is read or published")

// What a run is built over.
type ComputeProviderPricesRunArgs struct {
	// The process's Env, whose database links MG-C1 and MG-C2. Required.
	Env operator.Env
	// The newest verified policy, nil for none: ComputePolicyHolder.Policy. Required.
	Policy func() *sidecar.ComputePolicy
	// Which providers this environment enables. nil: DefaultComputeProviderSettings, which names no environment.
	Providers *ComputeProviderSettings
	// One of the process's vault files by name: compute-providers.yml alone is asked for, at each call that needs it.
	SecretFile func(name string) ([]byte, error)
	// Until when each TEE provider the policy pins passes its production gate. nil lists no TEE row under a production
	// policy.
	TeeEligibility ComputeCatalogTeeEligibility
	// The direct worst case's gauge. nil publishes none.
	Metrics sidecar.Metrics
	// nil: DefaultComputeBrokerSettings, the broker's own.
	Settings *ComputeBrokerSettings
	// nil: a client of the standard transport.
	HttpClient *http.Client
	// nil: the wall clock.
	Clock sidecar.Clock
	// nil discards.
	Log sidecar.Logger

	// A test's adapters, their statuses and the versions' store, in place of the registered ones and the database's.
	testRegistrations []*computeProviderRegistration
	testStatuses      computeProviderStatusSource
	testStore         computeCatalogVersionStore
}

// One hourly run, for work.InstallComputeProviderPrices. It reads nothing until it is called, and is built at its first
// call with a policy, so a database that isn't up when the process starts delays the job and never ends it.
func NewComputeProviderPricesRun(args *ComputeProviderPricesRunArgs) (func(context.Context) error, error) {
	if args == nil || args.Env == nil || args.Policy == nil {
		return nil, errors.New("compute_provider_prices: an Env and a policy")
	}
	var stateLock sync.Mutex
	var job *ComputeProviderPricesJob
	built := func() (*ComputeProviderPricesJob, error) {
		stateLock.Lock()
		defer stateLock.Unlock()
		if job != nil {
			return job, nil
		}
		db, err := args.Env.Db()
		if err != nil {
			return nil, err
		}
		registry, err := NewComputeProviderRegistry(&ComputeProviderRegistryArgs{
			Settings: args.Providers, Db: args.Env.Db, Policy: args.Policy, SecretFile: args.SecretFile, HttpClient: args.HttpClient,
			Clock: args.Clock, Log: args.Log, testRegistrations: args.testRegistrations, testStatuses: args.testStatuses,
		})
		if err != nil {
			return nil, err
		}
		job, err = NewComputeProviderPricesJob(&ComputeProviderPricesJobArgs{
			Registry: registry, Db: db, Policy: args.Policy, TeeEligibility: args.TeeEligibility, Settings: args.Settings,
			Metrics: args.Metrics, Clock: args.Clock, Log: args.Log, testStore: args.testStore,
		})
		return job, err
	}
	return func(ctx context.Context) error {
		if args.Policy() == nil {
			return ErrComputePricesNoPolicy
		}
		job, err := built()
		if err != nil {
			return err
		}
		return job.Run(ctx)
	}, nil
}
