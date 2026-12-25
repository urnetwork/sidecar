// compute_enclave_meter as a process without a provider's credentials runs it (DESIGN-COMPUTE §9.7, §14.5): the meter
// over the stored terms (enclave_terms.go), on the network's own ledger. It holds, bills and writes the time a balance
// runs out. It can't reach a provider, so it ends no room: the compute block does, from the time written here
// (startEnclaveBalanceStops).
package computeservice

import (
	"context"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// What a meter's run is built over.
type EnclaveMeterRunArgs struct {
	// The process's Env, whose database links MG-C1 to MG-C3. Required.
	Env operator.Env
	// The Redis the broker's leases live on. Required.
	Redis sidecar.Redis
	// The ledger's, as the broker's. nil: the defaults.
	Ledger *model.ComputeLedgerSettings
	// nil: the wall clock.
	Clock sidecar.Clock
}

// One pass of the meter, for work.InstallComputeEnclaveMeter. Reads nothing until it is called.
func NewEnclaveMeterRun(args *EnclaveMeterRunArgs) (func(context.Context) error, error) {
	if args == nil || args.Env == nil || args.Redis == nil {
		return nil, ErrEnclaveInvalid
	}
	ledger := args.Ledger
	if ledger == nil {
		ledger = model.DefaultComputeLedgerSettings()
	}
	store := NewEnclaveStore(args.Env)
	first, err := NewEnclaveFirstIntervalAccounting(args.Env, ledger, store.Attribution)
	if err != nil {
		return nil, err
	}
	month, err := NewEnclaveMonthReserveAccounting(args.Env, ledger)
	if err != nil {
		return nil, err
	}
	// the adapter with no API and no credentials, which refuses every call before any request
	provider, err := newCathedralEnclaveProvider(&ComputeProviderArgs{
		Id: ComputeProviderIdCathedral, Settings: DefaultComputeProviderSettings(),
		Credentials: func() ([]byte, error) { return nil, ErrCathedralRefused },
	}, DefaultCathedralEnclaveProviderSettings())
	if err != nil {
		return nil, err
	}
	rooms, err := NewEnclaveOrchestrator(&EnclaveOrchestratorArgs{
		Env: args.Env, Redis: args.Redis, Provider: provider, FirstHold: first, MonthReserve: month, Clock: args.Clock,
	})
	if err != nil {
		return nil, err
	}
	meter, err := NewEnclaveIntervalMeter(&EnclaveIntervalMeterArgs{
		Rooms:       rooms,
		PinnedRates: store.pinnedRates,
		// Only for rebuilding a network's call and search counters after Redis lost them: an enclave's time counts to no
		// budget. A network whose policy names budgets of its own has every call refused until the broker reads them, so
		// it has no counters these lines could get wrong.
		Budgets:               computeTopupBudgets(ledger, false),
		BalanceStopTime:       store.BalanceStopTime,
		ScheduleBalanceStop:   store.ScheduleBalanceStop,
		ReconcileBalanceStops: func(context.Context) error { return nil },
	})
	if err != nil {
		return nil, err
	}
	return meter.Run, nil
}
