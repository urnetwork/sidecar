// compute_enclave_meter's run for a process that keeps no room itself (DESIGN-COMPUTE.md §9.6, §14.5), the taskworker.
// It books from what the compute hosts committed alone: the running windows, the charge terms and the approved price on
// each incarnation's row, and the first hold's ledger. It holds no provider's key, makes and removes no room, and
// leaves the stops the balance orders to the compute hosts, which look every second (startEnclaveLoops): a pass moves
// the time a network's credits end, and a host stops the room then.

package computeservice

import (
	"context"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// One metering pass over env's rows. Nil ledger takes the default settings, which are the compute hosts'. Every
// deployment whose binary links MG-C3 runs it, installed enclaves or none, so a broker taken out of the configuration
// leaves no interval unbilled.
func RunComputeEnclaveMeter(ctx context.Context, env operator.Env, ledger *model.ComputeLedgerSettings) error {
	if env == nil {
		return ErrEnclaveInvalid
	}
	if ledger == nil {
		ledger = model.DefaultComputeLedgerSettings()
	}
	redis, err := env.Redis()
	if err != nil {
		return err
	}
	clock, err := env.Clock()
	if err != nil {
		return err
	}
	charges, err := NewEnclaveChargeRows(env)
	if err != nil {
		return err
	}
	first, err := NewEnclaveFirstIntervalAccounting(env, ledger, charges.Attribution)
	if err != nil {
		return err
	}
	month, err := NewEnclaveMonthReserveAccounting(env, ledger)
	if err != nil {
		return err
	}
	rooms, err := NewEnclaveOrchestrator(&EnclaveOrchestratorArgs{
		// a base alone, which refuses every call a room would need
		Env: env, Redis: redis, Provider: &ComputeProviderBase{ProviderId: ComputeProviderIdCathedral},
		FirstHold: first, MonthReserve: month, Clock: clock,
	})
	if err != nil {
		return err
	}
	store := NewEnclaveStore(env)
	meter, err := NewEnclaveIntervalMeter(&EnclaveIntervalMeterArgs{
		Rooms: rooms, PinnedRates: charges.PinnedRates, Budgets: computeCountedBudgets(ledger, false),
		BalanceStopTime: store.BalanceStopTime, ScheduleBalanceStop: store.ScheduleBalanceStop,
		ReconcileBalanceStops: func(ctx context.Context) error { return ctx.Err() },
	})
	if err != nil {
		return err
	}
	return meter.Run(ctx)
}
