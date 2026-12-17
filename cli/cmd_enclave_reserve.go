// The same reserve choice and price apply to create and start.
package main

import (
	"errors"
	"time"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
)

// Nil preserves the role's default. An explicit off overrides even a
// keeper's or the mail indexer's default.
func urEnclaveMonthChoice(options docopt.Opts) (*bool, error) {
	on, _ := options["--reserve-month"].(bool)
	off, _ := options["--no-reserve-month"].(bool)
	switch {
	case on && off:
		return nil, errors.New("choose either --reserve-month or --no-reserve-month")
	case on || off:
		return &on, nil
	default:
		return nil, nil
	}
}

// Show the verified offer's amount before the person is asked to approve
// the launch. Kind 19 still requires its own signed approval.
func urEnclavePrintMonth(cli *urCli, choice *bool, indexer bool, keeper bool, hourNanoUsd int64) error {
	if !sidecar.ComputeEnclaveReserveOn(choice, indexer, keeper) {
		cli.printf("No month reserved. The enclave draws from the available balance.\n")
		return nil
	}
	settings := sidecar.DefaultComputeEnclaveMonthSettings()
	amount, err := settings.Quote(hourNanoUsd)
	if err != nil {
		return err
	}
	cli.printf("Starting this enclave reserves %s for %d days. Stopping returns the unused balance.\n", sidecar.EnclavePriceText(uint64(amount)), settings.ReserveTime/(24*time.Hour))
	return nil
}
