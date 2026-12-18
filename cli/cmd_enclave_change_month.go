// A reserve on an existing enclave changes the deposit only. A create
// or start goes through its own signed kind 19 instead (§48.13).
package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
)

// The local name resolver belongs to the enclave lifecycle commands.
// Only the resolved id is sent over the compute API.
const urEnclaveReserveResolve = "enclave.resolve"

// Register the command independently of provider availability. Turning
// off a reserve stays available even after the last offer is removed.
func init() {
	registerUrEnclaveSubcommand(&urEnclaveSubcommand{
		words: []string{"reserve"},
		usage: "  ur enclave reserve <name> (on | off) [--network=<net>]",
		run:   runUrEnclaveReserve,
	})
}

// A terminal can also use the id shown by ur compute status. A missing
// or ambiguous name must never make the daemon guess.
func urEnclaveReserveId(ctx context.Context, cli *urCli, network string, name string) (sidecar.Id, error) {
	if id, err := sidecar.ParseId(name); err == nil && id != (sidecar.Id{}) {
		return id, nil
	}
	params := struct {
		Network string `json:"network,omitempty"`
		Name    string `json:"name"`
	}{Network: network, Name: name}
	reply := &struct {
		EnclaveId sidecar.Id `json:"enclave_id"`
	}{}
	if err := cli.callDaemon(ctx, urEnclaveReserveResolve, &params, false, reply); err != nil {
		return sidecar.Id{}, err
	}
	if reply.EnclaveId == (sidecar.Id{}) {
		return sidecar.Id{}, errors.New("the network did not resolve that enclave")
	}
	return reply.EnclaveId, nil
}

// Confirm the exact enclave on a terminal before changing the balance.
func runUrEnclaveReserve(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	name := urOptionString(options, "<name>")
	id, err := urEnclaveReserveId(ctx, cli, network, name)
	if err != nil {
		return err
	}
	on, _ := options["on"].(bool)
	operation := "Release the unused portion of the reserved month for"
	if on {
		operation = "Set aside the next 30 days of compute credits for"
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("%s %q (%s)?", operation, name, id))
	if err != nil {
		return err
	}
	if !confirmed {
		return nil
	}
	result := &sidecar.ComputeReserveResult{}
	params := &sidecar.DaemonComputeReserveParams{Network: network, EnclaveId: id, On: &on}
	if err := callUrCompute(ctx, cli, sidecar.DaemonMethodComputeReserve, params, true, result); err != nil {
		return err
	}
	if result.Unfunded {
		return fmt.Errorf("insufficient_quota: this month needs %s credits, with %s available. Run ur compute plan", urComputeCredits(result.NeedNanoUsd), urComputeCredits(result.AvailableNanoUsd))
	}
	if on {
		if result.Reserve == nil || result.Reserve.EnclaveId != id || !result.Reserve.Open {
			return errors.New("the reply did not confirm this enclave's reserve")
		}
		cli.printf("Reserved %s credits for %q. %s remain.\n", urComputeCredits(result.Reserve.AmountNanoUsd), name, urComputeCredits(result.Reserve.LeftNanoUsd))
	} else {
		cli.printf("Returned %s credits to the available balance.\n", urComputeCredits(result.ReturnedNanoUsd))
	}
	return nil
}
