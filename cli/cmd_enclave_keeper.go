// Selecting a device for unattended restarts (§11.7). A missing device
// argument is a usage error. Only the explicit word off removes a keeper.
package cli

import (
	"context"
	"fmt"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The review never writes. The conditional write requires the person's confirmation.
const (
	urEnclaveKeeperPlanMethod = "enclave.keeper_plan"
	urEnclaveKeeperMethod     = "enclave.keeper"
)

// The short form requires exactly one saved enclave.
func init() {
	registerUrEnclaveSubcommand(&urEnclaveSubcommand{
		words: []string{"keeper"},
		usage: "  ur enclave keeper (<name> <device> | <device>) [--network=<net>]",
		run:   runUrEnclaveKeeper,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urEnclaveKeeperMethods, urEnclavesKeptMethods)
}

// Device controls for this keeper choice.
type urEnclaveKeeper = urEnclaveChoice[sidecar.EnclaveKeeperReview]

// One device for each selected network.
type urEnclaveKeeperTarget interface {
	enclaveKeeper(ctx context.Context, call *sidecar.DaemonCall, network string) (urEnclaveKeeper, error)
}

// A run may never make itself responsible for unattended restarts.
func (self *urDaemonNetwork) enclaveKeeper(ctx context.Context, call *sidecar.DaemonCall, network string) (urEnclaveKeeper, error) {
	running, err := self.enclaveChoiceDevice(ctx, call, network)
	if err != nil {
		return nil, err
	}
	return running.EnclaveKeeperSettings()
}

// Expose only the local daemon's installed sponsor controls.
func urEnclaveKeeperMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	host, ok := target.(urEnclaveKeeperTarget)
	if !ok {
		return nil
	}
	return urEnclaveChoiceMethods(urEnclaveKeeperPlanMethod, urEnclaveKeeperMethod, host.enclaveKeeper,
		func(review *sidecar.EnclaveKeeperReview, id sidecar.Id, choice string) bool {
			return review.EnclaveId == id && sidecar.ToolIdSame(review.Choice, choice)
		})
}

// The current commitment stays separate from the default on a future start.
func runUrEnclaveKeeper(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params, name, err := urEnclaveChoicePlan[sidecar.EnclaveKeeperReview](ctx, cli, options, urEnclaveKeeperPlanMethod, "<device>")
	if err != nil {
		return err
	}
	review, id, choice := params.Review, params.EnclaveId, params.Choice
	if !review.Matches(name, params.EnclaveId, params.Choice) {
		return sidecar.ErrEnclaveSettingsConflict
	}
	commitment := "unavailable"
	if review.CommitmentKnown {
		commitment = sidecar.EnclavePriceText(uint64(review.CommitmentNanoUsd))
	}
	month := ""
	if 0 < review.MonthNanoUsd {
		month = fmt.Sprintf("A month costs %s. ", sidecar.EnclavePriceText(uint64(review.MonthNanoUsd)))
	}
	future := "pay as you go"
	if review.ReserveDefault {
		future = "reserve 30 days"
	}
	description := fmt.Sprintf("%s (%s, %s, incarnation %d). Keeper %s to %s. %s %sExisting commitment %s, unchanged. Next start defaults to %s. No machine starts now.",
		sidecar.HarnessSanitizeLine(name), id, sidecar.HarnessSanitizeLine(review.Role), review.Incarnation,
		sidecar.HarnessSanitizeLine(review.Current), sidecar.HarnessSanitizeLine(choice), sidecar.HarnessSanitizeLine(review.Terms), month, commitment, future)
	if !review.Eligible {
		cli.printf("%s\n", description)
		if review.Refusal == "" {
			return sidecar.ErrEnclaveKeeperUnavailable
		}
		return fmt.Errorf("%w. %s", sidecar.ErrEnclaveKeeperUnavailable, sidecar.HarnessSanitizeLine(review.Refusal))
	}
	confirmed, err := confirmOnTty(cli, description+" Save this keeper setting?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("keeper unchanged\n")
		return nil
	}

	if err := cli.callDaemon(ctx, urEnclaveKeeperMethod, params, true, &struct{}{}); err != nil {
		return err
	}
	cli.printf("keeper setting saved for enclave %s\n", id)
	return nil
}
