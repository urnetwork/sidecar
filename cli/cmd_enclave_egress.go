// The person reviews the proposed route and the observed warning (§11.8).
// This confirmation never substitutes for a signed decision at the gate.
package main

import (
	"context"
	"fmt"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// One device-side preview followed by one requested action.
const (
	urEnclaveEgressPlanMethod = "enclave.egress_plan"
	urEnclaveEgressMethod     = "enclave.egress"
)

// The short form uses the only saved card.
func init() {
	registerUrEnclaveSubcommand(&urEnclaveSubcommand{
		words: []string{"egress"},
		usage: "  ur enclave egress (<name> <mode> | <mode>) [--network=<net>]",
		run:   runUrEnclaveEgress,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urEnclaveEgressMethods)
}

// The paired daemon supplies the verified device for this network.
type urEnclaveEgressTarget interface {
	enclaveEgress(context.Context, *sidecar.DaemonCall, string) (urEnclaveChoice[sidecar.EnclaveEgressReview], error)
}

// No unconfirmed harness call can change the enclave's connectivity here.
func (self *urDaemonNetwork) enclaveEgress(ctx context.Context, call *sidecar.DaemonCall, network string) (urEnclaveChoice[sidecar.EnclaveEgressReview], error) {
	running, err := self.enclaveChoiceDevice(ctx, call, network)
	if err != nil {
		return nil, err
	}
	return running.EnclaveEgressChoices()
}

// Keep the exact target and proposed route on the confirmed request.
func urEnclaveEgressMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	host, ok := target.(urEnclaveEgressTarget)
	if !ok {
		return nil
	}
	methods := urEnclaveChoiceMethods(urEnclaveEgressPlanMethod, urEnclaveEgressMethod, host.enclaveEgress,
		func(review *sidecar.EnclaveEgressReview, id sidecar.Id, choice string) bool {
			return review.Target.EnclaveId == id && review.Choice == choice
		})
	for _, method := range methods {
		// the change waits for the person's own approval, which takes as long as they take, and one approved runs on
		// whatever its caller does
		method.Finishes = method.Name == urEnclaveEgressMethod
	}
	return methods
}

// The approval card will also carry the warning on a move out of none.
func runUrEnclaveEgress(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params, name, err := urEnclaveChoicePlan[sidecar.EnclaveEgressReview](ctx, cli, options, urEnclaveEgressPlanMethod, "<mode>")
	if err != nil {
		return err
	}
	review := params.Review
	if !review.Matches(name, params.EnclaveId, params.Choice) {
		return sidecar.ErrEnclaveSettingsConflict
	}
	route := sidecar.HarnessSanitizeLine(review.Choice)
	if review.ExitTagId != (sidecar.Id{}) {
		route += fmt.Sprintf(" (tag %s)", review.ExitTagId)
	}
	if review.ExitSidecarId != (sidecar.Id{}) {
		route += fmt.Sprintf(" (device %s)", review.ExitSidecarId)
	}
	question := fmt.Sprintf("%s (%s, incarnation %d, device %s). Change egress from %s to %s?",
		sidecar.HarnessSanitizeLine(name), params.EnclaveId, review.Target.Incarnation, review.Target.SidecarId,
		sidecar.HarnessSanitizeLine(string(review.Current)), route)
	if review.Warning != "" {
		question = sidecar.HarnessSanitizeLine(review.Warning) + " " + question
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("egress unchanged\n")
		return nil
	}
	if err := cli.awaitDaemon(ctx, urEnclaveEgressMethod, params, true, &struct{}{}); err != nil {
		return err
	}
	cli.printf("egress change filed for enclave %s\n", params.EnclaveId)
	return nil
}
