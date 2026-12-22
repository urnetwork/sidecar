// `ur status`'s inference lines (DESIGN-COMPUTE §6.7; INFER-M12-06): each charge_mismatch a hosted network's Sidecar
// kept (sidecar.InferChargeMismatches), the model or web_search, the request id, the charged and the counted usage,
// and whether the broker recorded the dispute, through status.infer (sidecar.DaemonInferChargeMethods), which this file
// registers. A network with no mismatch, or whose Sidecar keeps no charge watch, prints nothing; a daemon that does not
// answer the method prints nothing more, since status already said why it did not answer. The lines carry ids, a model's
// name and counts only (I-13).

package main

import (
	"context"
	"fmt"

	"github.com/urnetwork/sidecar"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urStatusInferMethods)
	urStatusSections = append(urStatusSections, printUrStatusInfer)
}

// The method over target, when it hosts Sidecars.
func urStatusInferMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	hosting, ok := target.(urStatusCoverageTarget)
	if !ok {
		return nil
	}
	return sidecar.DaemonInferChargeMethods(hosting.hosted)
}

// The inference lines, after status's own.
func printUrStatusInfer(ctx context.Context, cli *urCli) {
	reply := &sidecar.DaemonInferChargeReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodStatusInfer, struct{}{}, false, reply); err != nil {
		return
	}
	printUrInferReply(cli, reply)
}

// Each mismatch as a line: what was charged against what this device counted, and the dispute's outcome.
func printUrInferReply(cli *urCli, reply *sidecar.DaemonInferChargeReply) {
	counts := func(usage sidecar.DaemonInferChargeUsage) string {
		return fmt.Sprintf("%d in, %d cached, %d out", usage.InputTokens, usage.CachedTokens, usage.OutputTokens)
	}
	for _, network := range reply.Networks {
		for _, mismatch := range network.Mismatches {
			outcome := "disputed: the charge is held for review"
			if !mismatch.Disputed {
				outcome = "not disputed yet: " + mismatch.DisputeError
			}
			if 0 < mismatch.ChargedSearches {
				fmt.Fprintf(cli.stdout, "inference:  charge_mismatch on %s, request %s: %d charged, none in your records; %s\n",
					mismatch.Name, mismatch.RequestId, mismatch.ChargedSearches, outcome)
				continue
			}
			fmt.Fprintf(cli.stdout, "inference:  charge_mismatch on %s, request %s: charged %s; this device counted %s; %s\n",
				mismatch.Name, mismatch.RequestId, counts(mismatch.Charged), counts(mismatch.Device), outcome)
		}
	}
}
