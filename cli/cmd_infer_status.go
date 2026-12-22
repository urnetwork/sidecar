// `ur status`'s inference lines (DESIGN-COMPUTE §6.7; INFER-M12-06): each charge_mismatch a hosted network's Sidecar
// kept (sidecar.InferChargeMismatches), the model or web_search, the request id, the charged and the counted usage,
// and whether the broker recorded the dispute, through status.infer, a daemon method this file registers. A network
// with no mismatch, or whose Sidecar keeps no charge watch, prints nothing; a daemon that does not answer the method
// prints nothing more, since status already said why it did not answer. The lines carry ids, a model's name and counts
// only (I-13).

package main

import (
	"context"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar"
)

// The control method `ur status` reads charge mismatches by: a reading, as the other status methods' names are.
const urMethodStatusInfer = "status.infer"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urStatusInferMethods)
	urStatusSections = append(urStatusSections, printUrStatusInfer)
}

// One usage's counts as a line shows them.
type urInferStatusUsage struct {
	InputTokens  uint64 `json:"input_tokens"`
	CachedTokens uint64 `json:"cached_tokens"`
	OutputTokens uint64 `json:"output_tokens"`
}

// One charge_mismatch as the daemon answers it.
type urInferMismatch struct {
	RequestId sidecar.Id         `json:"request_id"`
	Name      string             `json:"name"`
	Provider  string             `json:"provider"`
	Charged   urInferStatusUsage `json:"charged"`
	Device    urInferStatusUsage `json:"device"`
	// For a web search charge, which counts no tokens: the searches charged with none in the member's records.
	ChargedSearches uint64    `json:"charged_searches,omitempty"`
	At              time.Time `json:"at"`
	Disputed        bool      `json:"disputed,omitempty"`
	DisputeError    string    `json:"dispute_error,omitempty"`
}

// One hosted network's mismatches.
type urNetworkInfer struct {
	NetworkId  sidecar.Id         `json:"network_id"`
	Mismatches []*urInferMismatch `json:"mismatches,omitempty"`
}

// status.infer's reply: each hosted network's mismatches, newest first.
type urStatusInferReply struct {
	Networks []*urNetworkInfer `json:"networks,omitempty"`
}

// The method over target, when it hosts Sidecars.
func urStatusInferMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	hosting, ok := target.(urStatusCoverageTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodStatusInfer,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return urStatusInferOf(hosting.hosted(), func(running *sidecar.Sidecar) ([]*sidecar.InferChargeMismatch, error) {
					return running.InferChargeMismatches()
				}), nil
			},
		},
	}
}

// Each hosted network's mismatches through mismatches; a network whose watch does not answer has none.
func urStatusInferOf(hosted []sidecar.DaemonNetwork, mismatches func(running *sidecar.Sidecar) ([]*sidecar.InferChargeMismatch, error)) *urStatusInferReply {
	reply := &urStatusInferReply{}
	usage := func(usage sidecar.InferUsage) urInferStatusUsage {
		return urInferStatusUsage{InputTokens: usage.InputTokens, CachedTokens: usage.CachedTokens, OutputTokens: usage.OutputTokens}
	}
	for _, network := range hosted {
		kept, err := mismatches(network.Sidecar)
		if err != nil || len(kept) == 0 {
			continue
		}
		networkInfer := &urNetworkInfer{NetworkId: network.NetworkId}
		for _, mismatch := range kept {
			networkInfer.Mismatches = append(networkInfer.Mismatches, &urInferMismatch{
				RequestId:       mismatch.RequestId,
				Name:            mismatch.Name,
				Provider:        mismatch.Provider,
				Charged:         usage(mismatch.Charged),
				Device:          usage(mismatch.Device),
				ChargedSearches: mismatch.ChargedSearches,
				At:              mismatch.At,
				Disputed:        mismatch.Disputed,
				DisputeError:    mismatch.DisputeError,
			})
		}
		reply.Networks = append(reply.Networks, networkInfer)
	}
	return reply
}

// The inference lines, after status's own.
func printUrStatusInfer(ctx context.Context, cli *urCli) {
	reply := &urStatusInferReply{}
	if err := cli.callDaemon(ctx, urMethodStatusInfer, struct{}{}, false, reply); err != nil {
		return
	}
	printUrInferReply(cli, reply)
}

// Each mismatch as a line: what was charged against what this device counted, and the dispute's outcome.
func printUrInferReply(cli *urCli, reply *urStatusInferReply) {
	counts := func(usage urInferStatusUsage) string {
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
