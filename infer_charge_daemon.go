//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's status.infer (DESIGN-COMPUTE §6.7; INFER-M12-06): each hosted network's kept charge mismatches
// (Sidecar.InferChargeMismatches), which `ur status` prints as its inference lines. A read with no parameters, and any
// caller's: the reply carries ids, a model's name and counts only (I-13).

package sidecar

import "context"

// The method `ur status` reads charge mismatches by: a reading, as the other status methods' names are.
const DaemonMethodStatusInfer = "status.infer"

// One hosted network's mismatches.
type DaemonInferChargeNetwork struct {
	NetworkId  Id                         `json:"network_id"`
	Mismatches []*InferChargeMismatchView `json:"mismatches,omitempty"`
}

// status.infer's reply: each hosted network's mismatches, newest first.
type DaemonInferChargeReply struct {
	Networks []*DaemonInferChargeNetwork `json:"networks,omitempty"`
}

// The method over the networks hosted answers with.
func DaemonInferChargeMethods(hosted func() []DaemonNetwork) []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name: DaemonMethodStatusInfer,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				return DaemonInferChargeReplyOf(hosted(), (*Sidecar).InferChargeMismatches), nil
			},
		},
	}
}

// Each hosted network's mismatches through mismatches; a network whose watch does not answer, or that kept none, is
// left out.
func DaemonInferChargeReplyOf(hosted []DaemonNetwork, mismatches func(running *Sidecar) ([]*InferChargeMismatch, error)) *DaemonInferChargeReply {
	reply := &DaemonInferChargeReply{}
	for _, network := range hosted {
		kept, err := mismatches(network.Sidecar)
		if err != nil || len(kept) == 0 {
			continue
		}
		reply.Networks = append(reply.Networks, &DaemonInferChargeNetwork{NetworkId: network.NetworkId, Mismatches: inferChargeMismatchViews(kept)})
	}
	return reply
}
