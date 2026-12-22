//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's status.infer (DESIGN-COMPUTE §6.7; INFER-M12-06): each hosted network's kept charge mismatches
// (Sidecar.InferChargeMismatches), which `ur status` prints as its inference lines. A read with no parameters, and any
// caller's: the reply carries ids, a model's name and counts only (I-13).

package sidecar

import (
	"context"
	"time"
)

// The method `ur status` reads charge mismatches by: a reading, as the other status methods' names are.
const DaemonMethodStatusInfer = "status.infer"

// One usage's counts as a line shows them.
type DaemonInferChargeUsage struct {
	InputTokens  uint64 `json:"input_tokens"`
	CachedTokens uint64 `json:"cached_tokens"`
	OutputTokens uint64 `json:"output_tokens"`
}

// One charge_mismatch as the daemon answers it.
type DaemonInferChargeMismatch struct {
	RequestId Id                     `json:"request_id"`
	Name      string                 `json:"name"`
	Provider  string                 `json:"provider"`
	Charged   DaemonInferChargeUsage `json:"charged"`
	Device    DaemonInferChargeUsage `json:"device"`
	// For a web search charge, which counts no tokens: the searches charged with none in the member's records.
	ChargedSearches uint64    `json:"charged_searches,omitempty"`
	At              time.Time `json:"at"`
	Disputed        bool      `json:"disputed,omitempty"`
	DisputeError    string    `json:"dispute_error,omitempty"`
}

// One hosted network's mismatches.
type DaemonInferChargeNetwork struct {
	NetworkId  Id                           `json:"network_id"`
	Mismatches []*DaemonInferChargeMismatch `json:"mismatches,omitempty"`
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
	usage := func(usage InferUsage) DaemonInferChargeUsage {
		return DaemonInferChargeUsage{InputTokens: usage.InputTokens, CachedTokens: usage.CachedTokens, OutputTokens: usage.OutputTokens}
	}
	for _, network := range hosted {
		kept, err := mismatches(network.Sidecar)
		if err != nil || len(kept) == 0 {
			continue
		}
		answered := &DaemonInferChargeNetwork{NetworkId: network.NetworkId}
		for _, mismatch := range kept {
			answered.Mismatches = append(answered.Mismatches, &DaemonInferChargeMismatch{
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
		reply.Networks = append(reply.Networks, answered)
	}
	return reply
}
