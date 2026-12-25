//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar_test

// The charge mismatches the daemon's status names (infer_charge_daemon.go).

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
)

// status.infer answers each hosted network's mismatches newest first, with both counts and how the dispute stands, and
// leaves out a network that kept none or whose watch does not answer.
func TestDaemonInferChargeAnswersEachMismatch(t *testing.T) {
	world := newTestChargeWatch(t)
	device, held, refused := &sidecar.InferUsage{InputTokens: 4000, OutputTokens: 300}, sidecar.NewId(), sidecar.NewId()
	if !world.watch.CheckCharge(held, "chutes-testmodel-off", "chutes", sidecar.NewId(), device, &sidecar.InferUsage{InputTokens: 4200, CachedTokens: 7, OutputTokens: 315}) {
		t.Fatal("5% over raised nothing")
	}
	world.watch.Wait()
	world.disputes.refusal = errors.New("dispute_limit")
	if !world.watch.CheckCharge(refused, "chutes-testmodel-off", "chutes", sidecar.NewId(), device, &sidecar.InferUsage{InputTokens: 8000, OutputTokens: 600}) {
		t.Fatal("twice the usage raised nothing")
	}
	world.watch.Wait()

	kept, none, unanswered := &sidecar.Sidecar{}, &sidecar.Sidecar{}, &sidecar.Sidecar{}
	networkId := sidecar.NewId()
	hosted := []sidecar.DaemonNetwork{{NetworkId: networkId, Sidecar: kept}, {NetworkId: sidecar.NewId(), Sidecar: none}, {NetworkId: sidecar.NewId(), Sidecar: unanswered}}
	reply := sidecar.DaemonInferChargeReplyOf(hosted, func(running *sidecar.Sidecar) ([]*sidecar.InferChargeMismatch, error) {
		switch running {
		case kept:
			return world.watch.Mismatches(), nil
		case none:
			return nil, nil
		}
		return nil, errors.New("this leg keeps no charge watch")
	})
	if len(reply.Networks) != 1 || reply.Networks[0].NetworkId != networkId || len(reply.Networks[0].Mismatches) != 2 {
		t.Fatalf("the reply holds %+v, wanted the first network's two mismatches", reply.Networks)
	}
	newest, oldest := reply.Networks[0].Mismatches[0], reply.Networks[0].Mismatches[1]
	if newest.RequestId != refused || newest.Disputed || newest.DisputeError != "dispute_limit" || newest.Charged != (sidecar.DaemonInferChargeUsage{InputTokens: 8000, OutputTokens: 600}) {
		t.Fatalf("the newest mismatch: %+v", newest)
	}
	if oldest.RequestId != held || !oldest.Disputed || oldest.DisputeError != "" || oldest.Charged != (sidecar.DaemonInferChargeUsage{InputTokens: 4200, CachedTokens: 7, OutputTokens: 315}) ||
		oldest.Device != (sidecar.DaemonInferChargeUsage{InputTokens: 4000, OutputTokens: 300}) {
		t.Fatalf("the oldest mismatch: %+v", oldest)
	}
}

// A daemon that hosts no network answers status.infer with nothing to print.
func TestDaemonInferChargeWithNoNetwork(t *testing.T) {
	methods := sidecar.DaemonInferChargeMethods(func() []sidecar.DaemonNetwork { return nil })
	if len(methods) != 1 || methods[0].Name != sidecar.DaemonMethodStatusInfer {
		t.Fatalf("the methods: %+v", methods)
	}
	reply, err := methods[0].Handler(context.Background(), &sidecar.DaemonCall{})
	if err != nil {
		t.Fatal(err)
	}
	if encoded, err := json.Marshal(reply); err != nil || string(encoded) != "{}" {
		t.Fatalf("the reply: %s, %v", encoded, err)
	}
}
