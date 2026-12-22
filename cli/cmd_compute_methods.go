// ur daemon's compute methods (DESIGN-COMPUTE §9.11, §15.1, §15.3; BAL-M12-18): the root's DaemonComputeMethods
// (BAL-M12-17), which ur compute and a remote-mode app's Compute() call, registered with every other control method,
// with redemption, refunds and provider questions refused to a caller that has a harness process among its ancestors, as
// terms accept is (§9.11): a code is a person's to redeem and a purchase a person's to refund, at their own terminal or
// in an app, never an agent's, and the daemon reads the caller's ancestry from the peer's pid, which the caller cannot
// set. A caller the daemon cannot name is refused too, the closed reading. ur native-host relays none of these
// (QD-1253): its allow-list holds no compute method.

package main

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
)

// What compute.redeem answers a caller under a harness.
var errUrComputeRedeemUnderHarness = errors.New("a promotion code is redeemed by a person, never under a harness process (§9.11)")

// What compute.refund answers a caller under a harness.
var errUrComputeRefundUnderHarness = errors.New("a purchase is refunded by a person, never under a harness process (§9.12)")

// Whether the call's process has a harness process of its network's runs among its ancestors; true where the daemon
// cannot name the caller or its network. A test replaces it.
var urComputeUnderHarness = func(ctx context.Context, call *sidecar.DaemonCall) bool {
	pid := urCallPid(call)
	if pid <= 0 || call.Sidecar == nil {
		return true
	}
	return call.Sidecar.HarnessAncestor(ctx, pid)
}

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urComputeMethods)
}

// The compute methods over target, the root's, guarded, where it hosts Sidecars; none for a target that hosts none.
func urComputeMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if _, ok := target.(*urDaemonNetwork); !ok {
		return nil
	}
	return urComputeGuardMethods(sidecar.DaemonComputeMethods(&sidecar.DaemonComputeBackends{
		Personal: func(ctx context.Context, call *sidecar.DaemonCall) bool { return !urComputeUnderHarness(ctx, call) },
	}))
}

// Guard redemption, refunds and provider questions before their handlers run.
func urComputeGuardMethods(methods []*sidecar.DaemonMethod) []*sidecar.DaemonMethod {
	guarded := []*sidecar.DaemonMethod{}
	for _, method := range methods {
		var refused error
		switch method.Name {
		case sidecar.DaemonMethodComputeRedeem:
			refused = errUrComputeRedeemUnderHarness
		case sidecar.DaemonMethodComputeRefund:
			refused = errUrComputeRefundUnderHarness
		case sidecar.DaemonMethodComputeOverruns, sidecar.DaemonMethodComputeAnswerOverrun:
			refused = sidecar.ErrComputeProviderUnderHarness
		default:
			guarded = append(guarded, method)
			continue
		}
		copied := *method
		handler := method.Handler
		copied.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if urComputeUnderHarness(ctx, call) {
				return nil, refused
			}
			return handler(ctx, call)
		}
		guarded = append(guarded, &copied)
	}
	return guarded
}
