//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// A desktop app's two price comparisons, run by its daemon on this device (CL5, T3; QD-2178, QD-2195, owner decision
// 1100): cloud.regions times a connection to each region of a cloud and shows its hourly price, and
// cloud.enclave_offers matches the clouds this device is connected to. Each runs the wizard's own read
// (cloud_region_read.go, cloud_connected_offer.go), with every check it makes in an app's own process.
//
// Both are Confirm methods, for the person's own app alone: a cloud sees this device's connection, so the daemon
// compares only when the person asked for it there. Nothing runs at startup or with the list of clouds, nothing is
// kept, and a comparison ends with the session that asked. No reply names an account, a stack or a project.

package sidecar

import (
	"context"
	"errors"
)

// A comparison is the person's own and asked for: control mode, confirmed, no agent's session, no harness process among
// its ancestors.
var ErrDaemonCloudPersonOnly = errors.New("only the person's own app compares cloud prices from this device, when they ask")

// The two reads, a CloudWizard's but in tests.
type DaemonCloudComparisons interface {
	Regions(ctx context.Context, question CloudPlanArgs) ([]CloudRegionOffer, error)
	EnclaveOffers(ctx context.Context, request CloudPlanArgs) ([]CloudEnclaveOffer, error)
}

// The cloud methods of this daemon: a harness of any network it hosts counts as the caller's.
func (self *Daemon) CloudMethods(backends *DaemonCloudBackends) []*DaemonMethod {
	hosted := *backends
	hosted.UnderHarness = programDaemonUnderHarness(self)
	return DaemonCloudMethods(&hosted)
}

// The comparisons' methods over backends.
func daemonCloudComparisonMethods(backends *DaemonCloudBackends) []*DaemonMethod {
	return []*DaemonMethod{
		{Name: DaemonMethodCloudRegions, Network: true, Confirm: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			params := &DaemonCloudRegionsParams{}
			return daemonCloudCompare(ctx, backends, call, params, func(ctx context.Context, comparisons DaemonCloudComparisons) (any, int, error) {
				rows, err := comparisons.Regions(ctx, CloudPlanArgs{Cloud: params.Cloud, Kind: params.Kind, Shape: params.Shape, DataDiskGiB: params.DataDiskGiB})
				return rows, len(rows), err
			})
		}},
		{Name: DaemonMethodCloudEnclaveOffers, Network: true, Confirm: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			params := &DaemonCloudEnclaveOffersParams{}
			return daemonCloudCompare(ctx, backends, call, params, func(ctx context.Context, comparisons DaemonCloudComparisons) (any, int, error) {
				rows, err := comparisons.EnclaveOffers(ctx, CloudPlanArgs{Kind: params.Kind, Shape: params.Shape, DataDiskGiB: params.DataDiskGiB})
				return rows, len(rows), err
			})
		}},
	}
}

// One comparison for the person who asked, until their session ends. No rows is a refusal, as in an app's own process.
func daemonCloudCompare(ctx context.Context, backends *DaemonCloudBackends, call *DaemonCall, params any,
	compare func(ctx context.Context, comparisons DaemonCloudComparisons) (any, int, error)) (any, error) {
	if call == nil || call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Hello.Agent != "" || call.Hello.fromContainer ||
		call.Agent != nil || call.Sidecar == nil || call.SessionDone == nil || !call.Confirmed || backends == nil ||
		backends.underHarness(ctx, call) {
		return nil, ErrDaemonCloudPersonOnly
	}
	if err := decodeDaemonSocketParams(call, params); err != nil {
		return nil, err
	}
	comparisons, err := backends.comparisons(call)
	if err != nil {
		return nil, err
	}
	bounded, cancel := context.WithCancel(ctx)
	defer cancel()
	ended := make(chan struct{})
	defer close(ended)
	go func() {
		select {
		case <-call.SessionDone:
			cancel()
		case <-ended:
		}
	}()
	rows, count, err := compare(bounded, comparisons)
	if err != nil || count == 0 || bounded.Err() != nil {
		return nil, cloudRefusal(CloudCodeNotOffered, "no complete prices and proofs on this device now")
	}
	return rows, nil
}

// Whether the call's process runs under a harness, or cannot be named.
func (self *DaemonCloudBackends) underHarness(ctx context.Context, call *DaemonCall) bool {
	if self.UnderHarness == nil {
		return daemonSafetyApprovalUnderHarness(ctx, call)
	}
	return self.UnderHarness(ctx, call)
}

// The reads of the call's network.
func (self *DaemonCloudBackends) comparisons(call *DaemonCall) (DaemonCloudComparisons, error) {
	if self.Comparisons != nil {
		return self.Comparisons(call.Sidecar)
	}
	wizard, err := daemonCloudWizard(self, call)
	if err != nil {
		return nil, err
	}
	if wizard == nil {
		return nil, cloudRefusal(CloudCodeNotOffered, "this daemon runs no cloud wizard")
	}
	return wizard, nil
}
