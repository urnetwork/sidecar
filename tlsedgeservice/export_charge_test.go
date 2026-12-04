// A bridge to the charge binds' private parts for tlsedgeservice_test (see export_test.go for why the tests are a
// package apart).

package tlsedgeservice

import (
	"context"

	"github.com/urnetwork/sidecar"
)

// TLS_CHARGE_BIND's handler, called as the dispatcher would for a request from sourceId.
func (self *TlsEdgeService) HandleChargeBindForTest(ctx context.Context, sourceId sidecar.Id, body []byte) ([]byte, error) {
	return self.handleChargeBind(ctx, &sidecar.SubprotocolRequest{SourceId: sourceId, Body: body})
}

// Finished loads of api's chg- keys, failed or not.
func (self *TlsEdgeService) ChargeKeyLoadCountForTest() *sidecar.MonitorValue[uint64] {
	return self.chargeKeyLoadCount
}

// Finished passes of the charge maintenance worker.
func (self *TlsEdgeService) ChargePassCountForTest() *sidecar.MonitorValue[uint64] {
	return self.chargeSweepPassCount
}

// Finished passes that processed a live event or its retry.
func (self *TlsEdgeService) ChargeEventPassCountForTest() *sidecar.MonitorValue[uint64] {
	return self.chargeEventPassCount
}

// Grant IDs waiting for the next live pass.
func (self *TlsEdgeService) ChargePendingGrantCountForTest() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.chargePendingGrantIds)
}

// The grants with a live binding here, and how many bindings each holds.
func (self *TlsEdgeService) LiveBindingCountsForTest() map[sidecar.Id]int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	counts := map[sidecar.Id]int{}
	for grantId, bindings := range self.grantIdBindings {
		for binding := range bindings {
			if binding.state == tlsChargeBindingLive {
				counts[grantId] += 1
			}
		}
	}
	return counts
}

// How many spliced connections each network pays for now.
func (self *TlsEdgeService) PayerConnectionCountsForTest() map[sidecar.Id]int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	counts := map[sidecar.Id]int{}
	for networkId, connections := range self.payerNetworkIdSplices {
		counts[networkId] = len(connections)
	}
	return counts
}

// The listener a stream says it reaches (TlsEdgeStream's note).
func TlsEdgeStreamListenerForTest(stream TlsEdgeStream) (sidecar.Id, bool) {
	return tlsEdgeStreamListener(stream)
}

// Connections spliced so far, each counted once the indexes hold it.
func (self *TlsEdgeService) SpliceAddCountForTest() *sidecar.MonitorValue[uint64] {
	return self.spliceAddCount
}
