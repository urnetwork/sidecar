// §13.6's accounting (X11, owner decision 10): tlsedge spends §20.6 leases on meter tls for the listening
// network, and for the visitor's network from a charge bind on (§13.7; owner decisions 812 and 813). One
// lease serves every connection a network pays for in this process, as the listening network or as a
// visitor: the first connection asks Quota.Lease, the rest share its answer, and the last to let go closes
// it, which settles what was not spent. A chunk's Spend is the lease's own atomic count, with no I/O, so it
// runs inline in the splice, and each spent byte is added to the process's usage window, which leaves every
// 60 s under producer tlsedge and once more on drain.
//
// A network whose lease is refused or runs out is spent: a new connection gets internal_error, a bind to it
// answers BALANCE_EMPTY, and every open connection it pays for ends as resetSpent says (charge_payer.go):
// RST_QUOTA for its own listeners' connections, and for the connections it pays for as a visitor the
// grant's fallback. The next connection asks again, whoever still holds the spent lease: a connection the
// network listens for and a visitor pays for goes on through it, for hours where it is a WebSocket, and asks
// again itself once its visitor stops paying (renewLease). So a network that bought more comes back by itself.
//
// With no Quota the host gave nothing to spend from, so every connection is refused, the closed
// direction. Safe for concurrent use.

package tlsedgeservice

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
)

var (
	// The host gave no Quota, so no byte can be accounted and none moves.
	errTlsLeaseNoQuota = errors.New("tlsedge has no quota to lease from")
	// The network has no balance left for meter tls (§20.6).
	errTlsLeaseSpent = errors.New("the network is spent")
)

// The optional exact-write accounting of the production quota lease. Each reservation is completed once,
// even after Close when a payer changes while its admitted write is still in progress.
type tlsEdgeWriteLease interface {
	ReserveWrite(byteCount int64) bool
	CompleteWrite(reservedByteCount int64, carriedByteCount int64)
}

// One network's lease in this process and the connections sharing it.
type tlsEdgeLease struct {
	networkId sidecar.Id
	// closed once the Lease call has answered
	ready chan struct{}
	// set before ready closes, and not changed after
	lease      sidecar.QuotaLease
	writeLease tlsEdgeWriteLease
	err        error
	// admission refused, so every holder's payer must change or reset
	spent atomic.Bool

	// under tlsEdgeLeases.stateLock
	holderCount int
}

// Every network's lease. See the file header.
type tlsEdgeLeases struct {
	ctx      context.Context
	quota    sidecar.Quota
	usage    *sidecar.QuotaUsageBatcher
	settings *TlsEdgeSettings
	clock    sidecar.Clock
	// called once, off every lock, when a network's lease runs out
	spent func(networkId sidecar.Id)

	stateLock       sync.Mutex
	networkIdLeases map[sidecar.Id]*tlsEdgeLease
}

func newTlsEdgeLeases(
	ctx context.Context,
	quota sidecar.Quota,
	usage *sidecar.QuotaUsageBatcher,
	settings *TlsEdgeSettings,
	clock sidecar.Clock,
	spent func(networkId sidecar.Id),
) *tlsEdgeLeases {
	return &tlsEdgeLeases{
		ctx:             ctx,
		quota:           quota,
		usage:           usage,
		settings:        settings,
		clock:           clock,
		spent:           spent,
		networkIdLeases: map[sidecar.Id]*tlsEdgeLease{},
	}
}

// The network's lease for one more connection, asking Quota for it when no connection holds one that still
// has bytes: one that ran out is its holders' alone from then on, and its last closes it. A refusal, an error
// or a lease that ran out meanwhile holds nothing. The caller gives it back with Release.
func (self *tlsEdgeLeases) Acquire(networkId sidecar.Id) (*tlsEdgeLease, error) {
	if self.quota == nil || self.usage == nil {
		return nil, errTlsLeaseNoQuota
	}
	lease, first := func() (*tlsEdgeLease, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if lease, ok := self.networkIdLeases[networkId]; ok && !lease.spent.Load() {
			lease.holderCount += 1
			return lease, false
		}
		lease := &tlsEdgeLease{networkId: networkId, ready: make(chan struct{}), holderCount: 1}
		self.networkIdLeases[networkId] = lease
		return lease, true
	}()
	if first {
		func() {
			defer close(lease.ready)
			callCtx, cancel := context.WithCancel(self.ctx)
			stop := self.clock.AfterFunc(self.settings.LeaseTimeout, cancel)
			defer func() {
				stop()
				cancel()
			}()
			quotaLease, refusal, err := self.quota.Lease(callCtx, connect.Id(networkId), sidecar.QuotaMeterTls)
			switch {
			case err != nil:
				lease.err = err
			case refusal != nil || quotaLease == nil:
				lease.err = errTlsLeaseSpent
			default:
				lease.lease = quotaLease
				lease.writeLease, _ = quotaLease.(tlsEdgeWriteLease)
			}
		}()
	} else {
		select {
		case <-lease.ready:
		case <-self.ctx.Done():
			self.Release(lease)
			return nil, self.ctx.Err()
		}
	}
	if lease.err != nil {
		self.Release(lease)
		return nil, lease.err
	}
	if lease.spent.Load() {
		self.Release(lease)
		return nil, errTlsLeaseSpent
	}
	return lease, nil
}

// Gives one connection's hold back. The last holder closes the lease, settling its unused rest, and the
// next connection of the network asks afresh.
func (self *tlsEdgeLeases) Release(lease *tlsEdgeLease) {
	last := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		lease.holderCount -= 1
		if 0 < lease.holderCount {
			return false
		}
		if self.networkIdLeases[lease.networkId] == lease {
			delete(self.networkIdLeases, lease.networkId)
		}
		return true
	}()
	if !last {
		return
	}
	// the first holder's call has answered by now: every holder waited on ready before it released
	<-lease.ready
	if lease.lease != nil {
		lease.lease.Close()
	}
}

// Reserves a chunk's bytes before they move. False when the lease has run out: the chunk is not sent, and
// every connection the network pays for ends as resetSpent ends it (charge_payer.go). No I/O.
func (self *tlsEdgeLeases) Reserve(lease *tlsEdgeLease, byteCount int) bool {
	reserved, firstOut := self.reserve(lease, byteCount)
	if firstOut {
		self.spent(lease.networkId)
	}
	return reserved
}

// Reserve without the spent notice, which the payer calls outside its lock. Older site-only leases still
// take their capacity through Spend. A visitor binding requires the exact-write lease.
func (self *tlsEdgeLeases) reserve(lease *tlsEdgeLease, byteCount int) (reserved bool, firstOut bool) {
	if lease.spent.Load() {
		return false, false
	}
	if lease.writeLease != nil {
		reserved = lease.writeLease.ReserveWrite(int64(byteCount))
	} else {
		reserved = lease.lease.Spend(int64(byteCount))
	}
	return reserved, !reserved && !lease.spent.Swap(true)
}

// Finalizes the reservation, then gives only carried bytes to the usage batcher.
func (self *tlsEdgeLeases) Complete(lease *tlsEdgeLease, reservedByteCount int, carriedByteCount int) {
	if lease.writeLease != nil {
		lease.writeLease.CompleteWrite(int64(reservedByteCount), int64(carriedByteCount))
	}
	if 0 < carriedByteCount {
		// Only a closed batcher refuses, when the engine is ending.
		self.usage.AddTransfer(connect.Id(lease.networkId), sidecar.QuotaMeterTls, int64(carriedByteCount))
	}
}
