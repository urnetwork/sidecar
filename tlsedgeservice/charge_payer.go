// Who pays for each connection (§13.6, §20.6; owner decisions 812 and 813): the listening network's lease from
// the open on, and from a charge bind (charge_rpc.go) a lease of the visitor's network, both ways, until the
// binding ends. The hello and the sign-in before the bind stay the listening network's, and a connection takes
// one binding in its life. There is no cap per grant (owner decision 813): the visitor pays only for bytes
// carried, and closes the page or revokes the grant to stop.
//
// A binding is pending from a bind's last check until its lease answers, so a revocation landing then finds it
// and refuses its commit, and live from the commit until it ends. A live binding ends with its connection, and
// before then, once, when:
//
//   - the visitor's lease runs out (cause balance): resetSpent finds every binding a spent network pays for
//     through the index by payer network, and the refused splice ends its own;
//   - its grant is revoked (cause revoked; charge_revoke.go);
//   - its grant's exp passes (cause expired): the visitor's consent has lapsed.
//
// Under the grant's ask the connection then pays from the listening network's lease again, which it held the
// whole time, so a fallback asks Quota nothing. Only where that lease ran out while the visitor paid does the next
// chunk ask for the network's lease anew (renewLease), since the network may have bought more since: with nothing
// bought the connection resets with RST_QUOTA. Under required it resets with RST_QUOTA, and no byte of it is spent
// from the listening lease past the end.
//
// Locks: TlsEdgeService.stateLock holds the indexes and each binding's state; each connection's payer lock holds
// the binding its splice spends from, and is held across admission so an end takes effect for every later chunk.
// A reservation is completed on the lease that admitted it, even when the connection has since changed payer.
// The order is the service's lock, then a payer's. The splice releases its payer lock before any write or spent notice.

package tlsedgeservice

import (
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Where a binding stands, under TlsEdgeService.stateLock.
type tlsChargeBindingState int

const (
	// past the bind's checks, its mark and lease not yet answered: nothing is spent from it
	tlsChargeBindingPending tlsChargeBindingState = iota
	// the connection's bytes are spent from its lease
	tlsChargeBindingLive
	// refused before its commit, or ended after it
	tlsChargeBindingEnded
)

// One connection's charge binding. The fields above the lock's are fixed at the bind.
type tlsChargeBinding struct {
	connection       *tlsEdgeConnection
	grantId          sidecar.Id
	visitorNetworkId sidecar.Id
	// the grant's visitor_pays is required: an end resets rather than falling back
	required bool
	// the grant's exp
	expireTime time.Time

	// under TlsEdgeService.stateLock
	state tlsChargeBindingState
	// a revocation reached it while pending, so its commit refuses
	revoked bool
	// the visitor's network's lease, from the commit
	lease *tlsEdgeLease
	// stops the wait for expireTime, once one is set
	stopExpiry func() bool
}

// What a connection's splice spends from. Safe for concurrent use.
type tlsChargePayer struct {
	stateLock sync.Mutex
	// the live binding, nil while the listening network pays
	binding *tlsChargeBinding
	// a required binding ended: the connection is resetting, and no byte of it goes on the listening lease
	noFallback bool
	// what the connection's record names: the binding that committed, kept after it ends, and the bytes its
	// visitor paid for
	grantId        sidecar.Id
	payerNetworkId sidecar.Id
	boundByteCount int64
}

// The record's grant, payer and bound bytes (tls-3), each zero for a connection never bound.
func (self *tlsChargePayer) recordFields() (grantId sidecar.Id, payerNetworkId sidecar.Id, boundByteCount int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.grantId, self.payerNetworkId, self.boundByteCount
}

// The network that pays for the connection now, under TlsEdgeService.stateLock: its live binding's visitor, else
// the listening network.
func (self *tlsEdgeConnection) payerNetworkIdWithLock() sidecar.Id {
	if binding := self.chargeBinding; binding != nil && binding.state == tlsChargeBindingLive {
		return binding.visitorNetworkId
	}
	return self.target.NetworkId
}

// Admits a chunk from whoever pays for the connection now and reports whether the visitor paid. A visitor's lease
// that runs out ends its binding, so under ask the listening lease may admit it. A nil lease refuses the chunk.
func (self *tlsEdgeConnection) reserveChunk(byteCount int) (*tlsEdgeLease, bool) {
	service := self.service
	binding, reserved, firstOut, refused := func() (*tlsChargeBinding, bool, bool, bool) {
		self.payer.stateLock.Lock()
		defer self.payer.stateLock.Unlock()
		if self.payer.noFallback {
			return nil, false, false, true
		}
		binding := self.payer.binding
		if binding == nil {
			return nil, false, false, false
		}
		reserved, firstOut := service.leases.reserve(binding.lease, byteCount)
		return binding, reserved, firstOut, false
	}()
	if refused {
		return nil, false
	}
	if binding != nil {
		if reserved {
			return binding.lease, true
		}
		if firstOut {
			// every connection the visitor's network pays for, this one's binding among them
			service.resetSpent(binding.visitorNetworkId)
		} else {
			service.endBinding(binding, tlsChargeEndCauseBalance)
		}
		// a required end set noFallback before it let go of the payer lock
		if func() bool {
			self.payer.stateLock.Lock()
			defer self.payer.stateLock.Unlock()
			return self.payer.noFallback
		}() {
			return nil, false
		}
	}
	lease := self.lease.Load()
	if lease.spent.Load() {
		if lease = self.renewLease(lease); lease == nil {
			return nil, false
		}
	}
	if !service.leases.Reserve(lease, byteCount) {
		return nil, false
	}
	return lease, false
}

// The listening network's lease as a connection opened now would hold it, in place of spent, which ran out: a visitor
// paid meanwhile, so resetSpent left the connection open, and the network may have bought more since. nil where no
// visitor ever paid, when resetSpent is ending the connection, or where the network has nothing to spend still. Asks
// Quota, so only the splice calls it, holding no lock, and never what ends a binding.
func (self *tlsEdgeConnection) renewLease(spent *tlsEdgeLease) *tlsEdgeLease {
	if grantId, _, _ := self.payer.recordFields(); grantId == (sidecar.Id{}) {
		return nil
	}
	leases := self.service.leases
	lease, err := leases.Acquire(self.target.NetworkId)
	if err != nil {
		return nil
	}
	if !self.lease.CompareAndSwap(spent, lease) {
		// the splice's other direction took it first
		leases.Release(lease)
		return self.lease.Load()
	}
	leases.Release(spent)
	return lease
}

// Ends what a network whose lease ran out pays for (§13.6, §20.6): its own listeners' connections it pays for
// reset with RST_QUOTA, and each binding it pays for as a visitor ends as its grant says, falling back under ask.
// A connection its network listens for and a visitor pays for goes on, and so does one on a newer lease, which
// the network's next purchase gave it (lease.go). Called off every lock, once a lease.
func (self *TlsEdgeService) resetSpent(networkId sidecar.Id) {
	bindings, connections := func() ([]*tlsChargeBinding, []*tlsEdgeConnection) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		bindings := []*tlsChargeBinding{}
		connections := []*tlsEdgeConnection{}
		for connection := range self.payerNetworkIdSplices[networkId] {
			if binding := connection.chargeBinding; binding != nil && binding.state == tlsChargeBindingLive && binding.visitorNetworkId == networkId {
				if binding.lease.spent.Load() {
					bindings = append(bindings, binding)
				}
			} else if connection.lease.Load().spent.Load() {
				connections = append(connections, connection)
			}
		}
		return bindings, connections
	}()
	for _, binding := range bindings {
		self.endBinding(binding, tlsChargeEndCauseBalance)
	}
	for _, connection := range connections {
		connection.end(tlsStreamEndQuota, protocol.StreamResetCode_RST_QUOTA)
	}
}

// Moves connection from one payer network's set to another's, where it is still spliced.
func (self *TlsEdgeService) movePayerWithLock(connection *tlsEdgeConnection, fromNetworkId sidecar.Id, toNetworkId sidecar.Id) {
	if self.connectionIdSplices[connection.connectionId] != connection {
		return
	}
	tlsEdgeIndexRemoveWithLock(self.payerNetworkIdSplices, fromNetworkId, connection)
	tlsEdgeIndexAddWithLock(self.payerNetworkIdSplices, toNetworkId, connection)
}

// Puts binding under its grant, where a revocation finds it.
func (self *TlsEdgeService) addGrantBindingWithLock(binding *tlsChargeBinding) {
	bindings, ok := self.grantIdBindings[binding.grantId]
	if !ok {
		bindings = map[*tlsChargeBinding]bool{}
		self.grantIdBindings[binding.grantId] = bindings
	}
	bindings[binding] = true
}

// Takes binding out from under its grant and discards queued work when the last binding ends.
func (self *TlsEdgeService) removeGrantBindingWithLock(binding *tlsChargeBinding) {
	bindings, ok := self.grantIdBindings[binding.grantId]
	if !ok {
		return
	}
	delete(bindings, binding)
	if len(bindings) == 0 {
		delete(self.grantIdBindings, binding.grantId)
		delete(self.chargePendingGrantIds, binding.grantId)
	}
}

// How a bind's reserve went: a binding pending, or the answer instead.
type tlsChargeReserve int

const (
	tlsChargeReservePending tlsChargeReserve = iota
	// the connection holds this grant's binding live already: BOUND, nothing changed
	tlsChargeReserveBound
	// the connection has ended, holds another binding, or holds one in flight: BAD_GRANT
	tlsChargeReserveRefused
)

// Registers binding, pending, on its connection and under its grant, so a revocation from here on finds it. The
// connection takes one binding: a bind of the grant it holds live answers bound again, and any other is refused.
func (self *TlsEdgeService) reserveBinding(binding *tlsChargeBinding) tlsChargeReserve {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	connection := binding.connection
	if self.connectionIdSplices[connection.connectionId] != connection {
		return tlsChargeReserveRefused
	}
	if existing := connection.chargeBinding; existing != nil {
		if existing.state == tlsChargeBindingLive && existing.grantId == binding.grantId {
			return tlsChargeReserveBound
		}
		return tlsChargeReserveRefused
	}
	binding.state = tlsChargeBindingPending
	connection.chargeBinding = binding
	self.addGrantBindingWithLock(binding)
	return tlsChargeReservePending
}

// Takes a pending binding off, refused: its connection may bind again.
func (self *TlsEdgeService) dropPendingWithLock(binding *tlsChargeBinding) {
	if binding.state != tlsChargeBindingPending {
		return
	}
	binding.state = tlsChargeBindingEnded
	self.removeGrantBindingWithLock(binding)
	if binding.connection.chargeBinding == binding {
		binding.connection.chargeBinding = nil
	}
}

// As dropPendingWithLock, taking the lock.
func (self *TlsEdgeService) dropPending(binding *tlsChargeBinding) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.dropPendingWithLock(binding)
}

// How a commit went.
type tlsChargeCommit int

const (
	tlsChargeCommitLive tlsChargeCommit = iota
	// a revocation reached the binding while it was pending: REVOKED
	tlsChargeCommitRevoked
	// its connection ended, or its grant's exp passed meanwhile: BAD_GRANT
	tlsChargeCommitRefused
	// the visitor's lease ran out since it was taken: BALANCE_EMPTY, the connection unreset
	tlsChargeCommitSpent
)

// Makes a pending binding live on lease, the visitor's network's: from here its connection's splice spends from
// it and the connection is indexed under the visitor's network. On a refusal the binding is dropped and lease
// stays the caller's to give back. A lease that ran out is refused here, under the lock resetSpent's walk takes,
// so either the commit sees it run out or the walk sees the binding live.
func (self *TlsEdgeService) commitBinding(binding *tlsChargeBinding, lease *tlsEdgeLease, now time.Time) tlsChargeCommit {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	connection := binding.connection
	if binding.state != tlsChargeBindingPending {
		// the connection ended and dropped it
		return tlsChargeCommitRefused
	}
	if binding.revoked {
		self.dropPendingWithLock(binding)
		return tlsChargeCommitRevoked
	}
	if self.connectionIdSplices[connection.connectionId] != connection || !now.Before(binding.expireTime) {
		self.dropPendingWithLock(binding)
		return tlsChargeCommitRefused
	}
	if lease.spent.Load() {
		self.dropPendingWithLock(binding)
		return tlsChargeCommitSpent
	}
	binding.state = tlsChargeBindingLive
	binding.lease = lease
	self.movePayerWithLock(connection, connection.target.NetworkId, binding.visitorNetworkId)
	func() {
		connection.payer.stateLock.Lock()
		defer connection.payer.stateLock.Unlock()
		connection.payer.binding = binding
		connection.payer.grantId = binding.grantId
		connection.payer.payerNetworkId = binding.visitorNetworkId
	}()
	return tlsChargeCommitLive
}

// Waits for a live binding's grant to expire, ending it then. Called once, after the commit, with no lock held.
func (self *TlsEdgeService) armBindingExpiry(binding *tlsChargeBinding) {
	stop := sidecar.ClockAfterFuncAt(self.clock, binding.expireTime, func() {
		self.endBinding(binding, tlsChargeEndCauseExpired)
	})
	kept := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if binding.state != tlsChargeBindingLive {
			return false
		}
		binding.stopExpiry = stop
		return true
	}()
	if !kept {
		stop()
	}
}

// Takes a live binding off: ended, out of the grant index, its connection paying from the listening lease again
// and indexed under the listening network where it is still spliced. noFallback, for an end that resets, keeps
// the splice off the listening lease from this moment. Gives what the caller releases once it holds no lock: the
// expiry's stop and the visitor's lease. The payer lock excludes any new reservation on the binding's lease.
// An already-admitted write can complete its reservation after the lease closes.
func (self *TlsEdgeService) unbindWithLock(binding *tlsChargeBinding, noFallback bool) (stopExpiry func() bool, lease *tlsEdgeLease) {
	binding.state = tlsChargeBindingEnded
	self.removeGrantBindingWithLock(binding)
	connection := binding.connection
	self.movePayerWithLock(connection, binding.visitorNetworkId, connection.target.NetworkId)
	func() {
		connection.payer.stateLock.Lock()
		defer connection.payer.stateLock.Unlock()
		if connection.payer.binding == binding {
			connection.payer.binding = nil
		}
		if noFallback {
			connection.payer.noFallback = true
		}
	}()
	stopExpiry = binding.stopExpiry
	binding.stopExpiry = nil
	return stopExpiry, binding.lease
}

// Ends a live binding before its connection, once, for cause: under ask the connection pays from the listening
// lease again, and under required it resets with RST_QUOTA. Gives the visitor's lease back. Takes no lock on
// entry, so any goroutine may call it, a clock's among them; a binding no longer live is left as it is.
func (self *TlsEdgeService) endBinding(binding *tlsChargeBinding, cause string) {
	stopExpiry, lease, ended := func() (func() bool, *tlsEdgeLease, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if binding.state != tlsChargeBindingLive {
			return nil, nil, false
		}
		stopExpiry, lease := self.unbindWithLock(binding, binding.required)
		return stopExpiry, lease, true
	}()
	if !ended {
		return
	}
	if stopExpiry != nil {
		stopExpiry()
	}
	// counted before the reset, so whatever sees the connection end sees the count
	if binding.required {
		self.metrics.chargeEnds.Add(1, cause, tlsChargeEndActionReset)
		binding.connection.end(tlsStreamEndQuota, protocol.StreamResetCode_RST_QUOTA)
	} else {
		self.metrics.chargeEnds.Add(1, cause, tlsChargeEndActionFallback)
	}
	self.leases.Release(lease)
	testHookBarrier("tlsedge.charge_end.after", binding.connection.connectionId.String())
}
