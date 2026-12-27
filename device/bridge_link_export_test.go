// What the external tests of links reach in this package: a link's route as Route takes it, a seal as a window
// client's event would mark it, and a signal after each pass of the manager's run and each build's end.

package device

import (
	"crypto/sha256"
	"net/netip"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"
)

// What carries a packet to link now, and the route's name: "client", "wait" or "reject".
func (self *BridgeLinkManager) RouteForTest(link BridgeLinkId) (connect.UserNatClient, string) {
	client, route := self.route(link, self.clock.Now())
	return client, [...]string{"client", "wait", "reject"}[route]
}

// Marks the link's build sealed, as a sealed session's event marks it; false when the link has no build.
func (self *BridgeLinkManager) SealForTest(link BridgeLinkId) bool {
	held := (*self.links.Load())[link]
	if held == nil {
		return false
	}
	built := held.built.Load()
	if built == nil {
		return false
	}
	built.sealed.Store(true)
	return true
}

// A channel that receives after each pass of run and each build's end, never blocking the manager: a test waits on
// it, then reads what it waits for, and waits again if that has not happened yet.
func (self *BridgeLinkManager) WatchForTest() <-chan struct{} {
	passes := make(chan struct{}, 1)
	passed := func() {
		select {
		case passes <- struct{}{}:
		default:
		}
	}
	self.passedForTest.Store(&passed)
	return passes
}

// A contract's destination check as the link's window clients run it (connect.ContractDestinationCheckFunction), and
// false for a link with no build.
func (self *BridgeLinkManager) DestinationAllowedForTest(link BridgeLinkId, destinationId connect.Id, destinationClientPublicKey []byte) (allowed bool, built bool) {
	held := (*self.links.Load())[link]
	if held == nil {
		return false, false
	}
	linkBuilt := held.built.Load()
	if linkBuilt == nil {
		return false, false
	}
	return linkBuilt.destinationAllowed(destinationId, destinationClientPublicKey), true
}

// Grants a contract of the link as a window client's contract status tells of it; false when the link has no build.
func (self *BridgeLinkManager) GrantContractForTest(link BridgeLinkId) bool {
	held := (*self.links.Load())[link]
	if held == nil {
		return false
	}
	built := held.built.Load()
	if built == nil {
		return false
	}
	built.contractStatus(&connect.ContractStatus{Key: connect.ContractKey{Destination: connect.DestinationId(held.target.ClientId)}})
	return true
}

// Refuses a contract of the link as a window client's contract status tells of it; false when the link has no build.
func (self *BridgeLinkManager) RefuseContractForTest(link BridgeLinkId, contractError protocol.ContractError) bool {
	held := (*self.links.Load())[link]
	if held == nil {
		return false
	}
	built := held.built.Load()
	if built == nil {
		return false
	}
	built.contractStatus(&connect.ContractStatus{
		Key:   connect.ContractKey{Destination: connect.DestinationId(held.target.ClientId)},
		Error: &contractError,
	})
	return true
}

// Gives the link's build an encryption event of a window client's session with its target; false when it has none.
func (self *BridgeLinkManager) EncryptionEventForTest(link BridgeLinkId, eventType connect.EncryptionEventType) bool {
	held := (*self.links.Load())[link]
	if held == nil {
		return false
	}
	built := held.built.Load()
	if built == nil {
		return false
	}
	built.encryptionEvent(&connect.EncryptionEvent{PeerId: held.target.ClientId, Type: eventType})
	return true
}

// The links open and building now.
func (self *BridgeLinkManager) CountsForTest() (openCount int, buildingCount int) {
	return self.counts()
}

// Whether the link has a client now, read without routing to it.
func (self *BridgeLinkManager) LinkBuiltForTest(link BridgeLinkId) bool {
	held := (*self.links.Load())[link]
	return held != nil && held.built.Load() != nil
}

// Signs the live window clients of the shares' built links again, as Bridge.ResignShares does, and answers how many.
func (self *BridgeLinkManager) ResignSharesForTest(shareIds []connect.Id) (int, error) {
	return self.resignShares(shareIds)
}

// The digest a share link's target is keyed by for its aliases.
func BridgeShareAliasesDigestForTest(aliases []netip.Prefix) [sha256.Size]byte {
	return bridgeShareAliasesDigest(aliases)
}
