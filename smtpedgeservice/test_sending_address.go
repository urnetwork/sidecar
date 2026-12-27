// The operator's daily delivery test (§15.9.1's canary) proves every sending address, and a dial takes the usable one
// with the fewest connections (SmtpSendingSet), so one message of the test must be able to name its address. The
// sidecar can't: no field of the preamble, no flag and no header asks for one, from any network. The choice comes from
// the operator's side alone, through the edge's own store:
//
//	who       only the operator's own test network. The store answers for that network's domain and for no other, and
//	          the gate has held the domain to the ticket's network before it is asked
//	what      one message, by SmtpMessageIdHash of its Message-ID, so a retry takes the same address
//	which     one of the sending set, still held to its FCrDNS, to §21.5's listings and to the destination's cap; where
//	          it can't send now the message waits (TRY_LATER), and never goes by another
//	early     a message of the test network whose address nobody named yet waits too, before the quota, so it costs
//	          nothing; the store ends that wait
//
// A store that has no such method, as every test's and the report intake's, leaves the edge as it is without this
// file. Nothing here logs a domain, a Message-ID or an address.

package smtpedgeservice

import (
	"context"
	"net/netip"

	"github.com/urnetwork/sidecar"
)

// What a store may answer beside SmtpEdgeStore's calls: see the file header. Safe for concurrent use. A domain that
// isn't the test network's is answered from memory.
type SmtpTestSendingAddresses interface {
	// The address the operator named for this message of its test network. hold says that none is named yet and that
	// the message waits. The zero address without hold is any other message, which goes as every message does.
	TestSendingAddress(ctx context.Context, headerFromDomain string, messageIdHash []byte) (address netip.Addr, hold bool, err error)
}

// store's answers, nil where it has none.
func smtpTestSendingAddressesOf(store SmtpEdgeStore) SmtpTestSendingAddresses {
	addresses, _ := store.(SmtpTestSendingAddresses)
	return addresses
}

type smtpTestSendingAddressKey struct{}

// ctx for the message's dial, bound to the operator's address where one is named, and false while the message waits. A
// store that fails for the test network makes it wait too.
func (self *smtpPreambleHandler) testSendingContext(ctx context.Context, headerFromDomain string, messageId string) (context.Context, bool) {
	if self.testAddresses == nil {
		return ctx, true
	}
	storeCtx, cancel := context.WithCancel(ctx)
	stop := self.clock.AfterFunc(self.settings.StoreTimeout, cancel)
	defer func() {
		stop()
		cancel()
	}()
	address, hold, err := self.testAddresses.TestSendingAddress(storeCtx, headerFromDomain, SmtpMessageIdHash(messageId))
	switch {
	case err != nil || hold:
		return ctx, false
	case !address.IsValid():
		return ctx, true
	}
	return context.WithValue(ctx, smtpTestSendingAddressKey{}, address.Unmap()), true
}

// pick for ctx's dial: the operator's address alone where testSendingContext bound one.
func (self *SmtpSendingSet) pickFor(ctx context.Context, mxAddress netip.Addr, caps *SmtpDestinationCaps, limits *sidecar.QuotaLimits) (*SmtpSendingAddress, func(), bool) {
	cap := smtpLimit(limits, SmtpLimitDestinationConcurrency)
	only, bound := ctx.Value(smtpTestSendingAddressKey{}).(netip.Addr)
	if !bound {
		return self.pick(mxAddress, caps, cap)
	}
	for _, sendingAddress := range self.Usable() {
		if sendingAddress.Address.Unmap() != only {
			continue
		}
		if release, ok := caps.Acquire(sendingAddress.Address, mxAddress, cap); ok {
			picked := sendingAddress
			return &picked, release, true
		}
	}
	return nil, nil, false
}
