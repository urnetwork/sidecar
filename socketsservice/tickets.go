// Ticket issuance (§9.6, D-SOCK-4, D-SOCK-12; DESIGN-DETAILS 13.2.3's find step 9), and the failed tickets a
// Find carries back (§9.6's dialer paragraph).
//
//   - A ticket names the listener's network, its name or its token path (never both), the listener and its
//     listen, and the dialer, which is the Required session's source: the caller, or for an urnetwork-edge
//     caller one of its K clients, ids[h(listener_client_id) mod K], so a listener's edge streams share one
//     client (§13.6). It carries the log position the signer's own state allowed it at and the grant and grant
//     expiry of the verdict the Find rests on.
//   - A ur/ ticket names the dialer's sidecar too, dialer_sidecar_id, the caller's token's ur_sidecar_id, which its
//     listener reads as the stream's subject (QD-989, owner decision 560); no other ticket names one, edges naming
//     no sidecar.
//   - It lives TicketLifetime, 30 s, and is MACed under the picked lease's ticket_key, which admits it (owner
//     decision 821, D-SOCK-23), and signed as evidence by the newest key that signs, through
//     sidecar.IssueSocketTicket, which refuses one past §9.6's bounds, so a Find never hands out a ticket a
//     listener must refuse. The bytes it signs and MACs are the bytes it returns. A lease that holds no key, one
//     written before keys were kept, is given no ticket.
//   - A failed ticket counts only once its evidence verifies under a key the service publishes, it is unexpired,
//     names this Find's group, and names the caller as its dialer, one of its K for an edge, and then its MAC
//     verifies under the ticket_key its listener's live lease of the same listen holds now: a lease the store lost,
//     or one of a later listen or a fresh key, leaves it unverified (§9.6's dialer paragraph, D-SOCK-23). So only
//     holders report, a report cannot be replayed past the ticket's life, and the Ed25519 evidence alone moves no
//     listener's exclusion or ejection. An edge reports only accept timeouts (§9.6).
//
// No key is created, derived or unwrapped here, so nothing calls testHookSecret: the signing key comes from
// SocketTicketKeys, and each lease key from the store, which registrations.go drew. Safe for concurrent use.

package socketsservice

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A ticket_id's bytes (§9.6).
const socketTicketIdByteCount = 16

// No key signs: the engine is not ready, and a Find answers unavailable.
var errSocketNoSigningKey = errors.New("no socket ticket key signs")

// The picked lease holds no ticket_key to MAC a ticket under (D-SOCK-23): one written before keys were kept.
var errSocketNoLeaseKey = errors.New("socket lease holds no ticket key")

// One of the edge's K clients for listenerClientId: ids[h(listener_client_id) mod K], h the first 8 bytes of
// SHA-256 of the id, so the same listener always maps to the same client of the same K (§9.6, §13.6).
func socketEdgeDialerClientId(clientIds []connect.Id, listenerClientId connect.Id) connect.Id {
	digest := sha256.Sum256(listenerClientId.Bytes())
	return clientIds[binary.BigEndian.Uint64(digest[:8])%uint64(len(clientIds))]
}

// 16 random bytes for a ticket's id.
func newSocketTicketId() ([]byte, error) {
	ticketId := make([]byte, socketTicketIdByteCount)
	if _, err := rand.Read(ticketId); err != nil {
		return nil, err
	}
	return ticketId, nil
}

// One uniform 32-bit draw for a pick (§9.7's step 2), from the system's randomness.
func socketCryptoDraw() uint32 {
	var drawBytes [4]byte
	if _, err := rand.Read(drawBytes[:]); err != nil {
		// crypto/rand does not fail on a supported system; a fixed draw only skews one pick
		return 0
	}
	return binary.BigEndian.Uint32(drawBytes[:])
}

// What one listener's ticket rests on.
type socketTicketGrant struct {
	grantId           []byte
	grantExpireMillis uint64
}

// What a Find signs for one listener.
type socketTicketArgs struct {
	networkId       connect.Id
	name            *socketParsedName
	listener        *SocketStoreListener
	dialerClientId  connect.Id
	dialerNetworkId connect.Id
	// A ur/ ticket's alone: the caller's sidecar. nil names none.
	dialerSidecarId *connect.Id
	policyVersion   uint64
	grant           *socketTicketGrant
	backup          bool
	// An evs/store ticket's alone: its paying network is spent, so its dialer takes a direct path to the holder and
	// refuses a relayed one (§20.6; storage-plan-spent-direct-path, QD-1573).
	directOnly bool
	now        time.Time
}

// The signed ticket's bytes for StreamOpen.ticket, as SignSocketTicket made them.
func (self *SocketsService) signTicket(args *socketTicketArgs) ([]byte, error) {
	ticketKeys, signs := self.currentTicketKeys()
	if !signs {
		return nil, errSocketNoSigningKey
	}
	keyId, privateKey, signs := ticketKeys.SigningKey()
	if !signs {
		return nil, errSocketNoSigningKey
	}
	if !socketLeaseKeyed(args.listener) {
		return nil, errSocketNoLeaseKey
	}
	ticketId, err := newSocketTicketId()
	if err != nil {
		return nil, err
	}
	issueMillis := uint64(max(args.now.UnixMilli(), 0))
	ticket := &protocol.SocketTicket{
		TicketId:              ticketId,
		NetworkId:             args.networkId.Bytes(),
		Name:                  args.name.name,
		ListenerClientId:      args.listener.Candidate.ListenerClientId.Bytes(),
		ListenId:              args.listener.Candidate.ListenId.Bytes(),
		DialerClientId:        args.dialerClientId.Bytes(),
		DialerNetworkId:       args.dialerNetworkId.Bytes(),
		IssueTimeMillis:       issueMillis,
		ExpireTimeMillis:      issueMillis + uint64(self.settings.Store.Scheduler.TicketLifetime.Milliseconds()),
		PolicyVersion:         args.policyVersion,
		GrantId:               args.grant.grantId,
		Backup:                args.backup,
		GrantExpireTimeMillis: args.grant.grantExpireMillis,
		NameToken:             args.name.nameToken,
		DirectOnly:            args.directOnly,
	}
	if args.dialerSidecarId != nil {
		ticket.DialerSidecarId = args.dialerSidecarId.Bytes()
	}
	testHookBarrier("sockets.find.sign.before", "")
	signedTicket, err := sidecar.IssueSocketTicket(keyId, privateKey, args.listener.TicketKey, ticket)
	if err != nil {
		return nil, err
	}
	ticketBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(signedTicket)
	if err != nil {
		return nil, err
	}
	self.signedCount.Add(1)
	return ticketBytes, nil
}

// Whether listener's lease holds a ticket_key a ticket can be MACed under (D-SOCK-23).
func socketLeaseKeyed(listener *SocketStoreListener) bool {
	return listener != nil && len(listener.TicketKey) == sidecar.SocketTicketKeyByteCount
}

// The failed tickets of a Find that count: each verified under a published key, unexpired at now, for this
// Find's group in networkId, held by the caller, for an edge an accept timeout, and MACed under the ticket_key its
// listener's live lease of the same listen holds now, which one store read gives for all of them (D-SOCK-23). Each is
// counted into failure_reports_total by its reason, or as dropped: a store that does not answer drops them all.
func (self *SocketsService) failedTicketReports(
	caller *socketCaller,
	edgeClientIds []connect.Id,
	networkId connect.Id,
	name *socketParsedName,
	failedTickets []*sidecar.SocketFailedTicket,
	now time.Time,
) []*SocketStoreReport {
	reports := []*SocketStoreReport{}
	if len(failedTickets) == 0 {
		return reports
	}
	ticketKeys, _ := self.currentTicketKeys()
	if ticketKeys == nil {
		for range failedTickets {
			self.metrics.failureReportCount.Add(1, socketFailureReasonDropped)
		}
		return reports
	}
	verifyKeys := ticketKeys.VerifyKeys()
	nowMillis := uint64(max(now.UnixMilli(), 0))
	seenTicketIds := map[string]bool{}
	held := func(dialerClientId []byte) bool {
		if !caller.edge {
			return bytes.Equal(dialerClientId, caller.principal.ClientId.Bytes())
		}
		for _, clientId := range edgeClientIds {
			if bytes.Equal(dialerClientId, clientId.Bytes()) {
				return true
			}
		}
		return false
	}
	// the evidence and the ticket's own fields first, then one read of the named leases' keys for every survivor
	type socketFailedCandidate struct {
		failed           *sidecar.SocketFailedTicket
		listenerClientId connect.Id
		listenId         connect.Id
	}
	candidates := []*socketFailedCandidate{}
	for _, failed := range failedTickets {
		ticket, err := sidecar.VerifySocketTicket(failed.Ticket, verifyKeys, nowMillis)
		counts := err == nil &&
			nowMillis < ticket.GetExpireTimeMillis() &&
			bytes.Equal(ticket.GetNetworkId(), networkId.Bytes()) &&
			ticket.GetName() == name.name && bytes.Equal(ticket.GetNameToken(), name.nameToken) &&
			bytes.Equal(ticket.GetDialerNetworkId(), caller.principal.NetworkId.Bytes()) &&
			held(ticket.GetDialerClientId()) &&
			(!caller.edge || failed.Reason == sidecar.SocketFailedReasonTimeout) &&
			!seenTicketIds[string(ticket.GetTicketId())]
		if !counts {
			self.metrics.failureReportCount.Add(1, socketFailureReasonDropped)
			continue
		}
		listenerClientId, errListener := connect.IdFromBytes(ticket.GetListenerClientId())
		listenId, errListen := connect.IdFromBytes(ticket.GetListenId())
		if errListener != nil || errListen != nil {
			self.metrics.failureReportCount.Add(1, socketFailureReasonDropped)
			continue
		}
		seenTicketIds[string(ticket.GetTicketId())] = true
		candidates = append(candidates, &socketFailedCandidate{failed: failed, listenerClientId: listenerClientId, listenId: listenId})
	}
	if len(candidates) == 0 {
		return reports
	}
	listenerClientIds := make([]connect.Id, 0, len(candidates))
	for _, candidate := range candidates {
		listenerClientIds = append(listenerClientIds, candidate.listenerClientId)
	}
	leaseKeys, err := func() ([]*SocketStoreLeaseKey, error) {
		ctx, done := self.storeContext()
		defer done()
		return self.store.LeaseTicketKeys(ctx, networkId, name.nameKey(), listenerClientIds)
	}()
	if err != nil || len(leaseKeys) != len(candidates) {
		for range candidates {
			self.metrics.failureReportCount.Add(1, socketFailureReasonDropped)
		}
		return reports
	}
	for index, candidate := range candidates {
		leaseKey := leaseKeys[index]
		if leaseKey == nil || leaseKey.ListenId != candidate.listenId || !sidecar.SocketTicketMacHolds(candidate.failed.Ticket, leaseKey.TicketKey) {
			// a lost lease, a later listen or a fresh key: unverified
			self.metrics.failureReportCount.Add(1, socketFailureReasonDropped)
			continue
		}
		self.metrics.failureReportCount.Add(1, string(candidate.failed.Reason))
		reports = append(reports, &SocketStoreReport{
			ListenerClientId: candidate.listenerClientId,
			ListenId:         candidate.listenId,
			TicketKey:        leaseKey.TicketKey,
		})
	}
	return reports
}
