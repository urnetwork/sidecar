// A service signature is evidence of issuance. The listener also needs the MAC
// for its own lease, even when the issuer and all the ticket fields match.
package fault

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Keep admission separate from evidence at both tiers. The successful control
// uses the same listener, issuer and ticket after the rejection.
var fs150TicketClause = RegisterClause("FS-150", "", "admission ticket",
	Twin(fs150Admission(true), fs150Admission(false)), ClauseOnT3("./sidecart3"))

// Verify at the network's current time so expiry cannot cause the refusal.
func fs150Admission(reject bool) Builder {
	return func(net *Net) *Schedule {
		schedule := &Schedule{Id: "FS-150 admission ticket", Tiers: []Tier{TierT2, TierT3}}
		if reject {
			schedule.Refuses = "a ticket with valid evidence but an invalid lease MAC"
		}
		schedule.Steps = []*Step{{Actor: "listener", Action: func(ctx context.Context, net *Net) error {
			return fs150Ticket(net.Clock().Now(), reject)
		}}}
		return schedule
	}
}

// Use the normal issuer and listener, with a new evidence key and lease each run.
func fs150Ticket(now time.Time, reject bool) error {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	lease := make([]byte, sidecar.SocketTicketKeyByteCount)
	rand.Read(lease)
	nowMillis := uint64(now.UnixMilli())
	expires := uint64(now.Add(30 * time.Second).UnixMilli())
	ticket := &protocol.SocketTicket{
		TicketId: sidecar.NewId().Bytes(), NetworkId: sidecar.NewId().Bytes(),
		ListenerClientId: sidecar.NewId().Bytes(), ListenId: sidecar.NewId().Bytes(),
		DialerClientId: sidecar.NewId().Bytes(), DialerNetworkId: sidecar.NewId().Bytes(),
		Name: "tls/443/shop", IssueTimeMillis: nowMillis, ExpireTimeMillis: expires,
		PolicyVersion: 1, GrantId: make([]byte, 32), GrantExpireTimeMillis: expires,
	}
	key := &sidecar.SocketTicketKey{KeyId: "fixture", PublicKey: public, ExpireTimeMillis: expires}
	keys := []*sidecar.SocketTicketKey{key}
	issued, err := sidecar.IssueSocketTicket(key.KeyId, private, lease, ticket)
	if err != nil {
		return err
	}
	if reject {
		copyTicket := proto.Clone(issued).(*protocol.SignedSocketTicket)
		if len(copyTicket.GetMac()) != sidecar.SocketTicketMacByteCount {
			return errors.New("ticket issued without a lease MAC")
		}
		copyTicket.Mac[0] ^= 1
		encoded, err := fs150Marshal(copyTicket)
		if err != nil {
			return err
		}
		evidence, err := sidecar.VerifySocketTicket(encoded, keys, nowMillis)
		if err != nil || !proto.Equal(evidence, ticket) {
			return fmt.Errorf("changed MAC affected evidence: %v", err)
		}
		got, err := sidecar.AdmitSocketTicket(encoded, [][]byte{lease}, keys, nowMillis)
		if got != nil || !errors.Is(err, sidecar.ErrSocketTicketMac) {
			return fmt.Errorf("changed MAC returned a ticket or the wrong verdict: %v", err)
		}
	}
	encoded, err := fs150Marshal(issued)
	if err != nil {
		return err
	}
	got, err := sidecar.AdmitSocketTicket(encoded, [][]byte{lease}, keys, nowMillis)
	if err != nil || !proto.Equal(got, ticket) {
		return fmt.Errorf("intact ticket failed admission: %v", err)
	}
	return nil
}
