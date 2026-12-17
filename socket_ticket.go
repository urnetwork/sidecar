//go:build !ios_extension

// §9.6's tickets on every leg: what a Find signs and a dialer presents in StreamOpen.ticket, and what
// §6.11 registers for §9. This file names no connect type and carries no build tag. socket_api.go
// holds the routes' bodies, which do name one.
//
// A ticket is §6's Signed format in a message of its own: Ed25519 over bridge.SignedBytes, which is purpose,
// type and the ticket's bytes as received. Its signature is the one Ed25519 signature left over a Signed's bytes,
// and bridge.VerifyTicketEvidence, not VerifySigned, checks it (§2.6's Algorithms keeps it as evidence beside the
// lease key's MAC, D-SOCK-23). Those bytes are parsed only once they verify and never re-encoded on the way,
// because protobuf's encoding is not canonical and a re-marshal need not be what was signed (§22.6).
//
// Only the service signs (§9.8), and a ticket proves only that it did: the listener's own evaluation of
// its config decides a dial (§9.6's step 6). Errors never repeat a name, which may be a private one
// (I-13). No key is created, derived or unwrapped here, so nothing calls testHookSecret: a signing key
// comes from whatever loads it.
//
// What admits a ticket is its MAC (owner decision 821; §9.6's step 1, D-SOCK-23): HMAC-SHA256 under the ticket_key
// the listener's own lease holds, which the service drew for that listen and gives the listener in each registration
// answer, over "urnetwork-sidecar-v1/socket-ticket", a 0x00 and the ticket's bytes as received. Only the service and
// that listener hold the key, so whoever finds the service's Ed25519 key forges no ticket, and a MAC keeps a ticket
// inside StreamOpen.ticket's 512 B, where a double signature would not fit. The signature stays beside it as reach
// evidence, the service's word and no more (§2.6's Algorithms): AdmitSocketTicket checks the MAC and then the
// evidence, failing closed on either, and VerifySocketTicket checks the evidence alone, for a dialer and for anyone
// else who holds no lease key, and admits nothing.

package sidecar

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// §6.11's purposes for §9's two signed types.
const (
	// SocketRegistrationClaim, by a sidecar's identity key.
	SocketRegistrationPurpose = "socket-registration"
	// SocketTicket, by a service key.
	SocketTicketPurpose = "socket-ticket"
)

// §9.6's formats.
const (
	// A signed ticket's bytes, with a 112-byte name or an 8-segment token path.
	socketTicketMaxByteCount = 370
	// All of StreamOpen.ticket.
	signedSocketTicketMaxByteCount = 512
	// ticket_id, listen_id and every network and client id.
	socketTicketIdByteCount = 16
)

// §9.6's ticket MAC (owner decision 821; D-SOCK-23): cryptographic constants, the key and the tag of HMAC-SHA256, and
// the label every MAC begins with, so no other HMAC under a lease key reads as a ticket's.
const (
	// A lease's ticket_key: 32 random bytes the service draws for one listen.
	SocketTicketKeyByteCount = 32
	// SignedSocketTicket.mac: one HMAC-SHA256 tag.
	SocketTicketMacByteCount = sha256.Size
	// What the MAC covers first, then a 0x00 and the ticket's bytes as received.
	SocketTicketMacLabel = "urnetwork-sidecar-v1/socket-ticket"
)

var (
	// Past a bound, undecodable, or a ticket §9.6 does not allow, such as one with both a name and a
	// token path.
	ErrSocketTicketMalformed = errors.New("socket ticket malformed")
	// key_id names no key this verifier holds.
	ErrSocketTicketKeyUnknown = errors.New("socket ticket key unknown")
	// The named key has passed its expiry.
	ErrSocketTicketKeyExpired = errors.New("socket ticket key expired")
	// The MAC does not verify under any ticket_key the holder was given for the listen, or there is none (§9.6's
	// step 1, D-SOCK-23).
	ErrSocketTicketMac = errors.New("socket ticket MAC does not verify")
)

// A service key, as registration responses and GET /socket/keys publish it (§9.8). Keys rotate every
// 30 days with overlap, so a holder keeps every key it was last given. key_id fixes the algorithm, and
// the one there is is Ed25519 (§9.6).
type SocketTicketKey struct {
	KeyId string `json:"key_id"`
	// 32 bytes.
	PublicKey []byte `json:"public_key"`
	// Nothing verifies under it from this time on, in milliseconds. Every key expires, so 0 is one
	// that already has.
	ExpireTimeMillis uint64 `json:"expire_time_millis"`
}

// Holds §9.6's rules on a ticket's own fields, which both ends apply: every id is whole, and exactly one
// of name and name_token says what is dialed. A plaintext name is an edge name, tls/, smtp/ or ur/, or
// evs/store (D-SOCK-17), in canonical form (D-SOCK-13), and only the first segment decides an edge name's
// namespace: which ports and hosts a namespace takes is §9.4's to refuse at registration and Find, so a later
// port needs no ticket change.
//
// dialer_sidecar_id is a whole id or none, and only a ur/ ticket carries one (QD-989, owner decision 560):
// the service names the dialer's sidecar there alone, for a ur/ listener to read its subject from, while
// tls/, smtp/, evs/store, blinded and edge tickets name none. A ur/ ticket with none is well formed, and what
// its subject then is, none, is its listener's to refuse.
//
// direct_only marks an evs/store ticket alone (storage-plan-spent-direct-path, QD-1573): Find marks a spent
// network's, whose device still reaches its store's holder, on a direct path alone (§20.6).
func checkSocketTicket(ticket *protocol.SocketTicket) error {
	if ticket == nil {
		return fmt.Errorf("%w: no ticket", ErrSocketTicketMalformed)
	}
	for _, id := range [][]byte{
		ticket.GetTicketId(),
		ticket.GetNetworkId(),
		ticket.GetListenerClientId(),
		ticket.GetListenId(),
		ticket.GetDialerClientId(),
		ticket.GetDialerNetworkId(),
	} {
		if len(id) != socketTicketIdByteCount {
			return fmt.Errorf("%w: an id of %d bytes", ErrSocketTicketMalformed, len(id))
		}
	}
	if ticket.GetExpireTimeMillis() <= ticket.GetIssueTimeMillis() {
		return fmt.Errorf("%w: it expires before it issues", ErrSocketTicketMalformed)
	}
	dialerSidecarId := ticket.GetDialerSidecarId()
	if len(dialerSidecarId) != 0 && len(dialerSidecarId) != socketTicketIdByteCount {
		return fmt.Errorf("%w: a dialer_sidecar_id of %d bytes", ErrSocketTicketMalformed, len(dialerSidecarId))
	}

	name := ticket.GetName()
	nameToken := ticket.GetNameToken()
	if name != "" && len(nameToken) != 0 {
		return fmt.Errorf("%w: both a name and a token path", ErrSocketTicketMalformed)
	}
	if ticket.GetDirectOnly() && name != SocketStoreName {
		return fmt.Errorf("%w: a direct-only ticket outside evs/store", ErrSocketTicketMalformed)
	}
	if name == "" {
		segmentCount := len(nameToken) / socketTokenByteCount
		if len(nameToken)%socketTokenByteCount != 0 || segmentCount < 1 || socketNameMaxSegmentCount < segmentCount {
			return fmt.Errorf("%w: a token path of %d bytes", ErrSocketTicketMalformed, len(nameToken))
		}
		if len(dialerSidecarId) != 0 {
			return fmt.Errorf("%w: a dialer sidecar on a token path", ErrSocketTicketMalformed)
		}
		return nil
	}
	segments, err := socketSegments(name)
	if err != nil || foldSocketText(name) != name {
		return fmt.Errorf("%w: not a canonical name", ErrSocketTicketMalformed)
	}
	switch socketFirstSegmentNamespace(segments[0]) {
	case SocketNamespacePlatform:
		return nil
	case SocketNamespaceTls, SocketNamespaceSmtp:
		if len(dialerSidecarId) != 0 {
			return fmt.Errorf("%w: a dialer sidecar outside ur/", ErrSocketTicketMalformed)
		}
		return nil
	case SocketNamespaceStore:
		// evs/store, the store socket's one name, in the clear (D-SOCK-17)
		if name != SocketStoreName {
			return fmt.Errorf("%w: an evs/ name other than evs/store", ErrSocketTicketMalformed)
		}
		if len(dialerSidecarId) != 0 {
			return fmt.Errorf("%w: a dialer sidecar outside ur/", ErrSocketTicketMalformed)
		}
		return nil
	}
	return fmt.Errorf("%w: a plaintext name outside the edge namespaces and evs/store", ErrSocketTicketMalformed)
}

// The ticket's evidence, for a key the service holds under keyId: a SignedSocketTicket with no MAC yet, which
// MacSocketTicket completes for the listener's lease (IssueSocketTicket does both). Signs exactly the bytes it
// returns, so nothing downstream re-encodes them. Refuses what VerifySocketTicket would and a ticket that would be
// past §9.6's bounds once its MAC is added, so a Find never hands out what a listener must refuse.
func SignSocketTicket(keyId string, privateKey ed25519.PrivateKey, ticket *protocol.SocketTicket) (*protocol.SignedSocketTicket, error) {
	if keyId == "" {
		return nil, fmt.Errorf("%w: no key id", ErrSocketTicketMalformed)
	}
	// ed25519.Sign panics on any other length
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: a private key of %d bytes", bridge.ErrSignedKey, len(privateKey))
	}
	if err := checkSocketTicket(ticket); err != nil {
		return nil, err
	}
	ticketBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(ticket)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSocketTicketMalformed, err)
	}
	if socketTicketMaxByteCount < len(ticketBytes) {
		return nil, fmt.Errorf("%w: a ticket of %d bytes", ErrSocketTicketMalformed, len(ticketBytes))
	}
	signedTicket := &protocol.SignedSocketTicket{
		KeyId:  keyId,
		Ticket: ticketBytes,
		Signature: ed25519.Sign(
			privateKey,
			bridge.SignedBytes(SocketTicketPurpose, bridge.SignedType_SIGNED_SOCKET_TICKET, ticketBytes),
		),
	}
	// the MAC MacSocketTicket adds counts against StreamOpen.ticket's 512 B already
	if size := proto.Size(signedTicket) + socketTicketMacFieldByteCount(); signedSocketTicketMaxByteCount < size {
		return nil, fmt.Errorf("%w: a signed ticket of %d bytes", ErrSocketTicketMalformed, size)
	}
	return signedTicket, nil
}

// The bytes SignedSocketTicket.mac takes on the wire: its tag, its length and the tag of HMAC-SHA256.
func socketTicketMacFieldByteCount() int {
	return protowire.SizeTag(4) + protowire.SizeBytes(SocketTicketMacByteCount)
}

// §9.6's MAC of ticketBytes, the SocketTicket as signed and received, under a lease's ticketKey (D-SOCK-23):
// HMAC-SHA256(ticket_key, "urnetwork-sidecar-v1/socket-ticket" || 0x00 || ticket).
func socketTicketMac(ticketKey []byte, ticketBytes []byte) []byte {
	mac := hmac.New(sha256.New, ticketKey)
	mac.Write([]byte(SocketTicketMacLabel))
	mac.Write([]byte{0})
	mac.Write(ticketBytes)
	return mac.Sum(nil)
}

// Puts the MAC under ticketKey, the ticket_key of the lease the ticket names, on signedTicket, which SignSocketTicket
// made (§9.6, D-SOCK-23). Refuses a key of another length than SocketTicketKeyByteCount, so no ticket goes out under a
// key a listener was never given, and a ticket past StreamOpen.ticket's 512 B.
func MacSocketTicket(signedTicket *protocol.SignedSocketTicket, ticketKey []byte) error {
	if signedTicket == nil {
		return fmt.Errorf("%w: no ticket", ErrSocketTicketMalformed)
	}
	if len(ticketKey) != SocketTicketKeyByteCount {
		return fmt.Errorf("%w: a ticket key of %d bytes", ErrSocketTicketMac, len(ticketKey))
	}
	signedTicket.Mac = socketTicketMac(ticketKey, signedTicket.GetTicket())
	if size := proto.Size(signedTicket); signedSocketTicketMaxByteCount < size {
		return fmt.Errorf("%w: a signed ticket of %d bytes", ErrSocketTicketMalformed, size)
	}
	return nil
}

// What a Find hands out for one listener: the ticket signed under the service's key keyId as evidence and MACed under
// ticketKey, the ticket_key of the listener's lease (§9.6, D-SOCK-23). SignSocketTicket and MacSocketTicket's
// refusals.
func IssueSocketTicket(keyId string, privateKey ed25519.PrivateKey, ticketKey []byte, ticket *protocol.SocketTicket) (*protocol.SignedSocketTicket, error) {
	signedTicket, err := SignSocketTicket(keyId, privateKey, ticket)
	if err != nil {
		return nil, err
	}
	if err := MacSocketTicket(signedTicket, ticketKey); err != nil {
		return nil, err
	}
	return signedTicket, nil
}

// Whether signedTicket's MAC verifies under one of ticketKeys. A MAC of another length, and a key of another length,
// verify nothing. Compared in constant time.
func socketTicketMacHolds(signedTicket *protocol.SignedSocketTicket, ticketKeys [][]byte) bool {
	mac := signedTicket.GetMac()
	if len(mac) != SocketTicketMacByteCount {
		return false
	}
	holds := false
	for _, ticketKey := range ticketKeys {
		if len(ticketKey) != SocketTicketKeyByteCount {
			continue
		}
		if hmac.Equal(mac, socketTicketMac(ticketKey, signedTicket.GetTicket())) {
			holds = true
		}
	}
	return holds
}

// Admission's step 1 (§9.6, D-SOCK-23): the ticket in received, StreamOpen.ticket's bytes, once its MAC verifies under
// one of ticketKeys, the ticket_keys this listen's registration answers gave and it holds now (the newest of each
// lease, and the one before it for TicketKeyOverlap), and then its evidence verifies as VerifySocketTicket checks it,
// under evidenceKeys at nowMillis. The MAC is what admits: a true signature beside a false MAC is ErrSocketTicketMac.
// A true MAC beside evidence that does not verify is refused too, since the listener keeps the ticket as reach
// evidence (step 7) and keeps none it could not check. Any error is step 1's invalid.
func AdmitSocketTicket(received []byte, ticketKeys [][]byte, evidenceKeys []*SocketTicketKey, nowMillis uint64) (*protocol.SocketTicket, error) {
	if signedSocketTicketMaxByteCount < len(received) {
		return nil, fmt.Errorf("%w: %d bytes", ErrSocketTicketMalformed, len(received))
	}
	signedTicket := &protocol.SignedSocketTicket{}
	if err := proto.Unmarshal(received, signedTicket); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSocketTicketMalformed, err)
	}
	if !socketTicketMacHolds(signedTicket, ticketKeys) {
		return nil, ErrSocketTicketMac
	}
	return VerifySocketTicket(received, evidenceKeys, nowMillis)
}

// Whether the MAC on received, StreamOpen.ticket's bytes as a Find gave them, verifies under ticketKey: what the
// service holds a failed ticket to, by the lease key its listener's lease holds now (§9.6's dialer paragraph). The
// evidence is VerifySocketTicket's to check.
func SocketTicketMacHolds(received []byte, ticketKey []byte) bool {
	if signedSocketTicketMaxByteCount < len(received) {
		return false
	}
	signedTicket := &protocol.SignedSocketTicket{}
	if err := proto.Unmarshal(received, signedTicket); err != nil {
		return false
	}
	return socketTicketMacHolds(signedTicket, [][]byte{ticketKey})
}

// The ticket in received, StreamOpen.ticket's bytes or a SocketFindTicket's, once its evidence verifies under the
// service key it names. keys is the holder's newest set, and nowMillis the holder's clock as the service's:
// local time plus the server_time offset, or for the service its own. This is the service's word and no more
// (D-SOCK-23): it admits nothing, and a listener admits through AdmitSocketTicket, whose MAC check comes first. A
// dialer, which holds no lease key, reads a ticket's listener and claim through it.
//
// Only the signature and the key are checked against the world here. The ticket's own expiry, its
// listener, its dialer and the rest are the caller's, in step order, because a later step's refusal
// is a different code: a ticket for a listen that just ended answers retry, not invalid, even past
// its expiry.
func VerifySocketTicket(received []byte, keys []*SocketTicketKey, nowMillis uint64) (*protocol.SocketTicket, error) {
	if signedSocketTicketMaxByteCount < len(received) {
		return nil, fmt.Errorf("%w: %d bytes", ErrSocketTicketMalformed, len(received))
	}
	signedTicket := &protocol.SignedSocketTicket{}
	if err := proto.Unmarshal(received, signedTicket); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSocketTicketMalformed, err)
	}

	var key *SocketTicketKey
	for _, candidate := range keys {
		if candidate != nil && candidate.KeyId == signedTicket.GetKeyId() {
			key = candidate
			break
		}
	}
	if key == nil {
		return nil, ErrSocketTicketKeyUnknown
	}
	if key.ExpireTimeMillis <= nowMillis {
		return nil, ErrSocketTicketKeyExpired
	}

	signed := &bridge.Signed{
		Body:      signedTicket.GetTicket(),
		Signature: signedTicket.GetSignature(),
		Type:      uint32(bridge.SignedType_SIGNED_SOCKET_TICKET),
	}
	// The service's Ed25519 signature, which §2.6 keeps as evidence: until the lease key's MAC is built (D-SOCK-23,
	// track sig-tickets), a ticket is still admitted on it alone.
	if err := bridge.VerifyTicketEvidence(signed, SocketTicketPurpose, key.PublicKey); err != nil {
		return nil, err
	}

	ticket := &protocol.SocketTicket{}
	if err := proto.Unmarshal(signedTicket.GetTicket(), ticket); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSocketTicketMalformed, err)
	}
	if err := checkSocketTicket(ticket); err != nil {
		return nil, err
	}
	return ticket, nil
}

// The code a dialer acts on for StreamReject.code. §9.6 takes §6.7's five one to one, and a 0 or a value
// past them is a protocol error, taken as invalid and never as a retry or a success (§6.11).
func SocketRejectCode(code uint32) protocol.StreamRejectCode {
	switch rejectCode := protocol.StreamRejectCode(code); rejectCode {
	case protocol.StreamRejectCode_SR_RETRY,
		protocol.StreamRejectCode_SR_BUSY,
		protocol.StreamRejectCode_SR_DENIED,
		protocol.StreamRejectCode_SR_INVALID,
		protocol.StreamRejectCode_SR_QUOTA:
		return rejectCode
	}
	return protocol.StreamRejectCode_SR_INVALID
}
