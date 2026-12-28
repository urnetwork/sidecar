//go:build !sidecar_http

// The session proof in Hello and HelloResult (§6.4, D-PROTO-28; owner decision 821). Connect's session proves the
// peer's ClientKey, an Ed25519 key, so a party holding that key's private half could stand between two sidecars while
// each saw the other's true binding. So each side's Hello and HelloResult also carry a SessionProof signed by its
// identity key, the double key, over the network, both client ids and the exporter of the session that carries it
// (C25: TLS 1.3's exporter, label urnetwork-sidecar-v1 session, no context, 32 bytes). The receiver computes the
// exporter of the session that opened the frame, by the epoch connect names on its Peer, and refuses a proof over any
// other session, epoch, peer or direction, so two sessions joined in the middle never pass (QD-1734: each side checks
// the session that carried the frame it checks).
//
// Which session. A sidecar's own sends to a peer seal under its client-role session with that peer, and its replies
// under the session the request came on, so a pair that both call holds two sessions, one each side started. A Hello
// proves its sender's client-role session (SessionExporter's), and the HelloResult answering it proves the same
// session from its other end (SessionExporterForEpoch, at the Hello's epoch), so one exchange proves one session both
// ways. The gate (rpc_peer.go) records each session a peer proved by this side's role in it, with the epoch it proved:
// a frame passes only on a session the peer proved, at that epoch, and a frame at another epoch ends that session's
// proof, which is §6.4's Hello ending with the epoch. An open stream's frames are held instead to the session its open
// went on, at an epoch a Hello proved, a frame at a new epoch waiting for a fresh Hello to prove it (stream_session.go;
// QD-1864), and they end a proof as any frame does. A side's calls ride its own client-role session, so EnsureHello
// runs a Hello while the gate holds no proof of that session, whatever a Hello the peer sent proved of the other.
//
// The initiator's session must be established before its Hello can name it, and connect starts a session only on a
// send. So a Hello is preceded by a Ping marked NO_REPLY, which the peer drops unanswered: once connect has taken it
// the client-role session is established, and its exporter is the one the Hello then rides under (sessionReady). A
// rekey that lands between the proof and its check, which connect starts at each new send sequence, fails the check;
// the initiator then runs its Hello once more when its own session's epoch moved (rpc_hello.go). The first send to a
// peer once its Hello verified is such a sequence, the stream lane's (peerLaneOpts), be it a call or a Hello's own Ping.
//
// The proof is §6.9's Signed{body, signature, type}: no signer_id, key_id, public_key or evidence, since the binding
// beside it carries the whole identity key, and anything more is refused. The receiver checks, in order: a proof is
// there; the frame names its session's epoch; the Signed decodes with nothing else set; its double signature verifies
// under the binding's identity key, purpose session-proof and type SIGNED_SESSION_PROOF; the body decodes with no
// unknown field; it names this network, the binding's sidecar_id and client, and this side's client; and its exporter
// is the frame's session's. Each failure is UNAUTHENTICATED, as the binding's are, and the gate stays closed.

package sidecar

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// §6.4's identifiers for the proof (C25).
const (
	// The purpose the identity key signs a SessionProof under, type SIGNED_SESSION_PROOF (§6.9, §6.11).
	SessionProofPurpose = "session-proof"
	// The exporter's label; the exporter takes no context.
	SessionProofExporterLabel = "urnetwork-sidecar-v1 session"
	// The exporter's length, fixed by SessionProof's format as a hash's is (§6.4).
	sessionProofExporterByteCount = 32
)

var (
	// The Hello or HelloResult carries no session proof, as an edge's would.
	errHelloSessionProofMissing = errors.New("hello: no session proof")
	// connect named no epoch for the session that opened the frame, so there is no session to check the proof over.
	errHelloSessionProofNoSession = errors.New("hello: the frame names no session")
	// The proof does not decode, sets a field §6.4 does not, or its body is out of its format.
	errHelloSessionProofMalformed = errors.New("hello: session proof malformed")
	// The proof's double signature does not verify under the binding's identity key.
	errHelloSessionProofSignature = errors.New("hello: session proof signature")
	// The proof names another network, sidecar, client or peer than the binding and this side.
	errHelloSessionProofNames = errors.New("hello: session proof names another network, sidecar or client")
	// The proof is over another session or another epoch of this one.
	errHelloSessionProofExporter = errors.New("hello: session proof over another session")
	// This side cannot show a proof: no signer, or no session exporter for the peer.
	errHelloSessionProofUnavailable = errors.New("hello: no session proof to show")
)

// A session between this client and a peer's as connect names it on a frame's Peer: this side's role in it, whether it
// is a companion contract's, and its epoch (C25).
type subprotocolSession struct {
	slot  subprotocolSessionSlot
	epoch connect.Id
	// whether the frame named an epoch: connect names none for a frame no verified session opened
	ok bool
}

// Which of a pair's sessions: connect keeps one per role and companion bit.
type subprotocolSessionSlot struct {
	role      connectprotocol.SequenceRole
	companion bool
}

// The session this side's own sends to a peer seal under, a request's among them: its client-role session, no
// companion's (rpc_send.go). Its proof is the one a call needs (EnsureHello).
func ownSessionSlot() subprotocolSessionSlot {
	return subprotocolSessionSlot{role: connectprotocol.SequenceRole_SequenceRoleClient}
}

// connect's naming of the session that opened a frame: the TransferKey's role and companion bit, and the epoch Peer
// carries beside C15's key (C25).
func connectSessionOf(peer connect.Peer) subprotocolSession {
	epoch, ok := peer.SessionEpoch()
	return subprotocolSession{
		slot: subprotocolSessionSlot{
			role:      peer.TransferKey.EncryptionRole,
			companion: peer.TransferKey.EncryptionCompanion,
		},
		epoch: epoch,
		ok:    ok,
	}
}

// The exporter of the session with clientId at epoch, or for a zero epoch of the session this side's own sends to
// clientId seal under, with that session's epoch (C25).
type subprotocolSessionExporterFunction func(clientId connect.Id, epoch connect.Id) ([]byte, connect.Id, error)

// connect's exporters under §6.4's label.
func (self *Subprotocol) connectSessionExporter(clientId connect.Id, epoch connect.Id) ([]byte, connect.Id, error) {
	if epoch == (connect.Id{}) {
		return self.client.SessionExporter(clientId, SessionProofExporterLabel, nil, sessionProofExporterByteCount)
	}
	exporter, err := self.client.SessionExporterForEpoch(clientId, epoch, SessionProofExporterLabel, nil, sessionProofExporterByteCount)
	return exporter, epoch, err
}

// Makes this side's client-role session with clientId established before a Hello names it, waiting until deadline at
// most: a Ping marked NO_REPLY, which connect holds until the session is established and the peer drops unanswered,
// then connect's word that the session's peer identity is verified, which its exporter needs. A session that cannot
// form is UNAVAILABLE with reason encryption, as any send's is.
type subprotocolSessionReadyFunction func(ctx context.Context, clientId connect.Id, deadline time.Time) error

// See subprotocolSessionReadyFunction.
func (self *Subprotocol) connectSessionReady(ctx context.Context, clientId connect.Id, deadline time.Time) error {
	ping := &protocol.Envelope{
		Version:   WireVersionMajor,
		Type:      uint32(protocol.MessageType_PING),
		RequestId: newRequestId(),
		Flags:     EnvelopeFlagNoReply,
		TimeoutMs: uint32(max(deadline.Sub(self.clock.Now()), 0) / time.Millisecond),
	}
	// on the lane the Hello takes after it (peerLaneOpts), so both ride one send sequence, and the Hello starts no
	// rekey of its own
	opts := append(self.peerLaneOpts(clientId), connect.Ctx(ctx))
	if err := self.sendEnvelope(clientId, ping, max(deadline.Sub(self.clock.Now()), 0), opts...); err != nil {
		return sendFailure(err, 0)
	}
	changed := make(chan struct{}, 1)
	remove := self.client.EncryptionSessionManager().AddPeerIdentityChangeCallback(func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	})
	defer remove()
	for {
		_, _, err := self.sessionExporter(clientId, connect.Id{})
		switch {
		case err == nil:
			return nil
		case !errors.Is(err, connect.ErrSessionExporterUnavailable):
			return err
		}
		select {
		case <-changed:
		case <-ClockAfterAt(self.clock, deadline):
			return &SubprotocolError{Code: protocol.ErrorCode_ERR_DEADLINE_EXCEEDED}
		case <-ctx.Done():
			return ctx.Err()
		case <-self.ctx.Done():
			return errSubprotocolClosed
		}
	}
}

// The identity key's double signature over a session proof's body (§6.4, D-PROTO-28; rpc_session_proof.go), for the
// dispatcher's SubprotocolEnv.SignSessionProof: over §6.9's signed bytes, purpose session-proof, type
// SIGNED_SESSION_PROOF, its ML-DSA half hedged. Sign refuses that type, as it refuses an agent certificate's, so no
// caller can sign a proof for a session it does not hold. A session proof is no statement anyone acts on: a read_only
// device and one recovering by code still hold sessions, so neither check of Sign's for them applies, and only a
// Locked keychain, a revoked sidecar or one with no identity refuses.
func (self *Sidecar) signSessionProof(body []byte) ([]byte, error) {
	var state SidecarState
	var secrets SidecarSecrets
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		state = self.lifecycle.state
		secrets = self.coreSecrets
	}()
	switch state {
	case SidecarStateLocked:
		return nil, fmt.Errorf("session proof: %w", ErrSidecarStoreLocked)
	case SidecarStateRevoked:
		return nil, fmt.Errorf("%w: this sidecar is revoked", ErrSidecarSignRefused)
	}
	if secrets == nil {
		return nil, fmt.Errorf("session proof: %w", ErrSidecarNoIdentity)
	}
	record, err := loadSidecarIdentity(secrets)
	if err != nil {
		return nil, fmt.Errorf("session proof: %w", err)
	}
	defer record.keys.erase()
	identityKey, err := bridge.NewSigningKey(record.keys.identitySeed)
	if err != nil {
		return nil, fmt.Errorf("session proof: %w", err)
	}
	signature, err := identityKey.Sign(SessionProofPurpose, bridge.SignedType_SIGNED_SESSION_PROOF, body)
	if err != nil {
		return nil, fmt.Errorf("session proof: %w", err)
	}
	return signature, nil
}

// Waits while connect has a handshake with clientId under way, a rekey among them, until deadline at most: what a side
// whose Hello was refused waits for before it judges whether its session moved (ownSessionMoved). It returns at once
// with none under way. connect ends every handshake, by TlsTimeout at the latest.
type subprotocolSessionSettledFunction func(ctx context.Context, clientId connect.Id, deadline time.Time)

// See subprotocolSessionSettledFunction. connect tells of an epoch that establishes always and of one that fails at
// most once in a while, so the failure of one it keeps silent about is waited for until deadline.
func (self *Subprotocol) connectSessionSettled(ctx context.Context, clientId connect.Id, deadline time.Time) {
	manager := self.client.EncryptionSessionManager()
	changed := make(chan struct{}, 1)
	wake := func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	}
	defer manager.AddPeerIdentityChangeCallback(wake)()
	defer manager.AddEncryptionEventCallback(func(event *connect.EncryptionEvent) { wake() })()
	establishing := func() bool {
		return slices.ContainsFunc(manager.PeerEncryptionStates(), func(state *connect.PeerEncryptionState) bool {
			return state.PeerId == clientId && state.Establishing
		})
	}
	for establishing() {
		select {
		case <-changed:
		case <-ClockAfterAt(self.clock, deadline):
			return
		case <-ctx.Done():
			return
		case <-self.ctx.Done():
			return
		}
	}
}

// This side's marshalled Signed SessionProof toward peerId, over the session at epoch, or for a zero epoch over its
// own client-role session, with the epoch it is over: what a Hello (zero) and a HelloResult (its Hello's epoch) carry.
// Fails closed with no binding, signer or exporter.
func (self *Subprotocol) sessionProofToward(peerId connect.Id, epoch connect.Id) ([]byte, connect.Id, error) {
	if self.ownBinding == nil || self.signSessionProof == nil {
		return nil, connect.Id{}, errHelloSessionProofUnavailable
	}
	exporter, epoch, err := self.sessionExporter(peerId, epoch)
	if err != nil {
		return nil, connect.Id{}, fmt.Errorf("%w: %w", errHelloSessionProofUnavailable, err)
	}
	if len(exporter) != sessionProofExporterByteCount {
		return nil, connect.Id{}, errHelloSessionProofUnavailable
	}
	// the exporter is no secret here: it is what the signature binds, and either end of the session computes it
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.SessionProof{
		NetworkId:    self.networkId.Bytes(),
		SidecarId:    self.ownBinding.SidecarId.Bytes(),
		ClientId:     self.ownBinding.ClientId.Bytes(),
		PeerClientId: peerId.Bytes(),
		Exporter:     exporter,
	})
	if err != nil {
		return nil, connect.Id{}, err
	}
	signature, err := self.signSessionProof(body)
	if err != nil {
		return nil, connect.Id{}, fmt.Errorf("%w: %w", errHelloSessionProofUnavailable, err)
	}
	proof, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.Signed{
		Body:      body,
		Signature: signature,
		Type:      uint32(bridge.SignedType_SIGNED_SESSION_PROOF),
	})
	if err != nil {
		return nil, connect.Id{}, err
	}
	return proof, epoch, nil
}

// Checks a Hello's or HelloResult's session proof from sourceId, whose binding verified as binding, against session,
// the one that opened the frame (see the file header). nil only when the proof is the binding's identity key's over
// that session's exporter, from that sidecar and client to this side's.
func (self *Subprotocol) checkSessionProof(sourceId connect.Id, binding *SidecarIdentityBinding, sessionProof []byte, session subprotocolSession) error {
	if len(sessionProof) == 0 {
		return errHelloSessionProofMissing
	}
	if !session.ok || session.epoch == (connect.Id{}) {
		return errHelloSessionProofNoSession
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(sessionProof, signed); err != nil {
		return errHelloSessionProofMalformed
	}
	if len(signed.GetSignerId()) != 0 || len(signed.GetKeyId()) != 0 || signed.GetWebauthn() != nil ||
		len(signed.GetPublicKey()) != 0 || len(signed.ProtoReflect().GetUnknown()) != 0 {
		return errHelloSessionProofMalformed
	}
	if err := bridge.VerifySigned(signed, SessionProofPurpose, bridge.SignedType_SIGNED_SESSION_PROOF, bridge.SignedKeyAlgDouble,
		binding.IdentityPublicKey); err != nil {
		return fmt.Errorf("%w: %w", errHelloSessionProofSignature, err)
	}
	proof := &protocol.SessionProof{}
	if err := proto.Unmarshal(signed.GetBody(), proof); err != nil || len(proof.ProtoReflect().GetUnknown()) != 0 ||
		len(proof.GetExporter()) != sessionProofExporterByteCount {
		return errHelloSessionProofMalformed
	}
	if !bytes.Equal(proof.GetNetworkId(), self.networkId.Bytes()) || !bytes.Equal(proof.GetSidecarId(), binding.SidecarId.Bytes()) ||
		!bytes.Equal(proof.GetClientId(), sourceId.Bytes()) || !bytes.Equal(proof.GetPeerClientId(), self.selfClientId().Bytes()) {
		return errHelloSessionProofNames
	}
	exporter, _, err := self.sessionExporter(sourceId, session.epoch)
	if err != nil || len(exporter) != sessionProofExporterByteCount {
		return errHelloSessionProofExporter
	}
	if subtle.ConstantTimeCompare(exporter, proof.GetExporter()) != 1 {
		return errHelloSessionProofExporter
	}
	return nil
}
