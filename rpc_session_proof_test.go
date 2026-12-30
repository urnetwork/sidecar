//go:build !sidecar_http && !js

// §6.4's session proof (D-PROTO-28; owner decision 821; sig-session-proof): each check failing alone beside the twin
// that passes, a Hello's and a HelloResult's; two sessions joined in the middle never passing, though each side's
// binding and key are true; a proof replayed on another session or to another peer; a Hello ending with its
// session's epoch and a call meeting that once with a fresh Hello; a Hello run once more when its own session moved
// under it, whichever end moved first; a side with no signer; and a restricted peer showing the proof too. A pair delivers each side's frames
// as connect would, under the C15 key its binding names and the session epoch the pair holds (rpc_hello_test.go).

package sidecar

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The proof's Signed and its body, decoded.
func testDecodeSessionProof(t testing.TB, sessionProof []byte) (*bridge.Signed, *protocol.SessionProof) {
	t.Helper()
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(sessionProof, signed); err != nil {
		t.Fatal(err)
	}
	proof := &protocol.SessionProof{}
	if err := proto.Unmarshal(signed.Body, proof); err != nil {
		t.Fatal(err)
	}
	return signed, proof
}

// The proof with edit applied to its body, signed again by identitySeed's key under purpose and signedType.
func testResignSessionProof(t testing.TB, sessionProof []byte, identitySeed []byte, purpose string, signedType bridge.SignedType,
	edit func(proof *protocol.SessionProof)) []byte {
	t.Helper()
	signed, proof := testDecodeSessionProof(t, sessionProof)
	if edit != nil {
		edit(proof)
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := testRpcSigningKey(t, identitySeed).Sign(purpose, signedType, body)
	if err != nil {
		t.Fatal(err)
	}
	signed.Body = body
	signed.Signature = signature
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// The proof with edit applied to its Signed wrapper, the body and signature as they were.
func testEditSessionProofSigned(t testing.TB, sessionProof []byte, edit func(signed *bridge.Signed)) []byte {
	t.Helper()
	signed, _ := testDecodeSessionProof(t, sessionProof)
	edit(signed)
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// A deliver hook that applies edit to each session proof messageType carries from from.
func testEditSessionProofs(t testing.TB, from *testRpcSide, messageType protocol.MessageType, edit func(sessionProof []byte) []byte) {
	from.setDeliver(func(sender *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
		if sender != from || envelope.Type != uint32(messageType) || envelope.Flags&EnvelopeFlagError != 0 {
			return envelope
		}
		var body []byte
		var err error
		switch messageType {
		case protocol.MessageType_HELLO:
			hello := &protocol.Hello{}
			if err := proto.Unmarshal(envelope.Body, hello); err != nil {
				t.Fatal(err)
			}
			hello.SessionProof = edit(hello.SessionProof)
			body, err = proto.Marshal(hello)
		default:
			result := &protocol.HelloResult{}
			if err := proto.Unmarshal(envelope.Body, result); err != nil {
				t.Fatal(err)
			}
			result.SessionProof = edit(result.SessionProof)
			body, err = proto.Marshal(result)
		}
		if err != nil {
			t.Fatal(err)
		}
		envelope.Body = body
		return envelope
	})
}

// A random 32 bytes.
func testRandomExporter() []byte {
	exporter := make([]byte, sessionProofExporterByteCount)
	rand.Read(exporter)
	return exporter
}

// Each check of the proof failing alone beside the twin that passes, in the initiator's Hello (the responder refuses
// UNAUTHENTICATED and opens nothing) and in the responder's HelloResult (the initiator refuses it and opens nothing).
func TestSessionProofRefusesEachCheckAlone(t *testing.T) {
	type sides struct {
		pair *testRpcPair
		a    *testRpcSide
		b    *testRpcSide
	}
	// edits the proof the signer sends, whose identity seed and peer the sides name
	cases := []struct {
		name string
		edit func(t testing.TB, s sides, signer *testRpcSide, peer *testRpcSide, sessionProof []byte) []byte
		// the signer's frames name no session at all
		noSession bool
		pass      bool
	}{
		{name: "the twin that passes", pass: true},
		{
			name: "no proof, as an edge's",
			edit: func(t testing.TB, s sides, signer *testRpcSide, peer *testRpcSide, sessionProof []byte) []byte {
				return nil
			},
		},
		{name: "a frame that names no session", noSession: true},
		{
			name: "the Ed25519 half changed",
			edit: func(t testing.TB, s sides, signer *testRpcSide, peer *testRpcSide, sessionProof []byte) []byte {
				return testEditSessionProofSigned(t, sessionProof, func(signed *bridge.Signed) { signed.Signature[0] ^= 1 })
			},
		},
		{
			name: "the ML-DSA-65 half changed",
			edit: func(t testing.TB, s sides, signer *testRpcSide, peer *testRpcSide, sessionProof []byte) []byte {
				return testEditSessionProofSigned(t, sessionProof, func(signed *bridge.Signed) {
					signed.Signature[len(signed.Signature)-1] ^= 1
				})
			},
		},
		{
			name: "signed by another identity key",
			edit: func(t testing.TB, s sides, signer *testRpcSide, peer *testRpcSide, sessionProof []byte) []byte {
				return testResignSessionProof(t, sessionProof, newTestRpcIdentity().identitySeed, SessionProofPurpose,
					bridge.SignedType_SIGNED_SESSION_PROOF, nil)
			},
		},
		{
			name: "signed under another purpose",
			edit: func(t testing.TB, s sides, signer *testRpcSide, peer *testRpcSide, sessionProof []byte) []byte {
				return testResignSessionProof(t, sessionProof, signer.identitySeed, "binding-identity",
					bridge.SignedType_SIGNED_SESSION_PROOF, nil)
			},
		},
		{
			name: "another signed type",
			edit: func(t testing.TB, s sides, signer *testRpcSide, peer *testRpcSide, sessionProof []byte) []byte {
				resigned := testResignSessionProof(t, sessionProof, signer.identitySeed, "binding-identity",
					bridge.SignedType_SIGNED_SIDECAR_BINDING, nil)
				return testEditSessionProofSigned(t, resigned, func(signed *bridge.Signed) {
					signed.Type = uint32(bridge.SignedType_SIGNED_SIDECAR_BINDING)
				})
			},
		},
		{
			name: "a signer_id beside the proof",
			edit: func(t testing.TB, s sides, signer *testRpcSide, peer *testRpcSide, sessionProof []byte) []byte {
				return testEditSessionProofSigned(t, sessionProof, func(signed *bridge.Signed) { signed.SignerId = signer.sidecarId.Bytes() })
			},
		},
		{
			// the whole key would take the Hello past HelloMaxBodyByteCount, which a HelloResult's reader drops unanswered,
			// so its hash stands in: any public_key at all is refused
			name: "a public key beside the proof",
			edit: func(t testing.TB, s sides, signer *testRpcSide, peer *testRpcSide, sessionProof []byte) []byte {
				keyHash := bridge.SigningKeyHash(testRpcSigningKey(t, signer.identitySeed).PublicKey())
				return testEditSessionProofSigned(t, sessionProof, func(signed *bridge.Signed) { signed.PublicKey = keyHash[:] })
			},
		},
		{
			name: "another network",
			edit: func(t testing.TB, s sides, signer *testRpcSide, peer *testRpcSide, sessionProof []byte) []byte {
				return testResignSessionProof(t, sessionProof, signer.identitySeed, SessionProofPurpose, bridge.SignedType_SIGNED_SESSION_PROOF,
					func(proof *protocol.SessionProof) { proof.NetworkId = NewId().Bytes() })
			},
		},
		{
			name: "another sidecar",
			edit: func(t testing.TB, s sides, signer *testRpcSide, peer *testRpcSide, sessionProof []byte) []byte {
				return testResignSessionProof(t, sessionProof, signer.identitySeed, SessionProofPurpose, bridge.SignedType_SIGNED_SESSION_PROOF,
					func(proof *protocol.SessionProof) { proof.SidecarId = NewId().Bytes() })
			},
		},
		{
			name: "another client",
			edit: func(t testing.TB, s sides, signer *testRpcSide, peer *testRpcSide, sessionProof []byte) []byte {
				return testResignSessionProof(t, sessionProof, signer.identitySeed, SessionProofPurpose, bridge.SignedType_SIGNED_SESSION_PROOF,
					func(proof *protocol.SessionProof) { proof.ClientId = NewId().Bytes() })
			},
		},
		{
			name: "the other direction: the peer's own client as the signer's",
			edit: func(t testing.TB, s sides, signer *testRpcSide, peer *testRpcSide, sessionProof []byte) []byte {
				return testResignSessionProof(t, sessionProof, signer.identitySeed, SessionProofPurpose, bridge.SignedType_SIGNED_SESSION_PROOF,
					func(proof *protocol.SessionProof) {
						proof.ClientId, proof.PeerClientId = proof.PeerClientId, proof.ClientId
					})
			},
		},
		{
			name: "another peer",
			edit: func(t testing.TB, s sides, signer *testRpcSide, peer *testRpcSide, sessionProof []byte) []byte {
				return testResignSessionProof(t, sessionProof, signer.identitySeed, SessionProofPurpose, bridge.SignedType_SIGNED_SESSION_PROOF,
					func(proof *protocol.SessionProof) { proof.PeerClientId = connect.NewId().Bytes() })
			},
		},
		{
			name: "another exporter",
			edit: func(t testing.TB, s sides, signer *testRpcSide, peer *testRpcSide, sessionProof []byte) []byte {
				return testResignSessionProof(t, sessionProof, signer.identitySeed, SessionProofPurpose, bridge.SignedType_SIGNED_SESSION_PROOF,
					func(proof *protocol.SessionProof) { proof.Exporter = testRandomExporter() })
			},
		},
		{
			name: "the exporter of another epoch of the same session",
			edit: func(t testing.TB, s sides, signer *testRpcSide, peer *testRpcSide, sessionProof []byte) []byte {
				return testResignSessionProof(t, sessionProof, signer.identitySeed, SessionProofPurpose, bridge.SignedType_SIGNED_SESSION_PROOF,
					func(proof *protocol.SessionProof) {
						proof.Exporter = testRpcExporter(signer.clientId, peer.clientId, connect.NewId())
					})
			},
		},
		{
			name: "an exporter one byte short",
			edit: func(t testing.TB, s sides, signer *testRpcSide, peer *testRpcSide, sessionProof []byte) []byte {
				return testResignSessionProof(t, sessionProof, signer.identitySeed, SessionProofPurpose, bridge.SignedType_SIGNED_SESSION_PROOF,
					func(proof *protocol.SessionProof) { proof.Exporter = proof.Exporter[:sessionProofExporterByteCount-1] })
			},
		},
		{
			name: "an unknown field in the body",
			edit: func(t testing.TB, s sides, signer *testRpcSide, peer *testRpcSide, sessionProof []byte) []byte {
				return testResignSessionProof(t, sessionProof, signer.identitySeed, SessionProofPurpose, bridge.SignedType_SIGNED_SESSION_PROOF,
					func(proof *protocol.SessionProof) {
						proof.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1))
					})
			},
		},
		{
			name: "a proof that does not decode",
			edit: func(t testing.TB, s sides, signer *testRpcSide, peer *testRpcSide, sessionProof []byte) []byte {
				return []byte{0xff}
			},
		},
	}
	for _, direction := range []protocol.MessageType{protocol.MessageType_HELLO, protocol.MessageType_HELLO_RESULT} {
		for _, c := range cases {
			name := direction.String() + ": " + c.name
			pair := newTestRpcPair(t)
			a := pair.add(nil, nil)
			b := pair.add(nil, nil)
			s := sides{pair: pair, a: a, b: b}
			signer, peer := a, b
			if direction == protocol.MessageType_HELLO_RESULT {
				signer, peer = b, a
			}
			if c.edit != nil {
				testEditSessionProofs(t, signer, direction, func(sessionProof []byte) []byte {
					return c.edit(t, s, signer, peer, sessionProof)
				})
			}
			if c.noSession {
				func() {
					signer.stateLock.Lock()
					defer signer.stateLock.Unlock()
					signer.presentsNoSession = true
				}()
			}
			err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId))
			if c.pass {
				if err != nil {
					t.Errorf("%s: %v", name, err)
				}
				if !a.subprotocol.peerVerified(b.clientId) || !b.subprotocol.peerVerified(a.clientId) {
					t.Errorf("%s: a gate stayed closed", name)
				}
				continue
			}
			if err == nil {
				t.Errorf("%s: the Hello verified", name)
			}
			if direction == protocol.MessageType_HELLO {
				if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_UNAUTHENTICATED {
					t.Errorf("%s: code %v, err %v", name, code, err)
				}
			}
			if a.subprotocol.peerVerified(b.clientId) {
				t.Errorf("%s: the initiator's gate opened", name)
			}
			if direction == protocol.MessageType_HELLO && b.subprotocol.peerVerified(a.clientId) {
				t.Errorf("%s: the responder's gate opened", name)
			}
		}
	}
}

// The proof's checks on their own, with the reason each gives: what the refusals above share one code for.
func TestSessionProofCheckNamesItsReason(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, nil)
	binding, err := VerifySidecarIdentityBinding(a.binding)
	if err != nil {
		t.Fatal(err)
	}
	sessionProof, epoch, err := a.subprotocol.sessionProofToward(b.clientId, connect.Id{})
	if err != nil {
		t.Fatal(err)
	}
	if epoch != pair.epochOf(a.clientId, b.clientId) {
		t.Fatalf("the proof is over epoch %s", epoch)
	}
	session := testRpcSessionOf(a.peerTo(b))
	check := func(sessionProof []byte, session subprotocolSession) error {
		return b.subprotocol.checkSessionProof(a.clientId, binding, sessionProof, session)
	}
	if err := check(sessionProof, session); err != nil {
		t.Fatalf("the twin: %v", err)
	}
	cases := []struct {
		name    string
		proof   []byte
		session subprotocolSession
		want    error
	}{
		{name: "none", proof: nil, session: session, want: errHelloSessionProofMissing},
		{name: "no session", proof: sessionProof, session: subprotocolSession{slot: ownSessionSlot()}, want: errHelloSessionProofNoSession},
		{
			name: "a zero epoch", proof: sessionProof, session: subprotocolSession{slot: ownSessionSlot(), ok: true},
			want: errHelloSessionProofNoSession,
		},
		{
			name: "another epoch", proof: sessionProof,
			session: subprotocolSession{slot: ownSessionSlot(), epoch: connect.NewId(), ok: true}, want: errHelloSessionProofExporter,
		},
		{
			name: "a key_id", session: session, want: errHelloSessionProofMalformed,
			proof: testEditSessionProofSigned(t, sessionProof, func(signed *bridge.Signed) { signed.KeyId = []byte{1} }),
		},
		{
			name: "evidence", session: session, want: errHelloSessionProofMalformed,
			proof: testEditSessionProofSigned(t, sessionProof, func(signed *bridge.Signed) { signed.Webauthn = &bridge.WebAuthnEvidence{} }),
		},
		{
			name: "a bad signature", session: session, want: errHelloSessionProofSignature,
			proof: testEditSessionProofSigned(t, sessionProof, func(signed *bridge.Signed) { signed.Signature[100] ^= 1 }),
		},
		{
			name: "another peer", session: session, want: errHelloSessionProofNames,
			proof: testResignSessionProof(t, sessionProof, a.identitySeed, SessionProofPurpose, bridge.SignedType_SIGNED_SESSION_PROOF,
				func(proof *protocol.SessionProof) { proof.PeerClientId = connect.NewId().Bytes() }),
		},
		{
			name: "another exporter", session: session, want: errHelloSessionProofExporter,
			proof: testResignSessionProof(t, sessionProof, a.identitySeed, SessionProofPurpose, bridge.SignedType_SIGNED_SESSION_PROOF,
				func(proof *protocol.SessionProof) { proof.Exporter = testRandomExporter() }),
		},
	}
	for _, c := range cases {
		if err := check(c.proof, c.session); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	// the proof is the binding's identity key's: checked under another binding of the same client, it fails
	other := newTestRpcIdentity()
	otherBinding, err := VerifySidecarIdentityBinding(testRpcBinding(t, pair.networkId, a.clientId, other))
	if err != nil {
		t.Fatal(err)
	}
	if err := b.subprotocol.checkSessionProof(a.clientId, otherBinding, sessionProof, session); !errors.Is(err, errHelloSessionProofSignature) {
		t.Errorf("under another binding's key: %v", err)
	}
}

// A man in the middle (§6.4, D-PROTO-28): a party holding both ClientKeys' private halves joins two sessions, one with
// each side, and carries each side's frames unchanged onto the other, so each side sees the other's true binding under
// the C15 key it names. Neither side's gate opens, nothing is pinned, and the same pair verifies once the party is gone.
func TestSessionProofTwoSessionsJoinedInTheMiddleNeverPass(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, nil)
	pair.joinInTheMiddle(a.clientId, b.clientId, true)
	storedCount := func(side *testRpcSide) int {
		side.store.shared.stateLock.Lock()
		defer side.store.shared.stateLock.Unlock()
		return len(side.store.shared.files)
	}
	aStored, bStored := storedCount(a), storedCount(b)
	for _, c := range []struct {
		from *testRpcSide
		to   *testRpcSide
	}{{from: a, to: b}, {from: b, to: a}} {
		err := c.from.subprotocol.EnsureHello(t.Context(), Id(c.to.clientId))
		if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_UNAUTHENTICATED {
			t.Errorf("a Hello through the middle: %v", err)
		}
	}
	if a.subprotocol.peerVerified(b.clientId) || b.subprotocol.peerVerified(a.clientId) {
		t.Fatal("a gate opened through the middle")
	}
	// M1's first-use pins: a binding that came through the middle pins nothing
	if storedCount(a) != aStored || storedCount(b) != bStored {
		t.Errorf("a Hello through the middle wrote to a store: %d to %d, %d to %d", aStored, storedCount(a), bStored, storedCount(b))
	}
	if stats := b.subprotocol.Stats(); stats.IdentityRefusedCount != 0 {
		// Hellos pass the gate closed and are refused by their check; nothing else was sent
		t.Errorf("stats %+v", stats)
	}
	// the call a Hello serves fails the same way, and runs nothing
	_, err := a.subprotocol.Call(t.Context(), Id(b.clientId), testMarkerMessageType, nil, nil)
	if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_UNAUTHENTICATED {
		t.Errorf("a call through the middle: %v", err)
	}

	// the twin: one session between them
	pair.joinInTheMiddle(a.clientId, b.clientId, false)
	if err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); err != nil {
		t.Fatalf("with no one in the middle: %v", err)
	}
	if !a.subprotocol.peerVerified(b.clientId) || !b.subprotocol.peerVerified(a.clientId) {
		t.Fatal("a gate stayed closed")
	}
}

// A proof replayed on another session is refused: a's Hello to b, carried to c as a's on a's session with c, and
// carried back to b on a later epoch of a's session with b.
func TestSessionProofReplayedOnAnotherSessionIsRefused(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, nil)
	c := pair.add(nil, nil)
	captured := testHelloBody(t, a, b)
	replay := func(to *testRpcSide, requestId uint64) {
		to.subprotocol.receive(connect.SourceId(a.clientId), &protocol.Envelope{
			Version:   WireVersionMajor,
			Type:      uint32(protocol.MessageType_HELLO),
			RequestId: requestId,
			TimeoutMs: 15000,
			Body:      captured,
		}, a.peerTo(to))
	}
	// a's sends go nowhere, so the answers are what is read
	testHoldHelloResults(c)
	testHoldHelloResults(b)

	replay(c, 71)
	sent := testAwaitSentCount(c, 1)
	if sent[0].RequestId != 71 || testRefusalCode(t, sent[0]) != protocol.ErrorCode_ERR_UNAUTHENTICATED {
		t.Fatalf("c answered type %d", sent[0].Type)
	}
	if c.subprotocol.peerVerified(a.clientId) {
		t.Fatal("c's gate opened on a proof for b")
	}

	pair.rekey(a.clientId, b.clientId)
	replay(b, 72)
	sent = testAwaitSentCount(b, 1)
	if sent[0].RequestId != 72 || testRefusalCode(t, sent[0]) != protocol.ErrorCode_ERR_UNAUTHENTICATED {
		t.Fatalf("b answered type %d", sent[0].Type)
	}
	if b.subprotocol.peerVerified(a.clientId) {
		t.Fatal("b's gate opened on a proof over an earlier epoch")
	}

	// the twin: a fresh Hello on the epoch the session is at verifies
	testDeliverHello(t, a, b, 73, 15000)
	sent = testAwaitSentMessageCount(b, 2)
	if sent[1].RequestId != 73 || sent[1].Type != uint32(protocol.MessageType_HELLO_RESULT) {
		t.Fatalf("b answered type %d", sent[1].Type)
	}
	if !b.subprotocol.peerVerified(a.clientId) {
		t.Fatal("a fresh Hello did not verify")
	}
}

// A proof after a rekey (§6.4's Hello endings, C25): the Hello ends with its session's epoch. A call under the old
// epoch is refused at the peer's gate, which drops the proof, and meets that once with a fresh Hello over the new
// epoch; the frames of the old epoch end this side's own proof too.
func TestSessionProofEndsWithItsEpoch(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, nil)
	runs := make(chan struct{}, 8)
	if _, err := b.subprotocol.Handle(testMarkerMessageType, func(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
		runs <- struct{}{}
		return []byte("answered"), nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := a.subprotocol.Call(t.Context(), Id(b.clientId), testMarkerMessageType, nil, nil); err != nil {
		t.Fatal(err)
	}
	testAwait(t, runs, "the first run")
	helloCount := func() int {
		return len(testSentMessages(a.sent(), protocol.MessageType_HELLO))
	}
	if helloCount() != 1 {
		t.Fatalf("%d Hellos", helloCount())
	}
	first := pair.epochOf(a.clientId, b.clientId)

	second := pair.rekey(a.clientId, b.clientId)
	answer, err := a.subprotocol.Call(t.Context(), Id(b.clientId), testMarkerMessageType, nil, nil)
	if err != nil || string(answer) != "answered" {
		t.Fatalf("the call after a rekey: %q, %v", answer, err)
	}
	testAwait(t, runs, "the run after a rekey")
	if helloCount() != 2 {
		t.Fatalf("%d Hellos, want a fresh one", helloCount())
	}
	for _, c := range []struct {
		side *testRpcSide
		peer *testRpcSide
	}{{side: a, peer: b}, {side: b, peer: a}} {
		func() {
			c.side.subprotocol.stateLock.Lock()
			defer c.side.subprotocol.stateLock.Unlock()
			identity := c.side.subprotocol.sourceIdIdentities[c.peer.clientId]
			proven := identity.sessions[ownSessionSlot()]
			if len(identity.sessions) != 1 || proven.epoch != second || proven.epoch == first {
				t.Errorf("the record holds %+v, want the epoch %s alone", identity.sessions, second)
			}
		}()
	}
	// a frame at another epoch than the one proved ends that proof, whatever it carries: connect names a frame's
	// session at its epoch at delivery, so another epoch is the session moved on
	before := len(b.sent())
	request := testRequest(testMarkerMessageType, nil)
	b.subprotocol.receive(connect.SourceId(a.clientId), request, testRpcPeerAtEpoch(a, b, first))
	sent := testAwaitSentCount(b, before+1)
	if refusal := sent[before]; refusal.RequestId != request.RequestId || testRefusalCode(t, refusal) != protocol.ErrorCode_ERR_UNAUTHENTICATED {
		t.Fatalf("answered type %d request %d", refusal.Type, refusal.RequestId)
	}
	if b.subprotocol.peerVerified(a.clientId) {
		t.Fatal("the proof stood past a frame of another epoch")
	}
	select {
	case <-runs:
		t.Fatal("a handler ran on a frame of another epoch")
	default:
	}
}

// The Peer a frame from from arrives at to with, at epoch whatever the pair holds.
func testRpcPeerAtEpoch(from *testRpcSide, to *testRpcSide, epoch connect.Id) connect.Peer {
	peer := from.peerTo(to)
	key, session, _ := strings.Cut(peer.Principal, "/")
	peer.Principal = key + "/" + hex.EncodeToString(epoch[:])
	if _, slot, found := strings.Cut(session, "/"); found {
		// the slot the side's frames present, after the epoch (testRpcSessionOf)
		peer.Principal += "/" + slot
	}
	return peer
}

// A Hello whose own session moves to another epoch under it, as connect's rekey at a new send sequence can between
// the proof and its check, runs once more (HelloSessionMovedRetryCount) and verifies over the new epoch; one whose
// session moves again under the second runs no third.
func TestHelloRunsAgainWhenItsOwnSessionMoved(t *testing.T) {
	for _, c := range []struct {
		moveCount  int
		helloCount int
		pass       bool
	}{{moveCount: 1, helloCount: 2, pass: true}, {moveCount: 2, helloCount: 2, pass: false}} {
		pair := newTestRpcPair(t)
		a := pair.add(nil, nil)
		b := pair.add(nil, nil)
		if a.settings.HelloSessionMovedRetryCount != 1 {
			t.Fatalf("%d retries", a.settings.HelloSessionMovedRetryCount)
		}
		moved := 0
		a.setDeliver(func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
			if from == a && envelope.Type == uint32(protocol.MessageType_HELLO) && moved < c.moveCount {
				moved += 1
				pair.rekey(a.clientId, b.clientId)
			}
			return envelope
		})
		err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId))
		if helloCount := len(testSentMessages(a.sent(), protocol.MessageType_HELLO)); helloCount != c.helloCount {
			t.Errorf("moved %d times: %d Hellos", c.moveCount, helloCount)
		}
		if c.pass {
			if err != nil || !a.subprotocol.peerVerified(b.clientId) || !b.subprotocol.peerVerified(a.clientId) {
				t.Errorf("moved once: %v", err)
			}
			continue
		}
		if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_UNAUTHENTICATED {
			t.Errorf("moved twice: %v", err)
		}
		if a.subprotocol.peerVerified(b.clientId) || b.subprotocol.peerVerified(a.clientId) {
			t.Errorf("moved twice: a gate opened")
		}
	}
}

// The two ends of a session move to its next epoch one after the other, so a Hello under way then fails in one of three
// ways besides, and runs once more in each: the peer moves between its check of the Hello's proof and its own proof, so
// it refuses UNAVAILABLE; this side has moved, but its next epoch waits for its identity proof to go out, so connect
// names no session of its own; or the peer moved first, so it refuses while connect still renews the session here, and
// the Hello waits for that.
func TestHelloRunsAgainWhicheverEndMovedFirst(t *testing.T) {
	type rekeyed struct {
		pair *testRpcPair
		a    *testRpcSide
		b    *testRpcSide
	}
	// the pair's epoch, for a zero one, else the one asked for
	pairEpoch := func(pair *testRpcPair, side *testRpcSide, peerId connect.Id, epoch connect.Id) (connect.Id, error) {
		if epoch == (connect.Id{}) {
			return pair.viewEpochOf(side.clientId, peerId), nil
		}
		return epoch, nil
	}
	for _, c := range []struct {
		name string
		move func(world *rekeyed)
		// what the peer refused the first Hello with
		refused protocol.ErrorCode
	}{
		{name: "the peer moved ahead of its own proof", refused: protocol.ErrorCode_ERR_UNAVAILABLE, move: func(world *rekeyed) {
			var asked atomic.Int32
			world.b.onSessionEpoch = func(peerId connect.Id, epoch connect.Id) (connect.Id, error) {
				// the first ask is the check of the Hello's proof, the second for the HelloResult's
				if asked.Add(1) == 2 {
					world.pair.rekey(world.a.clientId, world.b.clientId)
					return connect.Id{}, connect.ErrSessionExporterUnavailable
				}
				return pairEpoch(world.pair, world.b, peerId, epoch)
			}
		}},
		{name: "this side's next epoch waits for its identity proof", refused: protocol.ErrorCode_ERR_UNAUTHENTICATED, move: func(world *rekeyed) {
			var moved atomic.Bool
			world.a.setDeliver(func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
				if from == world.a && envelope.Type == uint32(protocol.MessageType_HELLO) && !moved.Swap(true) {
					world.pair.rekey(world.a.clientId, world.b.clientId)
				}
				return envelope
			})
			var waited atomic.Bool
			world.a.onSessionEpoch = func(peerId connect.Id, epoch connect.Id) (connect.Id, error) {
				if epoch == (connect.Id{}) && moved.Load() && !waited.Swap(true) {
					return connect.Id{}, connect.ErrSessionExporterUnavailable
				}
				return pairEpoch(world.pair, world.a, peerId, epoch)
			}
		}},
		{name: "the peer moved first", refused: protocol.ErrorCode_ERR_UNAUTHENTICATED, move: func(world *rekeyed) {
			before := world.pair.epochOf(world.a.clientId, world.b.clientId)
			world.pair.rekey(world.a.clientId, world.b.clientId)
			var renewed atomic.Bool
			var asked atomic.Bool
			world.a.onSessionRenewing = func(peerId connect.Id) bool {
				asked.Store(true)
				return !renewed.Load()
			}
			world.a.onSessionEpoch = func(peerId connect.Id, epoch connect.Id) (connect.Id, error) {
				if epoch != (connect.Id{}) || renewed.Load() {
					return pairEpoch(world.pair, world.a, peerId, epoch)
				}
				if asked.Load() {
					// the failed Hello has asked, and found the session here where it was: the renewal ends after that
					renewed.Store(true)
					go world.a.moveSessions()
				}
				return before, nil
			}
		}},
	} {
		func() {
			t.Log(c.name)
			pair := newTestRpcPair(t)
			world := &rekeyed{pair: pair, a: pair.add(nil, nil), b: pair.add(nil, nil)}
			c.move(world)
			if err := world.a.subprotocol.EnsureHello(t.Context(), Id(world.b.clientId)); err != nil {
				t.Fatal(err)
			}
			if !world.a.subprotocol.peerVerified(world.b.clientId) || !world.b.subprotocol.peerVerified(world.a.clientId) {
				t.Error("a gate stayed closed")
			}
			if hellos := len(testSentMessages(world.a.sent(), protocol.MessageType_HELLO)); hellos != 2 {
				t.Errorf("%d Hellos, want the refused one and one more", hellos)
			}
			refusals := testSentMessages(world.b.sent(), protocol.MessageType_ERROR)
			if len(refusals) != 1 {
				t.Fatalf("%d refusals", len(refusals))
			}
			if code, _ := SubprotocolErrorCode(responseError(refusals[0], refusals[0].RequestId)); code != c.refused {
				t.Errorf("refused with %s, want %s", code, c.refused)
			}
		}()
	}
}

// A refusal that no move explains stands as it came: this side's session is where the Hello's proof has it. Connect
// renewing it meanwhile has the Hello wait for the end of that, or for its own deadline, and no longer.
func TestARefusedHelloWaitsForARenewalUntilItsDeadline(t *testing.T) {
	for _, c := range []struct {
		name string
		end  func(a *testRpcSide, renewing *atomic.Bool)
	}{
		{name: "the renewal ends without a new epoch", end: func(a *testRpcSide, renewing *atomic.Bool) {
			renewing.Store(false)
			a.moveSessions()
		}},
		{name: "connect tells that the renewal failed", end: func(a *testRpcSide, renewing *atomic.Bool) {
			renewing.Store(false)
			// a ClientHello without a body, which ends the attempt of the responder's session that it opens: the word of a
			// failure is all that connect gives then
			a.subprotocol.client.EncryptionSessionManager().DeliverEncryptedControl(connect.NewId(), 1, &connectprotocol.EncryptedControl{
				ControlType: connectprotocol.EncryptedControlType_EncryptedControlHandshake,
				Payload:     []byte{0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00},
			})
		}},
		{name: "the deadline comes first", end: func(a *testRpcSide, renewing *atomic.Bool) {
			a.clock.Advance(a.settings.DefaultCallTimeout)
		}},
	} {
		func() {
			t.Log(c.name)
			pair := newTestRpcPair(t)
			a := pair.add(nil, nil)
			b := pair.add(nil, nil)
			testEditSessionProofs(t, a, protocol.MessageType_HELLO, func(sessionProof []byte) []byte {
				return testResignSessionProof(t, sessionProof, a.identitySeed, SessionProofPurpose, bridge.SignedType_SIGNED_SESSION_PROOF,
					func(proof *protocol.SessionProof) { proof.Exporter = testRandomExporter() })
			})
			renewing := &atomic.Bool{}
			renewing.Store(true)
			// the clock's waits as the failed Hello first asks: the one for the renewal comes after them
			asked := make(chan int, 1)
			a.onSessionRenewing = func(peerId connect.Id) bool {
				select {
				case asked <- a.clock.waitCount.Value():
				default:
				}
				return renewing.Load()
			}
			failed := make(chan error, 1)
			deadline := a.clock.Now().Add(a.settings.DefaultCallTimeout)
			go func() { failed <- a.subprotocol.EnsureHello(t.Context(), Id(b.clientId)) }()
			a.clock.awaitWaitDue(<-asked, deadline)
			select {
			case err := <-failed:
				t.Fatalf("the Hello ended while the session was being renewed: %v", err)
			default:
			}
			c.end(a, renewing)
			guard, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
			defer cancel()
			select {
			case err := <-failed:
				if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_UNAUTHENTICATED {
					t.Errorf("the refusal reads %s", code)
				}
			case <-guard.Done():
				t.Fatalf("%s: the Hello waits on", c.name)
			}
			if hellos := len(testSentMessages(a.sent(), protocol.MessageType_HELLO)); hellos != 1 {
				t.Errorf("%d Hellos", hellos)
			}
		}()
	}
}

// A side with nothing to sign a proof with runs no Hello and sends nothing, and answers a peer's Hello with
// UNAVAILABLE, opening nothing: a Hello or HelloResult without a proof no peer takes.
func TestNoSessionProofSignerRunsAndAnswersNoHello(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, nil)
	a.subprotocol.signSessionProof = nil
	err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId))
	if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_UNAUTHENTICATED {
		t.Fatalf("EnsureHello = %v", err)
	}
	if sentCount := len(a.sent()); sentCount != 0 {
		t.Fatalf("%d envelopes sent", sentCount)
	}

	testHoldHelloResults(a)
	testDeliverHello(t, b, a, 81, 15000)
	sent := testAwaitSentCount(a, 1)
	if sent[0].RequestId != 81 || testRefusalCode(t, sent[0]) != protocol.ErrorCode_ERR_UNAVAILABLE {
		t.Fatalf("answered type %d", sent[0].Type)
	}
	if a.subprotocol.peerVerified(b.clientId) {
		t.Fatal("a gate opened with no proof to answer with")
	}
}

// D-PROTO-25's restricted session shows the proof as an ordinary one does (rpc_restricted.go): a restricted peer's
// Hello under another session's proof is refused and pins nothing first-use, and its twin opens a restricted session.
func TestRestrictedPeerShowsTheSessionProof(t *testing.T) {
	pair, _, a, b := newTestRestrictedPair(t, true)
	testEditSessionProofs(t, a, protocol.MessageType_HELLO, func(sessionProof []byte) []byte {
		return testResignSessionProof(t, sessionProof, a.identitySeed, SessionProofPurpose, bridge.SignedType_SIGNED_SESSION_PROOF,
			func(proof *protocol.SessionProof) { proof.Exporter = testRandomExporter() })
	})
	err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId))
	if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_UNAUTHENTICATED {
		t.Fatalf("a restricted peer's Hello over another session: %v", err)
	}
	if b.subprotocol.peerVerified(a.clientId) {
		t.Fatal("the restricted gate opened")
	}
	if _, err := b.store.Open(restrictedPinName(a.sidecarId)); err == nil {
		t.Fatal("a Hello over another session pinned the restricted peer first-use")
	}

	a.setDeliver(nil)
	pair.rekey(a.clientId, b.clientId)
	if err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); err != nil {
		t.Fatal(err)
	}
	peer, ok := b.subprotocol.PeerIdentity(Id(a.clientId))
	if !ok || !peer.Restricted {
		t.Fatalf("b's view of a: %+v", peer)
	}
}

// An open after a rekey (§6.4's Hello endings, D-PROTO-28): the peer's gate, which sees the session at its new epoch,
// rejects the open INVALID and ends its proof, the reject's own epoch ends this side's, and the open meets that once
// with a fresh Hello over the new epoch, so the listener accepts it; a stream opened before the rekey still carries
// bytes, held to its session, which that Hello proved at the new epoch (stream_session.go).
func TestOpenAfterARekeyMeetsTheGateWithAFreshHello(t *testing.T) {
	pair, opener, listener := newTestStreamSides(t, nil)
	countSent := func(side *testRpcSide, messageType protocol.MessageType) int {
		return len(testSentMessages(side.sent(), messageType))
	}
	incomings := testStreamAccepting(t, listener, testStreamTarget)
	before, beforeAccepted := testStreamOpen(t, opener, listener, incomings, nil)
	defer before.Close()
	defer beforeAccepted.Close()
	hellos := countSent(opener, protocol.MessageType_HELLO)

	pair.rekey(opener.clientId, listener.clientId)
	rejects := countSent(listener, protocol.MessageType_STREAM_REJECT)
	after, afterAccepted := testStreamOpen(t, opener, listener, incomings, nil)
	defer after.Close()
	defer afterAccepted.Close()
	if got := countSent(listener, protocol.MessageType_STREAM_REJECT); got != rejects+1 {
		t.Fatalf("the gate rejected %d opens, want the one under the old epoch", got-rejects)
	}
	if got := countSent(opener, protocol.MessageType_HELLO); got != hellos+1 {
		t.Fatalf("the open after a rekey sent %d Hellos, want 1", got-hellos)
	}
	for _, c := range []struct {
		from *SubprotocolStream
		to   *SubprotocolStream
		data string
	}{{from: after, to: afterAccepted, data: "after the rekey"}, {from: before, to: beforeAccepted, data: "opened before it"}} {
		if _, err := c.from.Write([]byte(c.data)); err != nil {
			t.Fatal(err)
		}
		if got := testStreamReadFull(t, c.to, len(c.data)); string(got) != c.data {
			t.Fatalf("read %q", got)
		}
	}
}
