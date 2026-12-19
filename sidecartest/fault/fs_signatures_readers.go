// FS-150's device and service readers. Each signed message passes through
// the same verifier before and after both sets of one-signature failures.
// The fake record projection pins the writer and the log independently.
package fault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The same operations run on a clean network and after each refusal.
var fs150Case = Register("FS-150", "", []Tier{TierT2, TierT3}, Twin(fs150Readers(true), fs150Readers(false)))

// The config clauses check authorisation at the sequencer and its readers.
// These steps follow the resulting key to each statement's consuming verifier.
func fs150Readers(reject bool) Builder {
	return func(net *Net) *Schedule {
		state := &fs150ReaderState{}
		schedule := &Schedule{
			Id: "FS-150", Tiers: []Tier{TierT2, TierT3},
			Check: []Invariant{NewInvariant("I-4/reader-state", state.check)},
		}
		if reject {
			schedule.Refuses = "an invalid signature on a reader key, rotation, push, record, approval or share"
		}
		schedule.Steps = []*Step{{Actor: "reader", Action: func(ctx context.Context, net *Net) error {
			return state.verifyReaders(net.Clock().Now(), reject)
		}}}
		return schedule
	}
}

// A true statement and the exact error its verifier reports for signature damage.
type fs150Reader struct {
	purpose string
	signed  *bridge.Signed
	key     *bridge.SigningSeamKey
	refusal error
	verify  func(*bridge.Signed) error
}

// Keep the original statements and the projection the readers use. Neither a
// refusal nor a successful read may change what another reader will see.
type fs150ReaderState struct {
	auth     sidecar.RecordAuthView
	pin      *bridge.AuthPin
	original []*bridge.Signed
	current  []*bridge.Signed
}

// Inspect the inputs after the reader step and again at the end, on the
// clean twin as well. A schedule that did not reach the readers fails too.
func (self *fs150ReaderState) check(ctx context.Context, oracle *Oracle) error {
	if self.auth == nil || self.pin == nil || !proto.Equal(self.auth.Pin(), self.pin) {
		return errors.New("the readers lost or changed the authorization pin")
	}
	if len(self.original) == 0 || len(self.original) != len(self.current) {
		return errors.New("incomplete reader observations")
	}
	for i, before := range self.original {
		if before == nil || !proto.Equal(before, self.current[i]) {
			return fmt.Errorf("reader %d lost or changed its statement", i)
		}
	}
	return nil
}

// A separate key certifies the share. The generation, reader and record all
// name the fixture writer and the same pinned projection.
func (self *fs150ReaderState) verifyReaders(now time.Time, reject bool) error {
	writerId, logId, groupId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	identity := sidecartest.TestSigningKey("fs150 writer")
	publicKey := identity.PublicKey()
	auth := sidecartest.NewFakeRecordAuth().Append(&sidecartest.FakeRecordAuthFixture{
		IdentityKeys: map[sidecar.Id][]byte{writerId: publicKey},
		Repos:        map[sidecar.Id]*sidecartest.FakeRecordRepoAuth{logId: {Writers: []sidecar.Id{writerId}}},
	})
	sign := func(purpose string, signedType bridge.SignedType, body []byte, _ *sidecar.Id) (*bridge.Signed, error) {
		return &bridge.Signed{
			Body: body, Type: uint32(signedType), SignerId: writerId.Bytes(),
			Signature: identity.Sign(purpose, signedType, body),
		}, nil
	}
	readerKey, _, err := sidecar.NewGkmReaderKey(writerId, now, now.Add(sidecar.GkmReaderKeyLifetime), sign)
	if err != nil {
		return err
	}
	holders := sha256.Sum256(writerId.Bytes())
	_, rotate, err := sidecar.NewGkmFirstGeneration(logId, groupId, &sidecar.GkmGenerationArgs{
		Cause: sidecar.GkmCauseRequest, Time: now, Auth: auth.Pin(), HoldersSha256: holders[:],
	})
	if err != nil {
		return err
	}
	generation, err := sidecar.SignGenRotate(rotate, sign)
	if err != nil {
		return err
	}
	header, err := fs150Marshal(&protocol.RecordHeader{
		LogId: logId.Bytes(), EntryId: sidecar.NewId().Bytes(), WriterSidecarId: writerId.Bytes(), Seq: 1,
		PrevSha256: make([]byte, sha256.Size), BodyCommitment: holders[:], PolicyVersion: auth.Pin().GetVersion(),
	})
	if err != nil {
		return err
	}
	record, err := sign(sidecar.RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER, header, nil)
	if err != nil {
		return err
	}
	pushBody, err := fs150Marshal(&protocol.EvsPush{
		RepoId: logId.Bytes(), RefId: sidecar.NewId().Bytes(), PushId: sidecar.NewId().Bytes(),
		SignerSidecarId: writerId.Bytes(), ClientId: sidecar.NewId().Bytes(), GroupId: groupId.Bytes(),
		BaseChain: make([]byte, sha256.Size), Generation: rotate.GetGeneration(),
		GenerationCommitment: rotate.GetCommitment(), Auth: auth.Pin(), PathEpoch: 1, TimeMs: now.UnixMilli(),
		RefKind: uint32(protocol.EvsRefKind_EVS_REF_SHARED), RefMode: uint32(protocol.EvsRefMode_EVS_REF_FILE),
	})
	if err != nil {
		return err
	}
	push, err := sign("evs-push", bridge.SignedType_SIGNED_EVS_PUSH, pushBody, nil)
	if err != nil {
		return err
	}
	memberId := sidecar.NewId()
	requestHash := sha256.Sum256([]byte("fixture request"))
	payloadHash := sha256.Sum256([]byte("fixture action"))
	decisionBody, err := fs150Marshal(&protocol.ApprovalDecision{
		Version: 1, ApprovalId: sidecar.NewId().Bytes(), RequestSha256: requestHash[:], PayloadSha256: payloadHash[:],
		Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), Uses: 1,
		NotAfterMillis: now.Add(time.Hour).UnixMilli(), ApproverMemberId: memberId.Bytes(),
		RequesterSidecarId: sidecar.NewId().Bytes(), AuthPin: auth.Pin(),
		Channel: uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE),
	})
	if err != nil {
		return err
	}
	decision, err := sign(sidecar.ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, decisionBody, nil)
	if err != nil {
		return err
	}
	shareId := sidecar.NewId()
	shareKey := sidecartest.TestSigningKey("fs150 share")
	shareHash := bridge.SigningKeyHash(shareKey.PublicKey())
	shareBytes, err := bridge.ShareCertSigned(&bridge.ShareCert{
		ShareId: shareId.Bytes(), ConfigGeneration: 1, SignerPublicKey: sidecartest.TestSigningKey("fs150 certified").PublicKey(),
		NotAfterMs: now.Add(bridge.DefaultShareCertSettings().Lifetime).UnixMilli(),
	}, shareKey.Seed(), nil)
	if err != nil {
		return err
	}
	share := &bridge.Signed{}
	if err := proto.Unmarshal(shareBytes, share); err != nil {
		return err
	}
	readers := []fs150Reader{
		{purpose: "reader-key", signed: readerKey, key: identity, refusal: sidecar.ErrGkmAuthentication, verify: func(signed *bridge.Signed) error {
			key, err := sidecar.CheckGkmReaderKey(signed, writerId, publicKey, now.UnixMilli())
			if (key == nil) != (err != nil) {
				return errors.New("reader key and verdict disagree")
			}
			return err
		}},
		{purpose: "gen-rotate", signed: generation, key: identity, refusal: sidecar.ErrGkmAuthentication, verify: func(signed *bridge.Signed) error {
			encoded, err := fs150Marshal(signed)
			if err != nil {
				return err
			}
			got, err := sidecar.ParseGenRotate(encoded, groupId, rotate.GetGeneration(), func(id sidecar.Id) ([]byte, error) {
				return auth.IdentityKey(id), nil
			})
			if (got == nil) != (err != nil) {
				return errors.New("generation and verdict disagree")
			}
			return err
		}},
		{purpose: "evs-push", signed: push, key: identity, refusal: bridge.ErrSignedSignature, verify: func(signed *bridge.Signed) error {
			encoded, err := fs150Marshal(signed)
			if err != nil {
				return err
			}
			statement, err := sidecar.ParseEvsStatement(encoded)
			if err != nil {
				return err
			}
			return statement.Verify(publicKey)
		}},
		{purpose: sidecar.RecordEntryPurpose, signed: record, key: identity, refusal: sidecar.ErrRecordEntryRefused, verify: func(signed *bridge.Signed) error {
			encoded, err := fs150Marshal(signed)
			if err != nil {
				return err
			}
			got, err := sidecar.VerifyRecordEntry(auth, logId, encoded, &sidecar.RecordEntryArrival{
				StreamSidecarId: writerId, PushPin: auth.Pin(),
			})
			if (got == nil) != (err != nil) {
				return errors.New("record and verdict disagree")
			}
			return err
		}},
		{purpose: sidecar.ApprovalPurpose, signed: decision, key: identity, refusal: bridge.ErrSignedSignature, verify: func(signed *bridge.Signed) error {
			stored, err := sidecar.ParseSignedApprovalDecision(signed)
			if err != nil {
				return err
			}
			return stored.Verify(bridge.SignedKeyAlgDouble, publicKey)
		}},
		{purpose: bridge.SignedPurposeWindowDelegation, signed: share, key: shareKey, refusal: bridge.ErrShareCertSigner, verify: func(signed *bridge.Signed) error {
			encoded, err := fs150Marshal(signed)
			if err != nil {
				return err
			}
			got, err := bridge.VerifyShareCert(encoded, &bridge.ShareCertCheck{
				ShareId: shareId.Bytes(), ShareKeySha256: shareHash[:], Generation: 1, NowMs: now.UnixMilli(),
			})
			if (got == nil) != (err != nil) {
				return errors.New("share and verdict disagree")
			}
			return err
		}},
	}
	self.auth = auth
	self.pin = auth.Pin()
	for _, reader := range readers {
		self.original = append(self.original, proto.Clone(reader.signed).(*bridge.Signed))
	}
	for _, reader := range readers {
		if err := reader.verify(reader.signed); err != nil {
			return fmt.Errorf("intact %s: %w", reader.purpose, err)
		}
		if reject {
			if err := reader.checkRefusals(); err != nil {
				return fmt.Errorf("%s: %w", reader.purpose, err)
			}
		}
		if err := reader.verify(reader.signed); err != nil {
			return fmt.Errorf("%s after refusals: %w", reader.purpose, err)
		}
		self.current = append(self.current, reader.signed)
	}
	for _, alg := range []bridge.KeyAlg{bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256, bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256} {
		key := sidecartest.NewFixturePresenceKey("fs150 presence", alg)
		row := key.KeyRow(memberId.Bytes(), writerId.Bytes(), auth.Pin().GetVersion())
		const kind = bridge.SignedType_SIGNED_APPROVAL_DECISION
		if reject {
			alone := key.Sign(sidecar.ApprovalPurpose, kind, decisionBody)
			if err := sidecar.VerifyPresenceSigned(alone, sidecar.ApprovalPurpose, kind, publicKey, row); !errors.Is(err, bridge.ErrSignedKey) {
				return fmt.Errorf("presence alone (%v): %v", alg, err)
			}
		}
		copyDecision := proto.Clone(decision).(*bridge.Signed)
		if err := key.Countersign(writerId.Bytes(), []*sidecartest.FixturePresenceStatement{{Purpose: sidecar.ApprovalPurpose, Signed: copyDecision}}); err != nil {
			return err
		}
		if err := sidecar.VerifyPresenceSigned(copyDecision, sidecar.ApprovalPurpose, kind, publicKey, row); err != nil {
			return fmt.Errorf("countersigned decision (%v): %w", alg, err)
		}
	}
	return nil
}

// Keep the message, signer and public key fixed. For each negative control
// only the signature bytes differ from those the same verifier just accepted.
func (self *fs150Reader) checkRefusals() error {
	key := self.key.PublicKey()
	kind := bridge.SignedType(self.signed.GetType())
	body := self.signed.GetBody()
	for _, holds := range []sidecartest.ForgerHolds{sidecartest.ForgerHoldsClassical, sidecartest.ForgerHoldsMlDsa} {
		fixture, err := sidecartest.NewForger(holds, nil)
		if err != nil {
			return err
		}
		otherBody := append(bytes.Clone(body), 0)
		if err := fixture.Observe(key, self.purpose, kind, otherBody, self.key.Sign(self.purpose, kind, otherBody)); err != nil {
			return err
		}
		const otherKind = bridge.SignedType_SIGNED_SESSION_PROOF
		if err := fixture.Observe(key, sidecar.SessionProofPurpose, otherKind, body, self.key.Sign(sidecar.SessionProofPurpose, otherKind, body)); err != nil {
			return err
		}
		for _, mutation := range sidecartest.ForgeMutations {
			changed, err := fixture.MutateSigned(self.signed, self.purpose, key, mutation)
			if err != nil {
				return err
			}
			if err := self.verify(changed); !errors.Is(err, self.refusal) {
				return fmt.Errorf("%s, %s: want %v, got %v", holds, mutation, self.refusal, err)
			}
		}
	}
	return nil
}
