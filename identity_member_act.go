//go:build !ios_extension && !sidecar_http

// The statement that api asks for before it ends a member's access to a Team, gives it back, or removes other people's
// clients (§7.10): MemberAct, SIGNED_MEMBER_ACT under purpose member-act. A sign-in alone does none of these, whoever's it
// is, since a sign-in can be stolen and a device of an Owner or Admin has to be let in by another.
//
//	says      the network, the device that signs, the act, whom it is about or the digest of the clients, a nonce and a time
//	          a few minutes away. api takes it once, for exactly that, and it is no statement of the log's
//	signed    by the identity key of a device that stands in the log, with the countersignature of that device's presence
//	          key where it registered one. A browser always needs its passkey, asked for by ur.io's key origin
//	one yes   it joins the act of the log's own statement (sidecarAct.addMemberAct): one question and one passkey confirm
//	          both. The device keeps the log's statement to itself until api has denied the person (HeldMemberRemoval), so
//	          what goes out first ends within minutes, where the log's own would hold for days
//	judged    by ConfigState.VerifyMemberAct over the log that api holds, never by api's rows alone: they say which devices
//	          enrolled, and a stolen sign-in can enroll one. Who may is the log's rule for the removal itself. Where a
//	          store of the network's own holds the log, api can't ask it: CheckMemberActStatement, and api takes a device
//	          that enrolled long enough ago (server's network_member_act_model.go)
//
// Nothing here creates, derives or unwraps a key, so nothing calls testHookSecret.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	// The purpose SIGNED_MEMBER_ACT signs under (§6.11).
	MemberActPurpose = "member-act"

	// How long a device's statement holds: longer than the person may take over the question.
	memberActLifetime = 5 * time.Minute
	// The longest that a verifier takes. Protocol, not policy.
	MemberActMaxLifetime = 10 * time.Minute

	memberActNonceByteCount = 16
)

var (
	// The bytes are no Signed MemberAct of the signer's, or a field is not what it must be.
	ErrMemberActMalformed = errors.New("the member act is malformed or isn't signed by its device")
	// It is signed, and about something else: another network, act, person or other clients.
	ErrMemberActMismatch = errors.New("the member act is about something else")
	// Its time is over, or further away than a device may set it.
	ErrMemberActTime = errors.New("the member act's time is over")
	// The signer doesn't stand in the log as a device of the person who sends it.
	ErrMemberActDevice = errors.New("the member act isn't signed by a device of this person's that the log holds")
	// The signer registered a presence key, or is a browser, and none of its keys confirmed this act.
	ErrMemberActPresence = errors.New("the member act isn't confirmed by a presence key of its device")
	// The log gives the signer's person no right to do this.
	ErrMemberActRight = errors.New("the log doesn't let this person do that")
)

// What a MemberAct is about.
type MemberActSubject struct {
	Kind protocol.MemberActKind
	// Whom; zero for clients.
	MemberId Id
	// The clients that go, in any order; none for a person.
	ClientIds []Id
}

// Whether a statement can be about it.
func (self *MemberActSubject) check() error {
	switch self.Kind {
	case protocol.MemberActKind_MEMBER_ACT_KIND_REMOVE, protocol.MemberActKind_MEMBER_ACT_KIND_SUSPEND, protocol.MemberActKind_MEMBER_ACT_KIND_RESTORE:
		if self.MemberId == (Id{}) || len(self.ClientIds) != 0 {
			return fmt.Errorf("%w: a person's act names one person", ErrMemberActMalformed)
		}
	case protocol.MemberActKind_MEMBER_ACT_KIND_REMOVE_CLIENTS:
		if self.MemberId != (Id{}) || len(self.ClientIds) == 0 {
			return fmt.Errorf("%w: a removal of clients names clients", ErrMemberActMalformed)
		}
	default:
		return fmt.Errorf("%w: kind %d", ErrMemberActMalformed, int32(self.Kind))
	}
	return nil
}

// The clients' digest and how many they are, whatever their order and however often one is named.
func (self *MemberActSubject) Clients() ([]byte, uint32) {
	if len(self.ClientIds) == 0 {
		return nil, 0
	}
	clientIds := slices.Clone(self.ClientIds)
	slices.SortFunc(clientIds, Id.Cmp)
	clientIds = slices.Compact(clientIds)
	clientsHash := sha256.New()
	for _, clientId := range clientIds {
		clientsHash.Write(clientId[:])
	}
	return clientsHash.Sum(nil), uint32(len(clientIds))
}

// Whether act is about exactly this.
func (self *MemberActSubject) is(act *protocol.MemberAct) bool {
	memberId := []byte(nil)
	if self.MemberId != (Id{}) {
		memberId = self.MemberId.Bytes()
	}
	clientsSha256, clientCount := self.Clients()
	return act.GetKind() == self.Kind && bytes.Equal(act.GetMemberId(), memberId) &&
		bytes.Equal(act.GetClientsSha256(), clientsSha256) && act.GetClientCount() == clientCount
}

// Adds the statement that api asks for, after what the act signs for the log. It confirms with the act: by the device's
// presence key wherever it has one, which a browser always needs. ErrSidecarActPresence for a browser without one.
func (self *sidecarAct) addMemberAct(subject *MemberActSubject) error {
	if self.ran {
		return ErrSidecarActState
	}
	if self.origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	if err := subject.check(); err != nil {
		return err
	}
	hasKey := 0 < len(self.authority.LiveKeys(self.identity.SidecarId))
	if !hasKey && authorityBrowser(self.authority, self.identity.SidecarId) {
		return fmt.Errorf("%w: this browser has no passkey in the log", ErrSidecarActPresence)
	}
	nonce := make([]byte, memberActNonceByteCount)
	if _, err := io.ReadFull(self.random, nonce); err != nil {
		return fmt.Errorf("no randomness for a nonce: %w", err)
	}
	notAfterMs := self.sidecar.statementTime().Add(memberActLifetime).UnixMilli()
	clientsSha256, clientCount := subject.Clients()
	act := &protocol.MemberAct{
		NetworkId:     self.identity.NetworkId.Bytes(),
		SidecarId:     self.identity.SidecarId.Bytes(),
		Kind:          subject.Kind,
		ClientsSha256: clientsSha256,
		ClientCount:   clientCount,
		Nonce:         nonce,
		NotAfterMs:    notAfterMs,
	}
	if subject.MemberId != (Id{}) {
		act.MemberId = subject.MemberId.Bytes()
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(act)
	if err != nil {
		return err
	}
	statement := &sidecarActStatement{
		signedType: bridge.SignedType_SIGNED_MEMBER_ACT,
		purpose:    MemberActPurpose,
		body:       body,
		notAfterMs: notAfterMs,
		// what takes access away goes out from a device whose log stopped, as the log's own removals do
		atFork: subject.Kind != protocol.MemberActKind_MEMBER_ACT_KIND_RESTORE,
		forApi: true,
	}
	if err := self.checkStop(statement.stopType(), statement.atFork); err != nil {
		return err
	}
	self.statements = append(self.statements, statement)
	self.keyed = self.keyed || hasKey
	self.countersigned = nil
	self.evidence = nil
	return nil
}

// A person's end as its device signed it, once they confirmed it, and nobody else has seen yet. The caller has api deny
// the person with Statement, and then files the log's own statement. Dropping it leaves nothing behind.
type HeldMemberRemoval struct {
	// POST /network/member-remove's statement.
	Statement []byte
	// When api takes it no longer.
	NotAfter time.Time

	removal *heldMemberRevoke
}

// Whether it holds a statement of the log's to file: none for a person whom the log doesn't hold, or whom this device
// couldn't look for.
func (self *HeldMemberRemoval) Files() bool {
	return self.removal != nil
}

// Posts and keeps the MemberRevoke, or its proposal, as SignMemberRevoke does. nil for a person whom the log doesn't hold,
// who had nothing to sign. Once.
func (self *HeldMemberRemoval) File(ctx context.Context) (*MemberRevocation, error) {
	if self.removal == nil {
		return nil, nil
	}
	return self.removal.file(ctx)
}

// Signs a member's removal as the person confirmed it, for api and for the log, and sends nothing. args.PlanId is the plan
// that they were shown, "" for a person whom the log doesn't hold. ErrMemberPlanChanged where the removal does something else
// by now, the errors of SignMemberRevoke, an *InboxKeysError among them, and those of a device whose person may not remove
// them (PlanMemberRemoval). With args.LoseInboxes and no plan, a device that can't read the log to its end signs for api
// alone: the person's access ends, and SignMemberRevokeWith signs what is owed once the log is there.
func (self *Sidecar) HoldMemberRemoval(ctx context.Context, args *MemberRemoveArgs) (*HeldMemberRemoval, error) {
	if args == nil || args.Origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	if _, _, err := self.personActState(args.MemberId); err != nil {
		return nil, err
	}
	plan, err := self.confirmedMemberRevoke(ctx, args)
	if args.PlanId == "" && (errors.Is(err, ErrMemberPlanNoMember) || args.LoseInboxes && errors.Is(err, ErrMemberPlanBehind)) {
		// nobody let them in as far as this device knows, so there is nothing to file
		return self.holdMemberRemoval(ctx, args.MemberId, nil, args.Check, func() error {
			_, state, err := self.personActState(args.MemberId)
			if err == nil && !args.LoseInboxes && state.members[args.MemberId] != nil {
				err = ErrMemberPlanChanged
			}
			return err
		})
	}
	if err != nil {
		return nil, err
	}
	return self.holdMemberRemoval(ctx, args.MemberId, plan, args.Check, func() error {
		// the log can go on while the key is asked
		if _, _, err := self.personActState(args.MemberId); err != nil {
			return err
		}
		newest, err := self.PlanMemberRevoke(args.MemberId)
		if err == nil && newest.PlanId() != plan.PlanId() {
			err = ErrMemberPlanChanged
		}
		return err
	})
}

// HoldMemberRemoval of plan, just read, nil for a person whom the log doesn't hold. ready is asked after the person's yes
// and before anything is signed, nil for nothing to ask.
func (self *Sidecar) holdMemberRemoval(ctx context.Context, memberId Id, plan *MemberRevokePlan, check SidecarPresenceCheck, ready func() error) (*HeldMemberRemoval, error) {
	subject := &MemberActSubject{Kind: protocol.MemberActKind_MEMBER_ACT_KIND_REMOVE, MemberId: memberId}
	if plan == nil {
		statement, notAfter, err := self.signMemberAct(ctx, subject, check, ready)
		if err != nil {
			return nil, err
		}
		return &HeldMemberRemoval{Statement: statement, NotAfter: notAfter}, nil
	}
	removal, err := self.holdMemberRevoke(ctx, plan, check, func(act *sidecarAct) error {
		act.ready = ready
		return act.addMemberAct(subject)
	})
	if err != nil {
		return nil, err
	}
	statement, notAfter := removal.held.forApi()
	return &HeldMemberRemoval{Statement: statement, NotAfter: notAfter, removal: removal}, nil
}

// Signs, as the person confirmed it, what api asks for before it does subject: ends a person's access, gives it back, or
// removes clients that aren't this person's own. A removal of a person goes by HoldMemberRemoval, since the log has a
// statement of its own for it. The errors are HoldMemberRemoval's.
func (self *Sidecar) SignMemberAct(ctx context.Context, subject *MemberActSubject, origin SidecarActOrigin, check SidecarPresenceCheck) ([]byte, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	if err := self.CheckMemberAct(subject); err != nil {
		return nil, err
	}
	// this person's role can move while the key is asked
	statement, _, err := self.signMemberAct(ctx, subject, check, func() error { return self.CheckMemberAct(subject) })
	return statement, err
}

// Whether this device's person may do subject by the log as it is now, nil where they may. SignMemberAct's own errors.
func (self *Sidecar) CheckMemberAct(subject *MemberActSubject) error {
	if err := subject.check(); err != nil {
		return err
	}
	identity, state, err := self.memberActState()
	if err != nil {
		return err
	}
	own, held := self.OwnMemberId()
	if !held {
		return ErrSidecarApprovalAuthority
	}
	return state.memberActRefusal(identity.SidecarId, own, subject, max(state.timeMs, self.statementTime().UnixMilli()))
}

// This device and the newest state that it verified.
func (self *Sidecar) memberActState() (*SidecarIdentity, *ConfigState, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return nil, nil, ErrSidecarNoIdentity
	}
	state, err := self.memberRevokeState()
	return identity, state, err
}

// An act of the one statement, and until when it holds. ready is holdMemberRemoval's.
func (self *Sidecar) signMemberAct(ctx context.Context, subject *MemberActSubject, check SidecarPresenceCheck, ready func() error) ([]byte, time.Time, error) {
	act, err := self.newAct(SidecarActConfirmed)
	if err != nil {
		return nil, time.Time{}, err
	}
	if err := act.addMemberAct(subject); err != nil {
		return nil, time.Time{}, err
	}
	act.ready = ready
	if err := act.confirmTeam(ctx, check); err != nil {
		return nil, time.Time{}, err
	}
	held, err := act.Hold(ctx, check)
	if err != nil {
		return nil, time.Time{}, err
	}
	statement, notAfter := held.forApi()
	return statement, notAfter, nil
}

// The held act's statement for api, which stands last, and until when it holds.
func (self *sidecarHeldAct) forApi() ([]byte, time.Time) {
	last := len(self.act.statements) - 1
	return self.Signed()[last], time.UnixMilli(self.act.statements[last].notAfterMs)
}

// Why the log doesn't let signerMemberId's device signerId do this, or nil. For a person it is the rule of their removal
// (removalRefusal). An Admin may bring an Owner back, which api allows while no other Owner has access.
func (self *ConfigState) memberActRefusal(signerId Id, signerMemberId Id, subject *MemberActSubject, timeMs int64) error {
	if subject.Kind == protocol.MemberActKind_MEMBER_ACT_KIND_REMOVE_CLIENTS {
		if _, may := self.anyMemberDevice([]ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: signerId}}, timeMs, func(_ Id, memberId Id, _ bridge.MemberRole) bool {
			return memberId == signerMemberId && self.Rights(memberId).Has(MemberRightDevices)
		}); !may {
			return ErrSidecarApprovalAuthority
		}
		return nil
	}
	err := self.removalRefusal(signerId, signerMemberId, subject.MemberId, timeMs)
	if subject.Kind == protocol.MemberActKind_MEMBER_ACT_KIND_RESTORE && (errors.Is(err, ErrSidecarRoleOwner) || errors.Is(err, ErrSidecarRoleLastOwner)) &&
		configRoleAdmitsMembers(self.members[signerMemberId].GetRole()) && self.members[subject.MemberId].GetRole() == bridge.MemberRole_MEMBER_ROLE_OWNER {
		return nil
	}
	return err
}

// What api asks of a statement.
type MemberActExpectation struct {
	NetworkId Id
	// The member whose sign-in, or whose consented command, brought it.
	SignerMemberId Id
	Subject        *MemberActSubject
	Now            time.Time
}

// The device that a statement says signed it, for its caller to find the key by. Nothing is verified.
func MemberActSigner(statement []byte) (Id, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(statement, signed); err != nil {
		return Id{}, fmt.Errorf("%w: %w", ErrMemberActMalformed, err)
	}
	signerId, err := IdFromBytes(signed.GetSignerId())
	if err != nil || len(signed.GetKeyId()) != 0 {
		return Id{}, fmt.Errorf("%w: the signer", ErrMemberActMalformed)
	}
	return signerId, nil
}

// Checks what statement says and that identityPublicKey signed it: expected.Subject and nothing else, in expected.NetworkId
// and in time. Whether the signer stands, whose it is and what they may is not asked: VerifyMemberAct asks the log, and an
// api that holds no log of the network asks its own rows. Answers the signer and the statement's id, which the caller takes
// once.
func CheckMemberActStatement(statement []byte, identityPublicKey []byte, expected *MemberActExpectation) (Id, [sha256.Size]byte, error) {
	signerId, signed, err := checkMemberAct(statement, identityPublicKey, expected)
	if err != nil {
		return Id{}, [sha256.Size]byte{}, err
	}
	return signerId, memberActId(signed), nil
}

func memberActId(signed *bridge.Signed) [sha256.Size]byte {
	return bridge.SignedBytesSha256(MemberActPurpose, bridge.SignedType_SIGNED_MEMBER_ACT, signed.GetBody())
}

// See CheckMemberActStatement.
func checkMemberAct(statement []byte, identityPublicKey []byte, expected *MemberActExpectation) (Id, *bridge.Signed, error) {
	signerId, err := MemberActSigner(statement)
	if err != nil {
		return Id{}, nil, err
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(statement, signed); err != nil {
		return Id{}, nil, fmt.Errorf("%w: %w", ErrMemberActMalformed, err)
	}
	if err := bridge.VerifySigned(signed, MemberActPurpose, bridge.SignedType_SIGNED_MEMBER_ACT, bridge.SignedKeyAlgDouble, identityPublicKey); err != nil {
		return Id{}, nil, fmt.Errorf("%w: %w", ErrMemberActMalformed, err)
	}
	act := &protocol.MemberAct{}
	if err := proto.Unmarshal(signed.GetBody(), act); err != nil {
		return Id{}, nil, fmt.Errorf("%w: %w", ErrMemberActMalformed, err)
	}
	if len(act.GetNonce()) != memberActNonceByteCount || !bytes.Equal(act.GetSidecarId(), signerId.Bytes()) {
		return Id{}, nil, fmt.Errorf("%w: the nonce or the signer", ErrMemberActMalformed)
	}
	if err := expected.Subject.check(); err != nil {
		return Id{}, nil, err
	}
	if !bytes.Equal(act.GetNetworkId(), expected.NetworkId.Bytes()) || !expected.Subject.is(act) {
		return Id{}, nil, ErrMemberActMismatch
	}
	if notAfter := time.UnixMilli(act.GetNotAfterMs()); !expected.Now.Before(notAfter) || expected.Now.Add(MemberActMaxLifetime).Before(notAfter) {
		return Id{}, nil, ErrMemberActTime
	}
	return signerId, signed, nil
}

// Checks statement at this state, the log's newest: signed by a device of expected.SignerMemberId that stands here, under
// identityPublicKey, which must be the key that the log has for it; confirmed by a presence key of that device where it has
// one, and always for a browser; about expected.Subject and nothing else; in time; and by somebody whom the log lets do it.
// Answers the statement's id, which the caller takes once.
func (self *ConfigState) VerifyMemberAct(statement []byte, identityPublicKey []byte, expected *MemberActExpectation) ([sha256.Size]byte, error) {
	none := [sha256.Size]byte{}
	signerId, signed, err := checkMemberAct(statement, identityPublicKey, expected)
	if err != nil {
		return none, err
	}
	timeMs := max(self.timeMs, expected.Now.UnixMilli())
	row, stands := self.signingSidecar(signerId, timeMs)
	memberId, untagged := configRowMember(row)
	keySha256 := bridge.SigningKeyHash(identityPublicKey)
	if !stands || !configRowSigner(row) || !untagged || memberId != expected.SignerMemberId || !bytes.Equal(row.GetIdentityKeySha256(), keySha256[:]) {
		return none, ErrMemberActDevice
	}
	live := self.livePresenceKeysAt(signerId, timeMs)
	if len(live) != 0 || self.browser(signerId) {
		index := slices.IndexFunc(live, func(key *bridge.KeyRow) bool {
			return bytes.Equal(key.GetKeyId(), signed.GetWebauthn().GetKeyId())
		})
		if index < 0 {
			return none, ErrMemberActPresence
		}
		if err := verifyPresenceCountersignatureOf(self.browser(signerId), signed, MemberActPurpose, live[index]); err != nil {
			return none, fmt.Errorf("%w: %w", ErrMemberActPresence, err)
		}
	}
	if err := self.memberActRefusal(signerId, memberId, expected.Subject, timeMs); err != nil {
		return none, fmt.Errorf("%w: %w", ErrMemberActRight, err)
	}
	return memberActId(signed), nil
}
