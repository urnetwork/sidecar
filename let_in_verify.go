//go:build !ios_extension && !sidecar_http

// What api takes for a device that a network let in, where a store of the network's own holds its log (§7.10): api
// can't ask that log, and its own rows say only which devices signed up, which a stolen sign-in can do too. So it keeps,
// from what the network's devices signed, which of them the network let in and what their presence keys are, and judges by
// that as the log would.
//
//	itself   the device that began the network says so, once, and nobody can say it after it. One that no counting device let
//	         in, as after recovery words, counts once its person has had no other for some days (server's
//	         sidecar_let_in_model.go)
//	another  a device that counts hands in what it signed to let another in, once its own log shows that it took effect: the
//	         SidecarAdmit, or its AuthorityProposal, or its AuthorityCosign with the proposal (VerifyAdmission)
//	parked   a device that counts hands in its removal of another as compromised, with what the log parks by it, and those
//	         count no more (VerifyCompromise). An AdmissionConfirm or OwnerConfirm that lifted a park is handed in like an
//	         admission. A removal and a confirmation each name the position they were signed at, and the later one stands,
//	         in whatever order api hears of them
//	enclave  a device that counts hands in the SidecarAdmit of its own person's agents' enclave too, for that person's program
//	         pages alone (program_share_claim.go): an enclave never ends anybody's access
//	keys     a device that counts hands in its own KeyRegister and KeyRevoke of presence keys (VerifyKey). api gets the
//	         public halves, as every reader of the log does
//	judged   a statement of such a device needs the countersignature of a live presence key of it where it has one, and always
//	         where it is a browser (CheckPresence), as in the log (config_presence.go)
//
// Nothing here creates, derives or unwraps a key, so nothing calls testHookSecret.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The bytes are no such statement of the device's.
	ErrLetInInvalid = errors.New("the statement is malformed or isn't signed by its device")
	// The device has a presence key, or is a browser, and none of its keys confirmed the statement.
	ErrLetInPresence = errors.New("the statement isn't confirmed by a presence key of its device")
)

// A device that api counts as let in, as it keeps it.
type LetInDevice struct {
	NetworkId         Id
	SidecarId         Id
	IdentityPublicKey []byte
	Browser           bool
	// its presence keys that aren't revoked
	Keys []*bridge.KeyRow
}

// Whom a statement lets in, or takes out of a park.
type LetInAdmission struct {
	SidecarId Id
	// It confirms a device that was let in before, and says nothing else of it: the fields after At are an admission's.
	Confirms bool
	// a confirmation that only a device of the same person's gives
	OwnPerson bool
	// The log's position as it was signed. An admission that names none that the log can have is at 0: a device paired with
	// an island may be let in whole later, and one that the store left may be paired again, so the later one says which.
	At                uint64
	MemberId          Id
	IdentityPublicKey []byte
	Browser           bool
	// The first device of a member who was invited (SIDECAR_CAPABILITY_INVITED), whom the log takes at the inviter's word
	// (acl_consent.go's invited).
	Invited bool
	// It only reads, or is of another island: it lets nobody in, and serves nothing.
	Limited bool
	// An agents' enclave of MemberId's, until NotAfter, and no device: the zero time for a device.
	Enclave  bool
	NotAfter time.Time
}

// A statement of the device's, and what it says: itself, or what the proposal carries that it is or cosigns.
type letInStatement struct {
	signed     *bridge.Signed
	purpose    string
	signedType bridge.SignedType
	body       proto.Message
	// the log's position as the device signed it
	at uint64
}

// The device's presence keys that haven't expired by now.
func (self *LetInDevice) liveKeys(now time.Time) []*bridge.KeyRow {
	return slices.DeleteFunc(slices.Clone(self.Keys), func(key *bridge.KeyRow) bool {
		return key.GetNotAfter() <= now.UnixMilli()
	})
}

// Checks that a live presence key of the device countersigned signed under purpose: where the device has one, and always
// for a browser.
func (self *LetInDevice) CheckPresence(signed *bridge.Signed, purpose string, now time.Time) error {
	live := self.liveKeys(now)
	if len(live) == 0 && !self.Browser {
		return nil
	}
	index := slices.IndexFunc(live, func(key *bridge.KeyRow) bool {
		return bytes.Equal(key.GetKeyId(), signed.GetWebauthn().GetKeyId())
	})
	if index < 0 {
		return ErrLetInPresence
	}
	if err := verifyPresenceCountersignatureOf(self.Browser, signed, purpose, live[index]); err != nil {
		return fmt.Errorf("%w: %w", ErrLetInPresence, err)
	}
	return nil
}

// Opens a statement of the config log's that the device signed for its network.
func (self *LetInDevice) openStatement(signedBytes []byte) (*letInStatement, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLetInInvalid, err)
	}
	signedType := bridge.SignedType(signed.GetType())
	purpose, ok := ConfigStatementPurpose(signedType)
	if !ok || purpose != bridge.SignedPurposeAuthority && signedType != bridge.SignedType_SIGNED_OWNER_CONFIRM {
		return nil, fmt.Errorf("%w: %s", ErrLetInInvalid, signedType)
	}
	if len(signed.GetKeyId()) != 0 || !bytes.Equal(signed.GetSignerId(), self.SidecarId.Bytes()) {
		return nil, fmt.Errorf("%w: another signer", ErrLetInInvalid)
	}
	if err := bridge.VerifySigned(signed, purpose, signedType, bridge.SignedKeyAlgDouble, self.IdentityPublicKey); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLetInInvalid, err)
	}
	body, err := ParseConfigStatement(purpose, signedType, signed.GetBody())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLetInInvalid, err)
	}
	headed, ok := body.(configHeaderMessage)
	if !ok || !bytes.Equal(headed.GetHeader().GetNetworkId(), self.NetworkId.Bytes()) {
		return nil, fmt.Errorf("%w: another network", ErrLetInInvalid)
	}
	return &letInStatement{signed: signed, purpose: purpose, signedType: signedType, body: body, at: headed.GetHeader().GetAt().GetVersion()}, nil
}

// openStatement of signedBytes, with what it carries in place of it: a proposal's own statement, or that of proposalBytes,
// which it cosigns and which anybody may have signed.
func (self *LetInDevice) openCarried(signedBytes []byte, proposalBytes []byte) (*letInStatement, error) {
	statement, err := self.openStatement(signedBytes)
	if err != nil {
		return nil, err
	}
	if cosign, ok := statement.body.(*protocol.AuthorityCosign); ok {
		proposalId, err := ProposalId(proposalBytes)
		if err != nil || !bytes.Equal(cosign.GetProposalId(), proposalId[:]) {
			return nil, fmt.Errorf("%w: a cosign of another proposal", ErrLetInInvalid)
		}
		proposed := &bridge.Signed{}
		if err := proto.Unmarshal(proposalBytes, proposed); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrLetInInvalid, err)
		}
		if statement.body, err = ParseConfigStatement(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, proposed.GetBody()); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrLetInInvalid, err)
		}
	}
	if proposal, ok := statement.body.(*protocol.AuthorityProposal); ok {
		statement.signedType = bridge.SignedType(proposal.GetStatementType())
		purpose, ok := ConfigStatementPurpose(statement.signedType)
		if !ok {
			return nil, fmt.Errorf("%w: a proposal of %s", ErrLetInInvalid, statement.signedType)
		}
		// the log judges a proposed statement's own header no more than this does
		if statement.body, err = ParseConfigStatement(purpose, statement.signedType, proposal.GetStatement()); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrLetInInvalid, err)
		}
	}
	return statement, nil
}

// A position that the log can have, for a statement whose place in it counts.
func (self *letInStatement) placed() bool {
	return 0 < self.at && self.at <= math.MaxInt64
}

// Whom signedBytes lets in: the device's own SidecarAdmit of another, its AuthorityProposal that carries one, or its
// AuthorityCosign of proposalBytes, which carries one. Or whom it takes out of a park, by an AdmissionConfirm or OwnerConfirm
// in place of the admission. Whether the network's threshold was reached is what the device says by handing it in; it does
// so only once its log shows the other let in. A device of a person's own or the agents' enclave of one, and no other tagged or
// ephemeral one.
func (self *LetInDevice) VerifyAdmission(signedBytes []byte, proposalBytes []byte, now time.Time) (*LetInAdmission, error) {
	statement, err := self.openCarried(signedBytes, proposalBytes)
	if err != nil {
		return nil, err
	}
	letIn := &LetInAdmission{}
	switch body := statement.body.(type) {
	case *protocol.SidecarAdmit:
		admission, err := configSidecarAdmission(body)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrLetInInvalid, err)
		}
		if !bytes.Equal(body.GetNetworkId(), self.NetworkId.Bytes()) {
			return nil, fmt.Errorf("%w: another network", ErrLetInInvalid)
		}
		if admission.ephemeral || admission.tagged && letInAgentsEnclave(admission, body) == nil {
			return nil, fmt.Errorf("%w: no device of a person's", ErrLetInInvalid)
		}
		if admission.tagged {
			letIn.Enclave, letIn.NotAfter = true, time.UnixMilli(body.GetNotAfter())
			if !now.Before(letIn.NotAfter) {
				return nil, fmt.Errorf("%w: an enclave past its end", ErrLetInInvalid)
			}
		}
		letIn.Invited = body.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED) != 0
		letIn.Limited = body.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY|bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED) != 0
		if statement.placed() {
			letIn.At = statement.at
		}
		letIn.SidecarId, letIn.MemberId = admission.sidecarId, admission.memberId
		letIn.IdentityPublicKey = bytes.Clone(body.GetIdentityPublicKey())
		letIn.Browser = body.GetCapabilities()&configCapabilityBrowser != 0
	case *protocol.AdmissionConfirm, *protocol.OwnerConfirm:
		confirm := body.(interface{ GetSidecarId() []byte })
		letIn.Confirms, letIn.OwnPerson = true, statement.signedType == bridge.SignedType_SIGNED_OWNER_CONFIRM
		letIn.At = statement.at
		if letIn.SidecarId, err = IdFromBytes(confirm.GetSidecarId()); err != nil || !statement.placed() {
			return nil, fmt.Errorf("%w: a confirmation of no device, or at no position", ErrLetInInvalid)
		}
	default:
		return nil, fmt.Errorf("%w: %s lets nobody in", ErrLetInInvalid, statement.signedType)
	}
	if letIn.SidecarId == self.SidecarId {
		return nil, fmt.Errorf("%w: its own", ErrLetInInvalid)
	}
	if err := self.CheckPresence(statement.signed, statement.purpose, now); err != nil {
		return nil, err
	}
	return letIn, nil
}

// The agents' enclave that a tagged admission lets in, its sponsor named and its end set; nil for any other tagged device.
func letInAgentsEnclave(admission *configAdmission, admit *protocol.SidecarAdmit) *ConfigEnclaveAdmission {
	enclave, ok, err := configEnclaveAdmission(admission, admit.GetCapabilities())
	if err != nil || !ok || !enclave.Agents || admit.GetNotAfter() <= 0 {
		return nil
	}
	return enclave
}

// Which device signedBytes removes as compromised, itself or as what a proposal or a cosign of one carries, and the log's
// position as the device signed it: a confirmation lifts what the removal parks only if it was signed later.
func (self *LetInDevice) VerifyCompromise(signedBytes []byte, proposalBytes []byte, now time.Time) (sidecarId Id, at uint64, returnErr error) {
	statement, err := self.openCarried(signedBytes, proposalBytes)
	if err != nil {
		return Id{}, 0, err
	}
	revoke, ok := statement.body.(*bridge.SidecarRevoke)
	if !ok || revoke.GetReason() != bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE || !statement.placed() {
		return Id{}, 0, fmt.Errorf("%w: no removal as compromised", ErrLetInInvalid)
	}
	if sidecarId, err = IdFromBytes(revoke.GetSidecarId()); err != nil || sidecarId == self.SidecarId {
		return Id{}, 0, fmt.Errorf("%w: a removal of no other device", ErrLetInInvalid)
	}
	if err := self.CheckPresence(statement.signed, statement.purpose, now); err != nil {
		return Id{}, 0, err
	}
	return sidecarId, statement.at, nil
}

// What signedBytes does to a presence key: the key that the device registers for itself, or the id of one that it revokes,
// which can be of another device of its person's. While it has a live one, that one countersigns.
func (self *LetInDevice) VerifyKey(signedBytes []byte, now time.Time) (registered *bridge.KeyRow, revokedKeyId []byte, returnErr error) {
	opened, err := self.openStatement(signedBytes)
	if err != nil {
		return nil, nil, err
	}
	switch statement := opened.body.(type) {
	case *protocol.KeyRegister:
		keyAlg, err := presenceSignedKeyAlg(statement.GetAlg())
		if err != nil || statement.GetPurpose() != bridge.KeyPurpose_KEY_PURPOSE_PRESENCE ||
			len(statement.GetKeyId()) == 0 || configKeyIdMaxByteCount < len(statement.GetKeyId()) || statement.GetNotAfter() <= now.UnixMilli() {
			return nil, nil, fmt.Errorf("%w: no presence key", ErrLetInInvalid)
		}
		if err := bridge.CheckPresencePublicKey(keyAlg, statement.GetPublicKey()); err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrLetInInvalid, err)
		}
		verify := VerifyPresenceRegistration
		if self.Browser {
			verify = VerifyBrowserPresenceRegistration
		}
		if err := verify(statement, opened.signed); err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrLetInInvalid, err)
		}
		registered = &bridge.KeyRow{
			KeyId:     bytes.Clone(statement.GetKeyId()),
			MemberId:  bytes.Clone(statement.GetMemberId()),
			Alg:       statement.GetAlg(),
			PublicKey: bytes.Clone(statement.GetPublicKey()),
			Purpose:   statement.GetPurpose(),
			Signer:    self.SidecarId.Bytes(),
			NotAfter:  statement.GetNotAfter(),
		}
		if len(self.liveKeys(now)) == 0 {
			// a first one has nothing to be confirmed by but its own proof
			return registered, nil, nil
		}
	case *protocol.KeyRevoke:
		revokedKeyId = bytes.Clone(statement.GetKeyId())
	default:
		return nil, nil, fmt.Errorf("%w: %s is about no key", ErrLetInInvalid, opened.signedType)
	}
	if err := self.CheckPresence(opened.signed, opened.purpose, now); err != nil {
		return nil, nil, err
	}
	return registered, revokedKeyId, nil
}

// Checks statement as ConfigState.VerifyMemberAct does, where api holds no log to ask: signed by this device, confirmed by a
// presence key of it, about expected.Subject and nothing else, and in time. Whether the person may do it is the caller's
// to ask. Answers the statement's id, which the caller takes once.
func (self *LetInDevice) VerifyMemberAct(statement []byte, expected *MemberActExpectation) ([sha256.Size]byte, error) {
	none := [sha256.Size]byte{}
	signerId, signed, err := checkMemberAct(statement, self.IdentityPublicKey, expected)
	if err != nil {
		return none, err
	}
	if signerId != self.SidecarId || expected.NetworkId != self.NetworkId {
		return none, ErrMemberActDevice
	}
	if err := self.CheckPresence(signed, MemberActPurpose, expected.Now); err != nil {
		return none, fmt.Errorf("%w: %w", ErrMemberActPresence, err)
	}
	return memberActId(signed), nil
}
