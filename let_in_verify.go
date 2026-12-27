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

// Whom a statement lets in.
type LetInAdmission struct {
	SidecarId         Id
	MemberId          Id
	IdentityPublicKey []byte
	Browser           bool
}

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
func (self *LetInDevice) openStatement(signedBytes []byte) (*bridge.Signed, bridge.SignedType, proto.Message, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		return nil, 0, nil, fmt.Errorf("%w: %w", ErrLetInInvalid, err)
	}
	signedType := bridge.SignedType(signed.GetType())
	if len(signed.GetKeyId()) != 0 || !bytes.Equal(signed.GetSignerId(), self.SidecarId.Bytes()) {
		return nil, 0, nil, fmt.Errorf("%w: another signer", ErrLetInInvalid)
	}
	if err := bridge.VerifySigned(signed, bridge.SignedPurposeAuthority, signedType, bridge.SignedKeyAlgDouble, self.IdentityPublicKey); err != nil {
		return nil, 0, nil, fmt.Errorf("%w: %w", ErrLetInInvalid, err)
	}
	body, err := ParseConfigStatement(bridge.SignedPurposeAuthority, signedType, signed.GetBody())
	if err != nil {
		return nil, 0, nil, fmt.Errorf("%w: %w", ErrLetInInvalid, err)
	}
	headed, ok := body.(configHeaderMessage)
	if !ok || !bytes.Equal(headed.GetHeader().GetNetworkId(), self.NetworkId.Bytes()) {
		return nil, 0, nil, fmt.Errorf("%w: another network", ErrLetInInvalid)
	}
	return signed, signedType, body, nil
}

// Whom signedBytes lets in: the device's own SidecarAdmit of another, its AuthorityProposal that carries one, or its
// AuthorityCosign of proposalBytes, which carries one and which anybody may have signed. Whether the network's threshold
// was reached is what the device says by handing it in; it does so only once its log shows the other let in. A device of a
// person's own alone, never a tagged or an ephemeral one.
func (self *LetInDevice) VerifyAdmission(signedBytes []byte, proposalBytes []byte, now time.Time) (*LetInAdmission, error) {
	signed, signedType, body, err := self.openStatement(signedBytes)
	if err != nil {
		return nil, err
	}
	if cosign, ok := body.(*protocol.AuthorityCosign); ok {
		proposalId, err := ProposalId(proposalBytes)
		if err != nil || !bytes.Equal(cosign.GetProposalId(), proposalId[:]) {
			return nil, fmt.Errorf("%w: a cosign of another proposal", ErrLetInInvalid)
		}
		proposed := &bridge.Signed{}
		if err := proto.Unmarshal(proposalBytes, proposed); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrLetInInvalid, err)
		}
		signedType = bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL
		if body, err = ParseConfigStatement(bridge.SignedPurposeAuthority, signedType, proposed.GetBody()); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrLetInInvalid, err)
		}
	}
	if proposal, ok := body.(*protocol.AuthorityProposal); ok {
		signedType = bridge.SignedType(proposal.GetStatementType())
		if signedType != bridge.SignedType_SIGNED_SIDECAR_ADMIT {
			return nil, fmt.Errorf("%w: a proposal of %s", ErrLetInInvalid, signedType)
		}
		// the log judges a proposed statement's own header no more than this does
		if body, err = ParseConfigStatement(bridge.SignedPurposeAuthority, signedType, proposal.GetStatement()); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrLetInInvalid, err)
		}
	}
	admit, ok := body.(*protocol.SidecarAdmit)
	if !ok {
		return nil, fmt.Errorf("%w: %s lets nobody in", ErrLetInInvalid, signedType)
	}
	admission, err := configSidecarAdmission(admit)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLetInInvalid, err)
	}
	if !bytes.Equal(admit.GetNetworkId(), self.NetworkId.Bytes()) {
		return nil, fmt.Errorf("%w: another network", ErrLetInInvalid)
	}
	if admission.tagged || admission.ephemeral || admission.sidecarId == self.SidecarId {
		return nil, fmt.Errorf("%w: no other device of a person's", ErrLetInInvalid)
	}
	if err := self.CheckPresence(signed, bridge.SignedPurposeAuthority, now); err != nil {
		return nil, err
	}
	return &LetInAdmission{
		SidecarId:         admission.sidecarId,
		MemberId:          admission.memberId,
		IdentityPublicKey: bytes.Clone(admit.GetIdentityPublicKey()),
		Browser:           admit.GetCapabilities()&configCapabilityBrowser != 0,
	}, nil
}

// What signedBytes does to a presence key: the key that the device registers for itself, or the id of one that it revokes,
// which can be of another device of its person's. While it has a live one, that one countersigns.
func (self *LetInDevice) VerifyKey(signedBytes []byte, now time.Time) (registered *bridge.KeyRow, revokedKeyId []byte, returnErr error) {
	signed, signedType, body, err := self.openStatement(signedBytes)
	if err != nil {
		return nil, nil, err
	}
	switch statement := body.(type) {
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
		if err := verify(statement, signed); err != nil {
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
		return nil, nil, fmt.Errorf("%w: %s is about no key", ErrLetInInvalid, signedType)
	}
	if err := self.CheckPresence(signed, bridge.SignedPurposeAuthority, now); err != nil {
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
