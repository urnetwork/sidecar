//go:build !ios_extension

// Whose sidecar an enrolled identity is, and who may go on with it (§5.5, §5.6, §5.8). A team is one network of
// several people, and a re-enrollment or a re-pair keeps the identity: its keys, its sidecar_id and with them that
// person's mail, sessions and signature. So the network alone never says who may bind the next generation. The client
// tokens do, the one bound now and the new one, each naming the member it acts as (§7.5):
//
//	a member     only the same member. A personal network's owner keeps the user_id as member_id when the network
//	             becomes a team in place (owner decisions 920, 934), so that owner's device goes on under either claim
//	a tag        a tagged client is the network's, not a member's (owner decision 83), and in a team its token names
//	             the owner of record and no member: another admin's tagged key goes on with a tagged sidecar
//	any other    refused: a member's and a tagged one, and a token that names nobody
//
// A start over keeps no identity, but it retires one and its new enrollment removes that one's files, so it asks the same
// (identity_start_over.go). The keychain with the token is lost then, and sidecar.json says beside it whose it was; one
// that names nobody is the sign-in's whose own client it was enrolled under, and nobody else's.
//
// Pair, the host's child and page enrollments and Enroll all ask it, and so does the journal's resume before it posts a
// candidate. An app asks the same of its own sign-in, by SidecarTokenMemberId and SidecarEnrollment.MemberId. The
// tokens are read unverified: api verified the bound one at its binding and verifies the new one at the bind, where its
// owner rows are held to the same rule.

package sidecar

import (
	"errors"
)

// The identity enrolled here is another member's than the new client's, or one of the two is not known. Nothing of it
// changed, and a client minted for the refused act was removed, best effort.
var ErrSidecarOtherMember = errors.New("this sidecar belongs to another member of the network")

// The member a network or client token acts as, read unverified: its member_id, or in a personal network its user_id.
// A team's tagged client names the owner of record, whom nobody signs in as.
func SidecarTokenMemberId(byJwt string) (Id, bool) {
	return sidecarJwtRecoveryMemberId(byJwt)
}

// Whether byJwt names a membership of its own, as every untagged client's minted in a team does.
func sidecarTokenNamesMembership(byJwt string) bool {
	_, ok := parseSidecarJwt(byJwt).claims["member_id"]
	return ok
}

// The member the client token kept in secrets acts as: whose sidecar this is. False for a token that names nobody or
// another network's, and for none.
func sidecarBoundMemberId(secrets SidecarSecrets, networkId Id) (memberId Id, ok bool, err error) {
	byJwt, err := loadSidecarByJwt(secrets)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return Id{}, false, nil
	}
	if err != nil {
		return Id{}, false, err
	}
	memberId, ok = sidecarClientMemberId(byJwt, networkId)
	return memberId, ok, nil
}

// The member byJwt, a client token of networkId, acts as. False for another network's and for one that names nobody.
func sidecarClientMemberId(byJwt string, networkId Id) (Id, bool) {
	if boundNetworkId, _, ok := sidecarJwtClient(byJwt); !ok || boundNetworkId != networkId {
		return Id{}, false
	}
	return SidecarTokenMemberId(byJwt)
}

// Whose a sidecar is.
type sidecarIdentityOwner struct {
	sidecarId Id
	// zero where nothing names one
	memberId Id
	// the device client a child was enrolled under, read only where no token can be
	parentClientId Id
}

// Whether signIn's person is this owner: the same member, or for a sidecar that names nobody the sign-in whose own client
// it was enrolled under, which is one person's. Every rule about whose a sidecar is asks this.
func (self sidecarIdentityOwner) isPersonOf(signIn SidecarSignIn) bool {
	if signIn.MemberId == (Id{}) {
		return false
	}
	if self.memberId != (Id{}) {
		return self.memberId == signIn.MemberId
	}
	return signIn.ClientId != (Id{}) && self.parentClientId == signIn.ClientId
}

// The owner of networkId's sidecar as sidecar.json names it, which no lock or loss of the keychain hides: the enrolled
// one's, or that of a start over which waits for its new device. False for neither.
func (self *SidecarInstance) recordedOwner(networkId Id) (sidecarIdentityOwner, bool) {
	document := self.currentDocument()
	if document == nil {
		return sidecarIdentityOwner{}, false
	}
	for _, record := range document.NetworkRecords {
		if record.NetworkId == networkId {
			return sidecarIdentityOwner{sidecarId: record.SidecarId, memberId: record.MemberId, parentClientId: record.ParentClientId}, true
		}
	}
	if document.awaitsNewDevice(networkId) {
		retained := document.RetainedNetworks[document.retainedNetworkIndex(networkId)]
		return sidecarIdentityOwner{sidecarId: retained.OldSidecarId, memberId: retained.MemberId}, true
	}
	return sidecarIdentityOwner{}, false
}

// The owner a new client of networkId has to match: the bound client token's, or while a start over waits for its new
// device, the receipt's. False where there is neither; the keychain's own error where it does not open.
func (self *Sidecar) continuedOwner(networkId Id) (sidecarIdentityOwner, bool, error) {
	if self.instance.startOverPending(networkId) {
		// the live tree holds at most an interrupted enrollment
		owner, ok := self.instance.recordedOwner(networkId)
		return owner, ok, nil
	}
	secrets := self.instance.secrets(networkId, sidecarCoreSecretsNamespace)
	record, err := loadSidecarIdentity(secrets)
	if errors.Is(err, ErrSidecarNoIdentity) {
		return sidecarIdentityOwner{}, false, nil
	}
	if err != nil {
		return sidecarIdentityOwner{}, false, err
	}
	record.keys.erase()
	memberId, _, err := sidecarBoundMemberId(secrets, networkId)
	if err != nil {
		return sidecarIdentityOwner{}, false, err
	}
	return sidecarIdentityOwner{sidecarId: record.identity.SidecarId, memberId: memberId}, true, nil
}

// Whether the client of byJwt may go on with networkId's sidecar here: nil, or ErrSidecarOtherMember. nil where there is
// none, since a first enrollment goes on with nobody's; the keychain's own error where it does not open. Called under
// enrollLock, before anything is resumed, created or bound.
func (self *Sidecar) checkSameMember(networkId Id, byJwt string, operation sidecarBindingOperation) error {
	memberId, _ := SidecarTokenMemberId(byJwt)
	return self.checkContinues(networkId, memberId, operation == bindingAuthKey && !sidecarTokenNamesMembership(byJwt))
}

// checkSameMember for a member known without a token, as a host's own sign-in names it, zero for none. unnamed is an auth
// key's client that names no membership: in a team a tagged one's.
func (self *Sidecar) checkContinues(networkId Id, memberId Id, unnamed bool) error {
	owner, ok, err := self.continuedOwner(networkId)
	if err != nil || !ok {
		return err
	}
	if owner.isPersonOf(SidecarSignIn{MemberId: memberId}) {
		return nil
	}
	// A server enrolled before its network became a team names that owner still. Its own admission says what it is.
	if unnamed && memberId != (Id{}) && owner.memberId != (Id{}) && self.admittedTagged(owner.sidecarId) {
		return nil
	}
	return ErrSidecarOtherMember
}

// Whether the verified log admits sidecarId under a tag. False with no log followed: nothing says so.
func (self *Sidecar) admittedTagged(sidecarId Id) bool {
	authority := self.authority()
	if authority == nil {
		return false
	}
	admission := authority.Admission(sidecarId)
	return admission != nil && 0 < len(admission.TagIds)
}
