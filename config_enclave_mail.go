// The yes to the network's mail in one enclave (DESIGN-COMPUTE §11.10; owner decision 1543), a file of the config family as
// config_enclave.go is. The IndexerSet by which an Owner or Admin makes an enclave the network's mail indexer is itself the
// grant: with its services in sealed_mail_services, the enclave that it names, and nothing else, holds at every reader
//
//	listen   on smtp/25/mx, the network's own receiver's socket, and so the mail edge's streams, a receiver key's record in
//	         dns and the reserved MTA-STS name, which all stand on that listen
//	mailcfg  read of the network's own, with which it finds who an address is; never a Team scope's (QD-1107)
//	deposit  into each member's mailbox and vault. It reads neither: a member's saved mail stays that member's own yes
//	         (enclave_indexer_grant.go)
//
//	who      the unrevoked admissions under the enclave's own tag, which its Owners and Admins claimed and admit one by one
//	         (checkEnclaveAdmission): so a restart, which is a new admission of the same enclave, goes on with it, and both
//	         hold it while one hands over to the next. Another enclave, one that nobody named, an agents' enclave and a device
//	         that is no enclave hold nothing by it
//	until    the designation is retired, or replaced by one without the mail, or the admission is revoked, parked, suspended
//	         or past its not_after: at that entry or time, as for any admission. An entry that takes the designation back
//	         shrinks mailcfg's key holders (configAdvanceShrinks), so its next generation is closed to the enclave
//	clear    the services are sealed, and api and the gates open none, so the yes is said in the clear by the field that
//	         they stand in. That the enclave receives the network's mail shows at the mail edge anyway, whose streams it
//	         takes
//	feature  enclave_mail (AuthFeatureEnclaveMail). Such an IndexerSet is refused before the base that turns it on, by
//	         every reader: by one that knows the field for the feature, by one from before it as a designation of no
//	         service, since it keeps the field as unknown. In any other form the field counts for nothing at either. One
//	         without it, from before or after, gives no right to mail, as it never did
//
// The rules are the state's own. No row, base or compile holds them: AclState makes them from the designation's row and the
// repos of the same state, and puts them after the rows' rules, so that every check of a listen, a read and a deposit, on a
// device as at a gate, finds them where it finds the others. When a Team's mail begins to come in (24 hours after the
// designation) and under which mail mode is the enclave's to hold (EnclaveIndexerServingGate): the mode stands in the head,
// which the gates don't read.

package sidecar

import (
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Registers the feature under which the network's mail is granted to one enclave, so that a reader without it refuses such a
// statement.
func init() {
	registerAuthFeature(AuthFeatureEnclaveMail, nil)
}

// Whether an IndexerSet gives the enclave that it names the network's mail, under the feature: it stands, names an enclave,
// and has its services in sealed_mail_services alone. In every other form that field counts for nothing.
func configDesignationGivesMail(designation *protocol.IndexerSet) bool {
	return len(designation.GetEnclaveId()) != 0 && !designation.GetRetire() && len(designation.GetSealedServices()) == 0 &&
		len(designation.GetSealedMailServices()) != 0
}

// What a view that knows the designations answers of the enclave that receives the network's mail (ConfigState's); a view
// that doesn't answer has none.
type aclMailEnclaveView interface {
	// its own tag's atom, false for none
	aclMailEnclave() (Id, bool)
}

// The tag of the enclave whose standing designation gives it the network's mail, under the Owners' and Admins' claim. Only
// one stands (configCheckEnclaveIndexerSet). A replay of the records alone, where a second may beside one that it doubts,
// gives it to none: no statement's rule rests on a right of the enclave's, and a replay holds nobody to when a repo lost a
// holder (configLogRepos).
func (self *ConfigState) aclMailEnclave() (Id, bool) {
	if self.unrecorded != nil || !self.AuthFeatureOn(AuthFeatureEnclaves|AuthFeatureEnclaveMail) {
		return Id{}, false
	}
	for _, key := range self.indexerKeys() {
		if key.enclaveId == (Id{}) || !self.indexers[key].GetMail() {
			continue
		}
		if tagId := EnclaveIdTagAtom(key.enclaveId); self.tagClaims[tagId].GetAdmins() {
			return tagId, true
		}
	}
	return Id{}, false
}

// Whether the enclave's designation stands, whether or not a computer of it does.
func (self *ConfigState) enclaveIndexerNamed(enclaveId Id) bool {
	return self.indexers[configIndexerKey{enclaveId: enclaveId, scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK}] != nil
}

// Whether a computer of the enclave was ever let in, revoked ones too, but for exceptId.
func (self *ConfigState) enclaveEverLetIn(enclaveId Id, exceptId Id) bool {
	tagId := EnclaveIdTagAtom(enclaveId)
	for sidecarId, row := range self.sidecars {
		if admission, ok := ConfigRowEnclaveAdmission(row); ok && admission.EnclaveTagId == tagId && sidecarId != exceptId {
			return true
		}
	}
	return false
}

// The rules that the mail enclave's incarnations hold at this state, none where the network has no such enclave. They name
// no atom in their src: indexSidecars gives them to the incarnations themselves.
func (self *AclState) mailEnclaveRules() []*protocol.AclRule {
	view, ok := self.view.(aclMailEnclaveView)
	if !ok {
		return nil
	}
	tagId, stands := view.aclMailEnclave()
	if !stands {
		return nil
	}
	self.mailEnclaveTagId = tagId
	rules := aclKindRules(nil, self.rows.GetRepos())
	rules = append(rules, &protocol.AclRule{
		Targets: []*protocol.AclTarget{{PublicName: aclMailReceiverName}},
		Actions: []uint32{uint32(protocol.AclAction_ACL_ACTION_LISTEN)},
	})
	for _, rule := range rules {
		rule.SrcAtoms = nil
		rule.RuleId = aclConstantRuleId("urnetwork-sidecar-v1/acl-mail-enclave-rule", rule.GetActions()[0]).Bytes()
	}
	return rules
}

// Whether the sidecar is an incarnation of the enclave that receives the network's mail, by its own admission. Whether it
// stands is hardDeny's.
func (self *AclState) mailEnclaveIncarnation(sidecar *aclSidecarState) bool {
	if self.mailEnclaveTagId == (Id{}) {
		return false
	}
	admission, ok := ConfigRowEnclaveAdmission(sidecar.facts.Row)
	return ok && !admission.Agents && admission.EnclaveTagId == self.mailEnclaveTagId
}

// Whether the network's mail stands with another enclave, or with none, at the state being built than at before. An
// incarnation then loses mailcfg though no admission and no rule in the rows changed.
func configMailEnclaveChanged(before *ConfigState, next *configStateBuilder) bool {
	if !next.indexersOwned && !next.tagClaimsOwned {
		return false
	}
	beforeTagId, stood := before.aclMailEnclave()
	tagId, stands := next.state.aclMailEnclave()
	return stood != stands || beforeTagId != tagId
}

// Whether a base's row holds mail in the one form that an entry gives it: beside an enclave_id.
func configIndexerRowMailFits(row *bridge.IndexerRow) bool {
	return !row.GetMail() || len(row.GetEnclaveId()) != 0
}
