// The config log's enclave rules (DESIGN-COMPUTE §11.4, §11.10, §12.5, §16.6; R-ENC-11, D-ENC-1, D-ENC-11, D-ENC-16,
// IC-23; Appendix D's §3.6, §7.7, §7.9 rows; ENC-M14-03), a file of the config family, since every reader of the log,
// the page Worker's included, judges them alike, and no compute surface: each called from the shared config files by a
// small hook and
// each judged only under the network's enclaves feature at the entry's position (R2-02): before the base that turns
// it on every reader refuses these entries alike (ConfigState.RequireAuthFeature), as a reader from before the feature
// refuses them as a shape it does not read, and a reader without the feature holds at that base. This file registers
// the feature (QD-1890), after the reader audit its init names, so a network's first head turns it on (QD-1672) and a
// base turning it on applies at every reader of this build.
//
//	tags          tag:enclave and tag:enclave-<id> take derived atoms, AclDerivedAtom of kind 7 over nothing and over
//	              the enclave's 16-byte id (EnclaveTagAtom, EnclaveIdTagAtom), so a sponsor's device names them with no
//	              config writer's save, and every reader, api included, knows tag:enclave's atom: an admission naming
//	              it is an enclave's, and its one other tag, which no tagOwners row governs, is the enclave's own
//	              (QD-1531, question enc-m14-01-enclave-tag-atoms)
//	bit 3         capability bit 3 on a SidecarAdmit naming a member beside exactly those two tags: never read_only,
//	              invited or ephemeral, a not_after to come; signed by a config_signer device of that member (§16.6:
//	              untagged, consented, neither read_only, ephemeral nor suspended, no bit 3), with an Owner's or Admin's
//	              device beside it where self_admit is off, and never the AdminSet's k of n whatever the member's role
//	indexer       the network's indexer enclave's admission: those two tags, no member and no capability bit, by an
//	              Owner's or Admin's device, the incarnation consented for no one (Q-ENC-13)
//	claim         tag:enclave-<id> is claimed by its first admission (TagClaimRow): for an agents' enclave its member,
//	              for the indexer the network's Owners and Admins; a later admission under it is refused unless it is
//	              an enclave admission of the same claim, and any other admission naming tag:enclave or a claimed tag is
//	              refused, so a grant written to the tag reaches only incarnations its owner admitted (D-ENC-11)
//	sponsor       a SponsorSet naming a bit-3 incarnation is refused; a member's MemberRevoke revokes their bit-3
//	              incarnations with their devices (configEnclaveIncarnationsOf); and a bit-3 incarnation lost without
//	              its own SidecarRevoke is revoked by a config_signer device of its sponsor (§11.4's End row)
//	indexer set   IndexerSet.enclave_id, sidecar_id empty: network scope alone, one Owner's or Admin's device, at most
//	              one enclave designation standing unretired (a second refused while it stands, the same enclave's
//	              taking its place), its row keeping the enclave and the entry's time; readers resolve it to the
//	              running incarnation (ConfigState.EnclaveIndexer), an incarnation's revocation ending nothing
//	ssh keys      KeyRegister purpose ssh: an ssh-ed25519 key the sidecar it is for registers under its own identity key,
//	              its row naming that sidecar as signer, member_id its admission's member (a bit-3 incarnation's
//	              sponsor) or none for a tagged sidecar; revoked by that sidecar, or by whoever may revoke it. A bit-3
//	              incarnation files no other KeyRegister or KeyRevoke (config_keys.go's approval-capable rule)
//
// The predicates read from rows (config_signer and the rest) are CACL's (acl_compute_predicates.go, config_authority.go),
// which these rules call and never redefine; bit-3 rows' reading as their sponsor's devices (evs_member, the leaves
// rule) is CACL-M14-01's. Nothing here creates, derives or unwraps a key, and nothing linearizes. On every leg: root Id,
// no connect type.

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	_ "embed"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The derived-atom kind of the enclave tags, beside acl_statement_subject.go's kinds (QD-1531).
const AclDerivedAtomEnclaveTag byte = 7

// tag:enclave's atom, which every enclave admission names.
func EnclaveTagAtom() Id {
	return AclDerivedAtom(AclDerivedAtomEnclaveTag, nil)
}

// tag:enclave-<id>'s atom.
func EnclaveIdTagAtom(enclaveId Id) Id {
	return AclDerivedAtom(AclDerivedAtomEnclaveTag, enclaveId.Bytes())
}

// Capability bit 3 (§11.4).
const configCapabilityEnclave = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE)

// Whether the row's capabilities are an agents' enclave's: bit 3, and beside it bit 4 alone, persistent_disk, which
// every enclave in a person's own cloud has (D-ENC-19).
func configRowAgentsShape(row *bridge.SidecarRow) bool {
	return row.GetCapabilities()&^configCapabilityPersistentDisk == configCapabilityEnclave
}

// The create rule for a document-free network (DESIGN-COMPUTE §16.5,
// QD-2124). The compiler requires both enclaves and compute_policy.
// SSH access and tag claims require independent sponsor checks.
//
//go:embed acl_compute_implicit_enclaves.hujson
var aclImplicitEnclaves []byte

// Register the enclaves reader (QD-1890) and its pre-release create
// rule. Every reader judges the same entries at the same positions.
//
//	api       its verifier is server's ConfigSequencer over ConfigLog, its base check configCheckBaseAuthFeatures, and
//	          its compiler and exchange read the same rows (AclGateSnapshot), an agents' enclave's incarnation reading
//	          there as no member's device (AclState's valid row names a member or tags), so it is issued no member token
//	gates     evs, gkm, sockets, dns and the broker load the log rows-only (NewConfigLogRowsOnly, AclGateCache), whose
//	          bases carry the tag claims, the enclave designations and the ssh keys (configLoadRows), and whose tails
//	          re-apply these rules; the broker states its own feature set (computeservice.ComputeFeaturesImplemented)
//	          and refuses a bit-3 caller by name
//	evs       a DROP by a bit-3 signer is refused (evsservice/check_drop.go); evs_member and auto_capable are CACL's
//	mxedge    reads no authorization log: it routes by SNI to the receivers' listeners
//
// Readers resolve an enclave designation only through EnclaveIndexer: Indexers and StoreIndexer skip it, its row
// naming no sidecar, so mail, search and the mirrors keep their receivers until ENC's indexer readers land. Every key
// reader reads a key by its purpose, so a purpose-ssh row is no presence or sshsig key.
func init() {
	registerAuthFeature(AuthFeatureEnclaves, aclImplicitEnclaves)
}

// Whether an admission carries capability bit 3.
func configAdmitEnclave(admit *protocol.SidecarAdmit) bool {
	return admit.GetCapabilities()&configCapabilityEnclave != 0
}

// What an enclave admission names: its kind, its sponsor where it carries bit 3, and its own tag.
type ConfigEnclaveAdmission struct {
	// Bit 3: an agents' enclave's incarnation, its sponsor's device. False: the network's indexer enclave's.
	Agents bool
	// The sponsor an agents' enclave's admission names beside its tags.
	MemberId Id
	// tag:enclave-<id>'s atom.
	EnclaveTagId Id
}

// The enclave admission an admission's ids name, false for one that names no tag:enclave: exactly tag:enclave and one
// other tag, the enclave's own; a member beside them only with bit 3, and bit 3 only beside them. An admission naming
// tag:enclave in any other shape is refused (ErrConfigRule).
func configEnclaveAdmission(admission *configAdmission, capabilities uint32) (*ConfigEnclaveAdmission, bool, error) {
	enclaveTag := EnclaveTagAtom()
	if !slices.Contains(admission.tagIds, enclaveTag) {
		if capabilities&configCapabilityEnclave != 0 {
			return nil, false, fmt.Errorf("%w: bit 3 on an admission naming no tag:enclave", ErrConfigRule)
		}
		return nil, false, nil
	}
	if len(admission.tagIds) != 2 {
		return nil, false, fmt.Errorf("%w: an enclave admission names tag:enclave and its own tag alone", ErrConfigRule)
	}
	own := admission.tagIds[0]
	if own == enclaveTag {
		own = admission.tagIds[1]
	}
	if own == enclaveTag {
		return nil, false, fmt.Errorf("%w: tag:enclave is no enclave's own tag", ErrConfigRule)
	}
	enclave := &ConfigEnclaveAdmission{Agents: capabilities&configCapabilityEnclave != 0, EnclaveTagId: own}
	switch {
	case enclave.Agents && admission.memberId == (Id{}):
		return nil, false, fmt.Errorf("%w: bit 3 names its sponsor beside its tags", ErrConfigRule)
	case !enclave.Agents && admission.memberId != (Id{}):
		return nil, false, fmt.Errorf("%w: a member beside tags without bit 3", ErrConfigRule)
	}
	enclave.MemberId = admission.memberId
	return enclave, true, nil
}

// The enclave admission a row names, false for a row of no enclave: what CACL-M14-01 reads to take a bit-3 row as its
// sponsor's device.
func ConfigRowEnclaveAdmission(row *bridge.SidecarRow) (*ConfigEnclaveAdmission, bool) {
	if row == nil {
		return nil, false
	}
	admission := &configAdmission{tagged: true}
	if memberId, err := IdFromBytes(row.GetMemberId()); err == nil && configRowEnclave(row) {
		admission.memberId = memberId
	}
	for _, tagBytes := range row.GetTagIds() {
		tagId, err := IdFromBytes(tagBytes)
		if err != nil {
			return nil, false
		}
		admission.tagIds = append(admission.tagIds, tagId)
	}
	enclave, ok, err := configEnclaveAdmission(admission, row.GetCapabilities())
	if err != nil || !ok {
		return nil, false
	}
	return enclave, true
}

// The agents' enclave's incarnations admitted under its own tag, enclaveTagId, revoked tombstones included, whose
// admission interval reached past sinceMs, in id order: whose calls its own budget counts together (DESIGN-COMPUTE §9.4).
func (self *ConfigState) AgentsEnclaveIncarnationIds(enclaveTagId Id, sinceMs int64) []Id {
	ids := []Id{}
	for sidecarId, row := range self.sidecars {
		if row.GetNotAfter() <= sinceMs {
			continue
		}
		enclave, ok := ConfigRowEnclaveAdmission(row)
		if ok && enclave.Agents && enclave.EnclaveTagId == enclaveTagId {
			ids = append(ids, sidecarId)
		}
	}
	slices.SortFunc(ids, Id.Cmp)
	return ids
}

// Whether an admission names tag:enclave or a tag an enclave admission claimed, so the enclave rules judge it.
func (self *ConfigState) configNamesEnclaveTag(admission *configAdmission) bool {
	enclaveTag := EnclaveTagAtom()
	for _, tagId := range admission.tagIds {
		if tagId == enclaveTag || self.tagClaims[tagId] != nil {
			return true
		}
	}
	return false
}

// A SidecarAdmit the enclave rules judge (configCheckSidecarAdmit's hook): one with bit 3 or naming tag:enclave or a
// claimed tag. Under the enclaves feature, an agents' or the indexer's enclave admission in its shape, by its signers,
// under its tag's claim; else refused. Returns the signer the row keeps: the sponsor's device, or the admitting Owner's
// or Admin's.
func (self *ConfigState) checkEnclaveAdmission(statement *configStatement, admit *protocol.SidecarAdmit, admission *configAdmission) (ConfigSigner, error) {
	if err := self.RequireAuthFeature(AuthFeatureEnclaves, statement.n); err != nil {
		return ConfigSigner{}, err
	}
	enclave, ok, err := configEnclaveAdmission(admission, admit.GetCapabilities())
	if err != nil {
		return ConfigSigner{}, err
	}
	if !ok {
		return ConfigSigner{}, fmt.Errorf("%w: an admission under a claimed enclave tag that names no tag:enclave", ErrConfigRule)
	}
	// bit 4, persistent_disk, rides beside either shape under this feature's hold (Enclave admissions; owner decisions
	// 816, 817), and nowhere else (config_admit.go)
	known := configKnownCapabilities | configCapabilityEnclave | configCapabilityPersistentDisk
	shape := admit.GetCapabilities() &^ configCapabilityPersistentDisk
	switch {
	case admission.ephemeral:
		return ConfigSigner{}, fmt.Errorf("%w: an enclave's incarnation is never ephemeral", ErrConfigRule)
	case admit.GetNotAfter() <= statement.timeMs:
		return ConfigSigner{}, fmt.Errorf("%w: an enclave's admission needs a not_after to come", ErrConfigRule)
	case admit.GetCapabilities()&^known != 0:
		return ConfigSigner{}, fmt.Errorf("%w: unknown capability bits %#x", ErrConfigRule, admit.GetCapabilities()&^known)
	case enclave.Agents && shape != configCapabilityEnclave:
		return ConfigSigner{}, fmt.Errorf("%w: an agents' enclave carries bit 3 alone, never read_only or invited", ErrConfigRule)
	case !enclave.Agents && shape != 0:
		return ConfigSigner{}, fmt.Errorf("%w: the indexer enclave's admission carries no capability bit but bit 4", ErrConfigRule)
	}
	acl, err := self.aclOf(statement.signers)
	if err != nil {
		return ConfigSigner{}, fmt.Errorf("%w: %w", ErrConfigRule, err)
	}
	if !self.tagUnowned(acl, enclave.EnclaveTagId) {
		// an enclave's own tag is a derived atom no tagOwners row governs (QD-1531): a table tag is no enclave's
		return ConfigSigner{}, fmt.Errorf("%w: a tag a tagOwners row governs is no enclave's own tag", ErrConfigRule)
	}
	for _, signer := range statement.signers {
		if signer.Kind != ConfigSignerSidecar {
			return ConfigSigner{}, fmt.Errorf("%w: an enclave is admitted by devices alone, never a Delegation or a recovery key", ErrConfigAuthority)
		}
	}
	claim := self.tagClaims[enclave.EnclaveTagId]
	notTarget := func(signerId Id) bool {
		return signerId != admission.sidecarId
	}
	if !enclave.Agents {
		// the indexer: an Owner's or Admin's device, under the Owners' and Admins' claim
		if claim != nil && !claim.GetAdmins() {
			return ConfigSigner{}, fmt.Errorf("%w: the tag is claimed by a member's enclave", ErrConfigAuthority)
		}
		signer, ok := self.anyMemberDevice(statement.signers, statement.timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
			return notTarget(signerId) && configRoleAdmitsMembers(role)
		})
		if !ok {
			return ConfigSigner{}, fmt.Errorf("%w: the indexer enclave's admission needs an Owner's or Admin's device", ErrConfigAuthority)
		}
		return signer, nil
	}

	// an agents' enclave: a config_signer device of its sponsor, under the sponsor's claim
	if self.members[enclave.MemberId] == nil {
		return ConfigSigner{}, fmt.Errorf("%w: an enclave admission naming one who is no member", ErrConfigRule)
	}
	if claim != nil && (claim.GetAdmins() || !bytes.Equal(claim.GetMemberId(), enclave.MemberId.Bytes())) {
		return ConfigSigner{}, fmt.Errorf("%w: the tag is claimed by another", ErrConfigAuthority)
	}
	sponsorSigner, ok := self.anyMemberDevice(statement.signers, statement.timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
		return notTarget(signerId) && memberId == enclave.MemberId && acl.logSigner(signerId, enclave.MemberId)
	})
	if !ok {
		return ConfigSigner{}, fmt.Errorf("%w: an agents' enclave is admitted by a config_signer device of its sponsor", ErrConfigAuthority)
	}
	if !self.SelfAdmit() {
		// an Owner's or Admin's device beside it, as for any new device of a member outside the AdminSet, whatever the
		// sponsor's role; never a k of n
		if _, ok := self.anyMemberDevice(statement.signers, statement.timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
			return notTarget(signerId) && signerId != sponsorSigner.SidecarId && configRoleAdmits(role)
		}); !ok {
			return ConfigSigner{}, fmt.Errorf("%w: self_admit is off: an Owner's or Admin's cosign joins the sponsor's", ErrConfigAuthority)
		}
	}
	return sponsorSigner, nil
}

// An enclave admission's effect beside configApplySidecarAdmit's row: a bit-3 row names its sponsor beside its tags and
// is live in no leaves rank, and its tag's first admission claims it.
func configApplyEnclaveAdmission(next *configStateBuilder, statement *configStatement, admission *configAdmission, row *bridge.SidecarRow) error {
	enclave, ok, err := configEnclaveAdmission(admission, row.GetCapabilities())
	if err != nil || !ok {
		return err
	}
	if enclave.Agents {
		row.MemberId = enclave.MemberId.Bytes()
	}
	if next.state.tagClaims[enclave.EnclaveTagId] != nil {
		return nil
	}
	claim := &bridge.TagClaimRow{TagId: enclave.EnclaveTagId.Bytes(), SidecarId: admission.sidecarId.Bytes(), At: statement.n}
	if enclave.Agents {
		claim.MemberId = enclave.MemberId.Bytes()
	} else {
		claim.Admins = true
	}
	next.putTagClaim(claim)
	return nil
}

// Whether a tagOwners row governs the tag: its atom row names owners.
func (self *AclState) tagOwned(tagId Id) bool {
	atomIndex, found := self.atomIndexes[tagId]
	if !found {
		return false
	}
	atomRow := self.atomRow(atomIndex)
	return atomRow != nil && 0 < len(atomRow.GetTagOwnerMemberIds())
}

// Whether signers revoke a bit-3 incarnation as its sponsor's: one of them a config_signer device of the member its row
// names, standing at timeMs (§11.4's End row: a lost incarnation revoked by its sponsor's next device online).
func (self *ConfigState) configEnclaveSponsorRevokes(signers []ConfigSigner, row *bridge.SidecarRow, timeMs int64) bool {
	if !configRowEnclave(row) {
		return false
	}
	memberId, err := IdFromBytes(row.GetMemberId())
	if err != nil {
		return false
	}
	acl, err := self.aclOf(signers)
	if err != nil {
		return false
	}
	_, ok := self.anyMemberDevice(signers, timeMs, func(signerId Id, signerMemberId Id, role bridge.MemberRole) bool {
		return signerMemberId == memberId && !bytes.Equal(signerId.Bytes(), row.GetSidecarId()) && acl.logSigner(signerId, memberId)
	})
	return ok
}

// Whether a BridgeEgress for subjectId, a claimed agents' enclave's tag, is its sponsor's to sign: one of statement's
// signers a config_signer device of the member the claim names, under the enclaves feature at the entry's position, so
// readers before the feature refuse it alike (DESIGN-COMPUTE §11.8: the enclave subject's BridgeEgress, which its
// sponsor files with ur enclave egress, ENC-M14-12). The claim stands for the sponsor as a tagOwners row naming them
// would (§11.4). The indexer enclave's claim, its Owners' and Admins', is any admin's already; an unclaimed tag, and a
// subject that is no enclave's tag, have no sponsor here.
func configEnclaveEgressSponsor(state *ConfigState, statement *configStatement, subjectId Id) bool {
	claim := state.tagClaims[subjectId]
	if claim == nil || len(claim.GetMemberId()) == 0 || state.RequireAuthFeature(AuthFeatureEnclaves, statement.n) != nil {
		return false
	}
	memberId, err := IdFromBytes(claim.GetMemberId())
	if err != nil {
		return false
	}
	acl, err := state.aclOf(statement.signers)
	if err != nil {
		return false
	}
	_, ok := state.anyMemberDevice(statement.signers, statement.timeMs, func(signerId Id, signerMemberId Id, role bridge.MemberRole) bool {
		return signerMemberId == memberId && acl.logSigner(signerId, memberId)
	})
	return ok
}

// The claim of an enclave tag at this state, nil for an unclaimed one. The caller must not change it.
func (self *ConfigState) EnclaveTagClaim(tagId Id) *bridge.TagClaimRow {
	return self.tagClaims[tagId]
}

// A member's bit-3 incarnations not yet revoked, which their MemberRevoke revokes with their devices (§11.4), in id
// order.
func configEnclaveIncarnationsOf(state *ConfigState, memberId Id) []Id {
	sidecarIds := []Id{}
	for sidecarId, row := range state.sidecars {
		if configRowEnclave(row) && row.GetRevokedAt() == 0 && bytes.Equal(row.GetMemberId(), memberId.Bytes()) {
			sidecarIds = append(sidecarIds, sidecarId)
		}
	}
	slices.SortFunc(sidecarIds, Id.Cmp)
	return sidecarIds
}

// The incarnations of the enclave whose tag is enclaveTagId, unrevoked, in admission order: what a reader resolves a
// name or a designation to (§11.4's What lasts row, §11.10's designation row).
func (self *ConfigState) EnclaveIncarnations(enclaveTagId Id) []Id {
	type incarnation struct {
		sidecarId  Id
		admittedAt uint64
	}
	incarnations := []incarnation{}
	tagBytes := enclaveTagId.Bytes()
	for sidecarId, row := range self.sidecars {
		if row.GetRevokedAt() != 0 || !slices.ContainsFunc(row.GetTagIds(), func(tagId []byte) bool { return bytes.Equal(tagId, tagBytes) }) {
			continue
		}
		incarnations = append(incarnations, incarnation{sidecarId: sidecarId, admittedAt: row.GetAdmittedAt()})
	}
	slices.SortFunc(incarnations, func(a incarnation, b incarnation) int {
		if a.admittedAt != b.admittedAt {
			if a.admittedAt < b.admittedAt {
				return -1
			}
			return 1
		}
		return a.sidecarId.Cmp(b.sidecarId)
	})
	sidecarIds := make([]Id, 0, len(incarnations))
	for _, entry := range incarnations {
		sidecarIds = append(sidecarIds, entry.sidecarId)
	}
	return sidecarIds
}

// An unrevoked incarnation of the network's indexer enclave, as its admission shows it.
type ConfigIndexerIncarnation struct {
	SidecarId Id
	// Neither parked, suspended nor past its not_after.
	Standing bool
	// Every device that signed the admission.
	SignerIds []Id
}

// The incarnations of enclaveId, unrevoked, in admission order, where it is an indexer enclave; none for an agents' one.
// Each is an Owner's or Admin's own signed act that names the role: the log takes such an admission only from their
// devices, never from a Delegation, a recovery key or the incarnation itself, and only under a tag that they claimed
// (checkEnclaveAdmission). It names the enclave, not which of its incarnations.
func (self *ConfigState) IndexerIncarnations(enclaveId Id, nowMs int64) ([]ConfigIndexerIncarnation, error) {
	tagId := EnclaveIdTagAtom(enclaveId)
	sidecarIds := self.EnclaveIncarnations(tagId)
	if claim := self.tagClaims[tagId]; len(sidecarIds) == 0 || claim == nil || !claim.GetAdmins() {
		return nil, nil
	}
	acl, err := self.Acl()
	if err != nil {
		return nil, err
	}
	incarnations := []ConfigIndexerIncarnation{}
	for _, sidecarId := range sidecarIds {
		row := self.sidecars[sidecarId]
		admission, ok := ConfigRowEnclaveAdmission(row)
		if !ok || admission.Agents || admission.EnclaveTagId != tagId {
			return nil, fmt.Errorf("%w: a row under an indexer enclave's tag that is no incarnation of it", ErrConfigRule)
		}
		_, standing := self.standingSidecar(sidecarId, nowMs)
		incarnation := ConfigIndexerIncarnation{SidecarId: sidecarId, Standing: standing && !acl.suspendNames(sidecarId)}
		for _, signer := range row.GetAdmissionSigners() {
			signerId, err := IdFromBytes(signer)
			if err != nil {
				return nil, fmt.Errorf("%w: an indexer enclave's admission signed by no device", ErrConfigRule)
			}
			incarnation.SignerIds = append(incarnation.SignerIds, signerId)
		}
		incarnations = append(incarnations, incarnation)
	}
	return incarnations, nil
}

// Whether the sidecar stands at nowMs: admitted, neither revoked, parked nor past its not_after, and no active Suspend
// stops it or its person.
func (self *ConfigState) SidecarStanding(sidecarId Id, nowMs int64) bool {
	_, standing := self.standingSidecar(sidecarId, nowMs)
	return standing && !self.Suspended(sidecarId)
}

// A SponsorSet naming a bit-3 incarnation (configCheckSponsorSet's hook): refused, so its access never passes to another
// member (§11.4). A bit-3 row exists only under the enclaves feature.
func configCheckEnclaveSponsorSet(row *bridge.SidecarRow) error {
	if configRowEnclave(row) {
		return fmt.Errorf("%w: a SponsorSet naming an agents' enclave's incarnation", ErrConfigRule)
	}
	return nil
}

// An IndexerSet naming an enclave (configCheckIndexerSet's hook): under the enclaves feature, an enclave id of 16 bytes
// and no sidecar_id, network scope, one Owner's or Admin's device, services unless it retires, and no other enclave's
// designation standing unretired.
func configCheckEnclaveIndexerSet(state *ConfigState, statement *configStatement) error {
	if err := state.RequireAuthFeature(AuthFeatureEnclaves, statement.n); err != nil {
		return err
	}
	designation := statement.body.(*protocol.IndexerSet)
	enclaveId, err := IdFromBytes(designation.GetEnclaveId())
	switch {
	case err != nil || enclaveId == (Id{}):
		return fmt.Errorf("%w: an enclave_id of %d bytes", ErrConfigRule, len(designation.GetEnclaveId()))
	case len(designation.GetSidecarId()) != 0:
		return fmt.Errorf("%w: a designation naming a sidecar and an enclave", ErrConfigRule)
	case designation.GetScope() != protocol.IndexerScope_INDEXER_SCOPE_NETWORK:
		return fmt.Errorf("%w: an enclave is designated at network scope alone", ErrConfigRule)
	case !designation.GetRetire() && len(designation.GetSealedServices()) == 0 && !configDesignationGivesMail(designation):
		return fmt.Errorf("%w: a designation of no service", ErrConfigRule)
	case designation.GetStore():
		// IndexerSet.store by enclave_id: its incarnations' bit-4 check is not built, so it is refused (config_indexer.go)
		return fmt.Errorf("%w: a store designation names the indexer enclave's admission, never its enclave_id", ErrConfigRule)
	case len(statement.signers) != 1 || statement.signers[0].Kind != ConfigSignerSidecar:
		return fmt.Errorf("%w: a designation takes one device's signature", ErrConfigSigner)
	}
	if configDesignationGivesMail(designation) {
		if err := state.RequireAuthFeature(AuthFeatureEnclaveMail, statement.n); err != nil {
			return err
		}
	}
	if _, ok := state.anyMemberDevice(statement.signers, statement.timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
		return configRoleAdmitsMembers(role)
	}); !ok {
		return fmt.Errorf("%w: an enclave's designation needs an Owner's or Admin's device", ErrConfigAuthority)
	}
	if !designation.GetRetire() {
		for key := range state.indexers {
			if key.enclaveId != (Id{}) && key.enclaveId != enclaveId && !state.designationDoubted(key) {
				return fmt.Errorf("%w: another enclave's designation stands unretired", ErrConfigRule)
			}
		}
	}
	return nil
}

// An IndexerSet naming an enclave's effect: its designation, keyed by the enclave, keeping the entry's time from which a
// Team's reception counts; or none once it retires.
func configApplyEnclaveIndexerSet(next *configStateBuilder, statement *configStatement) error {
	designation := statement.body.(*protocol.IndexerSet)
	enclaveId, err := IdFromBytes(designation.GetEnclaveId())
	if err != nil || len(statement.signers) == 0 {
		return fmt.Errorf("%w: a designation of no enclave", ErrConfigRule)
	}
	key := configIndexerKey{enclaveId: enclaveId, scope: designation.GetScope()}
	if designation.GetRetire() {
		next.putIndexer(key, nil)
		return nil
	}
	services, mail := designation.GetSealedServices(), configDesignationGivesMail(designation)
	if mail {
		services = designation.GetSealedMailServices()
	}
	next.putIndexer(key, &bridge.IndexerRow{
		Scope:          uint32(designation.GetScope()),
		Signer:         statement.signers[0].RowsSigner(),
		At:             statement.n,
		SealedServices: bytes.Clone(services),
		Nonce:          bytes.Clone(designation.GetHeader().GetNonce()),
		EnclaveId:      enclaveId.Bytes(),
		TimeMs:         statement.timeMs,
		Mail:           mail,
	})
	return nil
}

// The network's indexer enclave as one reader resolves it (§11.10's designation row).
type ConfigEnclaveIndexer struct {
	EnclaveId Id
	// Who designated it, its entry and that entry's time.
	Signer Id
	At     uint64
	TimeMs int64
	// IndexerServices sealed as for any designation (ConfigIndexer.OpenServices), under the network and its nonce.
	SealedServices []byte
	NetworkId      Id
	Nonce          []byte
	// Its unrevoked incarnations under the Owners' and Admins' claim, in admission order.
	Incarnations []Id
	// The running incarnation the designation resolves to, false for none: the newer of two once it receives, else the
	// one that serves on.
	Running    Id
	HasRunning bool
	// Whether reception has begun: at once in a network that is no Team, else from ReceptionMs.
	Receiving   bool
	ReceptionMs int64
}

// The designation as a ConfigIndexer, its subject the running incarnation, for the readers that open a designation's
// services.
func (self *ConfigEnclaveIndexer) Indexer() ConfigIndexer {
	return ConfigIndexer{
		SidecarId:      self.Running,
		Scope:          protocol.IndexerScope_INDEXER_SCOPE_NETWORK,
		Signer:         self.Signer,
		At:             self.At,
		SealedServices: bytes.Clone(self.SealedServices),
		NetworkId:      self.NetworkId,
		Nonce:          bytes.Clone(self.Nonce),
	}
}

// The network's indexer enclave at nowMs, false for none: its designation, resolved to the running incarnation, the
// newest of two only once receives says it receives (§11.6: its mail-host key live and its listener serving, which no
// log shows), an incarnation's revocation ending nothing but itself. In a Team its reception begins receptionDelay
// after the designation's entry (EnclaveSettings.IndexerTeamReceptionDelay), readers keeping the receivers before it
// until then.
func (self *ConfigState) EnclaveIndexer(nowMs int64, receptionDelay time.Duration, receives func(sidecarId Id) bool) (*ConfigEnclaveIndexer, bool) {
	for _, key := range self.indexerKeys() {
		if key.enclaveId == (Id{}) {
			continue
		}
		row := self.indexers[key]
		indexer := &ConfigEnclaveIndexer{
			EnclaveId:      key.enclaveId,
			At:             row.GetAt(),
			TimeMs:         row.GetTimeMs(),
			SealedServices: bytes.Clone(row.GetSealedServices()),
			NetworkId:      self.networkId,
			Nonce:          bytes.Clone(row.GetNonce()),
		}
		if signerId, err := IdFromBytes(row.GetSigner()); err == nil {
			indexer.Signer = signerId
		}
		tagId := EnclaveIdTagAtom(key.enclaveId)
		if claim := self.tagClaims[tagId]; claim != nil && claim.GetAdmins() {
			for _, sidecarId := range self.EnclaveIncarnations(tagId) {
				if _, standing := self.standingSidecar(sidecarId, nowMs); standing {
					indexer.Incarnations = append(indexer.Incarnations, sidecarId)
				}
			}
		}
		switch count := len(indexer.Incarnations); {
		case count == 1:
			indexer.Running, indexer.HasRunning = indexer.Incarnations[0], true
		case 2 <= count:
			newest := indexer.Incarnations[count-1]
			if receives != nil && receives(newest) {
				indexer.Running = newest
			} else {
				indexer.Running = indexer.Incarnations[count-2]
			}
			indexer.HasRunning = true
		}
		indexer.ReceptionMs = row.GetTimeMs()
		if self.teamNetwork() {
			indexer.ReceptionMs += max(receptionDelay, 0).Milliseconds()
		}
		indexer.Receiving = indexer.HasRunning && indexer.ReceptionMs <= nowMs
		return indexer, true
	}
	return nil, false
}

// A KeyRegister of purpose ssh (configCheckKeyRegister's hook): under the enclaves feature, an ssh-ed25519 key of 32
// bytes with no proof, a key_id of 1 to 64 bytes no key held before, a not_after to come, signed by the one sidecar it
// is for, standing and neither read_only nor suspended, member_id its admission's member, a bit-3 incarnation's its
// sponsor, or none for a tagged sidecar.
func configCheckKeyRegisterSsh(state *ConfigState, statement *configStatement) error {
	if err := state.RequireAuthFeature(AuthFeatureEnclaves, statement.n); err != nil {
		return err
	}
	register := statement.body.(*protocol.KeyRegister)
	keyId := register.GetKeyId()
	switch {
	case len(keyId) == 0 || configKeyIdMaxByteCount < len(keyId):
		return fmt.Errorf("%w: a key_id of %d bytes", ErrConfigRule, len(keyId))
	case state.keys[string(keyId)] != nil:
		return fmt.Errorf("%w: a key_id registered before", ErrConfigRule)
	case register.GetNotAfter() <= statement.timeMs:
		return fmt.Errorf("%w: a key needs a not_after to come", ErrConfigRule)
	case register.GetAlg() != bridge.KeyAlg_KEY_ALG_SSH_ED25519:
		return fmt.Errorf("%w: an ssh key of algorithm %s", ErrConfigRule, register.GetAlg())
	case len(register.GetPublicKey()) != ed25519.PublicKeySize:
		return fmt.Errorf("%w: an ssh-ed25519 key of %d bytes", ErrConfigRule, len(register.GetPublicKey()))
	case len(register.GetKeySignature()) != 0 || register.GetKeyWebauthn() != nil || len(register.GetAttestation()) != 0:
		return fmt.Errorf("%w: an ssh key carries no proof", ErrConfigRule)
	case len(statement.signers) != 1 || statement.signers[0].Kind != ConfigSignerSidecar:
		return fmt.Errorf("%w: an ssh key is registered by the one sidecar it is for", ErrConfigSigner)
	}
	signerId := statement.signers[0].SidecarId
	row, standing := state.standingSidecar(signerId, statement.timeMs)
	if !standing || configRowReadOnly(row) || state.suspendNames(signerId) {
		return fmt.Errorf("%w: a sidecar that is not standing, or read_only or suspended, registers no ssh key", ErrConfigAuthority)
	}
	return configCheckSshKeyMember(row, register.GetMemberId())
}

// member_id as an ssh key's registration names it: its sidecar's admission's member, a bit-3 incarnation's sponsor, and
// none for a tagged sidecar.
func configCheckSshKeyMember(row *bridge.SidecarRow, memberIdBytes []byte) error {
	want := []byte(nil)
	if memberId, untagged := configRowMember(row); untagged {
		want = memberId.Bytes()
	} else if configRowEnclave(row) {
		want = row.GetMemberId()
	}
	if !bytes.Equal(memberIdBytes, want) {
		return fmt.Errorf("%w: an ssh key names its sidecar's member, or none for a tagged one", ErrConfigRule)
	}
	return nil
}

// A KeyRevoke of an ssh key (configCheckKeyRevoke's hook): under the enclaves feature, by the sidecar it is for, or by
// whoever may revoke that sidecar.
func configCheckKeyRevokeSsh(state *ConfigState, statement *configStatement, key *bridge.KeyRow) error {
	if err := state.RequireAuthFeature(AuthFeatureEnclaves, statement.n); err != nil {
		return err
	}
	ownerId, err := IdFromBytes(key.GetSigner())
	if err != nil {
		return fmt.Errorf("%w: the key names no sidecar", ErrConfigRule)
	}
	if len(statement.signers) == 1 && statement.signers[0].Kind == ConfigSignerSidecar && statement.signers[0].SidecarId == ownerId {
		if _, standing := state.standingSidecar(ownerId, statement.timeMs); standing {
			return nil
		}
	}
	row := state.sidecars[ownerId]
	if row == nil {
		return fmt.Errorf("%w: the key's sidecar is unknown", ErrConfigRule)
	}
	return state.revokeSigners(statement.signers, configRowAdmission(ownerId, row), statement.timeMs)
}

// Search has no trusted observation that a replacement has begun receiving.
// While two incarnations stand, wait for the handoff and revocation.
func (self *ConfigState) enclaveSearchDesignation(nowMs int64, services func(ConfigIndexer) ([]protocol.IndexerService, bool)) (Id, bool) {
	if self == nil || services == nil || !self.AuthFeatureOn(AuthFeatureEnclaves) {
		return Id{}, false
	}
	nowMs = max(self.timeMs, nowMs)
	designation, ok := self.EnclaveIndexer(nowMs, 0, nil)
	if !ok || !designation.HasRunning || len(designation.Incarnations) != 1 || designation.Incarnations[0] != designation.Running {
		return Id{}, false
	}
	id := designation.Running
	row, standing := self.standingSidecar(id, nowMs)
	admission, ok := ConfigRowEnclaveAdmission(row)
	if !standing || !ok || admission.Agents || admission.EnclaveTagId != EnclaveIdTagAtom(designation.EnclaveId) || row.GetEphemeral() || configRowReadOnly(row) {
		return Id{}, false
	}
	acl, err := self.Acl()
	if err != nil || acl.suspendNames(id) {
		return Id{}, false
	}
	offered, opened := services(designation.Indexer())
	if !opened || !slices.Contains(offered, protocol.IndexerService_INDEXER_SERVICE_SEARCH) {
		return Id{}, false
	}
	return id, true
}

// Both endpoints require the exact owner and incarnation. A grant to a
// group, a tag, a different device or a later admission cannot be used.
// The live ACL result also covers explicit denials and share withdrawals.
func (self *ConfigState) enclaveSearchSeat(acl *AclState, indexer, searcher, repoId Id, nowMs int64) bool {
	nowMs = max(nowMs, self.timeMs)
	repo := acl.repos[repoId]
	if repo == nil || repo.kind != protocol.RepoKind_REPO_KIND_MAILBOX || repo.ownerId == (Id{}) || indexer == searcher || !acl.ConsentedFor(searcher, repo.ownerId) {
		return false
	}
	requester, ok := self.standingSidecar(searcher, nowMs)
	if !ok || !configRowMemberDevice(requester) || acl.Suspended(searcher) {
		return false
	}
	access := acl.EvsAccess(AclSidecarSubject(searcher), repoId, AclTokenAudienceEvs, time.UnixMilli(nowMs))
	return access.Allowed && access.Rights.Has(AclEvsRead) && self.enclaveMailboxSeat(acl, indexer, repoId, nowMs)
}

// Whether the running indexer enclave indexer holds the owner's own live seat in the mailbox repoId, whoever searches
// it: what the enclave may keep an index of.
func (self *ConfigState) enclaveMailboxSeat(acl *AclState, indexer, repoId Id, nowMs int64) bool {
	nowMs = max(nowMs, self.timeMs)
	repo := acl.repos[repoId]
	if repo == nil || repo.kind != protocol.RepoKind_REPO_KIND_MAILBOX || repo.ownerId == (Id{}) || acl.Suspended(repo.ownerId) {
		return false
	}
	row, ok := self.standingSidecar(indexer, nowMs)
	admission, enclave := ConfigRowEnclaveAdmission(row)
	if !ok || !enclave || admission.Agents || row.GetNotAfter() <= nowMs {
		return false
	}
	access := acl.EvsAccess(AclSidecarSubject(indexer), repoId, AclTokenAudienceEvs, time.UnixMilli(nowMs))
	if !access.Allowed || !access.Rights.Has(AclEvsRead) {
		return false
	}
	for _, seat := range repo.shares {
		if self.currentEnclaveSearchShare(acl, seat, indexer, repo.ownerId, nowMs, row.GetNotAfter()) {
			return true
		}
	}
	return false
}

// A direct, live and bounded seat. A revoked signer never speaks for
// the owner here, including for a share whose deadline is still ahead.
func (self *ConfigState) currentEnclaveSearchShare(acl *AclState, seat aclRepoShare, indexer, owner Id, nowMs, expiresMs int64) bool {
	if !seat.valid || seat.subject != indexer || seat.expiresMs <= nowMs || seat.expiresMs > expiresMs {
		return false
	}
	signer, err := IdFromBytes(seat.row.GetSigner())
	if err != nil || !acl.ConfigSigner(signer, owner) {
		return false
	}
	_, standing := self.standingSidecar(signer, nowMs)
	return standing
}
