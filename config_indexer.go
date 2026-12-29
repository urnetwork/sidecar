// §7.9's IndexerSet and SponsorSet as rules of the log (owner decisions 83, 150, 175, 177, 178; D-TEAM-27):
//
//	IndexerSet  network scope by an Owner's or Admin's device; member scope by a consented device (§8.5) of the
//	              subject's member, the subject itself a consented device of that member; retire also by the subject
//	              itself; the subject neither ephemeral nor read_only; the newest per (sidecar_id, scope) holds, a
//	              device at both scopes running their union; retire and the subject's revocation end it, and a parked
//	              subject serves nothing until lifted, nor one an active Suspend names until its Unsuspend
//	SponsorSet  an admin's device names the member that sponsors a tagged sidecar; until one does, a removed
//	              member's agents resolve to autogroup:admin (Sponsor)
//
// IndexerSet.store (Indexers; owner decision 816) names a Community network's store indexer, the holder of its network
// store. Readers know no tier, so its verdicts are every reader's on every tier: network scope by an Owner's device; the
// subject neither ephemeral, read_only nor an agents' enclave's incarnation (bit 3), an indexer enclave only with bit 4
// (persistent_disk); a store-only designation valid with no services. Its subject may be a device the designating
// island admits with bit 5, the daemon an Owner's app is paired with (Indexers' "a member device it is paired with";
// D-TEAM-35), whose bit-5 admission the designation then retires (acl_state.go); a designation of a paired device for
// anything but the store, its retirement aside, is refused, since a bit-5 admission is for reach alone (§7.9's pair
// row). The apply copies it into IndexerRow.store, ConfigIndexer.Store carries it and StoreIndexer answers the earliest
// that stands. It is honored only where the network keeps its own storage, on Community and on Pro without a compute
// plan ("ignored on a hosted store"): the readers that act on it, a local store's, read the tier themselves. Under the
// enclaves feature a designation by enclave_id never carries it: that form's bit-4 check, on the incarnation the
// designation follows (D-TEAM-35, D-ENC-19), is not built, so it is refused (the closed direction).
//
// INDEXER_SCOPE_HOSTED is no indexer's (owner decision 1322; §7.9's upgrade row): it names the device a network's
// storage comes from while it moves to the hosted store. An Owner's device signs it before that device's log stops, and
// it carries neither store nor services. One stands for each device: the earliest names the device whose log this is, a
// later one a device whose own store merges into it afterwards (owner decisions 1259, 1329 and 1339). No list of
// indexers has it, so pairing and the store at home go on beside it. It holds whatever becomes of its device, revoked,
// parked or suspended, since what hasn't arrived is there and nowhere else, and ends only by its own retirement: by that
// device once its store is empty, or by an Owner's device. HostedStorageSource and HostedStorageSources alone read it. A
// later one's device gives its store over by an entry of its own on it (config_hosted_merge.go).
//
// A designation grants no key, grant or read: it names who runs a service within what it already reads. api sees its
// signer, subject, scope, retire and store; services is sealed to the config's current generation (IndexerServices,
// plan-TEAM-sealed-field-format), and readers ignore a value they do not know. Rows carry each designation that holds
// (question team-m2-07-indexer-rows), so it survives a fold at every reader, with its IndexerSet header's nonce, which
// the services are sealed under (owner decision 634): every reader, a new device started at a base and a gate
// included, opens them with the network id it holds and that nonce (ConfigIndexer.OpenServices), never needing the
// entry itself.
//
// Nothing here creates or unwraps a key; OpenServices derives one through OpenConfigBody, whose EvsRepoKey.DeriveKey
// calls testHookSecret. On every leg.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Registers IndexerSet's and SponsorSet's rules.
func init() {
	registerConfigStatementRule(configStatementRule{
		signedType: bridge.SignedType_SIGNED_INDEXER_SET,
		purpose:    bridge.SignedPurposeAuthority,
		check:      configCheckIndexerSet,
		apply:      configApplyIndexerSet,
	})
	registerConfigStatementRule(configStatementRule{
		signedType: bridge.SignedType_SIGNED_SPONSOR_SET,
		purpose:    bridge.SignedPurposeAuthority,
		check:      configCheckSponsorSet,
		apply:      configApplySponsorSet,
	})
}

// A designation's key: its subject and scope, or for an enclave's (DESIGN-COMPUTE §11.10) the enclave, its sidecarId
// zero.
type configIndexerKey struct {
	sidecarId Id
	scope     protocol.IndexerScope
	enclaveId Id
}

// An IndexerSet: a known scope; a subject this state admits and has not revoked, neither ephemeral nor read_only, at
// member scope an untagged device consented for its member; services unless it retires; and one device signer that may
// designate at that scope, or the subject itself retiring.
func configCheckIndexerSet(state *ConfigState, statement *configStatement) error {
	designation := statement.body.(*protocol.IndexerSet)
	if designation.GetMerge() != nil && designation.GetScope() != protocol.IndexerScope_INDEXER_SCOPE_HOSTED {
		return fmt.Errorf("%w: a store is given over under the hosted designation alone", ErrConfigRule)
	}
	if len(designation.GetEnclaveId()) != 0 {
		return configCheckEnclaveIndexerSet(state, statement)
	}
	subjectId, err := IdFromBytes(designation.GetSidecarId())
	if err != nil {
		return fmt.Errorf("%w: a sidecar_id of %d bytes", ErrConfigRule, len(designation.GetSidecarId()))
	}
	if designation.GetScope() == protocol.IndexerScope_INDEXER_SCOPE_HOSTED {
		return state.checkHostedIndexerSet(statement, subjectId)
	}
	subject := state.sidecars[subjectId]
	store := designation.GetStore() && !designation.GetRetire()
	switch {
	case subject == nil || subject.GetRevokedAt() != 0:
		return fmt.Errorf("%w: a designation of no admitted sidecar", ErrConfigRule)
	case subject.GetEphemeral() || configRowReadOnly(subject):
		return fmt.Errorf("%w: an ephemeral or read_only subject serves nothing", ErrConfigRule)
	case configRowPaired(subject) && !store && !designation.GetRetire():
		// a bit-5 admission is for reach alone (§7.9's pair row), so it is designated for the store alone, as the
		// daemon an Owner's app is paired with (Indexers; D-TEAM-35), and that designation's retirement
		return fmt.Errorf("%w: a paired device is designated for the store alone", ErrConfigRule)
	case designation.GetScope() != protocol.IndexerScope_INDEXER_SCOPE_NETWORK && designation.GetScope() != protocol.IndexerScope_INDEXER_SCOPE_MEMBER:
		return fmt.Errorf("%w: scope %d", ErrConfigRule, designation.GetScope())
	case !designation.GetRetire() && !store && len(designation.GetSealedServices()) == 0:
		return fmt.Errorf("%w: a designation of no service", ErrConfigRule)
	case len(statement.signers) != 1 || statement.signers[0].Kind != ConfigSignerSidecar:
		return fmt.Errorf("%w: a designation takes one device's signature", ErrConfigSigner)
	}
	if designation.GetStore() {
		if designation.GetRetire() {
			return fmt.Errorf("%w: store takes a network designation, not a retirement", ErrConfigRule)
		}
		return state.checkStoreIndexerSet(statement, subject)
	}
	if designation.GetRetire() && statement.signers[0].SidecarId == subjectId {
		return nil
	}
	if designation.GetScope() == protocol.IndexerScope_INDEXER_SCOPE_NETWORK {
		if _, ok := state.anyMemberDevice(statement.signers, statement.timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
			return configRoleAdmitsMembers(role)
		}); !ok {
			return fmt.Errorf("%w: a network designation needs an Owner's or Admin's device", ErrConfigAuthority)
		}
		return nil
	}
	subjectMemberId, untagged := configRowMember(subject)
	acl, err := state.Acl()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConfigRule, err)
	}
	if !untagged || !acl.ConsentedFor(subjectId, subjectMemberId) {
		return fmt.Errorf("%w: a member designation's subject is a consented device of its member", ErrConfigRule)
	}
	if _, ok := state.anyMemberDevice(statement.signers, statement.timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
		return memberId == subjectMemberId && acl.ConsentedFor(signerId, memberId)
	}); !ok {
		return fmt.Errorf("%w: a member designation needs a consented device of the subject's member", ErrConfigAuthority)
	}
	return nil
}

// A store designation's verdicts beside configCheckIndexerSet's (Indexers; owner decision 816), on every tier: network
// scope; no agents' enclave's incarnation (bit 3); an indexer enclave, an admission under tag:enclave-<id>, only with
// bit 4, its data disk outliving it; and as its one signer an Owner's device, by that Owner's own consent from the
// team_roles feature on (config_owner.go): logs without it may hold one that older readers took.
func (self *ConfigState) checkStoreIndexerSet(statement *configStatement, subject *bridge.SidecarRow) error {
	designation := statement.body.(*protocol.IndexerSet)
	enclave, isEnclave := ConfigRowEnclaveAdmission(subject)
	switch {
	case designation.GetScope() != protocol.IndexerScope_INDEXER_SCOPE_NETWORK:
		return fmt.Errorf("%w: a store indexer is designated at network scope alone", ErrConfigRule)
	case configRowEnclave(subject) || (isEnclave && enclave.Agents):
		return fmt.Errorf("%w: an agents' enclave's incarnation holds no store", ErrConfigRule)
	case isEnclave && subject.GetCapabilities()&configCapabilityPersistentDisk == 0:
		return fmt.Errorf("%w: an indexer enclave holds the store only with bit 4", ErrConfigRule)
	}
	if _, ok := self.anyMemberDevice(statement.signers, statement.timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
		return role == bridge.MemberRole_MEMBER_ROLE_OWNER && !configRowStorePaired(self.sidecars[signerId])
	}); !ok {
		return fmt.Errorf("%w: a store designation needs an Owner's device", ErrConfigAuthority)
	}
	return configCheckOwnerSigned(self, statement)
}

// The hosted designation's verdicts (the file header): neither store nor services; one device's signature, an Owner's
// device by that Owner's own consent, or its own subject's to retire it; one for each device, naming a standing device of
// an Owner's own that keeps a store: neither ephemeral, read_only, paired nor an enclave's incarnation. A retirement that
// an Owner's device signs asks nothing of the subject, which may be gone by then; the subject's own takes a standing one.
// It ends no designation newer than its own pin, so one that lands late leaves a later designation alone. With a merge
// it is the subject's store given over, or the end of that (config_hosted_merge.go).
func (self *ConfigState) checkHostedIndexerSet(statement *configStatement, subjectId Id) error {
	designation := statement.body.(*protocol.IndexerSet)
	switch {
	case designation.GetStore() || len(designation.GetSealedServices()) != 0:
		return fmt.Errorf("%w: the hosted designation carries no store and no service", ErrConfigRule)
	case len(statement.signers) != 1 || statement.signers[0].Kind != ConfigSignerSidecar:
		return fmt.Errorf("%w: a designation takes one device's signature", ErrConfigSigner)
	}
	source, moving := self.hostedStorageSourceOf(subjectId)
	if designation.GetRetire() {
		if !moving || designation.GetHeader().GetAt().GetVersion() < source.At {
			return fmt.Errorf("%w: no hosted designation of that device stands, or a newer one", ErrConfigRule)
		}
		if err := self.checkHostedMergeEnd(designation, subjectId); err != nil {
			return err
		}
		if _, standing := self.standingSidecar(subjectId, statement.timeMs); standing && !self.suspendNames(subjectId) &&
			statement.signers[0].SidecarId == subjectId {
			return nil
		}
	} else if designation.GetMerge() != nil {
		return self.checkHostedMerge(statement, subjectId)
	} else {
		subject := self.sidecars[subjectId]
		switch {
		case moving:
			return fmt.Errorf("%w: a hosted designation of that device stands", ErrConfigRule)
		case subject == nil || subject.GetRevokedAt() != 0:
			return fmt.Errorf("%w: a designation of no admitted sidecar", ErrConfigRule)
		case !configRowKeepsStore(subject):
			return fmt.Errorf("%w: storage comes from a lasting device of the network's own", ErrConfigRule)
		case !self.ownersOwnDevice(subjectId, statement.timeMs):
			return fmt.Errorf("%w: storage comes from a device that its Owner agreed to", ErrConfigRule)
		}
	}
	if !self.ownersOwnDevice(statement.signers[0].SidecarId, statement.timeMs) {
		return fmt.Errorf("%w: a hosted designation needs a device that an Owner agreed to", ErrConfigAuthority)
	}
	return nil
}

// The device whose store the network's storage comes from now while it moves to the hosted store, false where none moves
// (the file header): what the hosted store doesn't hold open yet is with that device alone, whatever became of it.
func (self *ConfigState) HostedStorageSource() (ConfigIndexer, bool) {
	sources := self.HostedStorageSources()
	if len(sources) == 0 {
		return ConfigIndexer{}, false
	}
	return sources[0], true
}

// Every hosted designation that stands, the earliest first: the order the devices' stores move in.
func (self *ConfigState) HostedStorageSources() []ConfigIndexer {
	sources := []ConfigIndexer{}
	for key, row := range self.indexers {
		if key.scope == protocol.IndexerScope_INDEXER_SCOPE_HOSTED {
			sources = append(sources, self.configIndexer(key, row))
		}
	}
	slices.SortFunc(sources, func(a ConfigIndexer, b ConfigIndexer) int { return cmp.Compare(a.At, b.At) })
	return sources
}

// The hosted designation of one device, false where none stands.
func (self *ConfigState) hostedStorageSourceOf(sidecarId Id) (ConfigIndexer, bool) {
	key := configIndexerKey{sidecarId: sidecarId, scope: protocol.IndexerScope_INDEXER_SCOPE_HOSTED}
	row := self.indexers[key]
	if row == nil {
		return ConfigIndexer{}, false
	}
	return self.configIndexer(key, row), true
}

// An IndexerSet's effect: the designation for (sidecar_id, scope) is this one, or none once it retires.
func configApplyIndexerSet(next *configStateBuilder, statement *configStatement) error {
	designation := statement.body.(*protocol.IndexerSet)
	if len(designation.GetEnclaveId()) != 0 {
		return configApplyEnclaveIndexerSet(next, statement)
	}
	subjectId, err := IdFromBytes(designation.GetSidecarId())
	if err != nil || len(statement.signers) == 0 {
		return fmt.Errorf("%w: a designation of no sidecar", ErrConfigRule)
	}
	key := configIndexerKey{sidecarId: subjectId, scope: designation.GetScope()}
	if designation.GetMerge() != nil {
		configApplyHostedMerge(next, statement, subjectId)
		if !designation.GetRetire() {
			// the designation stands as it was
			return nil
		}
	}
	if designation.GetRetire() {
		next.putIndexer(key, nil)
		return nil
	}
	next.putIndexer(key, &bridge.IndexerRow{
		SidecarId:      subjectId.Bytes(),
		Scope:          uint32(designation.GetScope()),
		Signer:         statement.signers[0].RowsSigner(),
		At:             statement.n,
		SealedServices: bytes.Clone(designation.GetSealedServices()),
		// the services are sealed under the designation's own header, whose nonce the replay row held to 16 bytes
		Nonce: bytes.Clone(designation.GetHeader().GetNonce()),
		Store: designation.GetStore(),
	})
	return nil
}

// One IndexerSet designation that holds and serves.
type ConfigIndexer struct {
	SidecarId Id
	Scope     protocol.IndexerScope
	// The signed Store bit, not a plan or evidence that a migration has handed off the disk.
	Store bool
	// Who signed it, and its entry.
	Signer Id
	At     uint64
	// IndexerServices, sealed to the config's generation as the entry carried it, which a config reader opens
	// (OpenServices); a value it does not know it ignores.
	SealedServices []byte
	// What the seal is bound to besides its key (ConfigSealContext): the network the state holds, and the
	// IndexerSet header's 16-byte nonce its row carries (owner decision 634).
	NetworkId Id
	Nonce     []byte
}

// Opens the designation's sealed services under the one format every sealed field uses (config_seal.go), the context
// being the IndexerSet's type, the network id and the nonce the row carries (owner decision 634), with the config
// repo's key of the generation the seal names, which repoKeyAt answers, nil for one this device does not hold. So a
// reader that never held the entry opens them as one that did. ErrConfigSealGenerationMissing while that generation is
// not held, nil repoKeyAt holding none; ErrConfigSealInvalid where the seal does not open in this context, under a
// nonce or network that is not its entry's among them. A value this build does not know is kept for the caller to
// ignore.
func (self ConfigIndexer) OpenServices(repoKeyAt func(generation uint64) *EvsRepoKey) ([]protocol.IndexerService, error) {
	if repoKeyAt == nil {
		return nil, fmt.Errorf("%w: no config key is held", ErrConfigSealGenerationMissing)
	}
	sealContext := NewConfigSealContext(bridge.SignedType_SIGNED_INDEXER_SET, &bridge.StatementHeader{NetworkId: self.NetworkId.Bytes(), Nonce: self.Nonce})
	services := &protocol.IndexerServices{}
	if _, err := OpenConfigBody(self.SealedServices, sealContext, repoKeyAt, services); err != nil {
		return nil, err
	}
	return services.GetServices(), nil
}

// The opener of designations' services that SearchIndexersFor, mail, remote search and the mirrors take, over the
// config repo's keys repoKeyAt answers (OpenServices): false for a designation whose services do not open. Nil for
// nil repoKeyAt, which those callers read as opening none.
func ConfigIndexerServicesOpener(repoKeyAt func(generation uint64) *EvsRepoKey) func(indexer ConfigIndexer) ([]protocol.IndexerService, bool) {
	if repoKeyAt == nil {
		return nil
	}
	return func(indexer ConfigIndexer) ([]protocol.IndexerService, bool) {
		services, err := indexer.OpenServices(repoKeyAt)
		if err != nil {
			return nil, false
		}
		return services, true
	}
}

// Every designation that holds and whose subject serves at this state: not retired, the subject not revoked, not
// parked and named by no active Suspend (§8.6: a Suspend removes its activations), by subject then scope. A state whose
// acl rows do not build, which no base carries, answers none.
func (self *ConfigState) Indexers() []ConfigIndexer {
	indexers := []ConfigIndexer{}
	acl, err := self.Acl()
	if err != nil {
		return indexers
	}
	for _, key := range self.indexerKeys() {
		row := self.indexers[key]
		subject := self.sidecars[key.sidecarId]
		if key.scope == protocol.IndexerScope_INDEXER_SCOPE_HOSTED ||
			subject == nil || subject.GetRevokedAt() != 0 || subject.GetParkedAt() != 0 || acl.suspendNames(key.sidecarId) {
			continue
		}
		indexers = append(indexers, self.configIndexer(key, row))
	}
	return indexers
}

// row's designation, in copies, so no caller writes through to this immutable state's rows.
func (self *ConfigState) configIndexer(key configIndexerKey, row *bridge.IndexerRow) ConfigIndexer {
	indexer := ConfigIndexer{
		SidecarId:      key.sidecarId,
		Scope:          key.scope,
		Store:          row.GetStore(),
		At:             row.GetAt(),
		SealedServices: bytes.Clone(row.GetSealedServices()),
		NetworkId:      self.networkId,
		Nonce:          bytes.Clone(row.GetNonce()),
	}
	if signerId, err := IdFromBytes(row.GetSigner()); err == nil {
		indexer.Signer = signerId
	}
	return indexer
}

// The first standing Store row in this state, not proof of its authority. Only CommunityEvsStoreTarget exposes
// the checked designation for use by a prospective native EVS client.
func (self *ConfigState) communityStoreIndexerAt(timeMs int64) (ConfigIndexer, bool) {
	var first ConfigIndexer
	for _, indexer := range self.Indexers() {
		if !indexer.Store || indexer.Scope != protocol.IndexerScope_INDEXER_SCOPE_NETWORK || indexer.At == 0 {
			continue
		}
		row, standing := self.standingSidecar(indexer.SidecarId, timeMs)
		if !standing || row.GetEphemeral() || configRowReadOnly(row) || configRowEnclave(row) {
			continue
		}
		if first.At == 0 || indexer.At < first.At {
			first = indexer
		}
	}
	return first, first.At != 0
}

// A paired admission allows reach, never configuration or EVS authority (D-EVS-73, D-EVS-74).
func configRowStorePaired(row *bridge.SidecarRow) bool {
	return row.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED) != 0
}

// Whether the sidecar is an Owner's consented device at now (§11.12's store row): admitted and standing, suspended by
// nobody, its member an Owner of the network and its signature that member's (§16.6's config_signer). So a read_only
// device, a paired one and an agents' enclave are none, as for the device a storage wizard runs on (§11.13.1's driver).
// A holder asks it of the store's own log before it hands the store out whole (evsservice/store_objects.go).
func (self *ConfigState) OwnersConsentedDevice(sidecarId Id, now time.Time) bool {
	acl, err := self.Acl()
	if err != nil || acl.Suspended(sidecarId) {
		return false
	}
	row, standing := self.standingSidecar(sidecarId, now.UnixMilli())
	if !standing {
		return false
	}
	memberId, untagged := configRowMember(row)
	return untagged && self.members[memberId].GetRole() == bridge.MemberRole_MEMBER_ROLE_OWNER && acl.ConfigSigner(sidecarId, memberId)
}

// The store indexer at this state (Indexers; owner decision 816): of the store designations that hold and serve, the
// earliest, by its entry then its subject, false for none. Readers know no tier, so it answers on every tier, and the
// callers that act on it read Community's tier themselves.
func (self *ConfigState) StoreIndexer() (ConfigIndexer, bool) {
	var earliest ConfigIndexer
	found := false
	for _, indexer := range self.Indexers() {
		if !indexer.Store {
			continue
		}
		if !found || indexer.At < earliest.At || (indexer.At == earliest.At && indexer.SidecarId.Cmp(earliest.SidecarId) < 0) {
			earliest, found = indexer, true
		}
	}
	return earliest, found
}

// The device that this state named last for the network's storage: the store indexer's or, where none serves, the newest of the
// designations that were never retired, whatever became of its device since. False where it never named one.
func (self *ConfigState) lastStoreIndexer() (ConfigIndexer, bool) {
	if indexer, ok := self.StoreIndexer(); ok {
		return indexer, true
	}
	last, found := ConfigIndexer{}, false
	for _, key := range self.indexerKeys() {
		if row := self.indexers[key]; row.GetStore() && (!found || last.At < row.GetAt()) {
			last, found = self.configIndexer(key, row), true
		}
	}
	return last, found
}

// Whether a store designation of the device stands behind the store indexer's, the earliest: the end of that one, which a
// naming signs beside it, never landed.
func (self *ConfigState) namedBehindStore(sidecarId Id) bool {
	holder, named := self.StoreIndexer()
	return named && holder.SidecarId != sidecarId && slices.ContainsFunc(self.Indexers(), func(indexer ConfigIndexer) bool {
		return indexer.Store && indexer.SidecarId == sidecarId
	})
}

// Every store designation the state holds beside subjectId's whose end the log takes, newest first: that of a suspended or
// parked device too, which serves again once that ends. Two of the person's devices that each name a holder at once leave
// two, of which the earliest holds; whoever names a holder next ends them all, or an older word would hold the store
// again as soon as those before it end.
func (self *ConfigState) otherStoreDesignations(subjectId Id) []ConfigIndexer {
	others := []ConfigIndexer{}
	for _, key := range self.indexerKeys() {
		subject := self.sidecars[key.sidecarId]
		if !self.indexers[key].GetStore() || key.sidecarId == subjectId || subject == nil || subject.GetRevokedAt() != 0 ||
			subject.GetEphemeral() || configRowReadOnly(subject) {
			continue
		}
		others = append(others, self.configIndexer(key, self.indexers[key]))
	}
	slices.SortFunc(others, func(a ConfigIndexer, b ConfigIndexer) int {
		if c := cmp.Compare(b.At, a.At); c != 0 {
			return c
		}
		return b.SidecarId.Cmp(a.SidecarId)
	})
	return others
}

// Whether the network's store is on the device's disk: it is the store indexer, or its store designation was never
// retired and no other store indexer stands. A revocation ends its service and moves nothing, so the only copy may
// still be there.
func (self *ConfigState) keepsStore(sidecarId Id) bool {
	if indexer, ok := self.StoreIndexer(); ok {
		return indexer.SidecarId == sidecarId
	}
	for _, key := range self.indexerKeys() {
		if key.sidecarId == sidecarId && self.indexers[key].GetStore() {
			return true
		}
	}
	return false
}

// Whether a store designation names the device, whatever became of the device since.
func (self *ConfigState) storeWasNamed(sidecarId Id) bool {
	for key, row := range self.indexers {
		if key.sidecarId == sidecarId && row.GetStore() {
			return true
		}
	}
	return false
}

// The subjects of the store designations that hold, unrevoked and unparked, for the acl part's retire row
// (acl_state.go), which judges suspensions itself: Indexers reads the acl part, so it cannot be asked here.
func (self *ConfigState) aclStoreIndexerSubjects() []Id {
	subjects := []Id{}
	for _, key := range self.indexerKeys() {
		subject := self.sidecars[key.sidecarId]
		if self.indexers[key].GetStore() && subject != nil && subject.GetRevokedAt() == 0 && subject.GetParkedAt() == 0 {
			subjects = append(subjects, key.sidecarId)
		}
	}
	return subjects
}

// The designations naming the device that hold and serve, as CORE's SidecarIndexerAuthority answers them.
func (self *ConfigState) IndexerDesignations(sidecarId Id) []SidecarIndexerDesignation {
	designations := []SidecarIndexerDesignation{}
	for _, indexer := range self.Indexers() {
		if indexer.SidecarId == sidecarId {
			designations = append(designations, SidecarIndexerDesignation{Scope: indexer.Scope, Store: indexer.Store})
		}
	}
	return designations
}

// The designations' keys, by subject then scope.
func (self *ConfigState) indexerKeys() []configIndexerKey {
	keys := make([]configIndexerKey, 0, len(self.indexers))
	for key := range self.indexers {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a configIndexerKey, b configIndexerKey) int {
		if c := a.sidecarId.Cmp(b.sidecarId); c != 0 {
			return c
		}
		if c := cmp.Compare(a.scope, b.scope); c != 0 {
			return c
		}
		return a.enclaveId.Cmp(b.enclaveId)
	})
	return keys
}

// A SponsorSet: a tagged sidecar this state admits and has not revoked, a member of this state as its sponsor, and an
// admin's device, an Owner's or Admin's, as its one signer (owner decision 83).
func configCheckSponsorSet(state *ConfigState, statement *configStatement) error {
	sponsorSet := statement.body.(*protocol.SponsorSet)
	sidecarId, err := IdFromBytes(sponsorSet.GetSidecarId())
	if err != nil {
		return fmt.Errorf("%w: a sidecar_id of %d bytes", ErrConfigRule, len(sponsorSet.GetSidecarId()))
	}
	sponsorId, err := IdFromBytes(sponsorSet.GetSponsorMemberId())
	if err != nil {
		return fmt.Errorf("%w: a sponsor_member_id of %d bytes", ErrConfigRule, len(sponsorSet.GetSponsorMemberId()))
	}
	row := state.sidecars[sidecarId]
	switch {
	case row == nil || row.GetRevokedAt() != 0 || len(row.GetTagIds()) == 0:
		return fmt.Errorf("%w: a sponsor names only an admitted tagged sidecar", ErrConfigRule)
	case configCheckEnclaveSponsorSet(row) != nil:
		return configCheckEnclaveSponsorSet(row)
	case state.members[sponsorId] == nil:
		return fmt.Errorf("%w: a sponsor that is no member", ErrConfigRule)
	case len(statement.signers) != 1:
		return fmt.Errorf("%w: a SponsorSet takes one device's signature", ErrConfigSigner)
	}
	if _, ok := state.anyMemberDevice(statement.signers, statement.timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
		return configRoleAdmitsMembers(role)
	}); !ok {
		return fmt.Errorf("%w: a SponsorSet needs an admin's device", ErrConfigAuthority)
	}
	return nil
}

// A SponsorSet's effect: the tagged sidecar's sponsor is the member it names.
func configApplySponsorSet(next *configStateBuilder, statement *configStatement) error {
	sponsorSet := statement.body.(*protocol.SponsorSet)
	sidecarId, err := IdFromBytes(sponsorSet.GetSidecarId())
	if err != nil {
		return err
	}
	row := next.sidecarForWrite(sidecarId)
	if row == nil {
		return fmt.Errorf("%w: no such sidecar", ErrConfigRule)
	}
	row.Sponsor = bytes.Clone(sponsorSet.GetSponsorMemberId())
	return nil
}

// IndexerSet's search service (TEAM-M10-01, TEAM-M10-02; §11.14, §18.4; D-TEAM-27, D-EVS-58; owner decisions 126, 157,
// 175, 177, 178): which designated indexers d may answer searcher p's remote searches over repo R at this state S, as
// DESIGN-DETAILS 7.2.2's E1 to E6. Both ends call it, each in its own newest verified state at every send and every
// page (FI-24): the asker with itself as searcher, the indexer with the requester as searcher, checking that its own
// id is in the answer, so E1 and E2 are judged for the indexer by this code too.
//
//	E1  d stands: admitted, not revoked, parked or suspended, its admission not past not_after; neither ephemeral
//	    nor read_only; d is not p
//	E2  scopes(d), the scopes at which d's designation holds with services that open and name search, is not empty
//	E3  p stands as d does, and is an untagged member device, not ephemeral
//	E4  d and p both read R (§8.12's RepoReaders), and R's kind is none of secret, config, mailcfg
//	E5  R owner-bound to member M (a vault or mailbox): d is a consented device of M (§8.5), whoever else reads R;
//	    member is in scopes(d), or network is and S holds one member (a personal network); and p is a consented
//	    device of M or the subject of a live EvsShare of R
//	E6  R a team repo (general, which a group inbox is, record, team_record, the directory): network is in
//	    scopes(d), or member is and d and p are untagged devices of one member
//
// Under ordinary E5 a vault or mailbox goes only to its owner's consented indexers. The audit reader gets
// none. Tagged device indexers answer team repos at network scope. Under §11.10 the network's designated
// indexer enclave may also answer its grantor's own mailbox under an exact live seat (QD-2174). Unknown
// kinds have no indexers.
//
// services opens a designation's sealed services, the caller holding the key of the config's generation
// (ConfigIndexerServicesOpener); a designation it cannot open serves no search.
func (self *ConfigState) SearchIndexersFor(searcherId Id, repoId Id, services func(indexer ConfigIndexer) ([]protocol.IndexerService, bool)) []Id {
	return self.searchIndexersAt(searcherId, repoId, services, self.timeMs)
}

// The signed state remains authoritative as admissions and grants expire between config entries.
func (self *ConfigState) searchIndexersAt(searcherId Id, repoId Id, services func(ConfigIndexer) ([]protocol.IndexerService, bool), nowMs int64) []Id {
	nowMs = max(self.timeMs, nowMs)
	acl, err := self.Acl()
	if err != nil || services == nil {
		return nil
	}
	repo := acl.Repo(repoId)
	// E3: a paired device (bit 5) is no member device, so it searches nothing remotely
	searcher, standing := self.standingSidecar(searcherId, nowMs)
	if repo == nil || !standing || !configRowMemberDevice(searcher) || acl.Suspended(searcherId) {
		return nil
	}
	searcherMember, _ := configRowMember(searcher)
	// E4's kinds, and which of E5 and E6 decides
	ownerBound := false
	switch repo.GetKind() {
	case protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_MAILBOX:
		ownerBound = true
	case protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_RECORD, protocol.RepoKind_REPO_KIND_TEAM_RECORD,
		protocol.RepoKind_REPO_KIND_DIRECTORY:
	default:
		return nil
	}
	readers := self.RepoReadersAt(repoId, time.UnixMilli(nowMs))
	if !slices.Contains(readers, searcherId) {
		return nil
	}
	ownerId := Id{}
	if ownerBound {
		// E5's third line, which no indexer changes
		ownerId, err = IdFromBytes(repo.GetOwnerMemberId())
		if err != nil || ownerId == (Id{}) {
			return nil
		}
		if !acl.ConsentedFor(searcherId, ownerId) && !self.evsShareSubjectAt(acl, searcherId, repoId, nowMs) {
			return nil
		}
	}
	oneMember := len(self.members) == 1

	// E2: Indexers answers by subject then scope, so a subject's scopes are adjacent
	type searchScopes struct {
		sidecarId Id
		network   bool
		member    bool
	}
	subjects := []searchScopes{}
	for _, indexer := range self.Indexers() {
		offered, opened := services(indexer)
		if !opened || !slices.Contains(offered, protocol.IndexerService_INDEXER_SERVICE_SEARCH) || acl.Suspended(indexer.SidecarId) {
			continue
		}
		if len(subjects) == 0 || subjects[len(subjects)-1].sidecarId != indexer.SidecarId {
			subjects = append(subjects, searchScopes{sidecarId: indexer.SidecarId})
		}
		scopes := &subjects[len(subjects)-1]
		switch indexer.Scope {
		case protocol.IndexerScope_INDEXER_SCOPE_NETWORK:
			scopes.network = true
		case protocol.IndexerScope_INDEXER_SCOPE_MEMBER:
			scopes.member = true
		}
	}

	answering := []Id{}
	for _, scopes := range subjects {
		if !scopes.network && !scopes.member {
			continue
		}
		// E1; Indexers left out a revoked, parked or suspended subject
		indexer, standing := self.standingSidecar(scopes.sidecarId, nowMs)
		if !standing || indexer.GetEphemeral() || configRowReadOnly(indexer) || scopes.sidecarId == searcherId {
			continue
		}
		// E4
		if !slices.Contains(readers, scopes.sidecarId) {
			continue
		}
		answers := false
		if ownerBound {
			answers = acl.ConsentedFor(scopes.sidecarId, ownerId) && (scopes.member || (scopes.network && oneMember))
		} else {
			indexerMember, indexerUntagged := configRowMember(indexer)
			answers = scopes.network || (scopes.member && indexerUntagged && indexerMember == searcherMember)
		}
		if answers {
			answering = append(answering, scopes.sidecarId)
		}
	}
	// The one designated enclave can answer only its grantor's own
	// mailbox, including on a Team. Ordinary scopes stay unchanged.
	if repo.GetKind() == protocol.RepoKind_REPO_KIND_MAILBOX && acl.ConsentedFor(searcherId, ownerId) {
		if id, known := self.enclaveSearchDesignation(nowMs, services); known && slices.Contains(readers, id) && self.enclaveSearchSeat(acl, id, searcherId, repoId, nowMs) && !slices.Contains(answering, id) {
			answering = append(answering, id)
		}
	}
	return answering
}

// Whether the sidecar is the subject of a live EvsShare of the repo at this state's time, as §8.5 gives its read: a
// share whose signer counts (a consented device of the repo's owner, outside every cascade), unexpired, whose subject
// names the sidecar as §8.6 reads a share's subject, and which no config writer's RepoRevoke voids
// (AclState.shareReaches): a sidecar that still reads the repo by another right is no share's subject by one that ended.
func (self *ConfigState) evsShareSubject(acl *AclState, sidecarId Id, repoId Id) bool {
	return self.evsShareSubjectAt(acl, sidecarId, repoId, self.timeMs)
}

// Evaluates a verified share at the instant its reader is asking.
func (self *ConfigState) evsShareSubjectAt(acl *AclState, sidecarId, repoId Id, atMs int64) bool {
	repo := acl.repos[repoId]
	sidecar := acl.sidecarState(sidecarId)
	if repo == nil || sidecar == nil {
		return false
	}
	for i := range repo.shares {
		if acl.shareReaches(sidecar, repo, &repo.shares[i], atMs) {
			return true
		}
	}
	return false
}

// The network's indexers at the newest verified state, for `ur indexer ls`.
func (self *Sidecar) Indexers() ([]ConfigIndexer, error) {
	state, err := self.configState()
	if err != nil {
		return nil, err
	}
	return state.Indexers(), nil
}

// The network's store indexer at the newest verified state (ConfigState.StoreIndexer), for `ur indexer ls`: false for
// none, before the state stands, and where the store is hosted, a compute plan's or a Team's, whose readers ignore
// IndexerSet.store (owner decision 816; §48.11).
func (self *Sidecar) StoreIndexer() (Id, bool) {
	if limits, ok := self.StorageLimits(); ok && storageLimitsStoreTier(limits) != storageTierCommunity {
		return Id{}, false
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return Id{}, false
	}
	indexer, ok := state.StoreIndexer()
	return indexer.SidecarId, ok
}

// The config generation's key was not given, so services cannot be sealed: the designation is refused, never signed
// with its services in the clear.
var errConfigIndexerNoKey = errors.New("no key of the config's generation here: an indexer's services ride sealed to it")

// One IndexerSet an Owner's or Admin's device files (DesignateIndexerSidecar), as the person chose it on /dev/tty or in
// an app: `ur indexer add [--store]` on its host, and an app's SetStoreIndexer through storage.designate.
type IndexerDesignation struct {
	// The subject, a sidecar this network's state admits; the zero Id is this device. Zero with EnclaveId.
	SidecarId Id
	// network or member; a store designation is network's alone.
	Scope protocol.IndexerScope
	// The services it runs, sealed to the config's current generation (IndexerServices). A store designation may name
	// none: a subject already designated at network scope keeps the services that designation runs, and any other
	// holds the store alone. Every other designation names at least one.
	Services []protocol.IndexerService
	// IndexerSet.store: the subject holds the Community network's store (owner decision 816; D-TEAM-35).
	Store bool
	// With Store and this device the subject: the devices with a store of their own (Sidecar.StoresElsewhere) that the
	// person was shown before their yes. One that isn't among them, or that is paired with this device, refuses it.
	BesideIds []Id
	// The network's indexer enclave (DESIGN-COMPUTE.md §11.10) in place of SidecarId. With Store, the subject is the
	// admission of its one standing incarnation, which readers hold to bit 4, since a store designation never names
	// an enclave_id; without, the designation names the enclave_id.
	EnclaveId *Id
	// The config repo's key of its current generation, which services seal under (the GkmClient's CurrentRepoKey of
	// the config repo); nil takes the installed config keys (InstallConfigKeys). With neither, a designation that
	// names services, or keeps them, is refused.
	ConfigKey func(ctx context.Context) (*EvsRepoKey, error)

	// DesignateIndexer's: the caller's host is an app's, where search is refused.
	appHost bool
	// The person's choice of a device in the move of the storage (storage_home_mover.go): this device may be an app's or
	// a browser's, and the plan may be one that keeps the store hosted until the move has brought it home.
	home bool
	// DesignateStoreHolder's, while nothing brings what the network's devices hold into another one's store: a first store
	// designation may name this device alone.
	thisDeviceAlone bool
	// A store removal's own naming (storage_migrate_keep_access.go): told the designation's nonce before anything of it
	// is kept or posted, and with an error nothing is. Nil for a person's designation.
	signs func(nonce []byte) error
	// A full copy that takes the lost holder's place (storage_take_over.go): given the Signed statements in place of the log,
	// which nobody reaches while its holder is away. Nil for every other designation.
	hands func(ctx context.Context, signed [][]byte) error
}

// A store designation the signer refuses before anything is signed (STORAGE_REFUSED at storage.designate): the
// readers' own rules for a store designation (configCheckIndexerSet, checkStoreIndexerSet), beside the signer's: the
// tier, the leg, and a store indexer already standing, whose store only an Owner's own device takes over. Its text
// names no id (I-13).
var ErrIndexerStoreRefused = errors.New("store designation refused")

// The refusal reasons, which storage.designate's refusal carries as its message.
const (
	indexerStoreRefusedScope    = "a store indexer is designated at network scope alone"
	indexerStoreRefusedTier     = "a store indexer is for networks that keep their own storage"
	indexerStoreRefusedTierOpen = "the network's tier is not known yet"
	indexerStoreRefusedAppHost  = "an app or browser holds only its island, never the network store"
	indexerStoreRefusedOwner    = "a store designation needs an Owner's device"
	indexerStoreRefusedSubject  = "the subject is no admitted, standing sidecar of this network"
	indexerStoreRefusedServes   = "an ephemeral, read_only or agents' enclave sidecar holds no store"
	indexerStoreRefusedPair     = "the designating device must have paired with the subject"
	indexerStoreRefusedDisk     = "an indexer enclave holds the store only on a persistent disk (bit 4)"
	indexerStoreRefusedEnclave  = "the indexer enclave has no one standing incarnation"
	indexerStoreRefusedBoth     = "a designation names a sidecar or the indexer enclave, not both"
	indexerStoreRefusedMove     = "another device is the store indexer: the store moves to no paired device"
	indexerStoreRefusedTaker    = "the network's storage goes only to an Owner's own device, which takes it over itself"
	indexerStoreRefusedMover    = "another device is the store indexer: the store moves only to an Owner's own device, which takes it over itself"
	indexerStoreRefusedRetire   = "this device is the store indexer: its designation goes only with the store's move (ur indexer rm --store, then ur storage migrate)"
	indexerStoreRefusedServices = "the standing designation's services do not open here, so they cannot be kept"
	indexerStoreRefusedSeveral  = "the network names another device to hold its storage beside this one: name the one that is to hold it once more, then change what this one does"
	indexerStoreRefusedState    = "no verified config state"
	indexerStoreRefusedOthers   = "other devices have storage of their own that the question didn't name"
	// storage.designate's, which asks the person no question
	indexerStoreRefusedUnasked = "other devices have storage of their own, and this program can't bring their files along. To make this computer the network's " +
		"storage all the same, run ur indexer add --store on it: it names them and asks first"
	indexerStoreRefusedPaired = "this device is paired with others that have storage of their own, and this program can't bring their files along. " +
		"End those pairs first (ur pair rm), and each device goes on with its own files"
	indexerStoreRefusedElsewhere = "this program can't bring what the network's devices have saved into another device's storage, so it can't make another one " +
		"the network's. A computer makes itself that: ur indexer add --store, run there"
)

// A refusal for reason.
func indexerStoreRefused(reason string) error {
	return fmt.Errorf("%w: %s", ErrIndexerStoreRefused, reason)
}

// Another device that has a store of its own.
type StoreElsewhere struct {
	SidecarId Id     `json:"sidecar_id"`
	Name      string `json:"name,omitempty"`
	// it's paired with this device
	Paired bool `json:"paired,omitempty"`
}

// A store designation is refused beside stores of other devices while what those hold can't move into this one: their devices
// wouldn't join it (storage_join_keep.go). A pair would end by it (acl_state.go), so the person ends it first.
// Any other device loses nothing, so it's enough that the person was shown it (IndexerDesignation.BesideIds). It wraps
// ErrIndexerStoreRefused. Its text names no device; who shows it to the person names Stores.
type IndexerStoreElsewhereError struct {
	Stores []*StoreElsewhere
}

// Says that others hold a store, or that a paired device does, which has its own way out.
func (self *IndexerStoreElsewhereError) Error() string {
	reason := indexerStoreRefusedOthers
	if self.paired() {
		reason = indexerStoreRefusedPaired
	}
	return indexerStoreRefused(reason).Error()
}

// Whether one of them is paired with this device: the person ends that pair first, whatever they were shown.
func (self *IndexerStoreElsewhereError) paired() bool {
	return slices.ContainsFunc(self.Stores, func(store *StoreElsewhere) bool { return store.Paired })
}

// So that a caller who only asks whether the designation was refused needs no case for this one.
func (self *IndexerStoreElsewhereError) Unwrap() error {
	return ErrIndexerStoreRefused
}

// Which other devices are known to have a store whose files can't come along (storage_elsewhere.go); nil on the legs that list none.
var storesElsewhere func(self *Sidecar, ctx context.Context) []*StoreElsewhere

// Has our servers know which device has the storage before the log names subjectId in its place (storage_holder_tell.go), nil
// on a build that moves none.
var storeHolderBefore func(self *Sidecar, ctx context.Context, subjectId Id) error

// Has our servers know which device has the storage after they took this device's removal of removedId (storage_holder_other.go),
// nil on a build that moves none.
var storeHolderAfterRemoval func(self *Sidecar, ctx context.Context, removedId Id)

// The verified state of an authority that is the config follower's (ConfigAuthority), or embeds it.
type configStateAuthority interface {
	configVerifiedState() *ConfigState
}

// The follower's newest verified state, nil before it stands.
func (self *ConfigAuthority) configVerifiedState() *ConfigState {
	if self == nil || self.client == nil {
		return nil
	}
	return self.client.State()
}

// The verified state of authority, nil before it stands and for an authority that is no config follower's.
func configStateOf(authority SidecarAuthority) *ConfigState {
	if states, ok := authority.(configStateAuthority); ok {
		return states.configVerifiedState()
	}
	return nil
}

// The installed authority's newest verified state: ErrSidecarActNoAuthority with none, or with an authority that is no
// config follower's.
func (self *Sidecar) verifiedConfigState() (*ConfigState, error) {
	authority, ok := self.authority().(configStateAuthority)
	if !ok {
		return nil, ErrSidecarActNoAuthority
	}
	state := authority.configVerifiedState()
	if state == nil {
		return nil, ErrSidecarActNoAuthority
	}
	return state, nil
}

// Whether this leg is an app's or a browser's role, which never holds the network store (D-TEAM-35), as the storage
// component reads it.
func indexerAppHostLeg() bool {
	return sidecarPhoneLeg || sidecarSettingsLeg == sidecarLegWorker
}

// The signer's verdicts on a store designation at state before anything is signed (D-TEAM-35; §7.9's Indexers), the
// readers' rules beside them so the person hears why at once and nothing refused is signed: network scope; signerId an
// Owner's standing device; the subject admitted and standing, neither ephemeral, read_only nor an agents' enclave;
// a paired subject admitted by signerId; and the indexer enclave's one standing incarnation with bit 4. While another
// device is the store indexer the subject must be an Owner's own device, since it takes the store over by its own hand
// (storage_migrate_whole_across.go), and so must the first one named be, to take the signer's island over
// (storage_give_island.go), though its member's signature may still be on its way. A paired device named so holds nothing
// until it joins, so the signer may name itself in its place. An enclave takes the store, or gives it up, in a move of
// the storage alone (config_indexer_enclave.go). Answers the subject's sidecar_id; a refusal
// wraps ErrIndexerStoreRefused. nowMs is the signer's clock. The tier and the leg are the Sidecar's to judge
// (DesignateIndexerSidecar), since a state knows neither.
func CheckStoreDesignation(state *ConfigState, signerId Id, designation *IndexerDesignation, nowMs int64) (Id, error) {
	if state == nil || designation == nil {
		return Id{}, indexerStoreRefused(indexerStoreRefusedState)
	}
	if designation.Scope != protocol.IndexerScope_INDEXER_SCOPE_NETWORK {
		return Id{}, indexerStoreRefused(indexerStoreRefusedScope)
	}
	signers := []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: signerId}}
	if _, ok := state.anyMemberDevice(signers, max(state.timeMs, nowMs), func(_ Id, _ Id, role bridge.MemberRole) bool {
		return role == bridge.MemberRole_MEMBER_ROLE_OWNER
	}); !ok {
		return Id{}, indexerStoreRefused(indexerStoreRefusedOwner)
	}
	subjectId := designation.SidecarId
	if designation.EnclaveId != nil {
		if subjectId != (Id{}) {
			return Id{}, indexerStoreRefused(indexerStoreRefusedBoth)
		}
		incarnationId, ok := state.standingEnclaveIncarnation(*designation.EnclaveId, max(state.timeMs, nowMs))
		if !ok {
			return Id{}, indexerStoreRefused(indexerStoreRefusedEnclave)
		}
		subjectId = incarnationId
	} else if subjectId == (Id{}) {
		subjectId = signerId
	}
	subject, standing := state.standingSidecar(subjectId, max(state.timeMs, nowMs))
	if !standing || subject.GetParkedAt() != 0 || state.suspendNames(subjectId) {
		return Id{}, indexerStoreRefused(indexerStoreRefusedSubject)
	}
	enclave, isEnclave := ConfigRowEnclaveAdmission(subject)
	switch {
	case subject.GetEphemeral() || configRowReadOnly(subject) || configRowEnclave(subject) ||
		(isEnclave && enclave.Agents):
		return Id{}, indexerStoreRefused(indexerStoreRefusedServes)
	case isEnclave && subject.GetCapabilities()&configCapabilityPersistentDisk == 0:
		return Id{}, indexerStoreRefused(indexerStoreRefusedDisk)
	case configRowPaired(subject):
		admissionSigners := subject.GetAdmissionSigners()
		if len(admissionSigners) != 1 || !bytes.Equal(admissionSigners[0], signerId.Bytes()) {
			return Id{}, indexerStoreRefused(indexerStoreRefusedPair)
		}
	}
	indexer, designated := state.StoreIndexer()
	if into, refused := state.checkStoreEnclaves(designation, subjectId, max(state.timeMs, nowMs)); refused != "" {
		return Id{}, indexerStoreRefused(refused)
	} else if into {
		return subjectId, nil
	}
	if !designated && subjectId != signerId && !isEnclave {
		if memberId, untagged := configRowMember(subject); !untagged || state.members[memberId].GetRole() != bridge.MemberRole_MEMBER_ROLE_OWNER {
			return Id{}, indexerStoreRefused(indexerStoreRefusedTaker)
		}
	}
	if designated && indexer.SidecarId != subjectId {
		holder := state.SidecarRow(indexer.SidecarId)
		if configRowPaired(subject) || configRowPaired(holder) && subjectId != signerId {
			return Id{}, indexerStoreRefused(indexerStoreRefusedMove)
		}
		if _, ok := state.anyMemberDevice([]ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: subjectId}}, max(state.timeMs, nowMs), func(_ Id, _ Id, role bridge.MemberRole) bool {
			return role == bridge.MemberRole_MEMBER_ROLE_OWNER
		}); !ok {
			return Id{}, indexerStoreRefused(indexerStoreRefusedMover)
		}
		if acl, err := state.Acl(); err != nil || !acl.Consented(subjectId) {
			return Id{}, indexerStoreRefused(indexerStoreRefusedMover)
		}
	}
	return subjectId, nil
}

// The sidecar_id of the indexer enclave's one standing incarnation, the admission naming tag:enclave-<enclaveId>
// without bit 3; false for none, or for more than one standing.
func (self *ConfigState) standingEnclaveIncarnation(enclaveId Id, nowMs int64) (Id, bool) {
	tagId := EnclaveIdTagAtom(enclaveId)
	found := []Id{}
	for sidecarId, row := range self.sidecars {
		enclave, ok := ConfigRowEnclaveAdmission(row)
		if !ok || enclave.Agents || enclave.EnclaveTagId != tagId {
			continue
		}
		if _, standing := self.standingSidecar(sidecarId, nowMs); standing && row.GetParkedAt() == 0 && !self.suspendNames(sidecarId) {
			found = append(found, sidecarId)
		}
	}
	if len(found) != 1 {
		return Id{}, false
	}
	return found[0], true
}

// The services sidecarId's standing designation at scope runs, opened under the config repo's key of the generation
// its seal names, from the installed config keys or this device's held generations; none where none stands. A
// designation whose services do not open answers its error.
func (self *Sidecar) indexerStandingServices(state *ConfigState, sidecarId Id, scope protocol.IndexerScope) ([]protocol.IndexerService, error) {
	for _, indexer := range state.Indexers() {
		if indexer.SidecarId != sidecarId || indexer.Scope != scope {
			continue
		}
		return self.indexerServices(state, indexer)
	}
	return nil, nil
}

// The services of one designation of state, opened as indexerStandingServices opens them; none for one that names none.
func (self *Sidecar) indexerServices(state *ConfigState, indexer ConfigIndexer) ([]protocol.IndexerService, error) {
	if len(indexer.SealedServices) == 0 {
		return nil, nil
	}
	configRepoId, _ := IdFromBytes(state.Genesis().GetConfigRepoId())
	return indexer.OpenServices(func(generation uint64) *EvsRepoKey {
		if keys := self.configKeys(); keys != nil {
			if key := keys.ConfigKeyAt(generation); key != nil {
				return key
			}
		}
		return self.indexerHeldConfigKey(configRepoId, generation)
	})
}

// The end of a device's store designation, which leaves it the services it runs for the network.
type indexerStoreEnd struct {
	statement *protocol.IndexerSet
	services  []protocol.IndexerService
}

// The ends of every store designation state holds beside subjectId's, in the order that never has an older word hold the
// store between two of them: the newest first, the store indexer's after each that stands. A paired device's keeps no
// service, since the log takes a designation of one for the store alone. Nor does a suspended or parked device's whose
// services do not open here: it runs none now, and a device the person may have lost keeps the store from no other.
func (self *Sidecar) indexerStoreEnds(state *ConfigState, subjectId Id) ([]*indexerStoreEnd, error) {
	ends := []*indexerStoreEnd{}
	for _, indexer := range state.otherStoreDesignations(subjectId) {
		subject := state.SidecarRow(indexer.SidecarId)
		services := []protocol.IndexerService{}
		if !configRowPaired(subject) {
			opened, err := self.indexerServices(state, indexer)
			if err != nil && subject.GetParkedAt() == 0 && !state.Suspended(indexer.SidecarId) {
				return nil, err
			}
			services = opened
		}
		ends = append(ends, &indexerStoreEnd{
			statement: &protocol.IndexerSet{SidecarId: indexer.SidecarId.Bytes(), Scope: indexer.Scope, Retire: len(services) == 0},
			services:  services,
		})
	}
	return ends, nil
}

// An enclave that isn't given the network's mail (enclaveMailOpenTo).
var ErrIndexerEnclaveMail = errors.New("this computer can't receive the network's mail yet: the other members' devices couldn't check it")

// Whether the enclave that statement names may get the network's mail from this device: by its enclave's id alone, since
// the notice to every member, a Team's wait and each member's own look (IndexerNotice, enclave_indexer_check.go) go by it.
// One in a person's own cloud alone has a disk of its own (bit 4 of its admission), and a member's device can't look at
// one there yet.
func (self *Sidecar) enclaveMailOpenTo(statement *protocol.IndexerSet) bool {
	if !self.enclaveMailOpen() {
		return false
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return false
	}
	enclaveId, err := IdFromBytes(statement.EnclaveId)
	if err != nil || enclaveId == (Id{}) {
		return false
	}
	return !slices.ContainsFunc(state.EnclaveIncarnations(EnclaveIdTagAtom(enclaveId)), func(sidecarId Id) bool {
		row := state.SidecarRow(sidecarId)
		return row.GetRevokedAt() == 0 && row.GetCapabilities()&configCapabilityPersistentDisk != 0 && !self.enclaveMailOpenAt(EnclaveProviderGcp)
	})
}

// Whether statement, which designation makes, names an enclave: by its enclave's id or by the sidecar of one, the
// network's indexer enclave, which its tags alone say, as an agents' enclave (bit 3). An error where the network's
// verified state isn't there to say.
func (self *Sidecar) indexerNamesEnclave(designation *IndexerDesignation, statement *protocol.IndexerSet) (bool, error) {
	if designation.EnclaveId != nil {
		return true, nil
	}
	subjectId, err := IdFromBytes(statement.SidecarId)
	if err != nil {
		return false, err
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return false, err
	}
	row := state.SidecarRow(subjectId)
	_, isEnclave := ConfigRowEnclaveAdmission(row)
	return isEnclave || configRowEnclave(row), nil
}

// Designates an indexer (§7.9's IndexerSet; TEAM-M2-18; D-TEAM-27, D-TEAM-35) as the person confirmed it (origin,
// never MCP or a hook), signed by this device: `ur indexer add`'s subject is this device, and a store designation,
// `ur indexer add --store` on its host or an app's SetStoreIndexer (storage.designate), may name another daemon this
// device's store admits, or the network's indexer enclave. Services ride sealed to the config's current generation
// (designation.ConfigKey, else the installed config keys); search is refused on an app host, an indexer being an
// always-on `ur daemon` (owner decisions 150, 197). An enclave gets the network's mail only once that is open
// (ErrIndexerEnclaveMail), and this act is then the whole yes to it: what it receives, reads and deposits stands on the
// designation alone (config_enclave_mail.go). In a network whose enclave_mail feature is off nothing is signed
// (ErrAuthFeatureOff): the start of such an enclave asks for the feature first (EnclaveLauncher.mailReady).
//
// A store designation is for a network that keeps its own storage, Community's or Pro's without a compute plan (owner
// decision 816; CO-125), and an Owner's act: on a compute plan or a Team, with the tier not known yet, on an app's or a
// browser's role naming itself, and wherever CheckStoreDesignation refuses, nothing is signed and the answer wraps
// ErrIndexerStoreRefused. While nothing brings the devices' content over, so is this device's own where it's paired with one that
// has a store of its own, or where the person wasn't shown another such device (IndexerStoreElsewhereError), and storage.designate's
// of another first holder (DesignateStoreHolder). A re-designation of the store indexer at
// network scope that drops store keeps it, and is refused while another store designation stands, which would then be the
// earlier one. Where another device is the store indexer the act ends that one's store after naming the new one, and every
// other store designation left standing before it, so none of them holds the store later: each goes on for its services,
// or is retired where it runs none. The store itself then moves by the new one's own migration
// (storage_migrate_whole_across.go), its old holder serving until then.
func (self *Sidecar) DesignateIndexerSidecar(ctx context.Context, designation *IndexerDesignation, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	if designation == nil {
		return errors.New("no designation")
	}
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	appHost := designation.appHost || indexerAppHostLeg()
	services := slices.Clone(designation.Services)
	if appHost && slices.Contains(services, protocol.IndexerService_INDEXER_SERVICE_SEARCH) {
		return errors.New("an app host answers no remote search: search is an always-on daemon's")
	}
	identity := self.currentIdentity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	statement := &protocol.IndexerSet{Scope: designation.Scope}
	// the store designations this one ends, and whether they end before it lands
	ends, endsFirst := []*indexerStoreEnd{}, false
	switch {
	case designation.Store:
		if appHost && !designation.home && designation.EnclaveId == nil && (designation.SidecarId == (Id{}) || designation.SidecarId == identity.SidecarId) {
			return indexerStoreRefused(indexerStoreRefusedAppHost)
		}
		if err := self.indexerStoreTier(ctx); err != nil && !(designation.home && self.storageGoesHome()) {
			return err
		}
		state, err := self.verifiedConfigState()
		if err != nil {
			return indexerStoreRefused(indexerStoreRefusedState)
		}
		subjectId, err := CheckStoreDesignation(state, identity.SidecarId, designation, self.clock.Now().UnixMilli())
		if err != nil {
			return err
		}
		// the one that is the store indexer already is only confirmed
		holder, stands := state.StoreIndexer()
		if _, enclave := ConfigRowEnclaveAdmission(state.SidecarRow(subjectId)); enclave && (!stands || holder.SidecarId != subjectId) &&
			(!designation.home || !enclaveStoreMoves()) {
			// it administers no folder, so it pulls none: without the move that brings them, every other device would wait
			// for a store that never fills
			return indexerStoreRefused(indexerStoreRefusedEnclaveMove)
		}
		if !stands && designation.thisDeviceAlone && subjectId != identity.SidecarId {
			return indexerStoreRefused(indexerStoreRefusedElsewhere)
		}
		if !stands && subjectId == identity.SidecarId && storesElsewhere != nil {
			stores := slices.DeleteFunc(storesElsewhere(self, ctx), func(store *StoreElsewhere) bool {
				return !store.Paired && slices.Contains(designation.BesideIds, store.SidecarId)
			})
			if 0 < len(stores) {
				return &IndexerStoreElsewhereError{Stores: stores}
			}
		}
		statement.SidecarId = subjectId.Bytes()
		statement.Store = true
		if len(services) == 0 {
			if services, err = self.indexerStandingServices(state, subjectId, designation.Scope); err != nil {
				return indexerStoreRefused(indexerStoreRefusedServices)
			}
		}
		if ends, err = self.indexerStoreEnds(state, subjectId); err != nil {
			return indexerStoreRefused(indexerStoreRefusedServices)
		}
		// named once more, the holder's designation is the newest, and another that still stood would hold the store
		indexer, stands := state.StoreIndexer()
		endsFirst = stands && indexer.SidecarId == subjectId
		if storeHolderBefore != nil && designation.hands == nil && designation.signs == nil {
			if err := storeHolderBefore(self, ctx, subjectId); err != nil {
				return err
			}
		}
	case len(services) == 0:
		return errors.New("a designation names at least one service")
	case designation.EnclaveId != nil:
		if designation.SidecarId != (Id{}) {
			return errors.New("a designation names a sidecar or an enclave, not both")
		}
		statement.EnclaveId = designation.EnclaveId.Bytes()
	default:
		subjectId := designation.SidecarId
		if subjectId == (Id{}) {
			subjectId = identity.SidecarId
		}
		statement.SidecarId = subjectId.Bytes()
		// the store indexer's re-designation keeps store: dropping it is a migration's act (storage-moves)
		if state, err := self.verifiedConfigState(); err == nil && designation.Scope == protocol.IndexerScope_INDEXER_SCOPE_NETWORK {
			if indexer, ok := state.StoreIndexer(); ok && indexer.SidecarId == subjectId {
				if 0 < len(state.otherStoreDesignations(subjectId)) {
					// signed again, this one is the newest and the store the other's, a suspended or parked device's once that
					// ends, which is no word of the person's here
					return indexerStoreRefused(indexerStoreRefusedSeveral)
				}
				statement.Store = true
			}
		}
	}
	enclaveMail := false
	if statement.Scope == protocol.IndexerScope_INDEXER_SCOPE_NETWORK && slices.Contains(services, protocol.IndexerService_INDEXER_SERVICE_MAIL) {
		isEnclave, err := self.indexerNamesEnclave(designation, statement)
		if err != nil {
			return err
		}
		if isEnclave && !self.enclaveMailOpenTo(statement) {
			return ErrIndexerEnclaveMail
		}
		if isEnclave {
			// the yes to its mail: nothing else is asked for or approved (config_enclave_mail.go)
			if state, err := self.verifiedConfigState(); err != nil {
				return err
			} else if !state.AuthFeatureOn(AuthFeatureEnclaveMail) {
				return fmt.Errorf("%w: %s", ErrAuthFeatureOff, AuthFeatureEnclaveMail)
			}
			enclaveMail = true
		}
	}
	var repoKey *EvsRepoKey
	if 0 < len(services) || slices.ContainsFunc(ends, func(end *indexerStoreEnd) bool { return 0 < len(end.services) }) {
		configKey := designation.ConfigKey
		if configKey == nil {
			if keys := self.configKeys(); keys != nil {
				configKey = keys.CurrentConfigKey
			}
		}
		if configKey == nil {
			return errConfigIndexerNoKey
		}
		var err error
		if repoKey, err = configKey(ctx); err != nil {
			return fmt.Errorf("%w: %w", errConfigIndexerNoKey, err)
		}
	}
	seal := func(services []protocol.IndexerService, enclaveMail bool) func(header *bridge.StatementHeader, statement proto.Message) error {
		if len(services) == 0 {
			return nil
		}
		return func(header *bridge.StatementHeader, statement proto.Message) error {
			sealed, err := SealConfigBody(repoKey, NewConfigSealContext(bridge.SignedType_SIGNED_INDEXER_SET, header), &protocol.IndexerServices{Services: services}, nil)
			if err != nil {
				return err
			}
			if designation := statement.(*protocol.IndexerSet); enclaveMail {
				designation.SealedMailServices = sealed
			} else {
				designation.SealedServices = sealed
			}
			return nil
		}
	}
	act, err := self.newAct(origin)
	if err != nil {
		return err
	}
	named := &indexerStoreEnd{statement: statement, services: services}
	statements, namedIndex := append([]*indexerStoreEnd{named}, ends...), 0
	if endsFirst {
		statements, namedIndex = append(ends, named), len(ends)
	}
	for _, each := range statements {
		if err := act.AddSealed(bridge.SignedType_SIGNED_INDEXER_SET, each.statement, seal(each.services, enclaveMail && each == named)); err != nil {
			return err
		}
	}
	held, err := act.Hold(ctx, check)
	if err != nil {
		return err
	}
	if designation.signs != nil {
		signed := &protocol.IndexerSet{}
		if err := proto.Unmarshal(act.statements[namedIndex].body, signed); err != nil {
			return err
		}
		if err := designation.signs(signed.GetHeader().GetNonce()); err != nil {
			return err
		}
	} else if designation.Store {
		if err := self.dropStoreNamings(statement.GetSidecarId()); err != nil {
			return err
		}
	}
	if designation.hands != nil {
		return designation.hands(ctx, held.Signed())
	}
	_, err = held.File(ctx)
	return err
}

// nil where the network's tier is Community's: a store indexer is Community's alone. api is asked at the act, since a
// designation is the person's and rare, and its answer kept as the limits' refresh keeps one; an answer api does not
// give leaves the last one kept, and with none the tier is not known and the act refused (fail closed).
func (self *Sidecar) indexerStoreTier(ctx context.Context) error {
	if self.sidecarApi != nil {
		if err := self.refreshStorageLimits(ctx, self.sidecarApi); err != nil {
			self.log.Infof("[storage]the limits were not read for a store designation: %s", err)
		}
	}
	limits, ok := self.StorageLimits()
	switch {
	case !ok:
		return indexerStoreRefused(indexerStoreRefusedTierOpen)
	case storageLimitsStoreTier(limits) != storageTierCommunity:
		return indexerStoreRefused(indexerStoreRefusedTier)
	}
	return nil
}

// Designates this device as an indexer at scope for services (TEAM-M2-18's `ur indexer add`), as the person confirmed
// it (origin, never MCP or a hook), its services sealed to the config's current generation, whose key configKey answers
// (the GkmClient's CurrentRepoKey of the config repo): nil holds none, and the act is refused. search is refused on an
// app host, since an indexer is an always-on `ur daemon` (owner decisions 150, 197). DesignateIndexerSidecar's, naming
// this device; a store indexer designating itself again keeps store.
func (self *Sidecar) DesignateIndexer(ctx context.Context, scope protocol.IndexerScope, services []protocol.IndexerService, appHost bool,
	configKey func(ctx context.Context) (*EvsRepoKey, error), origin SidecarActOrigin, check SidecarPresenceCheck) error {
	if appHost && slices.Contains(services, protocol.IndexerService_INDEXER_SERVICE_SEARCH) {
		return errors.New("an app host answers no remote search: search is an always-on daemon's")
	}
	if len(services) == 0 {
		return errors.New("a designation names at least one service")
	}
	if configKey == nil {
		return errConfigIndexerNoKey
	}
	return self.DesignateIndexerSidecar(ctx, &IndexerDesignation{Scope: scope, Services: services, ConfigKey: configKey, appHost: appHost}, origin, check)
}

// A signing primitive shared with Store designation. This only seals the services and adds the act. It does not
// activate a storage service, apply a migration or expose a Store switch in the ordinary indexer command.
func (self *sidecarAct) addIndexerDesignation(designation *protocol.IndexerSet, services []protocol.IndexerService, repoKey *EvsRepoKey) error {
	return self.AddSealed(bridge.SignedType_SIGNED_INDEXER_SET, designation,
		func(header *bridge.StatementHeader, statement proto.Message) error {
			sealed, err := SealConfigBody(repoKey, NewConfigSealContext(bridge.SignedType_SIGNED_INDEXER_SET, header), &protocol.IndexerServices{Services: services}, self.random)
			if err != nil {
				return err
			}
			statement.(*protocol.IndexerSet).SealedServices = sealed
			return nil
		})
}

// Retires this device's designation at scope (`ur indexer rm`), as the person confirmed it; the subject itself may sign
// it (§7.9's IndexerSet). The Community store indexer's network designation is refused here (ErrIndexerStoreRefused):
// the store moves or goes by a migration alone.
func (self *Sidecar) RetireIndexerScope(ctx context.Context, scope protocol.IndexerScope, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	identity := self.currentIdentity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	// the store indexer's network designation goes only by a migration (storage-moves), which moves the store first:
	// a retire here would leave Community's store with no holder
	if state, err := self.verifiedConfigState(); err == nil && scope == protocol.IndexerScope_INDEXER_SCOPE_NETWORK {
		limits, known := self.StorageLimits()
		if indexer, ok := state.StoreIndexer(); ok && indexer.SidecarId == identity.SidecarId && (!known || storageLimitsStoreTier(limits) == storageTierCommunity) {
			return indexerStoreRefused(indexerStoreRefusedRetire)
		}
	}
	act, err := self.newAct(origin)
	if err != nil {
		return err
	}
	if err := act.Add(bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{SidecarId: identity.SidecarId.Bytes(), Scope: scope, Retire: true}); err != nil {
		return err
	}
	pins, err := act.Run(ctx, check)
	if err != nil {
		return err
	}
	// an enclave this device kept as an indexer alone has no keeper from here on
	self.endRetiredEnclaveKeeping(ctx, pins, scope)
	return nil
}
