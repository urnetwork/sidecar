// QD-1587's implicit tag owners, the compile's half (QD-1754): which ordinary tags a config head with no document lets
// the network's Owners and Admins apply, under the signed implicit_tag_owners feature (DESIGN-COMPUTE §16.6's bits; the
// owner's decisions of 2026-12-04 on question lstn-m13-12-no-document-tag-owners).
//
//	inventory   the head's tags file read as it was signed: a canonical ConfigAtomTable, names in strict order and
//	            no unknown field, each id 16 bytes and none twice. Its commitment covers a domain, the network id, the
//	            file's presence, its length and its bytes, and is what an Owner's or Admin's activation reviews
//	eligible    the ordinary names' ids, sorted. The mail indexer's tag and the enclave and enclave-* names keep their
//	            own authorizers (acl_kind.go, config_enclave.go). An id another selector class holds refuses the head:
//	            a group, a derived atom the compile materialized, an activated grant's source or a statement's atom
//	            row, the autogroup form, network:*, tag:enclave's atom under another name, or an enclave claim under
//	            any name but the one deriving its id
//	document    a head with one gives a tag owners by its tagOwners alone and suppresses the list
//	authority   the list stands apart from the atoms: no tag atom's tag_owner_member_ids gains a member, so CanApplyTag,
//	            confirmations, revocations and every Delegation path gain nothing. Only the direct SidecarAdmit path
//	            is to read it, checking that its sole signer's member is an Owner or Admin at the statement's position
//
//	sealed      the head's ServiceSettings must hold the inventory's commitment in implicit_tag_inventory_sha256,
//	            written beside the bit by an Owner's or Admin's activation of what they reviewed
//	            (Sidecar.ActivateImplicitTagOwners): a head whose tags file is not the sealed inventory, or that seals
//	            none, is refused, so the list never names an id nobody reviewed
//	projected   the eligible ids, in byte order, become AclRows.implicit_admission_tag_ids, apart from the atoms
//
// QD-1754's second half (QD-1801): the feature is registered here (bit 16, implicit_tag_owners), the two wire fields
// carry the list and the seal, the config writer refuses before it prepares a head whose seal does not match its tags
// file (config_writer.go), a first head never sets the bit (config_bootstrap.go), and config_admit.go's direct check
// reads the list. A head without the bit compiles exactly as it did.
//
// On every leg, the sidecar_http page Worker's included: root Id, no connect type. Nothing here creates, derives or
// unwraps a key.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Registers implicit_tag_owners as one this build implements: every reader of this build reads the list and the seal,
// and the feature adds no implicit rule (QD-1754, QD-1801).
func init() {
	registerAuthFeature(AuthFeatureImplicitTagOwners, nil)
}

// Why an implicit tag owners' activation or a head that turns them on is refused: the head's tags file is not the
// inventory the activation reviewed and sealed.
var ErrImplicitTagInventoryUnsealed = fmt.Errorf("%w: the tags file is not the implicit tag inventory an Owner or Admin reviewed", ErrConfigRule)

// The inventory's bounds (QD-702): format values every reader holds alike, so changing one is a format change. The
// package-level read takes DefaultAclImplicitTagSettings(), as ParseAclPolicy takes DefaultAclPolicySettings();
// threading an instance through it is the review phase's settings sweep (QD-706).
type AclImplicitTagSettings struct {
	// The most ordinary ids one inventory gives direct admission: 4,096, a bound of its own beside AclRows' 4,096
	// physical atoms, since a listed id adds no atom row.
	AdmissionTagMaxCount int
	// The most rows the follower's preview keeps, reserved names included: twice AdmissionTagMaxCount.
	PreviewRowMaxCount int
	// The most tags file bytes the follower's preview keeps: PreviewRowMaxCount canonical rows, each at most its
	// longest name, a 16-byte id and six framing bytes.
	PreviewMaxByteCount int
}

// The format's values. A fresh value each call.
func DefaultAclImplicitTagSettings() *AclImplicitTagSettings {
	admissionTagMaxCount := 4096
	previewRowMaxCount := 2 * admissionTagMaxCount
	return &AclImplicitTagSettings{
		AdmissionTagMaxCount: admissionTagMaxCount,
		PreviewRowMaxCount:   previewRowMaxCount,
		PreviewMaxByteCount:  (aclTagMaxByteCount + 22) * previewRowMaxCount,
	}
}

// The reviewed table, its eligible ordinary IDs, and the commitment covering all its bytes.
type aclImplicitTagInventory struct {
	table           *protocol.ConfigAtomTable
	admissionTagIds []Id
	commitment      [sha256.Size]byte
}

// Existing namespaces verified by the caller before reading an implicit admission inventory.
type aclImplicitTagNamespaces struct {
	// Signed group IDs, unrelated selectors, and claims without a verified name binding.
	foreignIds map[Id]struct{}
	// Existing reserved names verified to denote the same selector. A claim proves an ID,
	// so an enclave name must also derive that ID before this map can carry the name.
	reservedTagNames map[Id]string
}

// Reads the exact tags file from a validated head for an implicit admission inventory.
func aclReadImplicitTagInventory(networkId Id, present bool, raw []byte, namespaces aclImplicitTagNamespaces) (*aclImplicitTagInventory, error) {
	if !present && len(raw) != 0 {
		return nil, aclCompileRefusal("an absent tags file has bytes")
	}
	table := &protocol.ConfigAtomTable{}
	if err := proto.Unmarshal(raw, table); err != nil {
		return nil, aclCompileRefusal("the tags file is not a tag table")
	}
	return aclReadImplicitTagTable(networkId, present, raw, table, namespaces)
}

// Checks the canonical encoding of an already decoded tags file before using its inventory.
func aclReadImplicitTagTable(networkId Id, present bool, raw []byte, table *protocol.ConfigAtomTable, namespaces aclImplicitTagNamespaces) (*aclImplicitTagInventory, error) {
	if len(table.ProtoReflect().GetUnknown()) != 0 {
		return nil, aclCompileRefusal("the tag table has an unknown field")
	}
	canonical, err := proto.MarshalOptions{Deterministic: true}.Marshal(table)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, aclCompileRefusal("the tag table is not canonically encoded")
	}

	admissionTagMaxCount := DefaultAclImplicitTagSettings().AdmissionTagMaxCount
	inventory := &aclImplicitTagInventory{table: table}
	seenIds := map[Id]struct{}{}
	wildcardAtom, enclaveAtom := aclNetworkWildcardAtom(), EnclaveTagAtom()
	previousName := ""
	for i, entry := range table.GetAtoms() {
		if len(entry.ProtoReflect().GetUnknown()) != 0 {
			return nil, aclCompileRefusal("tags[%d] has an unknown field", i)
		}
		name := entry.GetName()
		if _, err := parseAclSelector("tag:"+name, aclPositionSrc); err != nil {
			return nil, aclCompileRefusal("tags[%d] has a malformed tag name", i)
		}
		if i != 0 && name <= previousName {
			return nil, aclCompileRefusal("tags[%d] repeats or is out of name order", i)
		}
		previousName = name
		atomId, err := IdFromBytes(entry.GetAtomId())
		if err != nil || aclAtomHasAutogroupForm(atomId) {
			return nil, aclCompileRefusal("tags[%d] has an invalid atom id", i)
		}
		if _, seen := seenIds[atomId]; seen {
			return nil, aclCompileRefusal("tags[%d] repeats an atom id", i)
		}
		seenIds[atomId] = struct{}{}
		reserved := aclImplicitTagReservedName(name)
		if atomId == wildcardAtom || (atomId == enclaveAtom && name != "enclave") {
			return nil, aclCompileRefusal("tags[%d] conflicts with another selector's atom id", i)
		}
		if err := aclImplicitTagCheckNamespace(i, name, atomId, reserved, namespaces); err != nil {
			return nil, err
		}
		if reserved {
			continue
		}
		if len(inventory.admissionTagIds) == admissionTagMaxCount {
			return nil, aclCompileRefusal("the tag table exceeds %d implicit admission IDs", admissionTagMaxCount)
		}
		inventory.admissionTagIds = append(inventory.admissionTagIds, atomId)
	}
	slices.SortFunc(inventory.admissionTagIds, Id.Cmp)

	data := append([]byte("urnetwork-sidecar-v1/implicit-tag-inventory\x00"), networkId[:]...)
	presence := byte(0)
	if present {
		presence = 1
	}
	data = append(data, presence)
	data = binary.BigEndian.AppendUint64(data, uint64(len(raw)))
	hash := sha256.New()
	hash.Write(data)
	hash.Write(raw)
	inventory.commitment = [sha256.Size]byte(hash.Sum(nil))
	return inventory, nil
}

// Whether a tag name keeps an authorizer of its own: the mail indexer's, or an enclave's.
func aclImplicitTagReservedName(name string) bool {
	return name == aclMailIndexerTag || name == "enclave" || strings.HasPrefix(name, "enclave-")
}

// Refuses a row whose id another selector class holds, or a reserved name verified for another name.
func aclImplicitTagCheckNamespace(index int, name string, atomId Id, reserved bool, namespaces aclImplicitTagNamespaces) error {
	if _, foreign := namespaces.foreignIds[atomId]; foreign {
		return aclCompileRefusal("tags[%d] conflicts with another selector's atom id", index)
	}
	if reservedName, occupied := namespaces.reservedTagNames[atomId]; occupied && (!reserved || name != reservedName) {
		return aclCompileRefusal("tags[%d] conflicts with a reserved tag's atom id", index)
	}
	return nil
}

// Marks each row of table whose id an enclave claim holds: under the enclave name that derives the id, the claim's
// reserved name; under any other name, a foreign id. A claim proves an id, never a name, and a table writes the bare
// name without its tag: prefix (config_enclave.go).
func aclImplicitTagMarkClaims(table *protocol.ConfigAtomTable, claimed func(tagId Id) bool, namespaces aclImplicitTagNamespaces) {
	for _, tag := range table.GetAtoms() {
		tagId := Id(tag.GetAtomId())
		if !claimed(tagId) {
			continue
		}
		name := tag.GetName()
		enclaveId, enclave := aclImplicitTagEnclaveId(name)
		if (name == "enclave" && tagId == EnclaveTagAtom()) || (enclave && tagId == EnclaveIdTagAtom(enclaveId)) {
			namespaces.reservedTagNames[tagId] = name
		} else {
			namespaces.foreignIds[tagId] = struct{}{}
		}
	}
}

// The enclave id a bare enclave-<id> tag name carries, in ParseEnclaveTagName's one spelling, 32 lowercase hex digits,
// read here on every leg, since the compile runs on each and enclave_formats.go is off the sidecar_http and
// ios_extension legs; acl_compile_implicit_tags_enclave_test.go holds the two readings alike.
func aclImplicitTagEnclaveId(name string) (Id, bool) {
	var enclaveId Id
	digits, found := strings.CutPrefix(name, "enclave-")
	if !found || len(digits) != 2*len(enclaveId) {
		return Id{}, false
	}
	if _, err := hex.Decode(enclaveId[:], []byte(digits)); err != nil || hex.EncodeToString(enclaveId[:]) != digits {
		return Id{}, false
	}
	return enclaveId, true
}

// The tags file as the head the input came from holds it, which only a flagged head's implicit tag owners read
// strictly. Read is false for an input built by hand, which no flagged head's compile accepts.
type aclCompileTagsFile struct {
	read    bool
	present bool
	raw     []byte
}

// Whether the input's head turns implicit_tag_owners on and holds no document: the compile then collects every
// derived atom it materializes, which no listed id may be.
func (self *aclCompiler) implicitTagOwnersApply() bool {
	return self.input.AuthFeatures&AuthFeatureImplicitTagOwners != 0 && !self.hasDocument
}

// Under implicit_tag_owners, a head with no document's direct-admission list into rows, after every other atom this
// compile materializes. Without the feature, or with a document, nothing changes.
func (self *aclCompiler) compileImplicitTagOwners(rows *protocol.AclRows) error {
	if !self.implicitTagOwnersApply() {
		return nil
	}
	inventory, err := self.implicitAdmissionInventory()
	if err != nil {
		return err
	}
	return self.projectImplicitAdmissionTagIds(rows, inventory)
}

// The inventory, its eligible ordinary ids sorted. Each is checked against the selector classes this compile holds:
// the groups file's ids, the derived atoms it materialized, every activated grant's source atom and every atom row
// the log's acl statements carry, kept or not (each a subject's sidecar atom), and the log's enclave claims, each of
// which binds its id to the one enclave name that derives it.
func (self *aclCompiler) implicitAdmissionInventory() (*aclImplicitTagInventory, error) {
	tags := self.input.tagsFile
	if !tags.read {
		return nil, aclCompileRefusal("implicit tag owners need the head's own tags file")
	}
	namespaces := aclImplicitTagNamespaces{foreignIds: map[Id]struct{}{}, reservedTagNames: map[Id]string{}}
	for _, groupId := range self.groupIds {
		namespaces.foreignIds[groupId] = struct{}{}
	}
	for atomId := range self.observedDerivedAtoms {
		namespaces.foreignIds[atomId] = struct{}{}
	}
	statements := self.input.Statements
	for _, rule := range statements.GetRules() {
		if len(rule.GetSourceRuleId()) == 0 {
			continue
		}
		for _, srcAtom := range rule.GetSrcAtoms() {
			atomId, err := IdFromBytes(srcAtom)
			if err != nil {
				return nil, aclCompileRefusal("an activated grant names a malformed source atom")
			}
			namespaces.foreignIds[atomId] = struct{}{}
		}
	}
	for i, atom := range statements.GetAtoms() {
		atomId, err := IdFromBytes(atom.GetAtom())
		if err != nil {
			return nil, aclCompileRefusal("statements' atoms[%d] is malformed", i)
		}
		namespaces.foreignIds[atomId] = struct{}{}
	}
	inventory, err := aclReadImplicitTagInventory(self.input.NetworkId, tags.present, tags.raw, namespaces)
	if err != nil {
		return nil, err
	}
	// the names this compile resolved must be the very rows reviewed, so an input whose tags were swapped refuses
	if !slices.EqualFunc(inventory.table.GetAtoms(), self.input.Tags.GetAtoms(), func(a *protocol.ConfigAtomName, b *protocol.ConfigAtomName) bool {
		return proto.Equal(a, b)
	}) {
		return nil, aclCompileRefusal("the input's tags are not the head's tags file")
	}
	claimedTagIds := map[Id]bool{}
	for i, claim := range self.input.tagClaims {
		tagId, err := IdFromBytes(claim.GetTagId())
		if err != nil {
			return nil, aclCompileRefusal("tag claims[%d] names a malformed tag", i)
		}
		claimedTagIds[tagId] = true
	}
	if len(claimedTagIds) == 0 {
		return inventory, nil
	}
	aclImplicitTagMarkClaims(inventory.table, func(tagId Id) bool { return claimedTagIds[tagId] }, namespaces)
	return aclReadImplicitTagInventory(self.input.NetworkId, tags.present, tags.raw, namespaces)
}

// Where the list enters the rows: only where the head's ServiceSettings seals this very inventory's commitment, which
// an Owner's or Admin's activation wrote from their review, else the head is refused (an uncommitted inventory fails
// closed). The ids in byte order, apart from the atoms.
func (self *aclCompiler) projectImplicitAdmissionTagIds(rows *protocol.AclRows, inventory *aclImplicitTagInventory) error {
	if !aclImplicitTagSealMatches(self.input.implicitTagInventorySha256, inventory.commitment) {
		return fmt.Errorf("%w: %w", ErrAclCompile, ErrImplicitTagInventoryUnsealed)
	}
	rows.ImplicitAdmissionTagIds = make([][]byte, 0, len(inventory.admissionTagIds))
	for _, tagId := range inventory.admissionTagIds {
		rows.ImplicitAdmissionTagIds = append(rows.ImplicitAdmissionTagIds, tagId.Bytes())
	}
	return nil
}

// Whether sealed, a ServiceSettings' implicit_tag_inventory_sha256, is the commitment: 32 bytes, equal.
func aclImplicitTagSealMatches(sealed []byte, commitment [sha256.Size]byte) bool {
	return len(sealed) == sha256.Size && bytes.Equal(sealed, commitment[:])
}

// The commitment of a head's tags file as an activation seals it: the strict read of the file as the head holds it,
// with no namespace check, since the compile checks those at every base. Refuses a tags file that is not a canonical
// table, which no flagged head with no document compiles.
func aclImplicitTagHeadCommitment(networkId Id, head *ConfigHead) ([sha256.Size]byte, error) {
	present := head.HasFile(ConfigHeadTagsPath)
	raw, err := head.fileBytes(ConfigHeadTagsPath)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	inventory, err := aclReadImplicitTagInventory(networkId, present, raw, aclImplicitTagNamespaces{})
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return inventory.commitment, nil
}

// Nil where a head may stand under its ServiceSettings' implicit_tag_owners: without the bit, or with a document, any
// head; else one whose settings seal its own tags file's commitment. What the config writer holds a head to before it
// prepares it, so no head the compile would refuse is ever pushed (config_writer.go).
func configCheckImplicitTagSeal(head *ConfigHead, settings *protocol.ServiceSettings) error {
	if settings.GetAuthFeatures()&uint32(AuthFeatureImplicitTagOwners) == 0 || head.HasFile(ConfigHeadPolicyPath) {
		return nil
	}
	genesis, _ := head.Genesis()
	networkId, err := IdFromBytes(genesis.GetNetworkId())
	if err != nil {
		return fmt.Errorf("%w: the genesis names no network", ErrConfigRule)
	}
	commitment, err := aclImplicitTagHeadCommitment(networkId, head)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrImplicitTagInventoryUnsealed, err)
	}
	if !aclImplicitTagSealMatches(settings.GetImplicitTagInventorySha256(), commitment) {
		return fmt.Errorf("%w: review the inventory and activate implicit tag owners again", ErrImplicitTagInventoryUnsealed)
	}
	return nil
}
