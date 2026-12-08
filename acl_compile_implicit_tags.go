// QD-1587's implicit tag inventory (QD-1754): the strict reading of a config head's tags file that an Owner's or
// Admin's activation of implicit_tag_owners is to review, and its bounds, one copy for the compile and the follower's
// preview (acl_implicit_tag_preview.go).
//
//	inventory   the head's tags file read as it was signed: a canonical ConfigAtomTable, names in strict order and
//	            no unknown field, each id 16 bytes and none twice. Its commitment covers a domain, the network id, the
//	            file's presence, its length and its bytes
//	eligible    the ordinary names' ids, sorted. The mail indexer's tag and the enclave and enclave-* names keep their
//	            own authorizers (acl_kind.go, config_enclave.go). An id the caller's namespaces hold for another
//	            selector class refuses the file, as do the autogroup form, network:* and tag:enclave's atom under
//	            another name
//
// On every leg, the sidecar_http page Worker's included: root Id, no connect type. Nothing here creates, derives or
// unwraps a key.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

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
		enclaveId, enclave := ParseEnclaveTagName("tag:" + name)
		if (name == "enclave" && tagId == EnclaveTagAtom()) || (enclave && tagId == EnclaveIdTagAtom(enclaveId)) {
			namespaces.reservedTagNames[tagId] = name
		} else {
			namespaces.foreignIds[tagId] = struct{}{}
		}
	}
}
