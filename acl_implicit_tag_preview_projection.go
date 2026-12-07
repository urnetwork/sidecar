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

// The independent bound on ordinary tag IDs in an implicit admission inventory.
const aclImplicitAdmissionTagLimit = 4096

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
		if len(inventory.admissionTagIds) == aclImplicitAdmissionTagLimit {
			return nil, aclCompileRefusal("the tag table exceeds %d implicit admission IDs", aclImplicitAdmissionTagLimit)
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

func aclImplicitTagReservedName(name string) bool {
	return name == aclMailIndexerTag || name == "enclave" || strings.HasPrefix(name, "enclave-")
}

func aclImplicitTagCheckNamespace(index int, name string, atomId Id, reserved bool, namespaces aclImplicitTagNamespaces) error {
	if _, foreign := namespaces.foreignIds[atomId]; foreign {
		return aclCompileRefusal("tags[%d] conflicts with another selector's atom id", index)
	}
	if reservedName, occupied := namespaces.reservedTagNames[atomId]; occupied && (!reserved || name != reservedName) {
		return aclCompileRefusal("tags[%d] conflicts with a reserved tag's atom id", index)
	}
	return nil
}

// A preview keeps at most twice the direct-admission row limit, including reserved rows.
// Each canonical row needs at most its 50-byte name, 16-byte ID and six framing bytes.
const (
	aclImplicitTagPreviewRowLimit  = 2 * aclImplicitAdmissionTagLimit
	aclImplicitTagPreviewByteLimit = (aclTagMaxByteCount + 22) * aclImplicitTagPreviewRowLimit
)

// An immutable companion to the follower's checked head after the ordinary compile is done.
// It holds only the canonical tag inventory and facts used to check its selector namespaces.
type aclImplicitTagProjection struct {
	inventory  *aclImplicitTagInventory
	atoms      map[Id]aclImplicitTagProjectionAtom
	atomBound  int
	headTimeMs int64
	audit      *aclImplicitTagProjectionAudit
}

type aclImplicitTagProjectionAtom struct {
	materialized bool
	foreign      bool
}

type aclImplicitTagProjectionAudit struct {
	atom        Id
	readerValid bool
	reposValid  bool
}

// Captures exact canonical tags while the normal input reader already has their bytes.
// Failure to capture affects only the optional preview.
func newAclImplicitTagProjection(networkId Id, present bool, raw []byte, table *protocol.ConfigAtomTable) *aclImplicitTagProjection {
	if (!present && len(raw) != 0) || len(raw) > aclImplicitTagPreviewByteLimit || len(table.GetAtoms()) > aclImplicitTagPreviewRowLimit {
		return nil
	}
	if table == nil {
		table = &protocol.ConfigAtomTable{}
	}
	inventory, err := aclReadImplicitTagTable(networkId, present, raw, table, aclImplicitTagNamespaces{})
	if err != nil {
		return nil
	}
	inventory.table = proto.Clone(table).(*protocol.ConfigAtomTable)
	projection := &aclImplicitTagProjection{
		inventory: inventory,
		atoms:     make(map[Id]aclImplicitTagProjectionAtom, len(inventory.table.GetAtoms())),
	}
	for _, tag := range inventory.table.GetAtoms() {
		projection.atoms[Id(tag.GetAtomId())] = aclImplicitTagProjectionAtom{}
	}
	return projection
}

// Records visits from the head's fixed selectors, including ones whose rows are already merged.
func (self *aclImplicitTagProjection) observe(id Id, derived bool) {
	if prior, ok := self.atoms[id]; ok {
		self.atoms[id] = aclImplicitTagProjectionAtom{materialized: true, foreign: prior.foreign || derived}
	}
}

func (self *aclImplicitTagProjection) finish(compiler *aclCompiler) {
	// The full compile is an upper bound on its fixed atoms. This can decline a preview
	// near the limit when a live grant or audit reader shares an atom already counted.
	self.atomBound = len(compiler.atoms)
	self.headTimeMs = compiler.input.HeadTimeMs
	for _, id := range compiler.groupIds {
		if atom, ok := self.atoms[id]; ok {
			atom.foreign = true
			self.atoms[id] = atom
		}
	}
	if block := compiler.policy.Audit; block != nil && len(self.atoms) != 0 {
		audit := &aclImplicitTagProjectionAudit{}
		self.audit = audit
		// The audit position accepts only a tag. Resolve it from the same indexed names
		// as atom does, without creating a row or expanding its members.
		if block.Reader.Kind != AclSelectorTag {
			return
		}
		audit.atom, audit.readerValid = compiler.tagIds[block.Reader.Name]
		if !audit.readerValid {
			return
		}
		for _, repo := range block.Repos {
			if _, err := compiler.repoTargets(repo); err != nil {
				return
			}
		}
		audit.reposValid = true
	}
}
