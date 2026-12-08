package sidecar

import (
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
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

// What the compile showed of one listed id: whether a selector visited it, and whether a derived one did.
type aclImplicitTagProjectionAtom struct {
	materialized bool
	foreign      bool
}

// The audit block's reader as the compile resolved it, and whether its reader and repos were valid then.
type aclImplicitTagProjectionAudit struct {
	atom        Id
	readerValid bool
	reposValid  bool
}

// Captures exact canonical tags while the normal input reader already has their bytes.
// Failure to capture affects only the optional preview.
func newAclImplicitTagProjection(networkId Id, present bool, raw []byte, table *protocol.ConfigAtomTable) *aclImplicitTagProjection {
	settings := DefaultAclImplicitTagSettings()
	if (!present && len(raw) != 0) || len(raw) > settings.PreviewMaxByteCount || len(table.GetAtoms()) > settings.PreviewRowMaxCount {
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

// Takes what the finished compile knows: its atom count as a bound, its head time, its groups as foreign ids, and
// the audit reader it would resolve.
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
