//go:build !ios_extension

// Re-admission after a migration (§11.13.1's readmit row, §18's SidecarMigration.Readmit; owner decision 816):
//
//	list    the sidecars admitted only in the source, standing there and with no standing row in the destination:
//	        agents (a Delegation's) and tagged servers (a sponsor's), never a member device, a paired one (bit 5)
//	        least of all, since a paired device reaches an island for reach alone and holds none of its keys; the
//	        wizard lists them at its end, and they read nothing at the destination until a device re-admits them
//	        under its config, its holder giving them only an unadmitted client's pre-admission routes
//	grants  the grants the source's access log held for subjects the destination admits, the driver files again there
//	        (a subject the destination does not admit has its grant left behind, as its wraps are)
//
// QD-1682 declined D-TEAM-42's removal clause: Sidecar.FilePairedAdmission's re-admission is not built here.

package sidecar

import (
	"bytes"
	"context"
	"slices"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The rows a readmit reads: *ConfigState's.
type StorageMigrateReadmitView interface {
	SidecarIds() []Id
	SidecarRow(sidecarId Id) *bridge.SidecarRow
	Member(memberId Id) *bridge.MemberRow
}

var _ StorageMigrateReadmitView = (*ConfigState)(nil)

// What a re-admission lists.
type StorageMigrateReadmitKind string

const (
	StorageMigrateReadmitAgent  StorageMigrateReadmitKind = "agent"
	StorageMigrateReadmitTagged StorageMigrateReadmitKind = "tagged"
)

// One sidecar to admit again under the destination's config.
type StorageMigrateReadmit struct {
	SidecarId Id                        `json:"sidecar_id"`
	Kind      StorageMigrateReadmitKind `json:"kind"`
	// An agent's Delegation, or a tagged server's sponsor.
	DelegationId []byte `json:"delegation_id,omitempty"`
	Sponsor      *Id    `json:"sponsor,omitempty"`
	// The destination previously revoked this identity. Re-enrollment there requires a new sidecar id.
	RequiresNewId bool `json:"requires_new_id,omitempty"`
}

// Copies a stored readmission list so callers can edit their view without changing the migration record.
func cloneStorageMigrateReadmit(readmit []*StorageMigrateReadmit) []*StorageMigrateReadmit {
	copied := slices.Clone(readmit)
	for i, entry := range copied {
		clone := *entry
		clone.DelegationId = bytes.Clone(entry.DelegationId)
		if entry.Sponsor != nil {
			sponsor := *entry.Sponsor
			clone.Sponsor = &sponsor
		}
		copied[i] = &clone
	}
	return copied
}

// The sidecars admitted only in source, sorted by id (see the file header's list row).
func StorageMigrateReadmitList(source StorageMigrateReadmitView, destination StorageMigrateReadmitView) []*StorageMigrateReadmit {
	readmit := []*StorageMigrateReadmit{}
	for _, sidecarId := range source.SidecarIds() {
		row := source.SidecarRow(sidecarId)
		destinationRow := destination.SidecarRow(sidecarId)
		if !gkmRowStanding(row) || gkmRowStanding(destinationRow) {
			continue
		}
		if row.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED) != 0 {
			continue
		}
		revokedAtDestination := destinationRow.GetRevokedAt() != 0
		switch {
		case 0 < len(row.GetDelegationId()):
			readmit = append(readmit, &StorageMigrateReadmit{
				SidecarId: sidecarId, Kind: StorageMigrateReadmitAgent, DelegationId: bytes.Clone(row.GetDelegationId()),
				RequiresNewId: revokedAtDestination,
			})
		case 0 < len(row.GetTagIds()):
			entry := &StorageMigrateReadmit{
				SidecarId: sidecarId, Kind: StorageMigrateReadmitTagged, RequiresNewId: revokedAtDestination,
			}
			if sponsor, err := IdFromBytes(row.GetSponsor()); err == nil {
				entry.Sponsor = &sponsor
			}
			readmit = append(readmit, entry)
		}
		// otherwise a member device: never listed
	}
	slices.SortFunc(readmit, func(a *StorageMigrateReadmit, b *StorageMigrateReadmit) int {
		return bytes.Compare(a.SidecarId.Bytes(), b.SidecarId.Bytes())
	})
	return readmit
}

// One grant the source's access log held: its subject and its signed record, as the driver files it again.
type StorageMigrateGrant struct {
	// A sidecar or member id.
	SubjectId Id
	Record    []byte
}

// Whether destination admits subjectId: a standing sidecar there, or one of its members.
func storageMigrateAdmits(destination StorageMigrateReadmitView, subjectId Id) bool {
	row := destination.SidecarRow(subjectId)
	return (gkmRowStanding(row) && !configRowPaired(row)) || destination.Member(subjectId) != nil
}

// Files again at the destination each grant whose subject it admits, by file (the driver's signer under the
// destination's rules); the others stay behind. The grants left behind, in order.
func StorageMigrateRefileGrants(ctx context.Context, grants []*StorageMigrateGrant, destination StorageMigrateReadmitView, file func(ctx context.Context, grant *StorageMigrateGrant) error) ([]*StorageMigrateGrant, error) {
	behind := []*StorageMigrateGrant{}
	for _, grant := range grants {
		if !storageMigrateAdmits(destination, grant.SubjectId) {
			behind = append(behind, grant)
			continue
		}
		if err := file(ctx, grant); err != nil {
			return nil, err
		}
	}
	return behind, nil
}
