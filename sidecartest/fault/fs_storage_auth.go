// The readers' clauses of FS-129, FS-142 and FS-148 (storage-auth-reserve, STORAGE-814.md's T8; D-PHASE-15): what M2's
// readers judge of capability bits 4 and 5, the unpaired revocation and IndexerSet.store, which M5's and M8's writers
// file, on the admission suite's world (fs_team.go). api and every reader, the new devices and gates started at each
// base among them, judge each statement alike, and FsTeamAgreement checks after every step that they stand together, so
// a check of the reference's state here is every reader's. Each is a clause of its row's case on T2 alone: the rows'
// own schedules (the pairing route, the store's seeding and move, the enclave's volume) are their writers' tracks', at
// the rows' gates, and the exhaustive schedules the review phase's.
//
//   - FS-129's store designation readers: an Owner's device designates a store indexer at network scope with no
//     services; one naming an ephemeral or read_only device, one at member scope and one signed by a member's device
//     are refused; of two store designations the first holds the store, through a fold, and its retirement leaves the
//     second's.
//   - FS-142's persistent disk readers, of its cloud case: bit 4 on an admission that is neither bit 3's nor under
//     tag:enclave-<id> is refused, an Owner's or a member's, alone or beside bit 5, and the device stands without it.
//     The indexer enclave's own verdicts wait for the enclaves feature (config_enclave.go), so its root test runs them
//     (TestIndexerStoreNamesAnEnclaveOnlyWithPersistentDisk).
//   - FS-148's paired admission readers: an Owner's device admits phone E with bit 5 alone, and E is no config writer
//     or key holder, holds no leaf, commits nothing, is consented for no one and has no evs right, while the island's
//     reach rule lets it dial and its send rule does not let it send; E's own admission of a device is refused; an
//     unpaired revocation of a full device is refused, and E's is read as removed, rotating nothing and ending its
//     reach; the store designation of paired daemon I retires every pairing and refuses the next until it retires.
//     The same-sidecar_id replacements and an unpaired revocation's lift wait on questions
//     storage-plan-same-id-readmission and storage-plan-paired-row-reason, so the admission suite's paired devices row
//     holds their refusal and this clause names neither.

package fault

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

var (
	Fs129StoreDesignationReaders = RegisterClause("FS-129", "", "store designation readers", Fs129StoreDesignation)
	Fs142PersistentDiskReaders   = RegisterClause("FS-142", "cloud", "persistent disk readers", Fs142PersistentDisk)
	Fs148PairedAdmissionReaders  = RegisterClause("FS-148", "", "paired admission readers", Fs148PairedAdmission)
)

const (
	fsStoragePaired         = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED)
	fsStoragePersistentDisk = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PERSISTENT_DISK)
	fsStorageReadOnly       = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
)

// signer's IndexerSet naming subject at scope: a store designation with no services, or its retirement.
func fsStorageIndexerSet(net *sidecartest.AdmissionNet, signer *sidecartest.AdmissionDevice, subject *sidecartest.AdmissionDevice,
	scope protocol.IndexerScope, retire bool) []byte {
	return net.Sign(signer, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header: net.Header(), SidecarId: subject.SidecarId.Bytes(), Scope: scope, Store: !retire, Retire: retire,
	})
}

// Whether the store indexer at the tip is subject's, designated at position at when at is not zero.
func fsStorageStoreIndexer(net *sidecartest.AdmissionNet, subject *sidecartest.AdmissionDevice, at uint64) error {
	indexer, ok := net.State().StoreIndexer()
	switch {
	case !ok:
		return errors.New("no store indexer stands")
	case indexer.SidecarId != subject.SidecarId || (at != 0 && indexer.At != at):
		return fmt.Errorf("the store indexer is %s designated at %d, not %s at %d", indexer.SidecarId, indexer.At, subject.SidecarId, at)
	case !indexer.Store || len(indexer.SealedServices) != 0:
		return fmt.Errorf("the store indexer's designation: store %t with %d bytes of services", indexer.Store, len(indexer.SealedServices))
	}
	return nil
}

// FS-129's store designation readers (§7.9's Indexers; owner decision 816): the refusals, then I and J designated, I
// holding the store across a fold and J once I's designation retires.
func Fs129StoreDesignation(net *Net) *Schedule {
	world := newFsTeamWorld()
	return fsTeamSchedule("FS-129 store designation readers", world,
		fsTeamSetup(world, func(net *sidecartest.AdmissionNet) error {
			owner := net.Owner()
			world.devices["d"] = owner
			for _, label := range []string{"i", "j"} {
				world.devices[label] = net.Device("indexer "+label, owner.MemberId)
				net.AdmitDevice(owner, world.devices[label], 0)
			}
			world.devices["ephemeral"] = net.Device("ephemeral", owner.MemberId)
			notAfter := net.Clock().Now().Add(time.Hour).UnixMilli()
			net.MustLand(net.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.Admission(world.devices["ephemeral"], nil, true, notAfter, 0)))
			world.devices["worker"] = net.Device("read-only worker", owner.MemberId)
			net.AdmitDevice(owner, world.devices["worker"], fsStorageReadOnly)
			_, world.devices["m"] = net.ConsentedMember("m")
			return nil
		}),
		fsTeamDo("d", world, func(net *sidecartest.AdmissionNet) error {
			owner := world.devices["d"]
			net.MustRefuse(fsStorageIndexerSet(net, owner, world.devices["ephemeral"], protocol.IndexerScope_INDEXER_SCOPE_NETWORK, false), sidecar.ErrConfigRule)
			net.MustRefuse(fsStorageIndexerSet(net, owner, world.devices["worker"], protocol.IndexerScope_INDEXER_SCOPE_NETWORK, false), sidecar.ErrConfigRule)
			net.MustRefuse(fsStorageIndexerSet(net, owner, world.devices["i"], protocol.IndexerScope_INDEXER_SCOPE_MEMBER, false), sidecar.ErrConfigRule)
			return nil
		}),
		fsTeamDo("m", world, func(net *sidecartest.AdmissionNet) error {
			net.MustRefuse(fsStorageIndexerSet(net, world.devices["m"], world.devices["i"], protocol.IndexerScope_INDEXER_SCOPE_NETWORK, false), sidecar.ErrConfigAuthority)
			if _, ok := net.State().StoreIndexer(); ok {
				return errors.New("a store indexer stands past the refusals")
			}
			return nil
		}),
		fsTeamDo("d", world, func(net *sidecartest.AdmissionNet) error {
			owner := world.devices["d"]
			world.positions["i"] = net.MustLand(fsStorageIndexerSet(net, owner, world.devices["i"], protocol.IndexerScope_INDEXER_SCOPE_NETWORK, false)).Pin.GetVersion()
			world.positions["j"] = net.MustLand(fsStorageIndexerSet(net, owner, world.devices["j"], protocol.IndexerScope_INDEXER_SCOPE_NETWORK, false)).Pin.GetVersion()
			return fsStorageStoreIndexer(net, world.devices["i"], world.positions["i"])
		}),
		fsTeamDo("d", world, func(net *sidecartest.AdmissionNet) error {
			net.Fold(true)
			return fsStorageStoreIndexer(net, world.devices["i"], world.positions["i"])
		}),
		fsTeamDo("d", world, func(net *sidecartest.AdmissionNet) error {
			net.MustLand(fsStorageIndexerSet(net, world.devices["d"], world.devices["i"], protocol.IndexerScope_INDEXER_SCOPE_NETWORK, true))
			return fsStorageStoreIndexer(net, world.devices["j"], world.positions["j"])
		}),
	)
}

// FS-142's persistent disk readers: bit 4 refused on every admission here, none of them an enclave's, and the device
// admitted without it.
func Fs142PersistentDisk(net *Net) *Schedule {
	world := newFsTeamWorld()
	return fsTeamSchedule("FS-142 persistent disk readers", world,
		fsTeamSetup(world, func(net *sidecartest.AdmissionNet) error {
			world.devices["d"] = net.Owner()
			world.devices["disk"] = net.Device("a device with a disk", net.Owner().MemberId)
			_, world.devices["m"] = net.ConsentedMember("m")
			return nil
		}),
		fsTeamDo("d", world, func(net *sidecartest.AdmissionNet) error {
			owner, disk := world.devices["d"], world.devices["disk"]
			net.MustRefuse(net.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.Admission(disk, nil, false, 0, fsStoragePersistentDisk)), sidecar.ErrConfigRule)
			net.MustRefuse(net.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.Admission(disk, nil, false, 0, fsStoragePersistentDisk|fsStoragePaired)), sidecar.ErrConfigRule)
			return nil
		}),
		fsTeamDo("m", world, func(net *sidecartest.AdmissionNet) error {
			first := world.devices["m"]
			net.MustRefuse(net.Sign(first, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.Admission(net.Device("m's disk", first.MemberId), nil, false, 0, fsStoragePersistentDisk)), sidecar.ErrConfigRule)
			return nil
		}),
		fsTeamDo("d", world, func(net *sidecartest.AdmissionNet) error {
			disk := world.devices["disk"]
			net.AdmitDevice(world.devices["d"], disk, 0)
			if capabilities := net.State().SidecarRow(disk.SidecarId).GetCapabilities(); capabilities != 0 {
				return fmt.Errorf("the device stands with capabilities %#x", capabilities)
			}
			return nil
		}),
	)
}

// What a paired device holds at the tip: reach alone (D-ACL-29; FS-148's config clauses), so long as reach is true,
// and nothing at all once it is false.
func fsStoragePairedHolds(net *sidecartest.AdmissionNet, device *sidecartest.AdmissionDevice, reach bool) error {
	owner := net.Owner()
	state := net.State()
	now := net.Clock().Now()
	acl, err := state.Acl()
	if err != nil {
		return err
	}
	holders, err := sidecar.KeyHolders(state, net.ConfigRepoId(), now)
	if err != nil {
		return err
	}
	rules, err := sidecar.NewAclState(sidecartest.AdmissionPairedReachRows(net), state)
	if err != nil {
		return err
	}
	_, live := state.LeafRank(device.SidecarId)
	evs := acl.EvsAccess(sidecar.AclSidecarSubject(device.SidecarId), net.ConfigRepoId(), sidecar.AclTokenAudienceEvs, now)
	switch {
	case state.IsConfigWriter(device.SidecarId):
		return errors.New("the paired device writes the config")
	case live || state.LeafEntitled(device.SidecarId):
		return errors.New("the paired device holds a leaf")
	case state.MayCommit(owner.SidecarId, device.SidecarId) != sidecar.ConfigCommits{}:
		return errors.New("the paired device's admission commits")
	case slices.ContainsFunc(holders, func(holder sidecar.GkmHolder) bool { return bytes.Equal(holder.Id, device.SidecarId.Bytes()) }):
		return errors.New("the paired device holds the config's key")
	case acl.ConsentedFor(device.SidecarId, device.MemberId) || acl.ConfigSigner(device.SidecarId, device.MemberId):
		return errors.New("the paired device is consented")
	case evs.Allowed || evs.Rights != 0:
		return fmt.Errorf("the paired device's evs right: %+v", evs)
	case rules.MaySend(sidecar.AclSidecarSubject(device.SidecarId), now).Allowed:
		return errors.New("the paired device sends")
	}
	if dial := rules.MayDial(sidecar.AclSidecarSubject(device.SidecarId), sidecar.AclSidecarSubject(owner.SidecarId), now); dial.Allowed != reach {
		return fmt.Errorf("the paired device's dial: %+v, want allowed %t", dial, reach)
	}
	return nil
}

// FS-148's paired admission readers: E paired and unpaired, then daemon I paired and designated store indexer.
func Fs148PairedAdmission(net *Net) *Schedule {
	world := newFsTeamWorld()
	return fsTeamSchedule("FS-148 paired admission readers", world,
		fsTeamSetup(world, func(net *sidecartest.AdmissionNet) error {
			owner := net.Owner()
			world.devices["d"] = owner
			world.devices["laptop"] = net.Device("full laptop", owner.MemberId)
			net.AdmitDevice(owner, world.devices["laptop"], 0)
			return nil
		}),
		fsTeamDo("d", world, func(net *sidecartest.AdmissionNet) error {
			owner := world.devices["d"]
			world.devices["e"] = net.Device("paired phone e", owner.MemberId)
			net.MustRefuse(net.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.Admission(world.devices["e"], nil, false, 0, fsStoragePaired|fsStorageReadOnly)), sidecar.ErrConfigRule)
			net.AdmitDevice(owner, world.devices["e"], fsStoragePaired)
			if capabilities := net.State().SidecarRow(world.devices["e"].SidecarId).GetCapabilities(); capabilities != fsStoragePaired {
				return fmt.Errorf("E stands with capabilities %#x", capabilities)
			}
			return fsStoragePairedHolds(net, world.devices["e"], true)
		}),
		fsTeamDo("e", world, func(net *sidecartest.AdmissionNet) error {
			e := world.devices["e"]
			net.MustRefuse(net.Sign(e, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.Admission(net.Device("by e", e.MemberId), nil, false, 0, 0)), sidecar.ErrConfigAuthority)
			return nil
		}),
		fsTeamDo("d", world, func(net *sidecartest.AdmissionNet) error {
			owner, e := world.devices["d"], world.devices["e"]
			net.MustRefuse(net.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.Revocation(world.devices["laptop"], bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED, 0)), sidecar.ErrConfigRule)
			before := net.State()
			net.MustLand(net.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.Revocation(e, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED, 0)))
			if net.Admitted(e) {
				return errors.New("unpaired left E admitted")
			}
			if dropped, err := sidecar.GkmHoldersDropped(before, net.State(), net.ConfigRepoId(), net.Clock().Now()); err != nil || len(dropped) != 0 {
				return fmt.Errorf("unpaired dropped %v, %v", dropped, err)
			}
			return fsStoragePairedHolds(net, e, false)
		}),
		fsTeamDo("d", world, func(net *sidecartest.AdmissionNet) error {
			owner := world.devices["d"]
			world.devices["i"] = net.Device("paired daemon i", owner.MemberId)
			net.AdmitDevice(owner, world.devices["i"], fsStoragePaired)
			world.positions["i"] = net.MustLand(fsStorageIndexerSet(net, owner, world.devices["i"], protocol.IndexerScope_INDEXER_SCOPE_NETWORK, false)).Pin.GetVersion()
			if err := fsStorageStoreIndexer(net, world.devices["i"], world.positions["i"]); err != nil {
				return err
			}
			if err := fsStoragePairedHolds(net, world.devices["i"], false); err != nil {
				return fmt.Errorf("the store indexer: %w", err)
			}
			net.MustRefuse(net.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.Admission(net.Device("a pairing past the store", owner.MemberId), nil, false, 0, fsStoragePaired)), sidecar.ErrConfigRule)
			return nil
		}),
		fsTeamDo("d", world, func(net *sidecartest.AdmissionNet) error {
			net.MustLand(fsStorageIndexerSet(net, world.devices["d"], world.devices["i"], protocol.IndexerScope_INDEXER_SCOPE_NETWORK, true))
			if _, ok := net.State().StoreIndexer(); ok {
				return errors.New("a store indexer stands past its retirement")
			}
			return fsStoragePairedHolds(net, world.devices["i"], true)
		}),
	)
}
