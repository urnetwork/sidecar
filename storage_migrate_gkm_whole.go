//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Opens this device's held source for a whole move. The snapshot must match the enrolled anchor and the owner
// device's fully verified source policy at the snapshot's tip. The caller releases it.
func (self *Sidecar) OpenStorageWholeGkmSource(ctx context.Context, source StorageStoreRef) (*StorageExportSnapshot, error) {
	service, state, err := self.storageWholeGkmSource(source)
	if err != nil {
		return nil, err
	}
	snapshot, err := service.ExportSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(source.GenesisSha256, snapshot.GenesisSha256()) || snapshot.NetworkId() != service.NetworkId() {
		snapshot.Release()
		return nil, ErrSidecarAnchorMismatch
	}
	if !proto.Equal(state.Pin(), snapshot.Tip()) {
		snapshot.Release()
		return nil, fmt.Errorf("%w: the source's current policy has not been verified", ErrStorageMigrationIncomplete)
	}
	return snapshot, nil
}

// Freezes the verified local source's GKM writers before cutting the repo. The move releases the returned hold
// after capturing and copying the source objects, or on failure.
func (self *Sidecar) FreezeStorageWholeGkmWrites(ctx context.Context, source StorageStoreRef) (func(), error) {
	service, _, err := self.storageWholeGkmSource(source)
	if err != nil {
		return nil, err
	}
	return service.freezeGkmWrites(ctx)
}

// Opens the destination's GKM endpoint with a repo scope from the fully verified log it has just adopted. The
// log handoff supplies the authenticated adopted pin, and the destination checks standing and scope anew.
func (self *Sidecar) OpenStorageWholeGkmDestination(source StorageStoreRef, destination StorageStoreRef, adopted *bridge.AuthPin, repoId Id) (*GkmApi, error) {
	_, state, err := self.storageWholeGkmSource(source)
	if err != nil {
		return nil, err
	}
	if adopted == nil || !state.OnChain(adopted) || !bytes.Equal(source.GenesisSha256, destination.GenesisSha256) {
		return nil, fmt.Errorf("%w: the destination has not adopted the verified source log", ErrStorageMigrationIncomplete)
	}
	return self.storageWholeGkmClient(state, destination, repoId)
}

// The GKM endpoint of a whole move's store under an admin scope on repoId, which state, the verified log both stores
// hold, gives this device.
func (self *Sidecar) storageWholeGkmClient(state *ConfigState, store StorageStoreRef, repoId Id) (*GkmApi, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrStorageRefused
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	access := acl.EvsAccess(AclSidecarSubject(identity.SidecarId), repoId, AclTokenAudienceGkm, self.clock.Now())
	if !access.Rights.Has(AclEvsAdmin) {
		return nil, ErrStorageRefused
	}
	handle := self.StoreHandle(store)
	if err := handle.Err(); err != nil {
		return nil, err
	}
	endpoint := handle.Gkm()
	client, err := NewGkmApi(&GkmApiArgs{
		GkmUrl:              endpoint.Url,
		Transport:           endpoint.Transport,
		ServiceToken:        GkmServiceTokenFunction(endpoint.Token),
		GrantedServiceToken: endpoint.GrantedToken,
		ForgetServiceToken:  GkmForgetServiceTokenFunction(endpoint.ForgetToken),
		PeerAuthenticated:   endpoint.PeerAuthenticated,
		Settings:            self.settings.Gkm,
		Clock:               self.clock,
	})
	if err != nil {
		return nil, err
	}
	client.SetRepoScopes([]GkmRepoScope{{RepoId: repoId, Role: GkmScopeRoleAdmin}})
	return client, nil
}

// This device's held service and the confirmed, independently anchored source log.
func (self *Sidecar) storageWholeGkmSource(source StorageStoreRef) (storageHeldGkmSource, *ConfigState, error) {
	identity := self.currentIdentity()
	if identity == nil || source.HolderId == nil || *source.HolderId != identity.SidecarId ||
		(source.Mode != StorageModeIsland && source.Mode != StorageModeNetwork) {
		return nil, nil, fmt.Errorf("%w: raw GKM objects of a source this device does not hold", ErrStorageMigrationIncomplete)
	}
	storage := self.storageComponent()
	if storage == nil {
		return nil, nil, ErrStorageStoreUnreachable
	}
	service, ok := storage.held().(storageHeldGkmSource)
	if !ok || service.NetworkId() != identity.NetworkId {
		return nil, nil, ErrStorageStoreUnreachable
	}
	state, err := self.storageWholeSourceState(source)
	if err != nil {
		return nil, nil, err
	}
	return service, state, nil
}

// The confirmed, independently anchored log of a whole move's source, verified by this device's follower, which must
// be an Owner's device in it.
func (self *Sidecar) storageWholeSourceState(source StorageStoreRef) (*ConfigState, error) {
	state, identity, err := self.storageAnchoredState(source)
	if err != nil {
		return nil, err
	}
	signer := ConfigSigner{Kind: ConfigSignerSidecar, SidecarId: identity.SidecarId}
	_, owner := state.anyMemberDevice([]ConfigSigner{signer}, self.clock.Now().UnixMilli(), func(_, _ Id, role bridge.MemberRole) bool {
		return role == bridge.MemberRole_MEMBER_ROLE_OWNER
	})
	if !owner {
		return nil, ErrStorageRefused
	}
	return state, nil
}

// The confirmed, independently anchored log of source, verified by this device's follower, whoever's device it is.
func (self *Sidecar) storageAnchoredState(source StorageStoreRef) (*ConfigState, *SidecarIdentity, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return nil, nil, ErrStorageRefused
	}
	anchor, err := self.LogAnchor()
	if err != nil {
		return nil, nil, err
	}
	follower := self.ConfigFollower()
	if follower == nil {
		return nil, nil, ErrStorageRefused
	}
	client := follower.Client()
	if client == nil {
		return nil, nil, ErrStorageRefused
	}
	if len(source.GenesisSha256) != sha256.Size || !bytes.Equal(client.args.GenesisChain[:], source.GenesisSha256) {
		return nil, nil, ErrSidecarAnchorMismatch
	}
	state := client.State()
	if state == nil {
		return nil, nil, fmt.Errorf("%w: the source's current policy has not been verified", ErrStorageMigrationIncomplete)
	}
	if err := anchor.Check(source.GenesisSha256, state.Pin()); err != nil {
		return nil, nil, err
	}
	return state, identity, nil
}

// Reads one small GKM metadata object and verifies it against the held snapshot.
func readStorageGkmMetadata(ctx context.Context, snapshot StorageExportObjects, object *StorageObject, maxByteCount int, message proto.Message) error {
	if object == nil || object.ByteCount <= 0 || int64(maxByteCount) < object.ByteCount {
		return fmt.Errorf("%w: missing or oversized GKM metadata", ErrStorageMigrateMismatch)
	}
	body, err := snapshot.Open(ctx, object)
	if err != nil {
		return err
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, object.ByteCount+1))
	if err != nil {
		return err
	}
	if int64(len(data)) != object.ByteCount || proto.Unmarshal(data, message) != nil {
		return fmt.Errorf("%w: invalid GKM metadata %s", ErrStorageMigrateMismatch, object.Key)
	}
	return nil
}

// A source that lists members' recovery wraps by group alone, one prefix a member, rather than every member's at once.
type storageGkmRecoveryPrefixes interface {
	recoveryPrefixes(groupId Id) []string
}

// Visits a repo's GKM objects in upload order. With a nil visitor, verifies every listed object's bytes before
// the driver freezes the source.
func VisitStorageGkmRepoObjects(ctx context.Context, snapshot StorageExportObjects, repoId Id, visit func(*StorageObject) error) error {
	settings := DefaultStorageExportSettings()
	if visit == nil {
		visit = func(object *StorageObject) error {
			body, err := snapshot.Open(ctx, object)
			if err != nil {
				return err
			}
			defer body.Close()
			count, err := io.Copy(io.Discard, body)
			if err == nil && count != object.ByteCount {
				err = ErrStorageMigrateMismatch
			}
			return err
		}
	}
	walk := func(prefix string, object func(*StorageObject) error) error {
		for after := ""; ; {
			objects, next, more, err := snapshot.List(ctx, prefix, after, settings.PageCount)
			if err != nil {
				return err
			}
			for _, item := range objects {
				if err := object(item); err != nil {
					return err
				}
			}
			if !more {
				return nil
			}
			if next <= after {
				return fmt.Errorf("%w: the GKM snapshot's cursor did not advance", ErrStorageMigrateMismatch)
			}
			after = next
		}
	}
	formPrefix := "gkm/repo/" + gkmPathId(repoId) + "/"
	walkForms := func(form func(*StorageObject, Id, *protocol.GroupForm) error) error {
		return walk(formPrefix, func(object *StorageObject) error {
			signed := &bridge.Signed{}
			if err := readStorageGkmMetadata(ctx, snapshot, object, settings.HeadMaxByteCount, signed); err != nil {
				return err
			}
			body := &protocol.GroupForm{}
			if signed.GetType() != uint32(bridge.SignedType_SIGNED_GROUP_FORM) ||
				proto.Unmarshal(signed.GetBody(), body) != nil || !bytes.Equal(body.GetRepoId(), repoId.Bytes()) {
				return fmt.Errorf("%w: invalid GroupForm %s", ErrStorageMigrateMismatch, object.Key)
			}
			groupId, err := IdFromBytes(body.GetGroupId())
			if err != nil || groupId == (Id{}) {
				return fmt.Errorf("%w: invalid group in %s", ErrStorageMigrateMismatch, object.Key)
			}
			return form(object, groupId, body)
		})
	}
	var latestGroup Id
	var generation uint64
	if err := walkForms(func(object *StorageObject, groupId Id, form *protocol.GroupForm) error {
		latestGroup, generation = groupId, max(1, form.GetGeneration())
		return visit(object)
	}); err != nil {
		return err
	}
	if latestGroup == (Id{}) {
		return fmt.Errorf("%w: no GroupForm of repo %s", ErrStorageMigrationIncomplete, repoId)
	}
	for _, number := range []uint64{1, generation} {
		key := GkmGenerationPath(latestGroup, number)
		if object, err := snapshot.Stat(ctx, key); err != nil {
			return err
		} else if object == nil {
			return fmt.Errorf("%w: missing %s", ErrStorageMigrationIncomplete, key)
		}
	}
	if err := walkForms(func(_ *StorageObject, groupId Id, _ *protocol.GroupForm) error {
		object, err := snapshot.Stat(ctx, GkmGroupOwnerPath(groupId))
		if err != nil {
			return err
		}
		owner := &protocol.GkmGroupOwner{}
		if err := readStorageGkmMetadata(ctx, snapshot, object, settings.HeadMaxByteCount, owner); err != nil {
			return err
		}
		if !bytes.Equal(owner.GetRepoId(), repoId.Bytes()) {
			return fmt.Errorf("%w: group %s belongs to another repo", ErrStorageMigrateMismatch, groupId)
		}
		return visit(object)
	}); err != nil {
		return err
	}
	return walkForms(func(_ *StorageObject, groupId Id, _ *protocol.GroupForm) error {
		group := gkmPathId(groupId)
		if err := walk("gkm/"+group+"/", func(object *StorageObject) error {
			if object.Key == GkmGroupOwnerPath(groupId) {
				return nil
			}
			return visit(object)
		}); err != nil {
			return err
		}
		const recoveryPrefix = "gkm/recovery/"
		if source, ok := snapshot.(storageGkmRecoveryPrefixes); ok {
			for _, prefix := range source.recoveryPrefixes(groupId) {
				if err := walk(prefix, visit); err != nil {
					return err
				}
			}
			return nil
		}
		return walk(recoveryPrefix, func(object *StorageObject) error {
			parts := strings.SplitN(strings.TrimPrefix(object.Key, recoveryPrefix), "/", 3)
			if len(parts) == 3 && parts[1] == group {
				return visit(object)
			}
			return nil
		})
	})
}

// Copies whole-move GKM objects from a local snapshot captured after the source repo's cut-over. The destination
// must have adopted the same Genesis and placed the repo arriving. Its GKM client holds the verified admin scope.
func NewStorageWholeGkmGroups(snapshot StorageExportSource, client *GkmApi) StorageMigrationGroupsFunction {
	return newStorageWholeGkmGroups(snapshot, client, nil)
}

// NewStorageWholeGkmGroups for a repo that arrives under arrivalId, nil for the move's own id.
func newStorageWholeGkmGroups(snapshot StorageExportSource, client *GkmApi, arrivalId *Id) StorageMigrationGroupsFunction {
	return func(ctx context.Context, migrationId Id, source StorageStoreRef, destination StorageStoreRef, repoId Id) error {
		if snapshot == nil || client == nil {
			return fmt.Errorf("%w: a whole move needs its verified source and destination clients", ErrStorageMigrationIncomplete)
		}
		genesis := snapshot.GenesisSha256()
		if len(genesis) != sha256.Size || !bytes.Equal(source.GenesisSha256, genesis) ||
			!bytes.Equal(destination.GenesisSha256, genesis) {
			return fmt.Errorf("%w: a whole GKM copy needs the same Genesis in both stores", ErrStorageMigrationIncomplete)
		}
		if _, err := storageFrozenWholeRepo(ctx, snapshot, migrationId, repoId); err != nil {
			return err
		}
		arrivesUnder := migrationId
		if arrivalId != nil {
			arrivesUnder = *arrivalId
		}
		return VisitStorageGkmRepoObjects(ctx, snapshot, repoId, func(object *StorageObject) error {
			return client.uploadMigrationObject(ctx, arrivesUnder, repoId, object.Key, object.ByteCount, object.Sha256, func() (io.ReadCloser, error) {
				return snapshot.Open(ctx, object)
			})
		})
	}
}

// The destination held the repo before and still deletes the copy it gave away: the move waits as it stands, and goes
// on once it is started again after that (§11.13.1's again row).
var errStorageWholeStillFreeing = errors.New("storage: the store still deletes the copy of this repo it gave away earlier, start the move again in a minute")

// Whether the store whose repos cluster holds is still to delete a copy of the repo that it gave away: until the end of that,
// begun or not, it answers a whole move that brings the repo back 429 BUSY.
func StorageStillFrees(ctx context.Context, cluster BlobCluster, repoId Id) (bool, error) {
	object, _, err := ReadEvsRepoObject(ctx, cluster, repoId)
	if errors.Is(err, ErrEvsRepoNotFound) {
		return false, nil
	}
	return object.GetState() == protocol.EvsRepoState_EVS_REPO_MOVED && object.GetMovedFrees() != protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE, err
}

// Whether a whole move's place is refused only because api's gate does not hold the log it adopted just now: it knows
// none of the network's state yet, and answers the exchange 503, or an older one that lacks the repo.
func storageWholePlaceLagging(err error) bool {
	return storageMergePlaceLagging(err) || errors.Is(err, errEvsNoServiceToken) && !sidecarServiceTokenRefusalOf(err).final
}

// Reserves a fresh destination for a whole move before any ordinary arrival route can
// write to it. The driver persists this choice before the request and binds the frozen source before copying.
func (self *EvsRepo) PlaceWholeMigration(ctx context.Context, migrationId Id) error {
	if migrationId == (Id{}) {
		return ErrStorageMigrationState
	}
	call := evsPlaceCall(self.repoId)
	call.path += "?migration=whole-" + evsUrlId(migrationId)
	// the destination adopted the log just now, which its gate may not hold yet
	call.tokenOnce = true
	err := self.callFreshAdmin(ctx, call, storageWholePlaceLagging)
	if IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY) {
		return fmt.Errorf("%w: %w", errStorageWholeStillFreeing, err)
	}
	return err
}

// Gives back the place that PlaceWholeMigration keeps under migrationId, for a repo that the move leaves in its source, a
// store of mode keptIn: the destination answers for the repo as one that moved there, and frees what was copied.
func (self *EvsRepo) GiveBackWholeMigration(ctx context.Context, migrationId Id, keptIn protocol.EvsStoreMode) error {
	if migrationId == (Id{}) {
		return ErrStorageMigrationState
	}
	return storageMigrateMove(ctx, self.client, migrationId, self.repoId, protocol.EvsRepoState_EVS_REPO_MOVED, keptIn)
}

// Ties the destination arrival to the exact group floor and form inventory read from
// the verified, frozen source. An ordinary arrival can verify a zero floor for a legacy repo with no witnesses.
func (self *EvsRepo) BindWholeMigrationSource(ctx context.Context, migrationId Id, snapshot StorageExportSource) error {
	return self.BindWholeMigrationArrival(ctx, migrationId, migrationId, snapshot)
}

// BindWholeMigrationSource for a repo that is stopped under migrationId and arrives under arrivalId.
func (self *EvsRepo) BindWholeMigrationArrival(ctx context.Context, migrationId Id, arrivalId Id, snapshot StorageExportSource) error {
	if snapshot == nil {
		return ErrStorageMigrationIncomplete
	}
	genesis, tip := snapshot.GenesisSha256(), snapshot.Tip()
	view, err := self.client.verifier.config()
	if err != nil {
		return err
	}
	if len(genesis) != sha256.Size || tip == nil ||
		!view.OnChain(&bridge.AuthPin{Chain: genesis}) || !view.OnChain(tip) {
		return fmt.Errorf("%w: the destination has not verified the frozen source log", ErrStorageMigrationIncomplete)
	}
	source, err := storageFrozenWholeRepo(ctx, snapshot, migrationId, self.repoId)
	if err != nil {
		return err
	}
	path := "/evs/v1/repos/" + evsUrlId(self.repoId) + "/migrate?migration=" + evsUrlId(arrivalId) +
		"&prior_witness=open&source_gkm_floor=" + strconv.FormatUint(source.GetMovedGkmFloor(), 10)
	noPrior := false
	if source.GetMovedGkmFloor() == 0 {
		objects, _, more, err := snapshot.List(ctx, "reseed/"+EvsKeyId(self.repoId)+"/", "", 1)
		if err != nil {
			return err
		}
		if more && len(objects) == 0 {
			return ErrStorageMigrateMismatch
		}
		noPrior = len(objects) == 0
	}
	if noPrior {
		path += "&no_prior=1"
	}
	prefix := "gkm/repo/" + EvsKeyId(self.repoId) + "/"
	forms := NewGkmWholeFormsInventory(self.repoId)
	pageCount := DefaultStorageExportSettings().PageCount
	for after := ""; ; {
		objects, next, more, err := snapshot.List(ctx, prefix, after, pageCount)
		if err != nil {
			return err
		}
		for _, object := range objects {
			if object == nil || len(object.Sha256) != sha256.Size {
				return ErrStorageMigrateMismatch
			}
			if err := forms.Add(object.Key, [sha256.Size]byte(object.Sha256)); err != nil {
				return err
			}
		}
		if !more {
			break
		}
		if next <= after {
			return ErrStorageMigrateMismatch
		}
		after = next
	}
	path += "&source_group_forms=" + hex.EncodeToString(forms.Bytes())
	return self.callLifecycle(ctx, &evsCall{
		route: "POST /evs/v1/repos/{repo_id}/migrate", method: http.MethodPost,
		path:   path,
		repoId: self.repoId, role: evsScopeAdmin, body: &protocol.EvsMigrateRequest{},
	})
}

// Reads the exact source repo and requires the named migration's stopped state.
func storageFrozenWholeRepo(ctx context.Context, snapshot StorageExportSource, migrationId Id, repoId Id) (*protocol.EvsRepoObject, error) {
	object, err := snapshot.Stat(ctx, EvsRepoObjectKey(repoId))
	if err != nil {
		return nil, err
	}
	repo := &protocol.EvsRepoObject{}
	if err := readStorageGkmMetadata(ctx, snapshot, object, EvsRepoObjectMaxByteCount, repo); err != nil {
		return nil, err
	}
	if repo.GetState() != protocol.EvsRepoState_EVS_REPO_MOVING ||
		!bytes.Equal(repo.GetMigrationId(), migrationId.Bytes()) || !bytes.Equal(repo.GetRepoId(), repoId.Bytes()) {
		return nil, fmt.Errorf("%w: the source repo was not frozen under this migration", ErrStorageMigrationState)
	}
	return repo, nil
}
