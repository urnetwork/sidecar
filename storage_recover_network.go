//go:build !sidecar_http && !ios_extension

// A member device's whole part in a hosted network's site loss (§7.9's site loss row, §19.10's authority, groups and
// repos rows), as one step its person confirms and runs again until the network is back:
//
//	log      the run this device keeps goes to api, which adopts it once devices of two members agree. Until then
//	         nothing else goes, and the device waits for another member's.
//	config   a config writer's device that mirrors the config repo sends its pushes from version 1 with the log, places
//	         and re-seeds that repo, and publishes the base that resumes the log at the next position
//	repos    each repo this device administers and mirrors is placed, its group re-formed, and its history sent back
//
// A second run, on this device or another admin's, finds what stands and sends the rest.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a device's part in a network's re-seed is asked.
type SidecarNetworkReseedArgs struct {
	// The operator's incident, which each EvsReseed names.
	IncidentId Id
	Origin     SidecarActOrigin
	// The device's evs client, whose mirrors go back, and its key client's re-form.
	Evs         *EvsClient
	ReformGroup func(ctx context.Context, args *GkmReformArgs) (Id, error)
	// Sign and file an EvsReseed over each re-seeded head (StorageRecoverDeviceArgs.SignReseed).
	SignReseed bool
}

// What a device's part in a network's re-seed did.
type SidecarNetworkReseedResult struct {
	*StorageRecoverDeviceResult
	// The base this device published to resume the log, nil where it published none.
	Resumed *bridge.AuthPin
	// Why the base did not publish, nil where it did or none was due.
	ResumeErr error
}

// Whether the log resumed and every repo of this device went whole.
func (self *SidecarNetworkReseedResult) Whole() bool {
	return self.ResumeErr == nil && self.StorageRecoverDeviceResult.Whole()
}

// How many versions came back without their content where all else of this device's part is done, 0 where it is not.
func (self *SidecarNetworkReseedResult) LostCount() uint64 {
	if self.ResumeErr != nil || self.LogWaiting {
		return 0
	}
	count := uint64(0)
	for _, repo := range self.Repos {
		if !repo.Returned() {
			return 0
		}
		count += repo.Reseeded.LostCount()
	}
	return count
}

// This device's part in its network's re-seed (the file's comment). A refused upload is the call's error with nothing
// re-seeded.
func (self *Sidecar) ReseedNetwork(ctx context.Context, args *SidecarNetworkReseedArgs) (*SidecarNetworkReseedResult, error) {
	if args == nil || args.Evs == nil {
		return nil, fmt.Errorf("%w: a network's re-seed needs the device's evs client", errInvalidSettings)
	}
	identity, follower := self.Identity(), self.ConfigFollower()
	if identity == nil || self.sidecarApi == nil {
		return nil, ErrSidecarNoIdentity
	}
	if follower == nil || follower.Client() == nil {
		return nil, ErrEvsNoConfig
	}
	client := follower.Client()
	state := client.State()
	configRepoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil {
		return nil, err
	}
	repoIds, err := reseedNetworkRepos(state, identity.SidecarId, args.Evs, self.clock)
	if err != nil {
		return nil, err
	}
	var configPushes [][]byte
	if state.IsConfigWriter(identity.SidecarId) {
		if configPushes, err = evsMirrorPushes(args.Evs, configRepoId); err != nil {
			return nil, fmt.Errorf("the config repo's mirror: %w", err)
		}
	}
	recovered, err := RecoverStorageDevice(ctx, &StorageRecoverDeviceArgs{
		RecoveryId:   args.IncidentId,
		SidecarId:    identity.SidecarId,
		Origin:       args.Origin,
		Log:          client,
		Holder:       self.sidecarApi,
		ConfigPushes: configPushes,
		Repos:        NewStorageRecoverDeviceRepos(args.Evs, args.ReformGroup),
		RepoIds:      repoIds,
		ConfigRepoId: &configRepoId,
		SignReseed:   args.SignReseed,
	})
	if recovered == nil {
		return nil, err
	}
	result := &SidecarNetworkReseedResult{StorageRecoverDeviceResult: recovered}
	if err != nil || recovered.LogWaiting || recovered.Log.Tip == nil {
		// a resumed log answers no tip: another device's base stands
		return result, err
	}
	for _, repo := range recovered.Repos {
		// content no device holds any more, which the re-seed reported, does not keep the log from going on
		if repo.RepoId != configRepoId || !repo.Returned() {
			continue
		}
		writer := client.ConfirmedWriter()
		if writer == nil {
			result.ResumeErr = errors.New("this device writes no config")
			return result, nil
		}
		result.Resumed, result.ResumeErr = writer.PublishResumeBase(withEvsRestoreScope(ctx, configRepoId))
	}
	return result, nil
}

// The repos sidecarId administers and this device mirrors, but one deleted for good, which no re-seed brings back.
func reseedNetworkRepos(state *ConfigState, sidecarId Id, evs *EvsClient, clock Clock) ([]Id, error) {
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	repoIds := []Id{}
	for _, repo := range evsMirrorProjectedRepos(state) {
		repoId, err := IdFromBytes(repo.GetRepoId())
		if err != nil {
			return nil, err
		}
		if deletion := repo.GetDeletion(); deletion != nil && deletion.GetNow() && deletion.GetRestoredAt() == 0 {
			continue
		}
		administers := repo.GetKind() == protocol.RepoKind_REPO_KIND_CONFIG && state.IsConfigWriter(sidecarId) ||
			acl.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceEvs, clock.Now()).Rights.Has(AclEvsAdmin)
		if !administers {
			continue
		}
		mirror, err := evs.Mirror(repoId)
		if err != nil {
			return nil, err
		}
		refs, err := mirror.Refs()
		if err != nil {
			return nil, err
		}
		if 0 < len(refs) {
			repoIds = append(repoIds, repoId)
		}
	}
	return repoIds, nil
}

// The signed pushes of repoId's one written ref from version 1 to the mirror's head, nil where the device mirrors none.
func evsMirrorPushes(evs *EvsClient, repoId Id) ([][]byte, error) {
	mirror, err := evs.Mirror(repoId)
	if err != nil {
		return nil, err
	}
	refs, err := mirror.Refs()
	if err != nil {
		return nil, err
	}
	refs = slices.DeleteFunc(refs, func(ref *EvsMirrorRef) bool { return ref.RefId == EvsErasureRefId(repoId) })
	if len(refs) == 0 {
		return nil, nil
	}
	pushes := make([][]byte, 0, refs[0].Version)
	for version := uint64(1); version <= refs[0].Version; version += 1 {
		reader, err := mirror.Open(EvsMirrorStatementKey(refs[0].RefId, version))
		if err != nil {
			return nil, fmt.Errorf("push %d: %w", version, err)
		}
		push, err := io.ReadAll(reader)
		if closeErr := reader.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return nil, fmt.Errorf("push %d: %w", version, err)
		}
		pushes = append(pushes, push)
	}
	return pushes, nil
}
