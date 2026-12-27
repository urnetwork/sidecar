//go:build !ios_extension && !sidecar_http

// The network's listeners repo and its creation (DESIGN-COMPUTE §26.6, D-LSTN-3, Q-LSTN-3; LSTN-M13-05), the team
// directory's shape (config_directory.go, D-TEAM-28) in every network, personal or Team:
//
//	create    once a base turns the listeners feature on, the network's first Owner device, or any config writer that
//	          finds the network without one, files RepoCreate{repo_id, kind listeners}, then places it, forms its
//	          group under §7.9's leaves rule (every removal a rotation, DESIGN §10.5) and activates it
//	          (EvsClient.CreateRepo). Only a config writer files it; api and every reader refuse a second in a
//	          network, deleted or not, and refuse it before the feature's base alike (configAclListenersFeature), so of
//	          two filers exactly one repo lands and the other finds it and files nothing
//	resume    a listeners repo this device filed whose placement, group or activation a kill cut short goes on where it
//	          stopped: evs answers a retried create and activation as the first, and gkm resumes the group's KF1; one
//	          another device filed is left to its creator, as the directory's is
//	before    nothing is filed while the network's listeners feature is off, so no device files an entry every reader
//	          refuses
//
// Who reads and writes it is acl_evs.go's (its kind default), what its files hold is listeners_file.go's, and who
// publishes and when is the publisher's (LSTN-M13-10), which calls FileListenersRepo before its first write: a host's
// compute component, so this file is off the page Worker (DESIGN-COMPUTE §15.4) and off the forwarding role's legs.
//
// Nothing here creates, derives or unwraps a key.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// No verified state to judge the listeners repo at, or the network's listeners feature is not on there, before which
	// no reader takes its RepoCreate.
	ErrListenersRepoNoState = errors.New("listeners repo: no verified state with the listeners feature on")
	// The log names the repo and this device has been given no key of it yet, as before its filer has formed the first.
	ErrListenersRepoNoKey = errors.New("listeners repo: this device holds no key of it yet")
	// This device is no config writer, which alone files the listeners repo (DESIGN-COMPUTE §26.6).
	ErrListenersRepoNotWriter = errors.New("listeners repo: only a config writer files the listeners repo")
	// The network's rows give this device no write of the listeners repo, as a read-only one's or one that left.
	ErrListenersRepoNoRight = errors.New("listeners repo: this device may not write its list")
	// No statement poster or repo creator is wired, so nothing is filed.
	ErrListenersRepoUnwired = errors.New("listeners repo: no statement poster or repo creator")
)

// The network's listeners repo's row in the state, live, deleted or shredded, nil for none: any one blocks a second
// RepoCreate. Readers refuse a second, so rows hold one; were a writer to lie, the lowest id names it alike everywhere.
func (self *ConfigState) ListenersRepo() *protocol.AclRepo {
	if self == nil {
		return nil
	}
	acl, err := self.Acl()
	if err != nil {
		return nil
	}
	var found *protocol.AclRepo
	for _, repo := range acl.Rows().GetRepos() {
		if !aclRepoKindListeners(repo.GetKind()) {
			continue
		}
		if found == nil || bytes.Compare(repo.GetRepoId(), found.GetRepoId()) < 0 {
			found = repo
		}
	}
	return found
}

// Whether the sidecar should file the network's listeners repo now: the network's listeners feature is on at the
// state, which holds no listeners repo row, and the sidecar writes config heads (§8.8's RepoCreate row).
func ListenersRepoDue(state *ConfigState, sidecarId Id) bool {
	return state != nil && state.Base() != nil && state.AuthFeatureOn(AuthFeatureListeners) &&
		state.ListenersRepo() == nil && state.IsConfigWriter(sidecarId)
}

// What FileListenersRepo reads and files with: on a daemon, its ConfigClient and EvsClient.
type ListenersRepoArgs struct {
	// This device's sidecar.
	SidecarId Id
	// The newest verified config state, nil before one verifies (ConfigClient.State).
	State func() *ConfigState
	// Brings State to the log's tip (ConfigClient.CatchUp), after a RepoCreate the log refused.
	CatchUp func(ctx context.Context) error
	// The core's poster (EvsClientArgs.FileStatement): signs the RepoCreate under a fresh header, posts it, and answers
	// once it lands or is refused.
	FileStatement EvsFileStatementFunction
	// Places, keys and activates a filed repo: EvsClient.CreateRepo, always called with ResumeRepoId.
	CreateRepo func(ctx context.Context, args *EvsCreateRepoArgs) (*EvsRepo, error)
}

// What FileListenersRepo did.
type ListenersRepoResult struct {
	// The network's listeners repo.
	RepoId Id
	// This call filed its RepoCreate; false when the state already held one, this device's or another's.
	Filed bool
}

// Files the network's listeners repo from this device, or finds the one that stands (see the file's header). One this
// device filed is resumed through CreateRepo until it is active; one another filed is left to its creator. Only a config
// writer files, once the listeners feature is on; a RepoCreate the log refuses is answered by the repo that then
// stands, the race's winner, or by its refusal when none does.
func FileListenersRepo(ctx context.Context, args *ListenersRepoArgs) (*ListenersRepoResult, error) {
	if args == nil || args.State == nil || args.FileStatement == nil || args.CreateRepo == nil {
		return nil, ErrListenersRepoUnwired
	}
	state := args.State()
	if state == nil || state.Base() == nil {
		return nil, ErrListenersRepoNoState
	}
	if existing := state.ListenersRepo(); existing != nil {
		return resumeListenersRepo(ctx, args, existing)
	}
	if !state.AuthFeatureOn(AuthFeatureListeners) {
		return nil, fmt.Errorf("%w: %w at %d", ErrListenersRepoNoState, ErrAuthFeatureOff, state.Pin().GetVersion())
	}
	if !state.IsConfigWriter(args.SidecarId) {
		return nil, fmt.Errorf("%w: %s at %d", ErrListenersRepoNotWriter, args.SidecarId, state.Pin().GetVersion())
	}

	repoId := NewEvsRepoId()
	create := &protocol.RepoCreate{RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_LISTENERS}
	testHookBarrier("listeners_repo.file.before", args.SidecarId.String())
	if err := args.FileStatement(ctx, bridge.SignedType_SIGNED_REPO_CREATE, create); err != nil {
		// another filer's may have landed first: the log refuses a second, and its repo answers this one
		if args.CatchUp != nil {
			if catchUpErr := args.CatchUp(ctx); catchUpErr != nil {
				return nil, errors.Join(fmt.Errorf("listeners repo: RepoCreate: %w", err), catchUpErr)
			}
		}
		if after := args.State(); after != nil {
			if existing := after.ListenersRepo(); existing != nil {
				return resumeListenersRepo(ctx, args, existing)
			}
		}
		return nil, fmt.Errorf("listeners repo: RepoCreate: %w", err)
	}
	testHookBarrier("listeners_repo.file.after", args.SidecarId.String())
	result := &ListenersRepoResult{RepoId: repoId, Filed: true}
	if _, err := args.CreateRepo(ctx, &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_LISTENERS, ResumeRepoId: &repoId}); err != nil {
		return result, fmt.Errorf("listeners repo: the repo: %w", err)
	}
	return result, nil
}

// The listeners repo that stands: resumed through CreateRepo where this device filed it and it is not deleted, else left
// as it is.
func resumeListenersRepo(ctx context.Context, args *ListenersRepoArgs, repo *protocol.AclRepo) (*ListenersRepoResult, error) {
	repoId, err := IdFromBytes(repo.GetRepoId())
	if err != nil {
		return nil, fmt.Errorf("listeners repo: a row of %d bytes: %w", len(repo.GetRepoId()), err)
	}
	result := &ListenersRepoResult{RepoId: repoId}
	deletion := repo.GetDeletion()
	deleted := deletion != nil && deletion.GetDeletedAt() != 0 && deletion.GetRestoredAt() == 0
	if deleted || !listenersRepoCreatedBy(repo, args.SidecarId) {
		return result, nil
	}
	if _, err := args.CreateRepo(ctx, &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_LISTENERS, ResumeRepoId: &repoId}); err != nil {
		return result, fmt.Errorf("listeners repo: resuming the repo: %w", err)
	}
	return result, nil
}

// Whether the sidecar filed the listeners repo's RepoCreate: the admin row its creation wrote, which names the signer,
// while it stands; a removed creator resumes nothing, as when a removal took its row out (QD-743).
func listenersRepoCreatedBy(repo *protocol.AclRepo, sidecarId Id) bool {
	for _, admin := range repo.GetAdmins() {
		if AclRepoAdminStands(admin) && bytes.Equal(admin.GetSidecarId(), sidecarId.Bytes()) && bytes.Equal(admin.GetSigner(), sidecarId.Bytes()) {
			return true
		}
	}
	return false
}

// A walk of a listeners repo for a caller that judges every listed path by its name and reads each file by its named
// slot (ReadHead), the merge and the viewer: List past the kind's refusal of a generic view
// (EvsRepo.checkListenersGenericView), which guards a caller that would take a listed entry as a verified slot, and
// still waiting for signed config to name the repo's kind.
func (self *EvsRepo) listenersSlotList(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	if _, err := self.listenersRepoState(); err != nil {
		return nil, err
	}
	return self.list(ctx, args)
}

// The history of one named slot on main, which a same-id extension and the viewer read for a removal: History past the
// kind's refusal of a generic view, for a canonical slot on main alone in a listeners repo, as ReadHead reads one
// (EvsRepo.checkListenersRepoRead).
func (self *EvsRepo) listenersSlotHistory(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	view, err := self.listenersRepoState()
	if err != nil {
		return nil, err
	}
	if view != nil {
		refId, err := self.resolveRefId(ctx, args.RefName, args.RefId)
		if err != nil {
			return nil, err
		}
		if err := self.checkListenersRepoRead(ctx, refId, args); err != nil {
			return nil, err
		}
	}
	return self.history(ctx, args)
}
