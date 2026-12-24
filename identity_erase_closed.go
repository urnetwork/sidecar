//go:build !ios_extension && !sidecar_http && !js

// The erase of a deleted account's or Team's network (identity_erase.go) where no Sidecar of it runs: a phone app holds
// one only for whoever is signed in, and the deletion has signed them out (owner decisions 1170, 1181).

package sidecar

import (
	"cmp"
	"context"
	"errors"
)

// Erases what the state behind args keeps of deletedNetworkId, in the order of Sidecar.EraseDeletedNetwork: the mark, the
// sessions' folders, the files. Nothing else may have the state open. signIn is the person who confirmed it, as their
// sign-in there named them. workspaceDirectory is where the app lets its agents work where that state has no place for them,
// "" for the OS's temp directory: only a start of this state would look there again, and none comes.
//
// No key is read, so a locked key store holds nothing up. nil once all of it is gone, also where nothing was.
// ErrSidecarActMode without the person's confirmation, and ErrSidecarOtherMember where the sidecar is another member's,
// whose own yes it takes: each changed nothing. ErrSidecarErasePending, wrapping what failed, while something is left:
// the same call goes on with it.
func EraseSidecarState(ctx context.Context, args *SidecarInstanceArgs, workspaceDirectory string, deletedNetworkId Id, signIn SidecarSignIn,
	origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	instance, err := NewSidecarInstance(ctx, args)
	if err != nil {
		return err
	}
	defer instance.Close()
	if owner, ok := instance.recordedOwner(deletedNetworkId); ok && !owner.isPersonOf(signIn) {
		return ErrSidecarOtherMember
	}
	if err := instance.markNetworkErase(deletedNetworkId, true); err != nil {
		return err
	}
	workspacesErr := instance.eraseWorkspaces(deletedNetworkId)
	if workspacesErr == nil {
		workspacesErr = instance.removeErasedWorkspaces(ctx, workspaceDirectory)
	}
	// the files go in any case: a folder that stays is no reason to keep them
	err = instance.FinishNetworkErase(deletedNetworkId)
	if workspacesErr != nil {
		return errors.Join(ErrSidecarErasePending, workspacesErr, err)
	}
	return err
}

// Goes on with the erase of networkId that a sign-out or a deletion marked in the state behind args, where no Sidecar runs
// of it: a phone's, whose person may not sign in again. Nothing that has no mark is touched. ended says whether this state
// is in networkId no more, so false where it was never marked. ErrSidecarErasePending, wrapping what failed, while
// something is left; workspaceDirectory and the keys as EraseSidecarState has them.
func ResumeSidecarStateErase(ctx context.Context, args *SidecarInstanceArgs, workspaceDirectory string, networkId Id) (ended bool, err error) {
	// opening it goes on with every erase that is marked
	instance, err := NewSidecarInstance(ctx, args)
	if err != nil {
		return false, err
	}
	defer instance.Close()
	if _, ok := instance.recordedOwner(networkId); ok {
		return false, nil
	}
	workspacesErr := instance.removeErasedWorkspaces(ctx, workspaceDirectory)
	err = instance.FinishNetworkErase(networkId)
	if workspacesErr != nil {
		err = errors.Join(ErrSidecarErasePending, workspacesErr, err)
	}
	return true, err
}

// Removes the folders workspaces.json says the person had erased, as a Harness of this instance would, and where one looks:
// in the state itself, and in workspaceDirectory for a state that has no place for them.
func (self *SidecarInstance) removeErasedWorkspaces(ctx context.Context, workspaceDirectory string) error {
	owners := (&Sidecar{instance: self, log: self.log}).workspaceOwners()
	if owners == nil || len(owners.erased) == 0 {
		return nil
	}
	place := &harnessWorkspaceArgs{Parent: cmp.Or(self.workspaceDirectory(), workspaceDirectory)}
	sweep := &harnessFolderSweep{parent: place.parent(), owners: owners, left: true, erasedOnly: true}
	_, err := sweep.run(ctx)
	return err
}
