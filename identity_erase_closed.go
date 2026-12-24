//go:build !ios_extension && !sidecar_http && !js

// The erase of a deleted account's or Team's network (identity_erase.go) where no Sidecar of it runs: a phone app holds
// one only for whoever is signed in, and the deletion has signed them out (owner decisions 1170, 1181).

package sidecar

import (
	"context"
	"errors"
)

// Erases what the state behind args keeps of deletedNetworkId, in the order of Sidecar.EraseDeletedNetwork: the mark, the
// sessions' folders, the files. Nothing else may have the state open. signIn is the person who confirmed it, as their
// sign-in there named them. workspaceDirectory is where the app lets its agents work, "" for the OS's temp directory:
// only a start of this state would look there again, and none comes.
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
	// storage an earlier sign-out left goes with the account too
	if err := instance.leaveStores(deletedNetworkId, false, false); err != nil {
		return err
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

// Removes the folders workspaces.json says the person had erased, as a Harness of this instance would.
func (self *SidecarInstance) removeErasedWorkspaces(ctx context.Context, workspaceDirectory string) error {
	owners := (&Sidecar{instance: self, log: self.log}).workspaceOwners()
	if owners == nil || len(owners.erased) == 0 {
		return nil
	}
	sweep := &harnessFolderSweep{parent: (&harnessWorkspaceArgs{Parent: workspaceDirectory}).parent(), owners: owners, left: true, erasedOnly: true}
	_, err := sweep.run(ctx)
	return err
}
