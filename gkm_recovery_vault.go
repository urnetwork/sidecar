//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// The key of repoId, the binding's member's vault, on a device of theirs that was let in and was given none, from the
// copy that gkm keeps for their recovery code (§10.8; owner decision 1180; Sidecar.OpenVaultWithCode). It opens that one
// group's copy, checks the key as any RecoveryWrap's (openRecoveryWrapInFlow) and keeps it as a delivery's, so a key
// that isn't the one the vault's signed generation commits to is refused with nothing kept. It files, commits and
// rotates nothing, and does nothing once the device holds the newest key. From then on the device delivers the key to
// others as each holder does.
func (self *GkmGroupClient) OpenVaultByRecovery(ctx context.Context, binding *GkmRecoveryBinding, repoId Id) error {
	if err := checkGkmRecoveryBinding(binding); err != nil {
		return err
	}
	api, err := self.recoveryApi()
	if err != nil {
		return err
	}
	manager := self.manager(repoId)
	manager.flowLock.Lock()
	defer manager.flowLock.Unlock()
	state, err := self.currentState()
	if err != nil {
		return err
	}
	if err := self.checkVaultRecovery(state, binding, repoId); err != nil {
		return err
	}
	// another device may have given the key since
	if err := manager.takeGenerationsInFlow(ctx, state); err != nil && !errors.Is(err, ErrGkmKeyMissing) {
		return err
	}
	holds := func() (bool, error) {
		newest, err := self.newestHeldGeneration(repoId)
		if errors.Is(err, ErrGkmKeyMissing) {
			return false, nil
		}
		return err == nil && newest.key != nil, err
	}
	if held, err := holds(); held || err != nil {
		return err
	}

	groupId, err := manager.formedGroupId(ctx, state)
	if err != nil {
		return err
	}
	// kept nowhere: the other groups' copies are none of this act's
	reply, err := api.RecoveryWraps(ctx, binding.MemberId, false)
	if err != nil {
		return err
	}
	wrap := gkmRecoveryWrapOf(gkmNewestRecoveryWraps(reply.GetWraps(), binding.KeySha256), groupId)
	if wrap == nil {
		return ErrSidecarVaultCodeNoKey
	}
	recovered, err := manager.openRecoveryWrapInFlow(ctx, state, binding, groupId, wrap)
	if err != nil {
		return err
	}
	if err := func() error {
		manager.keyReadLock.Lock()
		defer manager.keyReadLock.Unlock()
		return manager.keepRecoveredInFlow(state, groupId, recovered)
	}(); err != nil {
		return err
	}
	manager.walkLadderForLater(ctx, state, groupId)
	if held, err := holds(); err != nil {
		return err
	} else if !held {
		// what was sealed up to the copy's generation opens, and nothing newer does
		return fmt.Errorf("%w: the vault's key has moved past generation %d", ErrSidecarVaultCodeNoKey, wrap.GetGeneration())
	}
	return nil
}

// Whether the state lets this device hold the vault's key and names the binding as its member's in effect: what any
// holder checks before it delivers the key to either.
func (self *GkmGroupClient) checkVaultRecovery(state GkmAuthView, binding *GkmRecoveryBinding, repoId Id) error {
	repo := state.Repo(repoId)
	if repo.GetKind() != protocol.RepoKind_REPO_KIND_VAULT || !bytes.Equal(repo.GetOwnerMemberId(), binding.MemberId.Bytes()) {
		return fmt.Errorf("%w: not the member's vault", ErrSidecarVaultCodeDevice)
	}
	row := state.SidecarRow(self.args.SidecarId)
	if !gkmRowStanding(row) || !bytes.Equal(row.GetMemberId(), binding.MemberId.Bytes()) {
		return ErrSidecarVaultCodeDevice
	}
	holders, err := KeyHolders(state, repoId, self.clock.Now())
	if err != nil {
		return err
	}
	if !holders.Contains(GkmHolderLeaf, self.args.SidecarId.Bytes()) {
		return ErrSidecarVaultCodeDevice
	}
	if !holders.Contains(GkmHolderRecovery, binding.MemberId.Bytes()) ||
		!bytes.Equal(state.Member(binding.MemberId).GetRecoveryKeySha256(), binding.KeySha256) {
		return ErrSidecarRecoveryUnbound
	}
	return nil
}
