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
		return manager.keepRecoveredInFlow(ctx, state, groupId, recovered)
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

// The key of the network's config, on a device that was let in and that nobody was left to give it, from the copy that
// gkm keeps for its member's recovery code (Sidecar.OpenVaultWithCode). The device's log is unconfirmed until it holds
// that key. args.Anchor proves the key before it is kept, as in AnchorRecovery, which is for a device that the code
// itself let in. It files, commits and rotates nothing, keeps no other copy, and does nothing where the device has the
// key or a verified state. ErrSidecarVaultCodeNoKey where gkm keeps no copy for the code; the anchor's own error.
func (self *GkmGroupClient) OpenConfigByRecovery(ctx context.Context, args *GkmRecoverArgs) error {
	if args == nil || args.ConfigRepoId == (Id{}) || args.Anchor == nil {
		return fmt.Errorf("%w: the config's key needs its repo and its proof", ErrGkmMalformed)
	}
	binding := args.Binding
	if err := checkGkmRecoveryBinding(binding); err != nil {
		return err
	}
	api, err := self.recoveryApi()
	if err != nil {
		return err
	}
	manager := self.manager(args.ConfigRepoId)
	if err := manager.flowLock.LockWithin(ctx); err != nil {
		return err
	}
	defer manager.flowLock.Unlock()
	state, joiningRepoId, confirmed, err := self.joiningState()
	if err != nil {
		return err
	}
	if confirmed {
		return nil
	}
	if joiningRepoId != args.ConfigRepoId {
		return fmt.Errorf("%w: another config repo than the unconfirmed state's", ErrGkmWait)
	}
	row := state.SidecarRow(self.args.SidecarId)
	if !gkmRowStanding(row) || !gkmRowMemberDevice(row) || !bytes.Equal(row.GetMemberId(), binding.MemberId.Bytes()) {
		return ErrSidecarVaultCodeDevice
	}
	if !bytes.Equal(state.Member(binding.MemberId).GetRecoveryKeySha256(), binding.KeySha256) {
		return ErrSidecarRecoveryUnbound
	}
	// another device may have given the key since
	if err := manager.takeGenerationsInFlow(ctx, state); err != nil && !errors.Is(err, ErrGkmKeyMissing) {
		return err
	}
	if newest, err := self.newestHeldGeneration(args.ConfigRepoId); err == nil && newest.key != nil {
		return nil
	} else if err != nil && !errors.Is(err, ErrGkmKeyMissing) {
		return err
	}

	groupId, err := manager.formedGroupId(ctx, state)
	if err != nil {
		return err
	}
	reply, err := api.RecoveryWraps(ctx, binding.MemberId, false)
	if err != nil {
		return err
	}
	wrap := gkmRecoveryWrapOf(gkmNewestRecoveryWraps(reply.GetWraps(), binding.KeySha256), groupId)
	if wrap == nil {
		return fmt.Errorf("%w, nor of the network's config", ErrSidecarVaultCodeNoKey)
	}
	recovered, err := manager.openRecoveryWrapInFlow(ctx, state, binding, groupId, wrap)
	if err != nil {
		return err
	}
	if recovered.key == nil || recovered.poisoned {
		return fmt.Errorf("%w: the config's copy rests on a generation that fails its checks", ErrGkmRecoveryAnchor)
	}
	if err := args.Anchor(ctx, recovered.key); err != nil {
		return err
	}
	if err := func() error {
		manager.keyReadLock.Lock()
		defer manager.keyReadLock.Unlock()
		return manager.keepRecoveredInFlow(ctx, state, groupId, recovered)
	}(); err != nil {
		return err
	}
	manager.walkLadderForLater(ctx, state, groupId)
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
