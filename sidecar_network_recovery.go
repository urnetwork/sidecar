//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"fmt"
)

// Installs recovery on the network's real group client and EVS transport. The code-derived config key stays in
// memory while verifying the recovery anchor. Only a successful anchor publishes it to the shared keychain.
func (self *Sidecar) InstallNetworkRecovery(group *GkmGroupClient) func() {
	recovery := &networkRecovery{running: self, GkmGroupClient: group}
	removeKeys := self.InstallConfigKeys(recovery)
	removeRecovery := self.InstallRecovery(&SidecarRecoveryArgs{Groups: recovery, Heads: recovery, JoiningAuthority: self.recoveryJoiningAuthority})
	return func() {
		removeRecovery()
		removeKeys()
	}
}

// Connects the network's group keys and config follower to recovery from a code.
type networkRecovery struct {
	running *Sidecar
	*GkmGroupClient
}

// The code has anchored the config key. Its follower must finish verifying the config before recovering data repos.
func (self *networkRecovery) RunRecovery(ctx context.Context, args *GkmRecoverArgs) ([]*GkmRecoveryRepo, error) {
	if err := self.awaitStanding(ctx); err != nil {
		return nil, err
	}
	return self.GkmGroupClient.RunRecovery(ctx, args)
}

// Opens the config key by the code on a device that was let in, and waits until its follower stands by it.
func (self *networkRecovery) OpenConfigByRecovery(ctx context.Context, args *GkmRecoverArgs) error {
	if err := self.GkmGroupClient.OpenConfigByRecovery(ctx, args); err != nil {
		return err
	}
	return self.awaitStanding(ctx)
}

// Waits until the config follower stands, which has the config key now.
func (self *networkRecovery) awaitStanding(ctx context.Context) error {
	follower := self.running.ConfigFollower()
	if follower == nil {
		return ErrConfigHeadUnavailable
	}
	// AnchorRecovery installed the generation before the identity record advanced to anchored. Wake a
	// follower that saw the key in that interval and correctly withheld another full pass.
	follower.stateLock.Lock()
	client := follower.client
	follower.stateLock.Unlock()
	if client == nil {
		return ErrConfigHeadUnavailable
	}
	client.requestFollow()
	_, err := follower.WaitStanding(ctx)
	return err
}

// Reads the config repo id from the genesis of the group's verified state.
func (self *networkRecovery) configRepoId() (Id, error) {
	state, err := self.GkmGroupClient.currentState()
	if err != nil {
		return Id{}, err
	}
	config, ok := state.(*ConfigState)
	if !ok {
		return Id{}, ErrConfigSealGenerationMissing
	}
	return IdFromBytes(config.Genesis().GetConfigRepoId())
}

// Asks the group client for the newest config repo key available to this sidecar.
func (self *networkRecovery) CurrentConfigKey(ctx context.Context) (*EvsRepoKey, error) {
	repoId, err := self.configRepoId()
	if err != nil {
		return nil, err
	}
	return self.GkmGroupClient.CurrentRepoKey(ctx, repoId)
}

// Reads the requested config key generation from the sidecar's keychain.
func (self *networkRecovery) ConfigKeyAt(generation uint64) *EvsRepoKey {
	repoId, err := self.configRepoId()
	if err != nil {
		return nil
	}
	return self.running.GkmHeldKey(repoId, generation)
}

// The anchor's view is read-only and tied to one repo. It never calls back into the locked recovery flow.
type recoveryHeadKeys struct {
	gkmRefusingClient
	keys []*EvsRepoKey
}

// Returns the top key of the recovered ladder when it belongs to the requested repo.
func (self *recoveryHeadKeys) CurrentRepoKey(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	return self.RepoKey(ctx, repoId, uint64(len(self.keys)))
}

// Finds the key by its one-based generation and checks that it belongs to the requested repo.
func (self *recoveryHeadKeys) RepoKey(ctx context.Context, repoId Id, generation uint64) (*EvsRepoKey, error) {
	if generation == 0 || uint64(len(self.keys)) < generation || self.keys[generation-1].RepoId() != repoId {
		return nil, ErrGkmKeyMissing
	}
	return self.keys[generation-1], nil
}

// Opens the config key ladder and reads the named head with private pins. The returned lookup uses the same ladder.
func (self *networkRecovery) ReadRecoveryHead(ctx context.Context, top *EvsRepoKey, version uint64, digest []byte) (*ConfigHead, func(uint64) *EvsRepoKey, error) {
	view, configRepoId, confirmed, err := self.GkmGroupClient.joiningState()
	if err != nil {
		return nil, nil, err
	}
	state, ok := view.(*ConfigState)
	if !ok || top == nil {
		return nil, nil, ErrConfigHeadUnavailable
	}
	if confirmed {
		configRepoId, err = IdFromBytes(state.Genesis().GetConfigRepoId())
	}
	if err != nil || configRepoId != top.RepoId() {
		return nil, nil, ErrGkmRecoveryAnchor
	}
	groupId, err := self.GkmGroupClient.manager(configRepoId).formedGroupId(ctx, state)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrConfigHeadUnavailable, err)
	}
	generations := []*GkmGeneration{}
	for number := uint64(1); number < top.Generation(); number++ {
		generation, err := self.GkmGroupClient.fetchGeneration(ctx, state, configRepoId, groupId, number)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrConfigHeadUnavailable, err)
		}
		generations = append(generations, generation)
	}
	keys, err := OpenGkmLadder(top, generations)
	if err != nil {
		return nil, nil, err
	}
	source := &recoveryHeadKeys{keys: keys}
	args, err := self.running.EvsClientArgs(source, func() GkmAuthView { return state }, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrConfigHeadUnavailable, err)
	}
	// The reader raises EVS pins during replay. Keep those private until the code's genesis signature also checks.
	args.Store = newSearchMemoryStore()
	// its state is the recovery's own, which no follower moves: a pin above it is withheld at once (QD-1202)
	args.ConfigWait = nil
	client, err := NewEvsClient(args)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrConfigHeadUnavailable, err)
	}
	defer client.Close()
	reader, err := NewEvsConfigHeadReader(&EvsConfigHeadReaderArgs{Repo: client.Repo(configRepoId)})
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrConfigHeadUnavailable, err)
	}
	head, err := reader.ReadConfigHeadAtAnchor(ctx, version, digest, state)
	if err != nil {
		return nil, nil, err
	}
	return head, func(generation uint64) *EvsRepoKey {
		key, _ := source.RepoKey(ctx, configRepoId, generation)
		return key
	}, nil
}

// The pre-confirmation log can authorize only the admission being made with the code. It is never installed as
// the running sidecar's general authority, and its rows are anchored against the code before any recovery key is kept.
func (self *Sidecar) recoveryJoiningAuthority() SidecarAuthority {
	follower := self.ConfigFollower()
	if follower == nil {
		return nil
	}
	follower.stateLock.Lock()
	defer follower.stateLock.Unlock()
	client := follower.client
	if client == nil || follower.state.Value() != SidecarConfigFollowerCatchingUp || client.unconfirmed.Load() == nil {
		return nil
	}
	return &codeRecoveryAuthority{ConfigAuthority: client.Authority()}
}
