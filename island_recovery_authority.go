//go:build !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	ErrIslandRecoveryScope      = errors.New("Island recovery: another network or genesis")
	ErrIslandRecoveryHistory    = errors.New("Island recovery: complete authorization proof unavailable")
	ErrIslandRecoveryChain      = errors.New("Island recovery: export history does not match its claimed chain")
	ErrIslandRecoveryUnanchored = errors.New("Island recovery: original genesis not anchored by the recovery code")
	ErrIslandRecoveryUnattested = errors.New("Island recovery: no independent checkpoint at the exact export tip")
)

// islandRecoveryReplayArgs carries untrusted history, not a destination checkpoint. The caller selects the
// network and member. The genesis hash and claimed tip can be from media and are never a source of authority.
type islandRecoveryReplayArgs struct {
	networkId     Id
	memberId      Id
	genesisSha256 [sha256.Size]byte
	claimedTip    *bridge.AuthPin

	// Complete entries 1 through claimedTip and the cited rows, not a compacted suffix.
	history *ConfigRetained
	// The caller must independently verify the head against the cited EVS base and open the key ladder under
	// signed GKM generation bindings. These types do not enforce that. The replay checks only the original
	// genesis and effective binding, with no adoption of head, keys or authority.
	head  *ConfigHead
	keyAt func(generation uint64) *EvsRepoKey
}

// A replay that reached its own claim and found the recovery anchor. Its chain and position alone do not
// authenticate an unsigned suffix. It carries no ConfigState or signer that a caller can use as authority.
type islandRecoveryReplay struct {
	networkId     Id
	genesisSha256 [sha256.Size]byte
	n             uint64
	chain         [sha256.Size]byte
}

// A snapshot of the independently trusted destination's published full state. There is no constructor from export
// bytes, an arbitrary AuthPin, a rows-only log, a cold BASE, or a prospective join.
type islandRecoveryTrustedCheckpoint struct {
	state *ConfigState
}

// Full publication alone does not establish lineage. Only ordinary verified replay from signed A_0, recompiling
// every BASE's folds and projection, carries authReplayVerified. A cold or settings-only state remains unqualified
// even if it is non-rows-only and gives the same pin as a reader that replayed it.
func islandRecoveryCheckpointHasLineage(state *ConfigState) bool {
	return state != nil && state.n != 0 && state.Base() != nil && state.authReplayVerified
}

// Capture once from the existing destination, before selecting or opening the media, outside follower callbacks.
// This neither follows nor starts a client. A ConfigClient created from the candidate is not an independent source.
func (self *ConfigClient) captureIslandRecoveryCheckpoint() (*islandRecoveryTrustedCheckpoint, error) {
	if self == nil {
		return nil, ErrIslandRecoveryUnattested
	}
	self.followLock.Lock()
	defer self.followLock.Unlock()
	log := self.Log()
	if log == nil || log.RowsOnly() || self.Fork() != nil {
		return nil, ErrIslandRecoveryUnattested
	}
	state := log.State()
	if !islandRecoveryCheckpointHasLineage(state) {
		return nil, ErrIslandRecoveryUnattested
	}
	return &islandRecoveryTrustedCheckpoint{state: state}, nil
}

// Historical authority at one already trusted destination checkpoint, not a permission to write, an enrollment
// credential, a guarantee of freshness, or a verification of the media's EVS objects. No media state is admitted.
type islandRecoveryAuthority struct {
	state *ConfigState
}

func (self *islandRecoveryAuthority) pin() *bridge.AuthPin {
	if self == nil || self.state == nil {
		return nil
	}
	return self.state.Pin()
}

// confirmIslandRecoveryAuthority accepts only an independently captured exact checkpoint for the same genesis.
// If it matches, the authority comes from the destination state, not the replay. No other commitment or
// signature path is implemented. A disk-only recovery cannot pass this boundary.
func confirmIslandRecoveryAuthority(replay *islandRecoveryReplay, checkpoint *islandRecoveryTrustedCheckpoint) (*islandRecoveryAuthority, error) {
	if checkpoint == nil || !islandRecoveryCheckpointHasLineage(checkpoint.state) {
		return nil, ErrIslandRecoveryUnattested
	}
	if replay == nil {
		return nil, ErrIslandRecoveryHistory
	}
	state := checkpoint.state
	if state.NetworkId() != replay.networkId || state.genesisChain != replay.genesisSha256 {
		return nil, ErrIslandRecoveryScope
	}
	if state.n != replay.n || state.chain != replay.chain {
		// A different checkpoint is not proof that a remote log forked.
		return nil, ErrIslandRecoveryUnattested
	}
	return &islandRecoveryAuthority{state: state}, nil
}

// replayIslandRecovery starts at signed A_0 rather than trusting a cold-start base's supplied predecessor state.
// The caller keeps the inputs immutable during the replay and owns and erases the attended code's derived keys.
// This precheck neither authenticates the tip nor accepts a destination, live sequencer or writer.
func replayIslandRecovery(ctx context.Context, args *islandRecoveryReplayArgs, keys *RecoveryKeys) (*islandRecoveryReplay, error) {
	return replayIslandRecoveryReadOnly(ctx, args, keys, nil)
}

// With a detached candidate, this also checks the original writer's continuity and the checkpoint signature.
// Replayed ConfigState never leaves the function, including in the detached case.
func replayIslandRecoveryReadOnly(ctx context.Context, args *islandRecoveryReplayArgs, keys *RecoveryKeys,
	detached *islandRecoveryDetachedBase) (*islandRecoveryReplay, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if args == nil || args.history == nil || args.head == nil || args.keyAt == nil ||
		args.claimedTip.GetVersion() == 0 || len(args.claimedTip.GetChain()) != sha256.Size ||
		uint64(len(args.history.Entries)) != args.claimedTip.GetVersion() {
		return nil, ErrIslandRecoveryHistory
	}
	if args.networkId == (Id{}) || args.memberId == (Id{}) ||
		bridge.GenesisChain(args.history.SignedGenesis) != args.genesisSha256 {
		return nil, ErrIslandRecoveryScope
	}
	if keys == nil {
		return nil, ErrIslandRecoveryUnanchored
	}
	signingPublic, xwingPublic := keys.SigningPublicKey(), keys.XwingPublicKey()
	if len(signingPublic) != bridge.SigningPublicKeySize || len(xwingPublic) == 0 {
		return nil, ErrIslandRecoveryUnanchored
	}

	// This replay need not open every historical config head to verify its signed base and rows. The code
	// anchor below still opens its binding body and checks the folds of the head named by the last base.
	settings := DefaultConfigLogSettings()
	settings.Log = NewNoopLogger()
	log, err := NewConfigLogRowsOnly(settings, args.history.SignedGenesis)
	if err != nil {
		return nil, ErrIslandRecoveryHistory
	}
	if log.networkId != args.networkId {
		return nil, ErrIslandRecoveryScope
	}
	var detachedWriter *islandRecoveryOriginalWriter
	if detached != nil {
		detachedWriter, err = islandRecoveryOriginalWriterAtGenesis(log.State(), args.memberId, detached.known, args.claimedTip.GetVersion())
		if err != nil {
			return nil, err
		}
	}
	missingRows := false
	rowsSource := ConfigRowsOnlySource(func(networkId Id, digest []byte) ([]byte, error) {
		if networkId != args.networkId || len(digest) != sha256.Size {
			return nil, ErrIslandRecoveryHistory
		}
		rows, ok := args.history.Rows[[sha256.Size]byte(digest)]
		if !ok {
			missingRows = true
			return nil, ErrIslandRecoveryHistory
		}
		return rows, nil
	})
	for i, entry := range args.history.Entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		verdict, applyErr := log.Apply(entry, rowsSource)
		switch {
		case missingRows:
			return nil, ErrIslandRecoveryHistory
		case errors.Is(applyErr, ErrConfigFork):
			return nil, ErrIslandRecoveryChain
		case applyErr != nil || verdict.Pin.GetVersion() != uint64(i)+1:
			return nil, ErrIslandRecoveryHistory
		}
		if detachedWriter != nil {
			if err := detachedWriter.checkPosition(log.State(), detached.known); err != nil {
				return nil, err
			}
		}
	}
	state := log.State()
	if state.n != args.claimedTip.GetVersion() || !bytes.Equal(state.chain[:], args.claimedTip.GetChain()) {
		return nil, ErrIslandRecoveryChain
	}
	if stop := log.Fork(); stop != nil {
		if stop.Held() {
			return nil, ErrIslandRecoveryHistory
		}
		return nil, ErrIslandRecoveryChain
	}
	view, err := configRecoveryLog(log)
	if err != nil {
		return nil, ErrIslandRecoveryHistory
	}
	anchorErr := checkRecoveryCodeAnchor(&recoveryCodeAnchorArgs{
		log: view, head: args.head, keyAt: args.keyAt, networkId: args.networkId, memberId: args.memberId,
		signingPublicKey: signingPublic, xwingPublicKey: xwingPublic,
	})
	switch {
	case errors.Is(anchorErr, ErrGkmRecoveryAnchor):
		return nil, ErrIslandRecoveryUnanchored
	case anchorErr != nil:
		return nil, ErrIslandRecoveryHistory
	}
	if detachedWriter != nil {
		// The recovery code has now independently authenticated signed A_0. No writer key was
		// selected from the candidate's later states. The witness authenticates precisely A_n.
		if err := detachedWriter.verifyAtTip(state, detached); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &islandRecoveryReplay{
		networkId: state.NetworkId(), genesisSha256: state.genesisChain, n: state.n, chain: state.chain,
	}, nil
}
