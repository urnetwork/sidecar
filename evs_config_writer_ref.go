//go:build !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A config ref that binds a confirmed policy change to the exact head its writer verified.
type evsConfirmedAclRef struct {
	*EvsConfigHeadReader
}

// Explicitly selects signed exact-head commits for a confirmed ACL policy change.
func (self *EvsConfigHeadReader) ConfirmedAclConfigRef() ConfigHeadRef {
	return &evsConfirmedAclRef{EvsConfigHeadReader: self}
}

// Builds the exact signed push on version. Only its encrypted objects may be staged until CommitConfigHead.
func (self *evsConfirmedAclRef) PrepareConfigHead(ctx context.Context, head *ConfigHead, version uint64) (*ConfigHeadPush, error) {
	return self.prepareConfigHeadChecked(ctx, head, version, nil, nil)
}

// Builds the push with the same scope check at signing and at each send.
func (self *evsConfirmedAclRef) prepareConfigHeadChecked(ctx context.Context, head *ConfigHead, version uint64,
	guard *evsFileWriteGuard, admitted func()) (*ConfigHeadPush, error) {
	tip, err := self.CurrentConfigHeadTip(ctx)
	if err != nil {
		return nil, err
	}
	if !tip.SupportsExactHead {
		return nil, fmt.Errorf("%w: EVS does not advertise signed exact-head commits", ErrConfigWriterNotWriter)
	}
	if tip.Head == nil || head == nil || tip.Version != version {
		return nil, ErrConfigHeadConflict
	}
	writes := evsConfigHeadWrites(tip.Head, head)
	if len(writes) == 0 {
		return nil, ErrConfigWriterNothing
	}
	repo := self.repo
	configBase, err := self.writerBase()
	if err != nil {
		return nil, err
	}
	// A pending head can be adopted only when its signed pushes descend exactly from
	// the last base. Discover an incompatible older file-mode landing before writing.
	base := configBase.GetConfigVersion()
	if version < base || version-base >= ConfigPushesMaxCount {
		return nil, fmt.Errorf("%w: the next push would fall outside the window of a signed base", ErrConfigHeadConflict)
	}
	if base != version {
		if _, err := self.ConfigHeadPushes(ctx, base, version); err != nil {
			return nil, err
		}
	}
	key, err := repo.client.args.Gkm.EnsureWritable(ctx, repo.repoId)
	if err != nil {
		return nil, err
	}
	refId, err := repo.resolveRefId(ctx, EvsMainRefName, nil)
	if err != nil {
		return nil, err
	}
	exact := uint32(protocol.EvsPushFlag_EVS_PUSH_EXACT_HEAD)
	plan, err := repo.PlanWrite(ctx, &EvsPlanArgs{RefName: EvsMainRefName, RefId: refId, Writes: writes, Generation: key.Generation(), Fresh: true, Flags: exact})
	if err != nil {
		return nil, err
	}
	// its diffs' blobs, which nothing reads once it is sealed
	defer plan.closeContents()
	if plan.repoKind != protocol.RepoKind_REPO_KIND_CONFIG || plan.RefMode != protocol.EvsRefMode_EVS_REF_FILE || plan.BaseVersion != version || plan.BaseChain != tip.Chain {
		return nil, ErrConfigHeadConflict
	}
	plan.Flags = exact
	sealed, err := repo.client.sealWrite(ctx, plan, key)
	if err != nil {
		return nil, err
	}
	defer sealed.Close()
	if err := repo.checkSlotBodies(sealed, writes, nil); err != nil {
		return nil, err
	}
	pushId := NewEvsPushId()
	if err := repo.client.bindPush(sealed, pushId); err != nil {
		return nil, err
	}
	if err := repo.uploadSegments(ctx, sealed, pushId); err != nil {
		return nil, err
	}
	attempt, err := repo.buildPushChecked(ctx, sealed, pushId, guard)
	if err != nil {
		return nil, err
	}
	multipart := len(attempt.built.Parts) != 0
	if !multipart {
		attempt.beforeSend = evsConfigCommitAdmission(attempt.beforeSend, admitted)
	}
	// held to its deliver, which may come again, so its parts leave their blobs
	if err := attempt.built.hold(); err != nil {
		return nil, err
	}
	statement := attempt.built.Statement.Bytes
	return &ConfigHeadPush{
		Head: head, Version: version + 1, Chain: EvsChainNext(tip.Chain, pushId, EvsStatementSha256(statement)),
		SignedPush: bytes.Clone(statement), deliver: func(ctx context.Context, networkId Id, repoId Id) error {
			if networkId != repo.client.NetworkId() || repoId != repo.repoId {
				return ErrConfigHeadConflict
			}
			if multipart && admitted != nil {
				ctx = context.WithValue(ctx, evsConfigCommitAdmissionKey{}, admitted)
			}
			reply, err := repo.sendPush(ctx, attempt)
			switch {
			case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE), evsCreationConflict(err):
				return fmt.Errorf("%w: %w", ErrConfigHeadConflict, err)
			case err != nil:
				return err
			case reply.GetVersion() != version+1:
				return ErrConfigHeadConflict
			}
			repo.client.epochs.noteCommitted(repoId, refId, reply.GetVersion())
			return nil
		},
	}, nil
}

// Carries the commit observer to a multipart push's seal. Parts stage data only.
type evsConfigCommitAdmissionKey struct{}

// Records an authorized commit attempt after its scope check, immediately before it is sent.
func evsConfigCommitAdmission(check func() error, admitted func()) func() error {
	if admitted == nil {
		return check
	}
	return func() error {
		if check != nil {
			if err := check(); err != nil {
				return err
			}
		}
		admitted()
		return nil
	}
}

// A config head changes the paths whose contents differ, told by size and SHA-256, including creation and deletion
// of empty files. A changed file's content is its bytes, or its blob where the head keeps it on disk, read where the
// push plans it and held whole nowhere (owner decision 815): next holds the blob open while the push is prepared.
func evsConfigHeadWrites(previous *ConfigHead, next *ConfigHead) []*EvsPathWrite {
	before, after := previous.files, next.files
	changed := map[string]bool{}
	for path := range after {
		if _, exists := before[path]; !exists || !next.sameFile(previous, path) {
			changed[path] = true
		}
	}
	for path := range before {
		if _, exists := after[path]; !exists {
			changed[path] = true
		}
	}
	writes := make([]*EvsPathWrite, 0, len(changed))
	for _, path := range slices.Sorted(maps.Keys(changed)) {
		file, kept := after[path]
		write := &EvsPathWrite{Path: path, Remove: !kept}
		switch {
		case kept && file.blob != nil:
			write.Content = file.blob
		case kept:
			write.Content = bytes.NewReader(file.data)
		}
		writes = append(writes, write)
	}
	return writes
}

// Delivers the prepared signed push for this network and config repo.
func (self *evsConfirmedAclRef) CommitConfigHead(ctx context.Context, push *ConfigHeadPush) error {
	if push == nil || push.deliver == nil {
		return ErrConfigHeadConflict
	}
	return push.deliver(ctx, self.repo.client.NetworkId(), self.repo.repoId)
}

// The config pushes since the verified base. Each signature and chain link is checked against the newest
// ref head, which also catches a short or divergent answer when another writer committed in the meantime.
func (self *evsConfirmedAclRef) ConfigHeadPushes(ctx context.Context, after uint64, through uint64) ([][]byte, error) {
	configBase, err := self.writerBase()
	if err != nil {
		return nil, err
	}
	if configBase.GetConfigVersion() != after || through < after {
		return nil, ErrConfigHeadConflict
	}
	if after == through {
		return nil, nil
	}
	if through-after > ConfigPushesMaxCount {
		return nil, fmt.Errorf("%w: more pending pushes than a signed base can carry", ErrConfigHeadConflict)
	}
	chain, err := EvsChainFromBytes(configBase.GetConfigHeadSha256())
	if err != nil {
		return nil, err
	}
	refId, err := self.repo.resolveRefId(ctx, EvsMainRefName, nil)
	if err != nil {
		return nil, err
	}
	tip, err := self.CurrentConfigHeadTip(ctx)
	if err != nil {
		return nil, err
	}
	if !tip.SupportsExactHead {
		return nil, fmt.Errorf("%w: EVS does not advertise signed exact-head commits", ErrConfigWriterNotWriter)
	}
	if tip.Version < through {
		return nil, ErrConfigHeadConflict
	}
	walked, err := self.repo.client.verifier.Walk(ctx, self.repo.repoId, refId, after, chain, through)
	if err != nil {
		return nil, err
	}
	if uint64(len(walked)) != through-after {
		return nil, ErrConfigHeadConflict
	}
	last := walked[len(walked)-1]
	// Anchor this prefix to the fresh head, even when later pushes were committed by
	// the time the receipt was retried. Only the requested prefix goes into the base.
	at := last
	for at.Version < tip.Version {
		end := at.Version + min(tip.Version-at.Version, uint64(self.settings.PushReadCount))
		tail, err := self.repo.client.verifier.Walk(ctx, self.repo.repoId, refId, at.Version, at.Chain, end)
		if err != nil {
			return nil, err
		}
		if uint64(len(tail)) != end-at.Version {
			return nil, ErrConfigHeadConflict
		}
		at = tail[len(tail)-1]
	}
	if at.Chain != tip.Chain {
		return nil, ErrConfigHeadConflict
	}
	pushes := make([][]byte, 0, len(walked))
	for _, link := range walked {
		pushes = append(pushes, link.Statement.Bytes)
	}
	target := &bridge.ProjectionHeader{ConfigVersion: through, ConfigHeadSha256: last.Chain[:]}
	if err := CheckConfigPushes(self.repo.repoId, configBase, target, pushes); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfigHeadConflict, err)
	}
	return pushes, nil
}

// Only the current verified base of this network's genesis config repo can anchor a writer.
func (self *evsConfirmedAclRef) writerBase() (*bridge.ProjectionHeader, error) {
	view, err := self.repo.client.verifier.config()
	if err != nil {
		return nil, err
	}
	state, ok := view.(*ConfigState)
	if !ok || state == nil || state.Base() == nil || !bytes.Equal(state.Genesis().GetConfigRepoId(), self.repo.repoId.Bytes()) {
		return nil, ErrConfigHeadUnavailable
	}
	return state.Base(), nil
}
