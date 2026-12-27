//go:build !sidecar_http && !ios_extension

// A member's agents between two logs (DESIGN-COMPUTE §20.4, D-SKILL-13; owner decision 1593): their cards are one repo, and each agent
// has one of its own, which the log names by a label under a key of that network's own (agents_label.go).
//
//	label   an agent's repo enters the destination's log with the label it has there: of the name that the merge of the cards gives the
//	        agent, or of its own name where the destination has no cards of this member and the cards move as they are
//	order   the agents' own repos first and the cards last, since a card is only taken where the log names its agent's repo
//	stays   an agent's repo stays on the device where its card does: its cards' repo was left out, or no card that this device may
//	        write names it. A card that can't come along stays with the source's whole cards' repo, which isn't freed then, and
//	        everything else of it is in the destination

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The cards wait for an agent's own repo, whose delivery waits.
var errStorageMigrateAgentsWait = fmt.Errorf("%w: the agents' cards go after their repositories", ErrStorageMigrateKeysWaits)

// The repos in the order that a run moves them: the recorded one, the agents' cards last.
func storageMigrateMoveOrder(repos []*SidecarMigrationRepo) []*SidecarMigrationRepo {
	isCards := func(repo *SidecarMigrationRepo) bool { return repo.Kind == protocol.RepoKind_REPO_KIND_AGENTS }
	if !slices.ContainsFunc(repos, isCards) {
		return repos
	}
	ordered := slices.DeleteFunc(slices.Clone(repos), isCards)
	for _, repo := range repos {
		if isCards(repo) {
			ordered = append(ordered, repo)
		}
	}
	return ordered
}

// Whether repo holds agents' cards and the destination's log may not name one of the agents' own repos so far.
func (self *SidecarMigration) agentsWait(repo *SidecarMigrationRepo) bool {
	if repo.Kind != protocol.RepoKind_REPO_KIND_AGENTS {
		return false
	}
	return slices.ContainsFunc(self.Repos, func(other *SidecarMigrationRepo) bool {
		if other.Kind != protocol.RepoKind_REPO_KIND_AGENT || other.Finished() {
			return false
		}
		switch other.Step {
		case SidecarMigrationStepNone, SidecarMigrationStepInventoried, SidecarMigrationStepRenamed, SidecarMigrationStepReopening:
			return true
		}
		return false
	})
}

// What a merge of the agents' cards into another log's needs beside their own keys: the destination's first config key, which its labels
// are made with.
func (self *storageMigrationRun) prepareAgentsAcross(ctx context.Context) error {
	if self.mergeAccess.ConfigRepos == nil || self.mergeAccess.TargetKeys == nil {
		return nil
	}
	_, configRepoId, err := self.mergeAccess.ConfigRepos(ctx)
	if err != nil {
		return err
	}
	return self.mergeAccess.TargetKeys(ctx, configRepoId)
}

// Why the source's cards aren't freed after a merge that left something out, nil where it carried everything.
func storageMigrateAgentsBehind(result *StorageMergeResult) error {
	if result == nil || result.Behind == 0 {
		return nil
	}
	return fmt.Errorf("%w: %d of the agents' files stay on this device: %s", ErrStorageMergeRefused, result.Behind, strings.Join(result.BehindNames, ", "))
}

// The label of the source's agent repo repoId in the destination's log. errStorageMergeRepoDiffers where the agent stays here.
func (self *Sidecar) storageMigrateAgentLabel(
	ctx context.Context, source *StorageMigrationStoreClients, destination *StorageMigrationStoreClients, migrationId Id, repoId Id,
	from *ConfigState, to *ConfigState,
) ([]byte, error) {
	fromAcl, err := from.Acl()
	if err != nil {
		return nil, err
	}
	toAcl, err := to.Acl()
	if err != nil {
		return nil, err
	}
	memberId, err := IdFromBytes(from.Repo(repoId).GetOwnerMemberId())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errStorageMergeRepoDiffers, err)
	}
	cardsId, found := fromAcl.AgentsRepo(memberId)
	if !found || self.storageMigrateLeavesOut(migrationId, cardsId) {
		return nil, fmt.Errorf("%w: the agents' cards stay on this device", errStorageMergeRepoDiffers)
	}
	configRepoId, err := storageMigrationConfigRepoId(to)
	if err != nil {
		return nil, err
	}
	if err := destination.copyHeldKeys(ctx, configRepoId); err != nil {
		return nil, err
	}
	args := &StorageMergeArgs{MigrationId: migrationId, Kind: protocol.RepoKind_REPO_KIND_AGENTS, Source: source.Evs.Repo(cardsId)}
	if thereId, found := toAcl.AgentsRepo(memberId); found && thereId != cardsId {
		if err := destination.copyHeldKeys(ctx, thereId); err != nil {
			return nil, err
		}
		args.Destination = destination.Evs.Repo(thereId)
	}
	return storageMigrateAgentLabelOf(ctx, args, &AgentsMergeArgs{LabelKey: func(ctx context.Context, merge *StorageMergeArgs) (*AgentRepoLabelKey, error) {
		return destination.Evs.AgentRepoLabelKey(ctx)
	}}, repoId)
}

// The label of agentRepoId by the cards of args' source, which seams' key is the destination's of. Without a destination the cards move
// as they are, so each agent keeps the name that its own card has.
func storageMigrateAgentLabelOf(ctx context.Context, args *StorageMergeArgs, seams *AgentsMergeArgs, agentRepoId Id) ([]byte, error) {
	args.Targets, args.LeaveBehind = map[Id]Id{agentRepoId: agentRepoId}, true
	if args.Destination == nil {
		args.Destination = args.Source
	}
	_, label, err := NewAgentsMerge(seams).label(ctx, args, agentRepoId)
	if errors.Is(err, ErrStorageMergeRefused) {
		return nil, fmt.Errorf("%w: %w", errStorageMergeRepoDiffers, err)
	}
	return label, err
}

// Whether the person, or this device for them, left the source's repo out of the migration.
func (self *Sidecar) storageMigrateLeavesOut(migrationId Id, repoId Id) bool {
	engine := self.StorageMigrations()
	if engine == nil {
		return false
	}
	migration, err := engine.Get(migrationId)
	if err != nil {
		return false
	}
	repo := migration.repo(repoId)
	if repo != nil && repo.Step == SidecarMigrationStepSkipped {
		return true
	}
	clash := migration.clashOfRepo(repoId)
	return clash != nil && clash.Choice == SidecarMigrationSkip
}
