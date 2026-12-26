//go:build !ios_extension && !sidecar_http

// The agents merge (DESIGN-COMPUTE §20.4's Community row, D-SKILL-13, §20.5's suffix; DESIGN §11.12's merge table;
// STORAGE-814 T57): an island's agents repo merged into the destination's as the union of their paths, each file as
// the source's readers take it, written by this device create-only, so a path both hold keeps the destination's and a
// rerun takes what the last run wrote as its own (storage_migrate_merge.go's contract). Nothing is written before the
// plan has read every card and every label is bound, so a merge that cannot take the repo refuses before it writes.
//
//	repos     each repo must be the member's standing agents repo in its own verified log
//	names     an agent is its agent_id, the person's me card its member. One whose name the destination holds for
//	          another agent takes §20.5's next free suffix, <name>-2 to <name>-NameSuffixMax, passing over every
//	          name either repo holds and preferring a suffix that holds this agent already, a last run's; one the
//	          destination holds at its own name joins it if its moving repo reaches the existing card's repo.
//	          A renamed agent's card takes the new name, and any cards that refer to it update their parent. Its
//	          status and summary move to the new name, and its threads keep their paths
//	labels    every carried agent's agent/<name> repo takes the label of the name the destination holds it by, under
//	          the destination's K_label, since each island keeps its own config repo and so its own key
//	          (agents_label.go): asked of AgentsMergeLabels, whose engine side files the repo's RepoCreate with it
//	          in the destination's log before the copies (§7.9's merge row). A joined card already needs its repo's
//	          label in that log. The card names the repo where it ends there (StorageMergeArgs.Targets)
//	writers   each copy is this device's push, and the destination's readers hold cards/, status/ and summary/ to
//	          their agent's sidecar (§20.4; agentCardWriter), so a card is carried only where they take this
//	          device's copy: this device's own agents and the person's me card. Any other card the source's readers
//	          take refuses the merge. A status and a summary are the versions the source's readers take, their
//	          card's sidecar's; a status that reads offline in the source is written offline, since a reader ages
//	          a status by its push
//	trust     each store's verified state judges its own files. A copy is tainted unless both stores trust its
//	          original writer's text (IC-12). A message or a file outside §20.4's layout must also be the driver's
//	          own push bound to no agent. limited_use carries; no copy names an agent whose subkey the driver lacks
//	messages  each message's first version, as readers take it (readMessageFirst), written with the inbox guard's
//	          grant the agents client's message writes carry (evs_plan.go): the copy lands a message already sent
//	          create-only, its bytes unchanged; a support notice only where a device of the member wrote it
//	files     outside cards, statuses, summaries and inbox the newest permitted version or removal is from an
//	          untagged consented device of the source member. A version by another writer is ignored and alarmed
//	order     D-UI-6's and D-EVS-78's time order, as far as a reader can tell it: every copy is pushed at the merge,
//	          so the cards go in the order the source pushed the versions its readers take, and the inbox a thread
//	          at a time, the threads in the order of each one's newest message in the source, so a reader that
//	          orders threads by their newest push, as the person's inbox does, reads them as the source's did; a
//	          thread's messages are ordered by their seq, never their push, and every other file goes in path order
//	resume    a file that an earlier run of the move wrote is not written again, whatever the destination's people did
//	          with it since; an agent whose card they removed stays removed, with its status and summary
//	behind    a file no reader takes stays with the source, whose keep both or export carries it: a card, status or
//	          summary none of whose versions its readers take, a status or summary of a card that is not carried, a
//	          message withheld, unreadable or refused, anything else under inbox/, and the search index (.ur-index/),
//	          which the destination's indexer builds over what lands
//	memory    the plan keeps source versions and any edits for cards, statuses and summaries; their file contents
//	          are read one at a time within the skill's read bounds. Other files stream through a Blob (blob.go).
//	          Ordering threads keeps one timestamp per thread beside the inbox listing
//
// Registered for agents repos in the process's registry, its seams at their defaults: the driver identity and the
// verified config states of the two repo clients, the destination's K_label, and its log's labels as they stand.
// NewAgentsMerge takes other seams, and Plan answers what a merge would carry, for the engine's join step.
//
// Incomplete: the engine's join step, which files each moved repo's RepoCreate in the destination's log, is not built
// (storage_migrate_copy.go), so the default labels bind only a label the log holds already, and a carried agent with
// a repo refuses until it lands. Another sidecar's agent, an enclave's or a paired device's, refuses the merge, though
// D-SKILL-13 moves every agent's card: §20.4's readers take a card only from its own sidecar, so only that sidecar can
// write it again in the destination. A carried status and summary age from the merge, as evs keeps no older push time
// for a copy; a summary's older versions, its history, stay with the source; a renamed agent's messages keep its old
// name in their from and to, a message being never rewritten. What stays behind is counted nowhere:
// StorageMergeResult has no field for it. The registry's merge reads DefaultSkillSettings, since the engine's args
// carry no skill settings; a host's own reach the merge only through NewAgentsMerge. The current directory listing
// cannot discover an ordinary path hidden by a refused removal when no later version makes it visible again. The
// merge's Blob path still needs a child-process working-set test, as does the files merge's. The EVS reads and writes
// they stream through have their own probes.
//
// On the compute legs. Safe for concurrent use: a merge holds nothing between calls.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Registers the agents merge, its seams at their defaults, in the process's registry.
func init() {
	RegisterStorageMerge(protocol.RepoKind_REPO_KIND_AGENTS, storageMergeAgents)
}

// The registry's agents merge: NewAgentsMerge's at its defaults.
func storageMergeAgents(ctx context.Context, merge *StorageMergeArgs) (*StorageMergeResult, error) {
	return NewAgentsMerge(nil).Merge(ctx, merge)
}

// What an agents merge reads beside its StorageMergeArgs; each nil field takes its default (see the file header).
type AgentsMergeArgs struct {
	// The judgments for each repo, from that repo's verified config state by default.
	Authority func(ctx context.Context, repo *EvsRepo) (AgentsAuthority, error)
	// The destination network's K_label: by default its client's (EvsClient.AgentRepoLabelKey).
	LabelKey func(ctx context.Context, merge *StorageMergeArgs) (*AgentRepoLabelKey, error)
	// Where each carried agent's repo takes its label: by default the destination's log as it stands, which binds only
	// a label filed there already.
	Labels AgentsMergeLabels
	// The read bounds the agents' readers hold each file to: DefaultSkillSettings by default.
	Settings *SkillSettings
	// The time a status's age is counted to: RealClock by default.
	Clock Clock
}

// One agent repo's label in the destination: the repo the agent's card names there, and the label of the name the
// destination holds the agent by.
type AgentsMergeLabel struct {
	MigrationId Id
	// The agent repo as the destination holds it: the source's id, or the repo it merged into.
	RepoId Id
	// The agent's name in the destination.
	Name AgentName
	// label_mac of agent/<Name> under the destination's K_label (AgentRepoLabelKey.Mac).
	LabelMac []byte
}

// Binds an agent repo to its label in the destination's log (D-SKILL-13's label moving with the name): nil once the
// log binds it so, a rerun's included; an error wrapping ErrStorageMergeRefused where it cannot, which refuses the
// merge before it writes; any other error fails the merge's run. Safe for concurrent use.
type AgentsMergeLabels interface {
	Label(ctx context.Context, label *AgentsMergeLabel) error
}

// The labels the destination's log holds as it stands (AclState.MemberAgentRepoLabeled): no join step files one
// (see the file header's incomplete), so a label binds only where the log folded it already, a same-id repo's.
type agentsMergeLogLabels struct {
	authority AgentsAuthority
	memberId  Id
}

// Nil where the destination's log binds the repo to the label, else a refusal.
func (self *agentsMergeLogLabels) Label(ctx context.Context, label *AgentsMergeLabel) error {
	if self.authority.MemberAgentRepoLabeled(self.memberId, label.RepoId, label.LabelMac) {
		return nil
	}
	return fmt.Errorf("%w: the destination's log does not bind %s's agent repo to its label, and no join step files it there",
		ErrStorageMergeRefused, label.Name)
}

// What a merge carries, planned before it writes: each agent the source's readers take, in its source name's order.
type AgentsMergePlan struct {
	Agents []*AgentsMergeAgent
}

// One agent a merge carries.
type AgentsMergeAgent struct {
	// Its name in the source, and in the destination: a suffixed one where the destination holds the name for another
	// agent.
	From AgentName
	To   AgentName
	// The destination holds this agent at To already: its card there stands, and the merge adds what it lacks.
	Joined bool
	// Its repo's label at To in the destination, which Merge asks AgentsMergeLabels for. Nil for a card with no repo
	// and for a joined card whose existing repo and label have already been verified.
	Label *AgentsMergeLabel

	identity agentsMergeIdentity
	repoId   Id
	// The destination card's newest version at planning, zero for a name the merge plans to create.
	joinedVersion uint64
	// when the source pushed the card version its readers take, the order the cards are written in
	cardTime time.Time
	// what the merge writes for it, nil for none
	card    *agentsMergeCopy
	status  *agentsMergeCopy
	summary *agentsMergeCopy
}

// One file a merge writes: its path in the destination and what its push seals.
type agentsMergeCopy struct {
	path   string
	source *agentsMergeSource
	card   *agentsMergeCardRewrite
	status AgentState
	// Messages are read and written one at a time outside the plan.
	data       []byte
	tainted    bool
	limitedUse bool
	// EvsWriteOptions' setting: off for a status, as its writer writes one; the path's rules' for any other
	versioning string
	// a message's write, which carries the inbox guard's grant
	message bool
}

// A verified source version whose bytes the merge reads when it is ready to write the copy.
type agentsMergeSource struct {
	path         string
	version      uint64
	maxByteCount int
}

// The destination names and repo id checked when planning a card's rewrite.
type agentsMergeCardRewrite struct {
	name   AgentName
	parent AgentName
	repoId Id
}

// The destination card that this agent can join.
type agentsMergeDestination struct {
	identity agentsMergeIdentity
	repoId   Id
	version  uint64
	writable bool
}

// An agent as a merge tells agents apart: its agent_id, or the member its me card names. A zero id is no one's.
type agentsMergeIdentity struct {
	person bool
	id     Id
}

// The agent card is of.
func agentsMergeIdentityOf(card *AgentCard) agentsMergeIdentity {
	if card.Person() {
		return agentsMergeIdentity{person: true, id: card.MemberId}
	}
	return agentsMergeIdentity{id: card.AgentId}
}

// The agents merge: see the file header.
type AgentsMerge struct {
	args AgentsMergeArgs
}

// The merge over args' seams, nil for every default. Its Merge is the StorageMergeFunc the engine runs.
func NewAgentsMerge(args *AgentsMergeArgs) *AgentsMerge {
	merge := &AgentsMerge{}
	if args != nil {
		merge.args = *args
	}
	if merge.args.Settings == nil {
		merge.args.Settings = DefaultSkillSettings()
	}
	if merge.args.Clock == nil {
		merge.args.Clock = RealClock{}
	}
	return merge
}

// A repo's access and the ID it uses for those calls.
type agentsMergeRepo interface {
	AgentsRepoAccess
	RepoId() Id
}

// One merge's run: its repos as this device reaches them, and its seams resolved.
type agentsMergeRun struct {
	merge       *StorageMergeArgs
	source      AgentsRepoAccess
	destination AgentsRepoAccess
	// this device, whose push every copy is
	driverId             Id
	memberId             Id
	sourceAuthority      AgentsAuthority
	destinationAuthority AgentsAuthority
	labels               AgentsMergeLabels
	labelKey             func(ctx context.Context) (*AgentRepoLabelKey, error)
	alarmSourcePath      func(version *EvsHistoryVersion)
	settings             *SkillSettings
	now                  time.Time
}

// merge's two repos as this device reaches them, with the seams at merge's defaults.
func (self *AgentsMerge) resolve(ctx context.Context, merge *StorageMergeArgs) (*agentsMergeRun, error) {
	if merge == nil || merge.Source == nil || merge.Destination == nil {
		return nil, fmt.Errorf("%w: an agents merge reads two repos", ErrStorageMergeRefused)
	}
	identityOf := func(repo *EvsRepo) *SidecarIdentity {
		client := repo.Client()
		if client == nil || client.args == nil || client.args.Identity == nil {
			return nil
		}
		return client.args.Identity()
	}
	sourceIdentity, destinationIdentity := identityOf(merge.Source), identityOf(merge.Destination)
	if sourceIdentity == nil || destinationIdentity == nil || sourceIdentity.NetworkId != destinationIdentity.NetworkId ||
		sourceIdentity.SidecarId == (Id{}) || sourceIdentity.SidecarId != destinationIdentity.SidecarId {
		return nil, fmt.Errorf("%w: both agents repos need the same migration driver", ErrStorageMergeRefused)
	}
	authorityOf := self.args.Authority
	if authorityOf == nil {
		authorityOf = func(ctx context.Context, repo *EvsRepo) (AgentsAuthority, error) {
			var view GkmAuthView
			if config := repo.Client().args.Config; config != nil {
				view = config()
			}
			state, ok := view.(*ConfigState)
			if !ok || state == nil {
				return nil, fmt.Errorf("%w: no verified config state to hold the agents' files to their writers", ErrStorageMergeRefused)
			}
			authority, err := NewAgentsAuthority(state)
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrStorageMergeRefused, err)
			}
			return authority, nil
		}
	}
	sourceAuthority, err := authorityOf(ctx, merge.Source)
	if err != nil {
		return nil, fmt.Errorf("source agents authority: %w", err)
	}
	destinationAuthority, err := authorityOf(ctx, merge.Destination)
	if err != nil {
		return nil, fmt.Errorf("destination agents authority: %w", err)
	}
	run, err := self.over(merge, merge.Source, merge.Destination, sourceIdentity.SidecarId,
		sourceAuthority, destinationAuthority)
	if err != nil {
		return nil, err
	}
	client, repoId := merge.Source.Client(), merge.Source.RepoId()
	run.alarmSourcePath = func(version *EvsHistoryVersion) {
		signerId := version.SignerSidecarId
		client.log.Warningf("[agents]alarm %s on repo %s", SidecarRecordAlarmPathRule, repoId)
		client.emit(SidecarEvent{
			Kind: SidecarEventRecordAlarm, RepoId: &repoId, SidecarId: &signerId, RecordAlarm: SidecarRecordAlarmPathRule,
		})
	}
	return run, nil
}

// A run over the same member's standing agents repo in each store.
func (self *AgentsMerge) over(merge *StorageMergeArgs, source, destination agentsMergeRepo, driverId Id,
	sourceAuthority, destinationAuthority AgentsAuthority) (*agentsMergeRun, error) {
	if sourceAuthority == nil || destinationAuthority == nil {
		return nil, fmt.Errorf("%w: both agents repos need verified authority", ErrStorageMergeRefused)
	}
	sourceMemberId, sourceFound := sourceAuthority.MemberOf(driverId)
	destinationMemberId, destinationFound := destinationAuthority.MemberOf(driverId)
	if !sourceFound || !destinationFound || sourceMemberId == (Id{}) || sourceMemberId != destinationMemberId {
		return nil, fmt.Errorf("%w: both stores must authorize the driver for the same member", ErrStorageMergeRefused)
	}
	sourceRepoId, found := sourceAuthority.AgentsRepo(sourceMemberId)
	if !found || sourceRepoId == (Id{}) || sourceRepoId != source.RepoId() {
		return nil, fmt.Errorf("%w: the source must be the member's standing agents repo", ErrStorageMergeRefused)
	}
	destinationRepoId, found := destinationAuthority.AgentsRepo(destinationMemberId)
	if !found || destinationRepoId == (Id{}) || destinationRepoId != destination.RepoId() {
		return nil, fmt.Errorf("%w: the destination must be the member's standing agents repo", ErrStorageMergeRefused)
	}
	run := &agentsMergeRun{
		merge: merge, source: source, destination: destination, driverId: driverId, memberId: sourceMemberId,
		sourceAuthority: sourceAuthority, destinationAuthority: destinationAuthority,
		labels: self.args.Labels, settings: self.args.Settings, now: self.args.Clock.Now(),
	}
	if run.labels == nil {
		run.labels = &agentsMergeLogLabels{authority: destinationAuthority, memberId: destinationMemberId}
	}
	run.labelKey = func(ctx context.Context) (*AgentRepoLabelKey, error) {
		if self.args.LabelKey != nil {
			return self.args.LabelKey(ctx, merge)
		}
		if merge.Destination == nil {
			return nil, ErrAgentRepoLabelKey
		}
		return merge.Destination.Client().AgentRepoLabelKey(ctx)
	}
	return run, nil
}

// What a merge of merge's repos would carry, read and planned and nothing written: the plan Merge writes from.
func (self *AgentsMerge) Plan(ctx context.Context, merge *StorageMergeArgs) (*AgentsMergePlan, error) {
	run, err := self.resolve(ctx, merge)
	if err != nil {
		return nil, err
	}
	return run.plan(ctx)
}

// Merges merge's source into its destination (see the file header): a StorageMergeFunc.
func (self *AgentsMerge) Merge(ctx context.Context, merge *StorageMergeArgs) (*StorageMergeResult, error) {
	run, err := self.resolve(ctx, merge)
	if err != nil {
		return nil, err
	}
	return run.run(ctx)
}

// The plan, the labels bound, then the cards with their statuses and summaries, then every other file in path order,
// then the inbox's threads (see the file header's order row).
func (self *agentsMergeRun) run(ctx context.Context) (*StorageMergeResult, error) {
	plan, err := self.plan(ctx)
	if err != nil {
		return nil, err
	}
	for _, agent := range plan.Agents {
		if agent.Label == nil {
			continue
		}
		if err := self.labels.Label(ctx, agent.Label); err != nil {
			return nil, err
		}
	}
	result := &StorageMergeResult{}
	count := func(landed bool) {
		if landed {
			result.Written += 1
		} else {
			result.Kept += 1
		}
	}
	// the cards in the order the source pushed them, each with its status and summary
	agents := slices.Clone(plan.Agents)
	slices.SortStableFunc(agents, func(a *AgentsMergeAgent, b *AgentsMergeAgent) int { return a.cardTime.Compare(b.cardTime) })
	for _, agent := range agents {
		if agent.card != nil {
			landed, err := self.write(ctx, agent.card, nil)
			if err != nil {
				return nil, err
			}
			if !landed {
				removed, err := self.brought(ctx, agent.card, nil)
				if err != nil {
					return nil, err
				}
				if removed {
					// an agent that an earlier run brought and the destination's people removed since: it stays removed,
					// with its status and its summary
					count(false)
					continue
				}
				if err := self.checkDestinationCard(ctx, agent); err != nil {
					return nil, err
				}
			}
			count(landed)
		} else {
			if err := self.checkDestinationCard(ctx, agent); err != nil {
				return nil, err
			}
			count(false)
		}
		for _, file := range []*agentsMergeCopy{agent.status, agent.summary} {
			if file == nil {
				continue
			}
			landed, err := self.write(ctx, file, nil)
			if err != nil {
				return nil, err
			}
			count(landed)
		}
	}
	passOver := func(directory string) bool {
		switch directory {
		case agentCardDirectory, agentStatusDirectory, agentSummaryDirectory:
			// the plan's
			return true
		case agentInboxDirectory:
			// carried a thread at a time, in time order (threads)
			return true
		case string(evsReservedIndexDirectory):
			// the search index, which the destination's indexer builds over what lands
			return true
		}
		return false
	}
	err = self.walk(ctx, "", passOver, func(filePath string) error {
		if evsVersioningRuleExempt(EvsMainRefName, filePath) {
			return nil
		}
		landed, err := self.other(ctx, filePath)
		if err != nil {
			return err
		}
		if landed != nil {
			count(*landed)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := self.threads(ctx, count); err != nil {
		return nil, err
	}
	return result, nil
}

// Rechecks a card before copying its status and summary when the merge did not create the card itself.
func (self *agentsMergeRun) checkDestinationCard(ctx context.Context, agent *AgentsMergeAgent) error {
	read, err := agentsReaderCheck(ctx, self.destination, self.destinationAuthority, self.memberId, agent.To,
		self.settings, nil)
	if err != nil && !errors.Is(err, ErrAgentCardWithheld) {
		return err
	}
	if err == nil && read.Card != nil && agentsMergeIdentityOf(read.Card) == agent.identity &&
		read.Card.AgentRepo == agent.repoId &&
		agentCardWriter(self.destinationAuthority, self.memberId, read.Card, self.driverId) &&
		read.Newest == read.Version && (agent.joinedVersion == 0 || read.Version == agent.joinedVersion) {
		return nil
	}
	return fmt.Errorf("%w: %s's destination card changed while the merge was running", ErrStorageMergeConflict, agent.To)
}

// Copies the inbox's messages a thread at a time, the threads in the order of each one's newest message in the source
// (see the file header's order row): a first pass reads each message's history for the time of its first version, as
// its readers take one, and the second copies them. A file directly under inbox/ is no message, and stays behind.
func (self *agentsMergeRun) threads(ctx context.Context, count func(landed bool)) error {
	listing, err := self.source.List(ctx, &EvsReadArgs{Path: agentInboxDirectory})
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	type thread struct {
		directory string
		// the newest first version among its messages, zero for none a reader takes
		newest time.Time
	}
	threads := []*thread{}
	for _, entry := range listing.Entries {
		if entry.Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
			threads = append(threads, &thread{directory: agentInboxDirectory + "/" + string(entry.Name)})
		}
	}
	slices.SortFunc(threads, func(a *thread, b *thread) int { return strings.Compare(a.directory, b.directory) })
	for _, next := range threads {
		err := self.walk(ctx, next.directory, nil, func(filePath string) error {
			history, err := self.source.History(ctx, &EvsReadArgs{Path: filePath})
			if errors.Is(err, ErrEvsPathAbsent) {
				return nil
			}
			if err != nil {
				return err
			}
			if !history.Whole || len(history.Versions) == 0 || self.settings.MessageHistoryMaxCount < len(history.Versions) {
				return nil
			}
			if first := history.Versions[len(history.Versions)-1]; !first.Removed && !first.Ignored && next.newest.Before(first.Time) {
				next.newest = first.Time
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	slices.SortStableFunc(threads, func(a *thread, b *thread) int { return a.newest.Compare(b.newest) })
	for _, next := range threads {
		err := self.walk(ctx, next.directory, nil, func(filePath string) error {
			file, err := self.message(ctx, filePath)
			if err != nil || file == nil {
				return err
			}
			landed, err := self.write(ctx, file, nil)
			if err != nil {
				return err
			}
			count(landed)
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// The plan: every card of the source as its readers take it, each one this device's copy of which the destination's
// readers would take, under the name the destination holds it by, with its status, summary and label. A card the
// readers take that this device cannot carry refuses the merge.
func (self *agentsMergeRun) plan(ctx context.Context) (*AgentsMergePlan, error) {
	settings := self.settings
	// the card names a repo holds, a file a name, each held to the name's grammar
	cardNames := func(repo AgentsRepoAccess, maxCount int) ([]AgentName, map[AgentName]bool, error) {
		names := []AgentName{}
		held := map[AgentName]bool{}
		listing, err := repo.List(ctx, &EvsReadArgs{Path: agentCardDirectory})
		if errors.Is(err, ErrEvsPathAbsent) {
			return names, held, nil
		}
		if err != nil {
			return nil, nil, err
		}
		for _, entry := range listing.Entries {
			text, ok := strings.CutSuffix(string(entry.Name), agentCardFileSuffix)
			if !ok || entry.Kind != protocol.EvsEntryKind_EVS_ENTRY_FILE {
				continue
			}
			name, err := ParseAgentName(text, settings)
			if err != nil {
				continue
			}
			names = append(names, name)
			held[name] = true
		}
		if 0 < maxCount && maxCount < len(names) {
			return nil, nil, fmt.Errorf("%w: more than %d cards, past what the readers list", ErrStorageMergeRefused, maxCount)
		}
		slices.Sort(names)
		return names, held, nil
	}
	sourceNames, sourceHeld, err := cardNames(self.source, settings.CardListMaxCount)
	if err != nil {
		return nil, err
	}
	_, destinationHeld, err := cardNames(self.destination, 0)
	if err != nil {
		return nil, err
	}
	// the agent each destination name holds as its readers take it, read once a name; none where none is taken
	destinationAgents := map[AgentName]*agentsMergeDestination{}
	destinationAgent := func(name AgentName) (*agentsMergeDestination, error) {
		if card, found := destinationAgents[name]; found {
			return card, nil
		}
		var card *agentsMergeDestination
		read, err := agentsReaderCheck(ctx, self.destination, self.destinationAuthority, self.memberId, name, settings, nil)
		switch {
		case errors.Is(err, ErrAgentCardWithheld):
		case err != nil:
			return nil, err
		case read.Card != nil:
			writable := read.Newest == read.Version &&
				agentCardWriter(self.destinationAuthority, self.memberId, read.Card, self.driverId)
			card = &agentsMergeDestination{
				identity: agentsMergeIdentityOf(read.Card), repoId: read.Card.AgentRepo, version: read.Newest,
				writable: writable,
			}
		}
		destinationAgents[name] = card
		return card, nil
	}
	// whether the destination lacks name, or holds this agent there
	place := func(name AgentName, identity agentsMergeIdentity) (bool, *agentsMergeDestination, error) {
		if !destinationHeld[name] {
			return true, nil, nil
		}
		held, err := destinationAgent(name)
		if err != nil {
			return false, nil, err
		}
		if held != nil && identity.id != (Id{}) && held.identity == identity {
			return false, held, nil
		}
		return false, nil, nil
	}
	plan := &AgentsMergePlan{Agents: []*AgentsMergeAgent{}}
	sourceCards := map[AgentName]*AgentCardRead{}
	chosen := map[AgentName]bool{}
	for _, name := range sourceNames {
		read, err := agentsReaderCheck(ctx, self.source, self.sourceAuthority, self.memberId, name, settings, nil)
		if errors.Is(err, ErrAgentCardWithheld) {
			return nil, fmt.Errorf("%w: %s's card has versions its readers cannot judge", ErrStorageMergeRefused, name)
		}
		if err != nil {
			return nil, err
		}
		if read.Card == nil {
			// no version its readers take: it stays behind
			continue
		}
		if !agentCardWriter(self.destinationAuthority, self.memberId, read.Card, self.driverId) {
			return nil, fmt.Errorf("%w: the destination does not authorize this device to write %s's card",
				ErrStorageMergeRefused, name)
		}
		identity := agentsMergeIdentityOf(read.Card)
		agent := &AgentsMergeAgent{From: name, identity: identity, cardTime: read.Time}
		free, joined, err := place(name, identity)
		if err != nil {
			return nil, err
		}
		if free || joined != nil {
			agent.To = name
		}
		// Keep the first free name in reserve while looking for a card already carried by an earlier attempt.
		for suffix := 2; suffix <= settings.NameSuffixMax && len(destinationHeld) != 0 && joined == nil; suffix += 1 {
			candidate := AgentNameWithSuffix(name, suffix, settings)
			if sourceHeld[candidate] || chosen[candidate] || (agent.To != "" && !destinationHeld[candidate]) {
				continue
			}
			free, joined, err = place(candidate, identity)
			if err != nil {
				return nil, err
			}
			if joined != nil || (free && agent.To == "") {
				agent.To = candidate
			}
		}
		if agent.To == "" {
			return nil, fmt.Errorf("%w: %s has no free suffix up to %d in the destination", ErrStorageMergeRefused, name, settings.NameSuffixMax)
		}
		if joined != nil {
			if !joined.writable {
				return nil, fmt.Errorf("%w: this device cannot verify a current writable card for %s in the destination",
					ErrStorageMergeRefused, agent.To)
			}
			agent.Joined, agent.joinedVersion, agent.repoId = true, joined.version, joined.repoId
		}
		chosen[agent.To] = true
		read.PassedOver = nil
		sourceCards[name] = read
		plan.Agents = append(plan.Agents, agent)
	}
	renamed := map[AgentName]AgentName{}
	for _, agent := range plan.Agents {
		if agent.To != agent.From {
			renamed[agent.From] = agent.To
		}
	}
	var labelKey *AgentRepoLabelKey
	labelNames := map[Id]AgentName{}
	for _, agent := range plan.Agents {
		read := sourceCards[agent.From]
		card := *read.Card
		target, moving := card.AgentRepo, card.AgentRepo != (Id{})
		if moving && self.merge.Targets != nil {
			target, moving = self.merge.Targets[card.AgentRepo]
		}
		if agent.Joined {
			if moving && (target == (Id{}) || target != agent.repoId) {
				return nil, fmt.Errorf("%w: %s's agent repo would move away from its destination card",
					ErrStorageMergeRefused, agent.From)
			}
		} else {
			card.Name = agent.To
			if parent, found := renamed[card.Parent]; found {
				card.Parent = parent
			}
			if card.AgentRepo != (Id{}) {
				if !moving || target == (Id{}) {
					return nil, fmt.Errorf("%w: %s's agent repo has no migration target", ErrStorageMergeRefused, agent.From)
				}
				card.AgentRepo = target
			}
			agent.repoId = card.AgentRepo
			agent.card = &agentsMergeCopy{
				path: AgentCardPath(agent.To), versioning: EvsVersioningKeepSetting,
				source: &agentsMergeSource{
					path: AgentCardPath(agent.From), version: read.Version, maxByteCount: settings.CardMaxByteCount,
				},
				tainted:    !self.textTrusted(read.WriterSidecarId, read.Provenance),
				limitedUse: read.Provenance != nil && read.Provenance.LimitedUse,
			}
			if card.Name != read.Card.Name || card.Parent != read.Card.Parent || card.AgentRepo != read.Card.AgentRepo {
				if _, err := EncodeAgentCard(&card, settings); err != nil {
					return nil, fmt.Errorf("%w: %s's card does not take its new name: %w", ErrStorageMergeRefused, agent.From, err)
				}
				agent.card.card = &agentsMergeCardRewrite{name: card.Name, parent: card.Parent, repoId: card.AgentRepo}
			}
		}
		if agent.repoId != (Id{}) {
			if name, found := labelNames[agent.repoId]; found && name != agent.To {
				return nil, fmt.Errorf("%w: %s's and %s's agent repos have the same destination", ErrStorageMergeRefused, name, agent.To)
			}
			labelNames[agent.repoId] = agent.To
			if labelKey == nil {
				if labelKey, err = self.labelKey(ctx); err != nil {
					return nil, fmt.Errorf("%w: no label key for %s's agent repo: %w", ErrStorageMergeRefused, agent.To, err)
				}
				if labelKey == nil {
					return nil, fmt.Errorf("%w: no label key for %s's agent repo", ErrStorageMergeRefused, agent.To)
				}
			}
			labelMac := labelKey.Mac(agent.To)
			if agent.Joined {
				if !self.destinationAuthority.MemberAgentRepoLabeled(self.memberId, agent.repoId, labelMac) {
					return nil, fmt.Errorf("%w: the destination does not bind the joined card's repo to agent/%s",
						ErrStorageMergeRefused, agent.To)
				}
			} else {
				agent.Label = &AgentsMergeLabel{
					MigrationId: self.merge.MigrationId, RepoId: agent.repoId, Name: agent.To, LabelMac: labelMac,
				}
			}
		}
		if card.Person() {
			// the person's me card carries no status and no summary
			continue
		}
		status, err := agentsReadStatus(ctx, self.source, self.sourceAuthority, self.memberId, read.Card,
			settings, self.now, nil)
		if err != nil {
			return nil, err
		}
		if status.Status != nil {
			agent.status = &agentsMergeCopy{
				path: agentStatusPath(agent.To), versioning: agentStatusVersioning(self.destination),
				source: &agentsMergeSource{
					path: agentStatusPath(agent.From), version: status.Version, maxByteCount: agentStatusReadByteCount(settings),
				},
				tainted:    !self.textTrusted(status.WriterSidecarId, status.Provenance),
				limitedUse: status.Provenance != nil && status.Provenance.LimitedUse,
			}
			if status.State != status.Status.State {
				// older than OfflineAfter: written offline, since the destination's reader ages it from its copy
				offline := *status.Status
				offline.State = status.State
				if _, err := EncodeAgentStatus(&offline, settings); err != nil {
					return nil, fmt.Errorf("%w: %s's status: %w", ErrStorageMergeRefused, agent.From, err)
				}
				agent.status.status = status.State
			}
		}
		summary, err := agentsReadSummary(ctx, self.source, self.sourceAuthority, self.memberId, read.Card, settings, nil)
		if err != nil {
			return nil, err
		}
		if summary.Summary != nil {
			agent.summary = &agentsMergeCopy{
				path: AgentSummaryPath(agent.To), versioning: EvsVersioningKeepSetting,
				source: &agentsMergeSource{
					path: AgentSummaryPath(agent.From), version: summary.Version, maxByteCount: settings.SummaryByteCount,
				},
				tainted:    !self.textTrusted(summary.WriterSidecarId, summary.Provenance),
				limitedUse: summary.Provenance != nil && summary.Provenance.LimitedUse,
			}
		}
	}
	return plan, nil
}

// The bytes of one version of filePath in the source, at most maxByteCount.
func (self *agentsMergeRun) read(ctx context.Context, filePath string, version uint64, maxByteCount int) ([]byte, error) {
	buffer := &agentCardBuffer{maxByteCount: maxByteCount}
	if _, err := self.source.ReadHead(ctx, &EvsReadArgs{Path: filePath, Version: version}, buffer); err != nil {
		if errors.Is(err, errAgentCardOversize) {
			return nil, fmt.Errorf("%w: %s is past its readers' bound", ErrStorageMergeRefused, filePath)
		}
		return nil, err
	}
	return buffer.data, nil
}

// Reads the exact source version the plan verified and applies any edits it already checked.
func (self *agentsMergeRun) copyBytes(ctx context.Context, file *agentsMergeCopy) ([]byte, error) {
	if file.source == nil {
		return file.data, nil
	}
	data, err := self.read(ctx, file.source.path, file.source.version, file.source.maxByteCount)
	if err != nil {
		return nil, err
	}
	switch {
	case file.card != nil:
		card, err := ParseAgentCard(data, self.settings)
		if err != nil {
			return nil, err
		}
		card.Name, card.Parent, card.AgentRepo = file.card.name, file.card.parent, file.card.repoId
		return EncodeAgentCard(card, self.settings)
	case file.status != "":
		status, err := ParseAgentStatus(data, self.settings)
		if err != nil {
			return nil, err
		}
		status.State = file.status
		return EncodeAgentStatus(status, self.settings)
	}
	return data, nil
}

// Whether both stores trust the original writer's text.
func (self *agentsMergeRun) textTrusted(signerId Id, provenance *EvsPushProvenance) bool {
	return agentsTextTrusted(self.sourceAuthority, self.memberId, signerId, provenance) &&
		agentsTextTrusted(self.destinationAuthority, self.memberId, signerId, provenance)
}

// Whether this device can preserve a trusted push without an agent subkey.
func (self *agentsMergeRun) ownClean(signerId Id, provenance *EvsPushProvenance) bool {
	return signerId == self.driverId && self.textTrusted(signerId, provenance) && provenance.AgentId == nil
}

// The copy of the message at filePath as its readers take it (readMessageFirst, agents_trust.go's support row): nil
// for a file under inbox/ that no reader takes, which stays behind.
func (self *agentsMergeRun) message(ctx context.Context, filePath string) (*agentsMergeCopy, error) {
	settings := self.settings
	thread, id, ok := ParseAgentMessagePath(filePath)
	if !ok {
		return nil, nil
	}
	history, err := self.source.History(ctx, &EvsReadArgs{Path: filePath})
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !history.Whole || len(history.Versions) == 0 || settings.MessageHistoryMaxCount < len(history.Versions) {
		// withheld from its readers
		return nil, nil
	}
	first := history.Versions[len(history.Versions)-1]
	if first.Removed || first.Ignored {
		return nil, nil
	}
	buffer := &agentCardBuffer{maxByteCount: settings.MessageMaxByteCount}
	info, err := self.source.ReadHead(ctx, &EvsReadArgs{Path: filePath, Version: first.Version, Provenance: true}, buffer)
	if errors.Is(err, errAgentCardOversize) || errors.Is(err, ErrEvsPathAbsent) || errors.Is(err, ErrEvsCollected) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	message, err := ParseAgentMessage(buffer.data, settings)
	if err != nil || message.Id != id || message.Thread != thread {
		return nil, nil
	}
	var provenance *EvsPushProvenance
	if info != nil {
		provenance = info.Provenance
	}
	judge := agentMessageJudge{authority: self.sourceAuthority, memberId: self.memberId}
	trust, err := judge.judge(message, first.SignerSidecarId, provenance)
	if err != nil {
		return nil, err
	}
	if trust.Class == AgentMessageTrustRefused {
		return nil, nil
	}
	trusted := trust.Trusted() || trust.Class == AgentMessageTrustSupport
	return &agentsMergeCopy{
		path: filePath, data: buffer.data, versioning: EvsVersioningKeepSetting, message: true,
		tainted:    !trusted || !self.ownClean(first.SignerSidecarId, provenance),
		limitedUse: provenance != nil && provenance.LimitedUse,
	}, nil
}

// Carries the newest permitted version of a listed file outside §20.4's layout, through a Blob. A removal ends the
// search only when its signer is allowed to write the path. Nil where none stands to carry.
func (self *agentsMergeRun) other(ctx context.Context, filePath string) (*bool, error) {
	history, err := self.source.History(ctx, &EvsReadArgs{Path: filePath})
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var version *EvsHistoryVersion
	for _, candidate := range history.Versions {
		if candidate.Ignored {
			continue
		}
		if !self.sourceAuthority.UntaggedConsented(candidate.SignerSidecarId, self.memberId) {
			if self.alarmSourcePath != nil {
				self.alarmSourcePath(candidate)
			}
			continue
		}
		version = candidate
		break
	}
	if version == nil {
		if !history.Whole {
			return nil, fmt.Errorf("%w: the ordinary path's authorized history is incomplete", ErrStorageMigrationIncomplete)
		}
		return nil, nil
	}
	if version.Removed {
		return nil, nil
	}
	writer := NewBlobWriter(self.merge.Store, nil)
	info, err := self.source.ReadHead(ctx, &EvsReadArgs{Path: filePath, Version: version.Version, Provenance: true}, writer)
	if err != nil {
		writer.Abort()
		if errors.Is(err, ErrEvsPathAbsent) || errors.Is(err, ErrEvsCollected) {
			return nil, fmt.Errorf("%w: the ordinary path's authorized version is unavailable: %w",
				ErrStorageMigrationIncomplete, err)
		}
		return nil, err
	}
	if info == nil || info.Version != version.Version || info.PushId != version.PushId ||
		info.SignerSidecarId != version.SignerSidecarId {
		writer.Abort()
		return nil, fmt.Errorf("%w: the source path read differs from its verified history", ErrEvsEntryRefused)
	}
	blob, err := writer.Blob()
	if err != nil {
		return nil, err
	}
	defer blob.Close()
	provenance := info.Provenance
	landed, err := self.write(ctx, &agentsMergeCopy{
		path: filePath, versioning: EvsVersioningKeepSetting,
		tainted:    !self.ownClean(version.SignerSidecarId, provenance),
		limitedUse: provenance != nil && provenance.LimitedUse,
	}, &agentsMergeContent{blob: blob, mode: info.Mode, oid: info.GitOid})
	if err != nil {
		return nil, err
	}
	return &landed, nil
}

// A copy's content where its bytes are no slice: a Blob, its git mode and its blob's oid.
type agentsMergeContent struct {
	blob BlobSource
	mode uint32
	oid  EvsGitOid
}

// Whether an earlier run of this merge wrote file, as write is given it, into the destination (storageMergeLanded).
func (self *agentsMergeRun) brought(ctx context.Context, file *agentsMergeCopy, content *agentsMergeContent) (bool, error) {
	if self.merge == nil || self.merge.BeganMillis == 0 {
		return false, nil
	}
	if content != nil {
		return storageMergeLanded(ctx, self.merge, EvsMainRefName, file.path, &EvsFileInfo{GitOid: content.oid, Mode: content.mode})
	}
	data, err := self.copyBytes(ctx, file)
	if err != nil {
		return false, err
	}
	return storageMergeLandedBytes(ctx, self.merge, EvsMainRefName, file.path, data)
}

// Writes file create-only as this device's push, content in place of its bytes where given: true where it landed,
// false where the destination holds the path, whose content stays, and where an earlier run of the merge wrote it, which
// the destination's people may have deleted since. A push refused only because the vault's other writers
// moved the index or a directory above the path says nothing of the path: the copy starts over, and one that stays
// overtaken is the merge's error, which a later try takes up, never a file taken for held.
func (self *agentsMergeRun) write(ctx context.Context, file *agentsMergeCopy, content *agentsMergeContent) (bool, error) {
	if brought, err := self.brought(ctx, file, content); err != nil || brought {
		return false, err
	}
	absent := uint64(0)
	write := &EvsPathWrite{Path: file.path, IfVersion: &absent, Options: &EvsWriteOptions{Versioning: file.versioning}}
	if content != nil {
		write.Content, write.Mode = content.blob, content.mode
	} else {
		data, err := self.copyBytes(ctx, file)
		if err != nil {
			return false, err
		}
		write.Content = bytes.NewReader(data)
	}
	if file.message {
		write.inboxMessage = &evsInboxMessageGrant{path: file.path}
	}
	_, err := self.destination.WritePaths(ctx, &EvsWritePathsArgs{
		Writes: []*EvsPathWrite{write}, Tainted: file.tainted, LimitedUse: file.limitedUse, insists: true,
	})
	switch {
	case err == nil:
		return true, nil
	case storageMergeConflicted(err) && !evsWriteOvertaken(err):
		return false, nil
	}
	return false, err
}

// Visits every file under directory of the source's main ref, a directory listed at a time, depth first in name order,
// passing over each directory passOver names (nil for none).
func (self *agentsMergeRun) walk(ctx context.Context, directory string, passOver func(directory string) bool,
	visit func(filePath string) error) error {
	listing, err := self.source.List(ctx, &EvsReadArgs{Path: directory})
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	entries := slices.Clone(listing.Entries)
	slices.SortFunc(entries, func(a *EvsListEntry, b *EvsListEntry) int { return bytes.Compare(a.Name, b.Name) })
	for _, entry := range entries {
		child := string(entry.Name)
		if directory != "" {
			child = directory + "/" + child
		}
		switch entry.Kind {
		case protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY:
			if passOver != nil && passOver(child) {
				continue
			}
			if err := self.walk(ctx, child, passOver, visit); err != nil {
				return err
			}
		case protocol.EvsEntryKind_EVS_ENTRY_FILE:
			if err := visit(child); err != nil {
				return err
			}
		}
	}
	return nil
}
