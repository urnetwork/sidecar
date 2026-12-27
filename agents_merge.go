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
//	whole     where a device gives its whole store over (StorageMergeArgs.LeaveBehind; decisions 1339 and 1347), what
//	          would refuse the merge is left out alone and named for the person: another sidecar's agent, whose repo
//	          and files stay with the source, an agent with no free suffix or whose repo has no target or label, a
//	          message or a file with versions nobody can judge. The names go by what the destination's log and cards
//	          gave an agent already, for all of them first, then the first free suffix, so a name is the same after
//	          any cut (AgentsMergeLabel). What is damaged or lost with no erasure naming it (storageMergeUnreadable)
//	          is named the same way, a status or summary by its agent. A copy is written only where its path never
//	          stood, so an agent, a message or a file taken away in the destination stays away, with everything of
//	          that agent. A file both hold with other content goes beside the destination's under the source's
//	          suffix, "notes (Pixel).md", once. A card whose parent stays behind names none
//	compare   with StorageMergeArgs.Compare the same plan is made, the destination read at its holder, and nothing is
//	          written or bound: each card, status, summary, message and file whose path the destination never held is
//	          missing
//	memory    the plan keeps source versions and any edits for cards, statuses and summaries; their file contents
//	          are read one at a time within the skill's read bounds. Other files stream through a Blob (blob.go).
//	          Ordering threads keeps one timestamp per thread beside the inbox listing
//
// Registered for agents repos in the process's registry, its seams at their defaults: the driver identity and the
// verified config states of the two repo clients, the destination's K_label, and its log's labels as they stand.
// NewAgentsMerge takes other seams, and Plan answers what a merge would carry, for the engine's join step.
//
// Incomplete: the default labels bind only a label the destination's log holds already, so a carried agent with a repo
// refuses, or stays behind, until the engine's join step filed that repo's RepoCreate with the label AgentsMergeLabel
// answers. Another sidecar's agent, an enclave's or a paired device's, does not come over, though D-SKILL-13 moves
// every agent's card: §20.4's readers take a card only from its own sidecar, so only that sidecar can write it again
// in the destination. A carried status and summary age from the merge, as evs keeps no older push time for a copy; a
// summary's older versions, its history, stay with the source; a renamed agent's messages keep its old name in their
// from and to, a message being never rewritten. What no reader takes stays behind uncounted. The registry's merge
// reads DefaultSkillSettings, since the engine's args carry no skill settings; a host's own reach the merge only
// through NewAgentsMerge. The current directory listing cannot discover an ordinary path hidden by a refused removal
// when no later version makes it visible again. The merge's Blob path still needs a child-process working-set test, as
// does the files merge's. The EVS reads and writes they stream through have their own probes.
//
// On the compute legs. Safe for concurrent use: a merge holds nothing between calls.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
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
type AgentsMergeRepoLabel struct {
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
	Label(ctx context.Context, label *AgentsMergeRepoLabel) error
}

// The labels the destination's log holds as it stands (AclState.MemberAgentRepoLabeled): no join step files one
// (see the file header's incomplete), so a label binds only where the log folded it already, a same-id repo's.
type agentsMergeLogLabels struct {
	authority AgentsAuthority
	memberId  Id
}

// Nil where the destination's log binds the repo to the label, else a refusal.
func (self *agentsMergeLogLabels) Label(ctx context.Context, label *AgentsMergeRepoLabel) error {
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
	Label *AgentsMergeRepoLabel

	identity agentsMergeIdentity
	repoId   Id
	// The destination card's newest version at planning, zero for a name the merge plans to create.
	joinedVersion uint64
	// the run wrote its card itself
	landed bool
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
	heldKey              *AgentRepoLabelKey
	alarmSourcePath      func(version *EvsHistoryVersion)
	settings             *SkillSettings
	now                  time.Time
	// what the run did, and what it left out
	result *StorageMergeResult
	// the names of the destination directory asked for last (holds)
	heldDirectory string
	heldNames     map[string]bool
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
		labels: self.args.Labels, settings: self.args.Settings, now: self.args.Clock.Now(), result: &StorageMergeResult{},
	}
	if merge.Compare {
		run.destination = &agentsMergeAtHolder{AgentsRepoAccess: destination}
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

// The name that the member's agent with the repo agentRepoId takes in args' destination, and that repo's label there
// (label_mac of agent/<name> under the destination's K_label), for the step that files the repo's RepoCreate in the
// destination's log before the merge runs. It reads both agents repos and writes nothing, and answers the same after
// any cut: the name the log gives the repo already, else the one the destination holds the agent by, else the first
// free one, "notes-2", which no other agent of the source is given. An error wrapping ErrStorageMergeRefused where no
// card this device can carry names the repo, whose agent the merge leaves out.
func AgentsMergeLabel(ctx context.Context, args *StorageMergeArgs, agentRepoId Id) (string, []byte, error) {
	return NewAgentsMerge(nil).label(ctx, args, agentRepoId)
}

// AgentsMergeLabel over the merge's own seams.
func (self *AgentsMerge) label(ctx context.Context, merge *StorageMergeArgs, agentRepoId Id) (string, []byte, error) {
	if merge == nil {
		return "", nil, fmt.Errorf("%w: an agents merge reads two repos", ErrStorageMergeRefused)
	}
	// named as the merge that leaves out what it can't carry names them, whatever the caller asks of it
	whole := *merge
	whole.LeaveBehind = true
	run, err := self.resolve(ctx, &whole)
	if err != nil {
		return "", nil, err
	}
	return run.label(ctx, agentRepoId)
}

// The destination's K_label, asked for once a run.
func (self *agentsMergeRun) key(ctx context.Context) (*AgentRepoLabelKey, error) {
	if self.heldKey == nil {
		labelKey, err := self.labelKey(ctx)
		if err != nil {
			return nil, err
		}
		if labelKey == nil {
			return nil, ErrAgentRepoLabelKey
		}
		self.heldKey = labelKey
	}
	return self.heldKey, nil
}

// See AgentsMergeLabel.
func (self *agentsMergeRun) label(ctx context.Context, agentRepoId Id) (string, []byte, error) {
	named, err := self.named(ctx)
	if err != nil {
		return "", nil, err
	}
	for _, next := range named {
		if agentRepoId == (Id{}) || next.read.Card.AgentRepo != agentRepoId || next.agent.To == "" {
			continue
		}
		labelKey, err := self.key(ctx)
		if err != nil {
			return "", nil, err
		}
		return string(next.agent.To), labelKey.Mac(next.agent.To), nil
	}
	return "", nil, fmt.Errorf("%w: no card this device carries names the agent repo", ErrStorageMergeRefused)
}

// A repo read at its holder alone, never this device's cache or a waiting change: a comparing pass's destination.
type agentsMergeAtHolder struct {
	AgentsRepoAccess
}

// The same read, asked of the holder and not of what this device has cached.
func (self *agentsMergeAtHolder) fresh(args *EvsReadArgs) *EvsReadArgs {
	fresh := *args
	fresh.Fresh = true
	return &fresh
}

// See AgentsRepoAccess.
func (self *agentsMergeAtHolder) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	return self.AgentsRepoAccess.History(ctx, self.fresh(args))
}

// See AgentsRepoAccess.
func (self *agentsMergeAtHolder) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	return self.AgentsRepoAccess.ReadHead(ctx, self.fresh(args), out)
}

// See AgentsRepoAccess. It doesn't wait for a holder that is away.
func (self *agentsMergeAtHolder) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	fresh := self.fresh(args)
	fresh.NoWait = true
	listing, err := self.AgentsRepoAccess.List(ctx, fresh)
	if err != nil {
		return nil, err
	}
	if offline := listing.Offline; offline != nil {
		return nil, &EvsHolderOfflineError{HolderId: offline.HolderId, Holder: offline.Holder, Since: offline.Since}
	}
	return listing, nil
}

// A comparing pass writes nothing, whatever asks it to.
func (self *agentsMergeAtHolder) WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error) {
	return nil, fmt.Errorf("%w: a comparing pass writes nothing", ErrEvsWriteInvalid)
}

// Leaves one agent or file out by its name and goes on, or answers err where the merge may leave nothing out or err
// is no refusal: a transport's error, which a later run may not meet, is never what stays behind.
func (self *agentsMergeRun) leaveOut(name string, err error) error {
	if !self.merge.LeaveBehind || !errors.Is(err, ErrStorageMergeRefused) && !errors.Is(err, ErrStorageMigrationIncomplete) &&
		!errors.Is(err, ErrAgentCardUnfinished) && !storageMergeUnreadable(err) {
		return err
	}
	self.result.leaveBehind(name)
	return nil
}

// leaveOut for a file that goes to filePath, counted kept where the destination has or had one there.
func (self *agentsMergeRun) leaveOutAt(ctx context.Context, name string, filePath string, err error) error {
	if !self.merge.LeaveBehind {
		return err
	}
	stood, stoodErr := self.stood(ctx, filePath)
	if stoodErr != nil {
		return stoodErr
	}
	if stood {
		self.result.Kept += 1
		return nil
	}
	return self.leaveOut(name, err)
}

// Whether filePath stands in the destination, by its directory's listing, or ever stood there: one removed since
// stays removed.
func (self *agentsMergeRun) holds(ctx context.Context, filePath string) (stands bool, stood bool, err error) {
	directory, name := path.Split(filePath)
	directory = strings.TrimSuffix(directory, "/")
	if self.heldNames == nil || self.heldDirectory != directory {
		names := map[string]bool{}
		listing, err := self.destination.List(ctx, &EvsReadArgs{Path: directory})
		if err != nil && !errors.Is(err, ErrEvsPathAbsent) {
			return false, false, err
		}
		if err == nil {
			for _, entry := range listing.Entries {
				names[string(entry.Name)] = true
			}
		}
		self.heldDirectory, self.heldNames = directory, names
	}
	if self.heldNames[name] {
		return true, true, nil
	}
	stood, err = self.stood(ctx, filePath)
	return false, stood, err
}

// Whether filePath has a version in the destination, a removal among them.
func (self *agentsMergeRun) stood(ctx context.Context, filePath string) (bool, error) {
	_, err := self.destination.History(ctx, &EvsReadArgs{Path: filePath, VersionCount: 1})
	if errors.Is(err, ErrEvsPathAbsent) {
		return false, nil
	}
	return err == nil, err
}

// Writes file and counts it, or with Compare counts it by whether the destination has ever held its path.
func (self *agentsMergeRun) carry(ctx context.Context, file *agentsMergeCopy, content *agentsMergeContent) (bool, error) {
	if self.merge.Compare {
		_, stood, err := self.holds(ctx, file.path)
		if err != nil {
			return false, err
		}
		if stood {
			self.result.Kept += 1
		} else {
			self.result.Missing += 1
		}
		return stood, nil
	}
	landed, err := self.write(ctx, file, content)
	if err != nil {
		return false, err
	}
	if landed {
		self.result.Written += 1
	} else {
		self.result.Kept += 1
	}
	return landed, nil
}

// The plan, the labels bound, then the cards with their statuses and summaries, then every other file in path order,
// then the inbox's threads (see the file header's order row).
func (self *agentsMergeRun) run(ctx context.Context) (*StorageMergeResult, error) {
	plan, err := self.plan(ctx)
	if err != nil {
		return nil, err
	}
	agents := []*AgentsMergeAgent{}
	for _, agent := range plan.Agents {
		if agent.Label != nil && !self.merge.Compare {
			if err := self.labels.Label(ctx, agent.Label); err != nil {
				if err := self.leaveOut(string(agent.From), err); err != nil {
					return nil, err
				}
				continue
			}
		}
		agents = append(agents, agent)
	}
	// the cards in the order the source pushed them, each with its status and summary
	slices.SortStableFunc(agents, func(a *AgentsMergeAgent, b *AgentsMergeAgent) int { return a.cardTime.Compare(b.cardTime) })
	for _, agent := range agents {
		if agent.card == nil {
			self.result.Kept += 1
		} else {
			landed, err := self.carry(ctx, agent.card, nil)
			if err != nil {
				return nil, err
			}
			if self.merge.Compare && landed {
				return nil, fmt.Errorf("%w: %s's destination card changed while the merge was comparing", ErrStorageMergeConflict, agent.To)
			}
			if !landed && !self.merge.Compare {
				removed, err := self.brought(ctx, agent.card, nil)
				if err != nil {
					return nil, err
				}
				if removed {
					// an agent that an earlier run brought and the destination's people removed since: it stays removed,
					// with its status and its summary
					self.result.Kept += 1
					continue
				}
			}
			agent.landed = landed
		}
		if !agent.landed && !self.merge.Compare {
			if err := self.checkDestinationCard(ctx, agent); err != nil {
				return nil, err
			}
		}
		for _, file := range []*agentsMergeCopy{agent.status, agent.summary} {
			if file == nil {
				continue
			}
			if _, err := self.carry(ctx, file, nil); err != nil {
				return nil, err
			}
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
		if err := self.other(ctx, filePath); err != nil {
			return self.leaveOut(filePath, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := self.threads(ctx); err != nil {
		return nil, err
	}
	return self.result, nil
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
func (self *agentsMergeRun) threads(ctx context.Context) error {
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
			first, err := self.first(ctx, filePath)
			if err != nil && (!self.merge.LeaveBehind || !errors.Is(err, ErrStorageMergeRefused)) {
				return err
			}
			if err != nil || first == nil {
				// the second pass names one that stays behind
				return nil
			}
			if !first.Removed && !first.Ignored && next.newest.Before(first.Time) {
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
			if self.merge.LeaveBehind || self.merge.Compare {
				_, stood, err := self.holds(ctx, filePath)
				if err != nil {
					return err
				}
				if stood {
					self.result.Kept += 1
					return nil
				}
			}
			file, err := self.message(ctx, filePath)
			if err != nil {
				return self.leaveOut(filePath, err)
			}
			if file == nil {
				return nil
			}
			_, err = self.carry(ctx, file, nil)
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// One card of the source that the merge can take: the agent as the destination names it, and the card as its readers
// take it.
type agentsMergeNamed struct {
	agent *AgentsMergeAgent
	read  *AgentCardRead
	// the destination's card at the agent's name where it holds the agent already
	joined *agentsMergeDestination
	// the destination held the agent and it was removed there since: nothing of it is carried
	isGone bool
}

// The card names a repo holds, a file a name, each held to the name's grammar, refused past maxCount.
func (self *agentsMergeRun) cardNames(ctx context.Context, repo AgentsRepoAccess, maxCount int) ([]AgentName, map[AgentName]bool, error) {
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
		name, err := ParseAgentName(text, self.settings)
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

// Every card of the source as its readers take it, each one this device's copy of which the destination's readers
// would take, with the name the destination holds it by: one it has already first, for every agent, then the first
// free one for each of the rest, so no two agents get one name whatever an earlier run gave (the file header's names
// row). A card the readers take that this device cannot carry refuses the merge, or is left out and named.
func (self *agentsMergeRun) named(ctx context.Context) ([]*agentsMergeNamed, error) {
	settings := self.settings
	sourceNames, sourceHeld, err := self.cardNames(ctx, self.source, settings.CardListMaxCount)
	if err != nil {
		return nil, err
	}
	_, destinationHeld, err := self.cardNames(ctx, self.destination, 0)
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
	// whether the destination's card at name is this agent's, standing there or removed since
	isAgent := func(name AgentName, identity agentsMergeIdentity) (*agentsMergeDestination, error) {
		held, err := destinationAgent(name)
		if err != nil || held == nil || identity.id == (Id{}) || held.identity != identity {
			return nil, err
		}
		return held, nil
	}
	// whether a name that no card stands at had one, read once a name. A merge that refuses instead of leaving things
	// out asks for none: its writes hold to paths where nothing stands.
	stoodNames := map[AgentName]bool{}
	stood := func(name AgentName) (bool, error) {
		if !self.merge.LeaveBehind && !self.merge.Compare {
			return false, nil
		}
		if isStood, found := stoodNames[name]; found {
			return isStood, nil
		}
		isStood, err := self.stood(ctx, AgentCardPath(name))
		if err != nil {
			return false, err
		}
		stoodNames[name] = isStood
		return isStood, nil
	}
	named := []*agentsMergeNamed{}
	for _, name := range sourceNames {
		read, err := agentsReaderCheck(ctx, self.source, self.sourceAuthority, self.memberId, name, settings, nil)
		if errors.Is(err, ErrAgentCardWithheld) {
			err = fmt.Errorf("%w: %s's card has versions its readers cannot judge", ErrStorageMergeRefused, name)
		}
		if err == nil && read.Card == nil {
			// no version its readers take: it stays behind
			continue
		}
		if err == nil && !agentCardWriter(self.destinationAuthority, self.memberId, read.Card, self.driverId) {
			err = fmt.Errorf("%w: the destination does not authorize this device to write %s's card", ErrStorageMergeRefused, name)
		}
		if err != nil {
			if err := self.leaveOut(string(name), err); err != nil {
				return nil, err
			}
			continue
		}
		read.PassedOver = nil
		named = append(named, &agentsMergeNamed{
			agent: &AgentsMergeAgent{From: name, identity: agentsMergeIdentityOf(read.Card), cardTime: read.Time}, read: read,
		})
	}
	// the agents that the destination names already
	chosen := map[AgentName]bool{}
	for _, next := range named {
		agent := next.agent
		candidates := []AgentName{agent.From}
		for suffix := 2; suffix <= settings.NameSuffixMax; suffix += 1 {
			candidate := AgentNameWithSuffix(agent.From, suffix, settings)
			if !sourceHeld[candidate] {
				candidates = append(candidates, candidate)
			}
		}
		if repoId := next.read.Card.AgentRepo; repoId != (Id{}) && self.merge.LeaveBehind {
			if target, found := self.merge.Targets[repoId]; found {
				repoId = target
			}
			labelKey, err := self.key(ctx)
			if err != nil {
				return nil, err
			}
			for _, candidate := range candidates {
				if self.destinationAuthority.MemberAgentRepoLabeled(self.memberId, repoId, labelKey.Mac(candidate)) {
					// the log says which name the repo has: no other fits it
					agent.To = candidate
					candidates = []AgentName{candidate}
					break
				}
			}
		}
		for _, candidate := range candidates {
			if !destinationHeld[candidate] || chosen[candidate] {
				continue
			}
			if next.joined, err = isAgent(candidate, agent.identity); err != nil {
				return nil, err
			}
			if next.joined != nil {
				agent.To = candidate
				break
			}
		}
		if next.joined == nil {
			for _, candidate := range candidates {
				if destinationHeld[candidate] {
					continue
				}
				isStood, err := stood(candidate)
				if err != nil {
					return nil, err
				}
				if !isStood {
					// no run gives an agent a name past the first that nothing ever had
					break
				}
				removed, err := isAgent(candidate, agent.identity)
				if err != nil {
					return nil, err
				}
				if removed != nil {
					agent.To, next.isGone = candidate, true
					break
				}
			}
		}
		if agent.To != "" {
			chosen[agent.To] = true
		}
	}
	taken := []*agentsMergeNamed{}
	for _, next := range named {
		agent := next.agent
		if next.isGone {
			taken = append(taken, next)
			continue
		}
		if next.joined != nil {
			if !next.joined.writable {
				err := fmt.Errorf("%w: this device cannot verify a current writable card for %s in the destination",
					ErrStorageMergeRefused, agent.To)
				if err := self.leaveOut(string(agent.From), err); err != nil {
					return nil, err
				}
				continue
			}
			agent.Joined, agent.joinedVersion, agent.repoId = true, next.joined.version, next.joined.repoId
			taken = append(taken, next)
			continue
		}
		isBound := agent.To != ""
		isFree := func(name AgentName) (bool, error) {
			if destinationHeld[name] || !isBound && chosen[name] {
				return false, nil
			}
			isStood, err := stood(name)
			return !isStood, err
		}
		if isBound {
			free, err := isFree(agent.To)
			if err != nil {
				return nil, err
			}
			if !free {
				err := fmt.Errorf("%w: the destination's log names %s's agent repo by a name another agent has", ErrStorageMergeRefused, agent.From)
				if err := self.leaveOut(string(agent.From), err); err != nil {
					return nil, err
				}
				continue
			}
		}
		for suffix := 1; suffix <= settings.NameSuffixMax && agent.To == ""; suffix += 1 {
			candidate := agent.From
			if 1 < suffix {
				if candidate = AgentNameWithSuffix(agent.From, suffix, settings); sourceHeld[candidate] {
					continue
				}
			}
			free, err := isFree(candidate)
			if err != nil {
				return nil, err
			}
			if free {
				agent.To = candidate
			}
		}
		if agent.To == "" {
			err := fmt.Errorf("%w: %s has no free suffix up to %d in the destination", ErrStorageMergeRefused, agent.From, settings.NameSuffixMax)
			if err := self.leaveOut(string(agent.From), err); err != nil {
				return nil, err
			}
			continue
		}
		chosen[agent.To] = true
		taken = append(taken, next)
	}
	return taken, nil
}

// Where next's agent repo ends in the destination and the label it takes there, zero and nil for a card with none: a
// refusal where it has no target, would move away from the destination's card, or takes a label that is another's.
func (self *agentsMergeRun) bind(ctx context.Context, next *agentsMergeNamed, labelNames map[Id]AgentName) error {
	agent := next.agent
	target, moving := next.read.Card.AgentRepo, next.read.Card.AgentRepo != (Id{})
	if moving && self.merge.Targets != nil {
		target, moving = self.merge.Targets[target]
	}
	switch {
	case agent.Joined:
		if moving && (target == (Id{}) || target != agent.repoId) {
			return fmt.Errorf("%w: %s's agent repo would move away from its destination card",
				ErrStorageMergeRefused, agent.From)
		}
	case next.read.Card.AgentRepo != (Id{}):
		if !moving || target == (Id{}) {
			return fmt.Errorf("%w: %s's agent repo has no migration target", ErrStorageMergeRefused, agent.From)
		}
		agent.repoId = target
	}
	if agent.repoId == (Id{}) {
		return nil
	}
	if name, found := labelNames[agent.repoId]; found && name != agent.To {
		return fmt.Errorf("%w: %s's and %s's agent repos have the same destination", ErrStorageMergeRefused, name, agent.To)
	}
	labelKey, err := self.key(ctx)
	if err != nil && self.merge.LeaveBehind {
		// a key this device may have at its next run: no agent stays behind for it
		return err
	}
	if err != nil {
		return fmt.Errorf("%w: no label key for %s's agent repo: %w", ErrStorageMergeRefused, agent.To, err)
	}
	labelMac := labelKey.Mac(agent.To)
	if agent.Joined {
		if !self.destinationAuthority.MemberAgentRepoLabeled(self.memberId, agent.repoId, labelMac) {
			return fmt.Errorf("%w: the destination does not bind the joined card's repo to agent/%s",
				ErrStorageMergeRefused, agent.To)
		}
	} else {
		agent.Label = &AgentsMergeRepoLabel{
			MigrationId: self.merge.MigrationId, RepoId: agent.repoId, Name: agent.To, LabelMac: labelMac,
		}
	}
	labelNames[agent.repoId] = agent.To
	return nil
}

// The plan: each card the merge can take (named), with its repo's label (bind), its rewrite, status and summary. What
// it cannot carry refuses the merge, or is left out and named.
func (self *agentsMergeRun) plan(ctx context.Context) (*AgentsMergePlan, error) {
	settings := self.settings
	named, err := self.named(ctx)
	if err != nil {
		return nil, err
	}
	plan := &AgentsMergePlan{Agents: []*AgentsMergeAgent{}}
	sourceCards := map[AgentName]*AgentCardRead{}
	carried := map[AgentName]AgentName{}
	labelNames := map[Id]AgentName{}
	for _, next := range named {
		if next.isGone {
			continue
		}
		if err := self.bind(ctx, next, labelNames); err != nil {
			if err := self.leaveOut(string(next.agent.From), err); err != nil {
				return nil, err
			}
			continue
		}
		sourceCards[next.agent.From] = next.read
		carried[next.agent.From] = next.agent.To
		plan.Agents = append(plan.Agents, next.agent)
	}
	for _, agent := range slices.Clone(plan.Agents) {
		read := sourceCards[agent.From]
		card := *read.Card
		if !agent.Joined {
			card.Name, card.AgentRepo = agent.To, agent.repoId
			if parent, found := carried[card.Parent]; found {
				card.Parent = parent
			} else if self.merge.LeaveBehind && card.Parent != AgentNameMe {
				// its parent stays behind, and the name may be another agent's in the destination
				card.Parent = ""
			}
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
					err = fmt.Errorf("%w: %s's card does not take its new name: %w", ErrStorageMergeRefused, agent.From, err)
					if err := self.leaveOut(string(agent.From), err); err != nil {
						return nil, err
					}
					plan.Agents = slices.DeleteFunc(plan.Agents, func(planned *AgentsMergeAgent) bool { return planned == agent })
					continue
				}
				agent.card.card = &agentsMergeCardRewrite{name: card.Name, parent: card.Parent, repoId: card.AgentRepo}
			}
		}
		if card.Person() {
			// the person's me card carries no status and no summary
			continue
		}
		status, err := agentsReadStatus(ctx, self.source, self.sourceAuthority, self.memberId, read.Card,
			settings, self.now, nil)
		if storageMergeUnreadable(err) {
			if err := self.leaveOutAt(ctx, string(agent.From), agentStatusPath(agent.To), err); err != nil {
				return nil, err
			}
			status = &AgentStatusRead{}
		} else if err != nil {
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
					err = fmt.Errorf("%w: %s's status: %w", ErrStorageMergeRefused, agent.From, err)
					if err := self.leaveOut(string(agent.From), err); err != nil {
						return nil, err
					}
					agent.status = nil
				} else {
					agent.status.status = status.State
				}
			}
		}
		summary, err := agentsReadSummary(ctx, self.source, self.sourceAuthority, self.memberId, read.Card, settings, nil)
		if storageMergeUnreadable(err) {
			if err := self.leaveOutAt(ctx, string(agent.From), AgentSummaryPath(agent.To), err); err != nil {
				return nil, err
			}
			summary = &AgentSummaryRead{}
		} else if err != nil {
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

// The first version of the source's message at filePath, nil where its readers have none: refused past agentsWalkReadMaxCount
// times MessageHistoryMaxCount versions written over it, since the copy would leave the message behind.
func (self *agentsMergeRun) first(ctx context.Context, filePath string) (*EvsHistoryVersion, error) {
	walks := newAgentsWalks()
	for range agentsWalkReadMaxCount {
		first, _, err := walks.readMessage(ctx, self.source, Id{}, filePath, self.settings.MessageHistoryMaxCount)
		switch {
		case errors.Is(err, errAgentMessageUnfinished):
		case errors.Is(err, errAgentMessageWithheld) && self.merge.LeaveBehind:
			return nil, fmt.Errorf("%w: a message has versions its readers cannot judge: %s", ErrStorageMergeRefused, filePath)
		case errors.Is(err, errAgentMessageWithheld), errors.Is(err, ErrEvsPathAbsent):
			return nil, nil
		default:
			return first, err
		}
	}
	return nil, fmt.Errorf("%w: a message has more versions than the merge reads: %s", ErrStorageMergeRefused, filePath)
}

// The copy of the message at filePath as its readers take it (readMessageFirst, agents_trust.go's support row): nil
// for a file under inbox/ that no reader takes, which stays behind.
func (self *agentsMergeRun) message(ctx context.Context, filePath string) (*agentsMergeCopy, error) {
	settings := self.settings
	thread, id, ok := ParseAgentMessagePath(filePath)
	if !ok {
		return nil, nil
	}
	first, err := self.first(ctx, filePath)
	if err != nil {
		return nil, err
	}
	if first == nil || first.Removed || first.Ignored {
		// withheld from its readers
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
// search only when its signer is allowed to write the path. Where the merge leaves out what it can't carry
// (StorageMergeArgs.LeaveBehind) and the destination holds the path with other content that the source's never was,
// the source's goes beside it under its suffixed name, "notes (Pixel).md".
func (self *agentsMergeRun) other(ctx context.Context, filePath string) error {
	walk := &agentPathWalk{path: filePath}
	var version *EvsHistoryVersion
	for count := 0; version == nil; count += 1 {
		if agentsWalkReadMaxCount*self.settings.MessageHistoryMaxCount <= count {
			return fmt.Errorf("%w: a file has more versions of devices that don't count than the merge reads: %s", ErrStorageMigrationIncomplete, filePath)
		}
		candidate, err := walk.next(ctx, self.source)
		if errors.Is(err, ErrEvsPathAbsent) {
			return nil
		}
		if errors.Is(err, ErrAgentCardWithheld) {
			return fmt.Errorf("%w: the ordinary path's authorized history is incomplete", ErrStorageMigrationIncomplete)
		}
		if err != nil {
			return err
		}
		if candidate == nil {
			return nil
		}
		if candidate.Ignored {
			continue
		}
		if !self.sourceAuthority.UntaggedConsented(candidate.SignerSidecarId, self.memberId) {
			if self.alarmSourcePath != nil && count < self.settings.MessageHistoryMaxCount {
				self.alarmSourcePath(candidate)
			}
			continue
		}
		version = candidate
	}
	if version.Removed {
		return nil
	}
	beside := ""
	if self.merge.LeaveBehind || self.merge.Compare {
		stands, stood, err := self.holds(ctx, filePath)
		if err != nil {
			return err
		}
		if stood {
			if stands && self.merge.LeaveBehind {
				if beside, err = self.beside(ctx, filePath, version); err != nil {
					return err
				}
			}
			if beside == "" {
				self.result.Kept += 1
				return nil
			}
		}
	}
	writer := NewBlobWriter(self.merge.Store, nil)
	info, err := self.source.ReadHead(ctx, &EvsReadArgs{Path: filePath, Version: version.Version, Provenance: true}, writer)
	if err != nil {
		writer.Abort()
		if errors.Is(err, ErrEvsErased) {
			// erased in the source: it stays so
			return nil
		}
		if errors.Is(err, ErrEvsPathAbsent) || errors.Is(err, ErrEvsCollected) {
			return fmt.Errorf("%w: the ordinary path's authorized version is unavailable: %w",
				ErrStorageMigrationIncomplete, err)
		}
		return err
	}
	if info == nil || info.Version != version.Version || info.PushId != version.PushId ||
		info.SignerSidecarId != version.SignerSidecarId {
		writer.Abort()
		return fmt.Errorf("%w: the source path read differs from its verified history", ErrEvsEntryRefused)
	}
	blob, err := writer.Blob()
	if err != nil {
		return err
	}
	defer blob.Close()
	provenance := info.Provenance
	file := &agentsMergeCopy{
		path: filePath, versioning: EvsVersioningKeepSetting,
		tainted:    !self.ownClean(version.SignerSidecarId, provenance),
		limitedUse: provenance != nil && provenance.LimitedUse,
	}
	content := &agentsMergeContent{blob: blob, mode: info.Mode, oid: info.GitOid}
	if beside == "" {
		_, err := self.carry(ctx, file, content)
		return err
	}
	file.path = beside
	if self.merge.Compare {
		self.result.Missing += 1
		return nil
	}
	landed, err := self.write(ctx, file, content)
	if err != nil {
		return err
	}
	if !landed {
		return fmt.Errorf("%w: another file took the kept copy's name", ErrStorageMergeConflict)
	}
	self.result.Beside += 1
	return nil
}

// Where the source's version of filePath goes beside the file the destination holds there: "" where the destination
// holds that content already, at the path, in a version there that this device brought and a later one replaced, or
// beside it, or held it beside once and removed it. A refusal where another file has the kept copy's name.
func (self *agentsMergeRun) beside(ctx context.Context, filePath string, version *EvsHistoryVersion) (string, error) {
	source, err := self.source.ReadHead(ctx, &EvsReadArgs{Path: filePath, Version: version.Version}, io.Discard)
	if storageMergeGone(err) {
		// erased or taken away in the source: nothing goes beside
		return "", nil
	}
	if err != nil {
		return "", err
	}
	// whether one of the path's versions in the destination has the source's content
	hasContent := func(heldPath string) (bool, error) {
		walk := &agentPathWalk{path: heldPath}
		for count := 0; count < agentsWalkReadMaxCount*self.settings.MessageHistoryMaxCount; count += 1 {
			held, err := walk.next(ctx, self.destination)
			if errors.Is(err, ErrEvsPathAbsent) || errors.Is(err, ErrAgentCardWithheld) || errors.Is(err, ErrAgentCardUnfinished) {
				return false, nil
			}
			if err != nil {
				return false, err
			}
			if held == nil {
				return false, nil
			}
			if held.Removed || count != 0 && held.SignerSidecarId != self.driverId {
				// only the newest may be another device's: the same change on both sides
				continue
			}
			info, err := self.destination.ReadHead(ctx, &EvsReadArgs{Path: heldPath, Version: held.Version}, io.Discard)
			if mailBodyGone(err) || errors.Is(err, ErrEvsCollected) {
				continue
			}
			if err != nil {
				return false, err
			}
			if info.GitOid == source.GitOid && info.Mode == source.Mode {
				return true, nil
			}
		}
		return false, nil
	}
	same, err := hasContent(filePath)
	if err != nil || same {
		return "", err
	}
	if self.merge.SourceLabel == "" {
		return "", fmt.Errorf("%w: the source has no name to suffix a kept copy with", ErrStorageMergeRefused)
	}
	besidePath := StorageMergeBesideName(filePath, self.merge.SourceLabel)
	stands, stood, err := self.holds(ctx, besidePath)
	if err != nil {
		return "", err
	}
	if !stood {
		return besidePath, nil
	}
	if same, err = hasContent(besidePath); err != nil || same {
		return "", err
	}
	if !stands {
		// a kept copy's name that another file had and left: this device can't tell it from one removed since
		return "", fmt.Errorf("%w: the kept copy's name was another file's", ErrStorageMergeRefused)
	}
	return "", fmt.Errorf("%w: the kept copy's name is another file's", ErrStorageMergeRefused)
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
	if self.merge.LeaveBehind {
		// where the path never stood, no removal's either: what was taken away in the destination stays away
		write.IfBaseVersion = &absent
	}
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
