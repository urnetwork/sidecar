//go:build !ios_extension && !sidecar_http

// The versions of an agents repo's paths, read as far as a judgment needs them, over as many reads as that takes
// (DESIGN-COMPUTE §20.4's "every reader holds each path to its owner"; owner decision 1125). Every writer of the repo can
// add versions to any path of it, and what a device wrote stands after its removal, so the number of versions says
// nothing about the card, the summary or the message below them:
//
//	card      judged from its first version up (agents_reader.go), so the walk goes down to that one. A version whose
//	          signer has no say over any card of the member is passed over with none of its bytes read
//	message   its first version alone, whoever wrote over it since (agents_thread.go)
//	summary   the newest its writer pushed, past every other writer's (vault_file_walk.go)
//	bound     SkillSettings.CardHistoryMaxCount, MessageHistoryMaxCount or SummaryHistoryMaxCount versions a read. What
//	          a read walked is kept in memory, so the next one goes on below it: "not read to its end yet" is an answer
//	          of its own (ErrAgentCardUnfinished, errAgentMessageUnfinished), never an absent card or message
//	kept      a judged card's walk stays while its writers are judged as they were, and a version pushed later is
//	          judged on top of it. The bytes of the version taken are read again each time, so a card erased since
//	          isn't shown from memory. A message's walk is kept only where one read was not enough
//	limit     agentCardKeptMaxCount versions whose signers do have a say. Past that the card is withheld until its
//	          newest version changes or one of those signers is removed
//
// On the compute legs. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
)

const (
	// The most versions of one card kept while the walk goes down to its first, those whose signers have a say.
	agentCardKeptMaxCount = 4096
	// The most cards, and the most messages, whose walks are kept; one let go is walked again.
	agentsWalkMaxCount = 1024
	// The most reads of one path a caller that needs it whole makes in a row.
	agentsWalkReadMaxCount = 16
)

var (
	// A card whose versions are not read to its first one yet; the next read goes on.
	ErrAgentCardUnfinished = fmt.Errorf("%w: not read to its first version yet, the next read goes on", ErrAgentCardWithheld)
	// A message whose versions are not read to its first one yet; the next read goes on.
	errAgentMessageUnfinished = errors.New("agents: a message not read to its first version yet, the next read goes on")
)

// An authority that can tell since when the writers of a member's cards stand: no version signed at an earlier
// authorization pin has a say. With one that can't, a walk reads on to the path's first version.
type agentsWriterAdmissions interface {
	// The earliest admission's position among the sidecars with a say over memberId's cards now, 0 for none known.
	CardWritersSince(memberId Id) uint64
}

// The earliest admission among the sidecars with a say over the member's cards today. A paired one's row holds its last
// admission alone, however often it was admitted, so with one of those the walk reads to the path's start.
func (self *agentsStateAuthority) CardWritersSince(memberId Id) uint64 {
	since := uint64(0)
	for _, sidecarId := range self.state.SidecarIds() {
		if !newAgentsSigner(self, memberId, sidecarId).hasSay() {
			continue
		}
		row := self.state.SidecarRow(sidecarId)
		admittedAt := row.GetAdmittedAt()
		if admittedAt == 0 || configRowPaired(row) {
			return 0
		}
		if since == 0 || admittedAt < since {
			since = admittedAt
		}
	}
	return since
}

// What a sidecar may be to a member's cards at one state: all a card's judgment asks of it.
type agentsSigner struct {
	// the config gives it to the member, and it is one of the member's consented untagged devices
	isMember    bool
	isConsented bool
	// the member's agents' enclave it is an incarnation of, "" for none
	enclaveKey string
}

// Works out what a sidecar's signature stands for to a member: theirs, an enclave they sponsor, or one let through untagged.
func newAgentsSigner(authority AgentsAuthority, memberId Id, sidecarId Id) agentsSigner {
	signer := agentsSigner{isConsented: authority.UntaggedConsented(sidecarId, memberId)}
	if signerMember, found := authority.MemberOf(sidecarId); found {
		signer.isMember = signerMember == memberId
	}
	if enclave, found := authority.EnclaveOf(sidecarId); found && enclave.SponsorId == memberId {
		signer.enclaveKey = enclave.Key()
	}
	return signer
}

// Whether a version it signed can be taken for some card of the member: agentsReaderCheck's rules ask for one of these.
func (self agentsSigner) hasSay() bool {
	return self.isMember || self.isConsented || self.enclaveKey != ""
}

// One path's versions, read from the newest down, one at a time and over as many reads as it takes.
type agentPathWalk struct {
	path string
	// the versions answered and not taken yet, and the answer whose walk goes on below them
	rest []*EvsHistoryVersion
	last *EvsHistory
}

// The next version down, nil where the path's first one was the last. ErrAgentCardWithheld where evs's answers do not
// reach the first version; a transport's error, or evs's refusal to say now, leaves the walk where it is.
func (self *agentPathWalk) next(ctx context.Context, repo AgentsRepoAccess) (*EvsHistoryVersion, error) {
	for len(self.rest) == 0 {
		args := &EvsReadArgs{Path: self.path, VersionCount: 1}
		if self.last != nil {
			if !self.last.More() {
				if self.last.Whole {
					return nil, nil
				}
				return nil, fmt.Errorf("%w: %s", ErrAgentCardWithheld, self.path)
			}
			args.After = self.last
		}
		history, err := repo.History(ctx, args)
		if err != nil {
			return nil, err
		}
		if history.BelowUnknown && len(history.Versions) == 0 {
			return nil, fmt.Errorf("%w: %s", ErrAgentCardUnfinished, self.path)
		}
		self.last, self.rest = history, history.Versions
	}
	version := self.rest[0]
	self.rest = self.rest[1:]
	return version, nil
}

// Whether the last version answered is the path's first.
func (self *agentPathWalk) isAtStart() bool {
	return len(self.rest) == 0 && self.last != nil && !self.last.More() && self.last.Whole
}

// The path's versions above held, newest first, and whether the walk met held within maxCount of them; its newest alone
// for no held. ErrEvsPathAbsent where evs shows nothing.
func (self *agentPathWalk) above(ctx context.Context, repo AgentsRepoAccess, held *EvsHistoryVersion, maxCount int) ([]*EvsHistoryVersion, bool, error) {
	versions := []*EvsHistoryVersion{}
	for len(versions) <= maxCount {
		version, err := self.next(ctx, repo)
		if err != nil {
			return nil, false, err
		}
		if version == nil {
			if len(versions) == 0 {
				return nil, false, ErrEvsPathAbsent
			}
			break
		}
		if held != nil && version.Version == held.Version && version.PushId == held.PushId {
			return versions, true, nil
		}
		versions = append(versions, version)
		if held == nil || version.Version <= held.Version {
			break
		}
	}
	return versions, false, nil
}

// How far one card's path was walked and judged. One that is kept never changes.
type agentCardWalk struct {
	newest *EvsHistoryVersion
	below  agentPathWalk
	// the walk down came to the first version, or to where no signer has a say any more: the position it ended at then
	isDown bool
	since  uint64
	// the versions whose signers have a say, newest first, those judged already taken off the end
	kept []*EvsHistoryVersion
	// more of them than are kept
	isOver bool
	// what the versions judged so far give
	read AgentCardRead
	// how each signer, and each sidecar a card read here names, was judged
	signers map[Id]agentsSigner
	// a version was passed over by the repo's prefix rules though its signer has a say, which other rules may undo
	isRuled bool
}

// How far one message's path was walked. One that is kept never changes.
type agentMessageWalk struct {
	newest *EvsHistoryVersion
	below  agentPathWalk
	isDown bool
	// the lowest version walked, and those above it, newest first and at most MessageHistoryMaxCount
	first *EvsHistoryVersion
	later []*EvsHistoryVersion
}

// One path of one repo.
type agentPathKey struct {
	repoId Id
	path   string
}

// The walks of a client's repos.
type agentsWalks struct {
	// the summaries', each kept by repo and path
	files *vaultFileWalks

	stateLock sync.Mutex
	cards     map[agentPathKey]*agentCardWalk
	messages  map[agentPathKey]*agentMessageWalk
}

// Starts with nothing read yet.
func newAgentsWalks() *agentsWalks {
	return &agentsWalks{
		files: newVaultFileWalks(), cards: map[agentPathKey]*agentCardWalk{}, messages: map[agentPathKey]*agentMessageWalk{},
	}
}

// Whose cards a read judges, by what, and what hears of each version passed over (nil for nothing).
type agentCardJudge struct {
	authority AgentsAuthority
	memberId  Id
	settings  *SkillSettings
	alarm     func(version *EvsHistoryVersion)
}

// The position before which no sidecar with a say was admitted, 0 for none known.
func (self *agentCardJudge) since() uint64 {
	if admissions, ok := self.authority.(agentsWriterAdmissions); ok {
		return admissions.CardWritersSince(self.memberId)
	}
	return 0
}

// The card at name in repo as agentsReaderCheck judges it, on from where the reads before came to.
func (self *agentsWalks) readCard(ctx context.Context, repo AgentsRepoAccess, repoId Id, judge *agentCardJudge, name AgentName) (*AgentCardRead, error) {
	path := AgentCardPath(name)
	key := agentPathKey{repoId: repoId, path: path}
	held := self.heldCard(key, judge)
	heldNewest := (*EvsHistoryVersion)(nil)
	if held != nil {
		heldNewest = held.newest
	}
	below := agentPathWalk{path: path}
	above, isMet, err := below.above(ctx, repo, heldNewest, judge.settings.CardHistoryMaxCount)
	if errors.Is(err, ErrEvsPathAbsent) {
		return &AgentCardRead{Name: name}, nil
	}
	if err != nil {
		return nil, err
	}
	walk := held
	if !isMet {
		walk = &agentCardWalk{below: below, read: AgentCardRead{Name: name}, signers: map[Id]agentsSigner{}}
	}
	if 0 < len(above) {
		walk.newest = above[0]
		walk.takeAbove(above, judge)
	}
	defer func() { self.keepCard(key, walk) }()
	if err := walk.down(ctx, repo, judge); err != nil {
		return nil, err
	}
	if walk.isOver {
		return nil, fmt.Errorf("%w: %s", ErrAgentCardWithheld, path)
	}
	isRead, err := walk.fold(ctx, repo, judge)
	if err != nil {
		return nil, err
	}
	if walk.read.Card != nil && !isRead {
		// judged by an earlier read: its bytes and provenance as evs gives them now
		if isCard, err := walk.take(ctx, repo, judge, walk.read.Version); err != nil {
			return nil, err
		} else if !isCard {
			return nil, fmt.Errorf("%w: %s", ErrAgentCardWithheld, path)
		}
	}
	return walk.answer(), nil
}

// readCard gone on with until the card is judged, at most agentsWalkReadMaxCount reads.
func (self *agentsWalks) readWholeCard(ctx context.Context, repo AgentsRepoAccess, repoId Id, judge *agentCardJudge, name AgentName) (*AgentCardRead, error) {
	for count := 1; ; count += 1 {
		read, err := self.readCard(ctx, repo, repoId, judge, name)
		if !errors.Is(err, ErrAgentCardUnfinished) || agentsWalkReadMaxCount <= count {
			return read, err
		}
	}
}

// The read as it stands, its card and lists the caller's own.
func (self *agentCardWalk) answer() *AgentCardRead {
	read := self.read
	read.Newest = self.newest.Version
	if read.Card != nil {
		card := *read.Card
		read.Card = &card
	}
	read.PassedOver = slices.Clone(read.PassedOver)
	slices.Sort(read.PassedOver)
	return &read
}

// Passes one version over: listed and alarmed, at most CardHistoryMaxCount of one path.
func (self *agentCardWalk) passOver(version *EvsHistoryVersion, judge *agentCardJudge) {
	if judge.settings.CardHistoryMaxCount <= len(self.read.PassedOver) {
		return
	}
	self.read.PassedOver = append(self.read.PassedOver, version.Version)
	if judge.alarm != nil {
		judge.alarm(version)
	}
}

// How sidecarId was judged, noted so that a change at a later state is seen.
func (self *agentCardWalk) signerOf(sidecarId Id, judge *agentCardJudge) agentsSigner {
	signer, found := self.signers[sidecarId]
	if !found {
		signer = newAgentsSigner(judge.authority, judge.memberId, sidecarId)
		self.signers[sidecarId] = signer
	}
	return signer
}

// Whether version is one to judge by its bytes. Any other is passed over.
func (self *agentCardWalk) isKept(version *EvsHistoryVersion, judge *agentCardJudge) bool {
	hasSay := self.signerOf(version.SignerSidecarId, judge).hasSay()
	if hasSay && !version.Ignored && !version.Removed {
		return true
	}
	self.isRuled = self.isRuled || hasSay && version.Ignored
	self.passOver(version, judge)
	return false
}

// Puts the versions above the walk's newest, newest first, on top of those kept.
func (self *agentCardWalk) takeAbove(above []*EvsHistoryVersion, judge *agentCardJudge) {
	kept := []*EvsHistoryVersion{}
	for _, version := range above {
		if self.isKept(version, judge) {
			kept = append(kept, version)
		}
	}
	self.kept = append(kept, self.kept...)
}

// Goes on down to the path's first version, at most CardHistoryMaxCount versions: ErrAgentCardUnfinished where that
// was not enough.
func (self *agentCardWalk) down(ctx context.Context, repo AgentsRepoAccess, judge *agentCardJudge) error {
	since, isSinceRead := uint64(0), false
	for count := 0; !self.isDown; count += 1 {
		if self.below.isAtStart() {
			self.isDown = true
			return nil
		}
		if agentCardKeptMaxCount < len(self.kept) {
			self.isOver, self.isDown, self.kept = true, true, nil
			return nil
		}
		if judge.settings.CardHistoryMaxCount <= count {
			return fmt.Errorf("%w: %s", ErrAgentCardUnfinished, self.below.path)
		}
		version, err := self.below.next(ctx, repo)
		if err != nil {
			return err
		}
		if version == nil {
			self.isDown = true
			return nil
		}
		if self.isKept(version, judge) {
			self.kept = append(self.kept, version)
		}
		if !isSinceRead {
			since, isSinceRead = judge.since(), true
		}
		if version.AuthVersion != 0 && version.AuthVersion < since {
			// no signer with a say was admitted when it was signed, and no later pin stands below it on the ref
			self.isDown, self.since = true, since
		}
	}
	return nil
}

// Judges the versions kept, oldest first, at most CardHistoryMaxCount by their bytes: whether the version that stands at
// the end was read now, and ErrAgentCardUnfinished where that was not enough.
func (self *agentCardWalk) fold(ctx context.Context, repo AgentsRepoAccess, judge *agentCardJudge) (bool, error) {
	isRead := false
	for count := 0; len(self.kept) != 0; {
		version := self.kept[len(self.kept)-1]
		current := self.read.Card
		signer := version.SignerSidecarId
		if current != nil && !current.IsRetired() && !agentCardWriter(judge.authority, judge.memberId, current, signer) &&
			!judge.authority.UntaggedConsented(signer, judge.memberId) {
			// no rule takes anything this signer writes over the card that stands
			self.kept = self.kept[:len(self.kept)-1]
			self.passOver(version, judge)
			continue
		}
		if judge.settings.CardHistoryMaxCount <= count {
			return false, fmt.Errorf("%w: %s", ErrAgentCardUnfinished, self.below.path)
		}
		count += 1
		taken, err := self.takeOver(ctx, repo, judge, version)
		if err != nil {
			return false, err
		}
		self.kept = self.kept[:len(self.kept)-1]
		if !taken {
			self.passOver(version, judge)
			continue
		}
		isRead = true
	}
	return isRead, nil
}

// Judges one version over the card that stands below it (agents_reader.go's rows), taking it where they do.
func (self *agentCardWalk) takeOver(ctx context.Context, repo AgentsRepoAccess, judge *agentCardJudge, version *EvsHistoryVersion) (bool, error) {
	next := &agentCardWalk{below: self.below, read: AgentCardRead{Name: self.read.Name}}
	if isCard, err := next.take(ctx, repo, judge, version.Version); err != nil || !isCard {
		return false, err
	}
	authority, memberId, signer := judge.authority, judge.memberId, version.SignerSidecarId
	card := next.read.Card
	if !card.Person() {
		self.signerOf(card.SidecarId, judge)
	}
	taken := false
	switch current := self.read.Card; {
	case current == nil:
		taken = agentCardWriter(authority, memberId, card, signer)
	case agentCardSameAgent(current, card):
		taken = agentCardWriter(authority, memberId, current, signer) ||
			(agentCardRetiredOnly(current, card) && authority.UntaggedConsented(signer, memberId))
	case agentsEnclaveTakeover(authority, memberId, current, card, signer):
		// a new incarnation of the enclave takes over its agent's card (§11.7's step 8)
		taken = true
	case current.IsRetired():
		// another agent takes the name once the card it replaces has been retired NameReuseAfter
		taken = !version.Time.Before(current.Retired.Add(judge.settings.NameReuseAfter)) && agentCardWriter(authority, memberId, card, signer)
	}
	if !taken {
		return false, nil
	}
	self.read.Card, self.read.Version, self.read.WriterSidecarId, self.read.Time = card, version.Version, signer, version.Time
	self.read.Provenance = next.read.Provenance
	return true, nil
}

// Reads one version's bytes and provenance into the walk's card: false where they are no card of its name.
func (self *agentCardWalk) take(ctx context.Context, repo AgentsRepoAccess, judge *agentCardJudge, version uint64) (bool, error) {
	buffer := &agentCardBuffer{maxByteCount: judge.settings.CardMaxByteCount}
	info, err := repo.ReadHead(ctx, &EvsReadArgs{Path: self.below.path, Version: version, Provenance: true}, buffer)
	if errors.Is(err, errAgentCardOversize) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	card, err := ParseAgentCard(buffer.data, judge.settings)
	if err != nil || card.Name != self.read.Name {
		return false, nil
	}
	self.read.Card, self.read.Provenance = card, nil
	if info != nil {
		self.read.Provenance = info.Provenance
	}
	return true, nil
}

// A copy of the walk kept of key's card, nil for none that judge would have come to the same way.
func (self *agentsWalks) heldCard(key agentPathKey, judge *agentCardJudge) *agentCardWalk {
	held := func() *agentCardWalk {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.cards[key]
	}()
	if held == nil {
		return nil
	}
	for sidecarId, signer := range held.signers {
		if newAgentsSigner(judge.authority, judge.memberId, sidecarId) != signer {
			return nil
		}
	}
	if held.since != 0 && judge.since() < held.since {
		// a sidecar admitted before the walk's end has a say now, and may have written below it
		return nil
	}
	walk := *held
	walk.kept, walk.signers = slices.Clone(walk.kept), maps.Clone(walk.signers)
	walk.read.PassedOver = slices.Clone(walk.read.PassedOver)
	return &walk
}

// Keeps walk of key's card where the next read can go on from it.
func (self *agentsWalks) keepCard(key agentPathKey, walk *agentCardWalk) {
	isDone := walk.isDown && !walk.isOver && len(walk.kept) == 0
	isLost := !walk.isDown && len(walk.below.rest) == 0 && walk.below.last != nil && !walk.below.last.More() && !walk.below.last.Whole
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if isLost || isDone && walk.isRuled {
		delete(self.cards, key)
		return
	}
	agentsWalkKeep(self.cards, key, walk)
}

// Holds walk under key, another path's let go where agentsWalkMaxCount are held.
func agentsWalkKeep[W any](walks map[agentPathKey]W, key agentPathKey, walk W) {
	if _, found := walks[key]; !found && agentsWalkMaxCount <= len(walks) {
		for other := range walks {
			delete(walks, other)
			break
		}
	}
	walks[key] = walk
}

// A message's first version as its readers take it (agentMessageFirst), on from where the reads before came to.
func (self *agentsWalks) readMessageFirst(ctx context.Context, repo AgentsRepoAccess, repoId Id, path string, settings *SkillSettings) (*agentMessageFirst, error) {
	first, later, err := self.readMessage(ctx, repo, repoId, path, settings.MessageHistoryMaxCount)
	if err != nil {
		return nil, err
	}
	if first.Removed || first.Ignored {
		return nil, errAgentMessageWithheld
	}
	buffer := &agentCardBuffer{maxByteCount: settings.MessageMaxByteCount}
	info, err := repo.ReadHead(ctx, &EvsReadArgs{Path: path, Version: first.Version, Provenance: true}, buffer)
	if errors.Is(err, errAgentCardOversize) {
		return nil, errAgentMessageWithheld
	}
	if err != nil {
		return nil, err
	}
	read := &agentMessageFirst{data: buffer.data, version: first, later: later}
	if info != nil {
		read.provenance = info.Provenance
	}
	return read, nil
}

// readMessageFirst gone on with until the first version is reached, at most agentsWalkReadMaxCount reads.
func (self *agentsWalks) readWholeMessageFirst(ctx context.Context, repo AgentsRepoAccess, repoId Id, path string, settings *SkillSettings) (*agentMessageFirst, error) {
	for count := 1; ; count += 1 {
		first, err := self.readMessageFirst(ctx, repo, repoId, path, settings)
		if !errors.Is(err, errAgentMessageUnfinished) || agentsWalkReadMaxCount <= count {
			return first, err
		}
	}
}

// The first version of a message's path in repo and those above it, on from where the reads before came to, at most
// maxCount versions a read: errAgentMessageUnfinished where that was not enough, errAgentMessageWithheld where evs's
// answers do not reach it, ErrEvsPathAbsent where evs shows nothing.
func (self *agentsWalks) readMessage(ctx context.Context, repo AgentsRepoAccess, repoId Id, path string, maxCount int) (*EvsHistoryVersion, []*EvsHistoryVersion, error) {
	key := agentPathKey{repoId: repoId, path: path}
	held := func() *agentMessageWalk {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.messages[key]
	}()
	heldNewest := (*EvsHistoryVersion)(nil)
	if held != nil {
		heldNewest = held.newest
	}
	below := agentPathWalk{path: path}
	above, isMet, err := below.above(ctx, repo, heldNewest, maxCount)
	if err != nil {
		return nil, nil, agentMessageWalkError(err)
	}
	walk := &agentMessageWalk{below: below}
	if isMet {
		copied := *held
		walk = &copied
		walk.later = slices.Concat(above, walk.later)
	} else {
		walk.first = above[len(above)-1]
		walk.later = above[:len(above)-1]
	}
	if 0 < len(above) {
		walk.newest = above[0]
	}
	for count := 0; !walk.isDown && !walk.below.isAtStart() && count < maxCount; count += 1 {
		version, err := walk.below.next(ctx, repo)
		if err != nil {
			return nil, nil, agentMessageWalkError(err)
		}
		if version == nil {
			walk.isDown = true
			break
		}
		walk.later, walk.first = append(walk.later, walk.first), version
	}
	walk.isDown = walk.isDown || walk.below.isAtStart()
	walk.later = slices.Clip(walk.later[:min(len(walk.later), maxCount)])
	if held != nil || !walk.isDown {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		agentsWalkKeep(self.messages, key, walk)
	}
	if !walk.isDown {
		return nil, nil, fmt.Errorf("%w: %s", errAgentMessageUnfinished, path)
	}
	return walk.first, walk.later, nil
}

// A path walk's error as a message's reader takes it.
func agentMessageWalkError(err error) error {
	switch {
	case errors.Is(err, ErrAgentCardUnfinished):
		return errAgentMessageUnfinished
	case errors.Is(err, ErrAgentCardWithheld):
		return errAgentMessageWithheld
	}
	return err
}
