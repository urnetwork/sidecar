//go:build !ios_extension && !sidecar_http

// Cross-member messages (DESIGN-COMPUTE §20.7's cross member, trust and loops rows, §16.2's agent row, §20.4, R-SKILL-7,
// D-SKILL-3, D-SKILL-11, D-SKILL-12, IC-12, I-9; SKILL-M13-01): a sender outside an agent's member, which only deposits
// into an agent repo (§16.2), writes its message by deposit, and the recipient's sidecar ingests it into the inbox.
//
//	send      a message to another member's agent (AgentSendArgs.ToAddress, or a reply in a thread whose other side is
//	          one) goes by EvsRepo.Deposit into the recipient's agent repo, which the log binds to its member under the
//	          keyed label of its name (QD-1434), and the same bytes, create-only, into inbox/<thread>/<id>.json of the
//	          sender's own agent repo: the sender cannot read the recipient's dir back, so its own repo holds its side of
//	          the thread, where the replies land by deposit and its lease is (§20.7's cross member row). The outbox keeps
//	          the message until both land, the deposit first (agents_outbox.go)
//	ingest    AgentsClient.IngestDeposits reads each depositor's deposits in the agent repos this sidecar ingests, in
//	          version order, and writes each one that is a message for that repo's agent at inbox/<thread>/<id>.json:
//	          its bytes as deposited, create-only, through the inbox guard's grant, its push tainted, bound to no agent and
//	          marked outside (EvsPathWrite.Outside), so no reader ever takes it as the member's person or an untainted
//	          run of theirs; then one CONSUME a depositor of what settled. A message already at its path with its bytes
//	          settles as landed; another's there gives the id up, alarmed id_reuse
//	judge     a deposit is ingested only where (i) its depositor may deposit there at this device's state
//	          (AgentsAuthority.DepositAllowed: the implicit document's rule in a personal network, a Team's rules, a tagged
//	          subject only where a rule names it, Q-HARN-9), else alarmed depositor_kind; (ii) it is one message whose
//	          bytes read, never a support notice, so its path is inbox/<thread>/<id>.json, else alarmed path_rule: a
//	          deposit is a message of a thread or nothing; (iii) its from is its depositor, an agent's sidecar_id the
//	          deposit's signer, its member the one the config gives the signer and its repo that member's agent repo
//	          labeled with its name, a person's member one the config consents the signer, an untagged device, for, else
//	          alarmed bad_entry; (iv) its to names this repo's agent, its member, its name by the repo's label and this
//	          repo, else alarmed path_rule. A refused deposit is consumed unrecorded, never written
//	read      a message version an ingest wrote (its push tainted and bound to no agent, signed by a sidecar of the
//	          repo's member that is not from's sidecar, in an agent repo of the member) is judged by its ingester's word
//	          for its depositor (AgentMessageTrust.Deposited): untrusted, always, since every message across members
//	          taints its reader and a same-member depositor, a tagged sidecar its member sponsors with no share, is no
//	          untagged device's untainted run; its sender from's sidecar and member where the config gives that sidecar to
//	          that member, its name and repo the cards' within the member and the label's across members. A deposit
//	          push seals no agent provenance (evs_deposit.go seals an empty one), so from.agent_id stays the depositor's
//	          word and Sender.AgentId nil
//	watch     AgentsClient.WatchDeposits leases each repo it ingests whole, every ref a deposit ref among them, and
//	          ingests at each change, at most once a WatchPassMinInterval. Each device runs one for the agents it hosts and
//	          the person's me (agents_upkeep.go) while somebody else is in the network; the ingest's own write fires the inbox's lease,
//	          so the delivery (agents_deliver.go) hands the message on
//
// On the compute legs. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"sync"
)

var (
	// The repo takes no deposit from this sidecar, or this host reaches no deposit ref of it.
	ErrAgentsDepositsUnavailable = errors.New("agents: this host cannot deposit into or ingest from that repo")
	// The recipient in another member is not an agent repo of that member labeled with its name: nothing was sent.
	ErrAgentAddressUnverified = errors.New("agents: the recipient's repo is not that member's agent repo of that name")
	// The sender has no agent repo of its own for the replies to come back to, as a tagged sidecar's agent with none.
	ErrAgentNoOwnRepo = errors.New("agents: the sender has no agent repo of its own for a reply to come back to")
)

// What a repo is deposited into and ingested from: EvsRepo's deposits.
type agentsDepositRepo interface {
	Deposit(ctx context.Context, args *EvsDepositArgs) (*EvsDepositResult, error)
	ReadDeposits(ctx context.Context, depositorId Id, afterVersion uint64, visit func(deposit *EvsDeposit, body io.Reader) error) error
	Consume(ctx context.Context, args *EvsConsumeArgs) (*EvsConsumeResult, error)
}

var _ agentsDepositRepo = (*EvsRepo)(nil)

// What lists a repo's depositors: an EvsRepo's refs listing (mailIngestEvsRepo.Depositors), or a test's.
type agentsDepositorLister interface {
	Depositors(ctx context.Context) ([]Id, error)
}

// The sidecars holding a deposit ref in repo, in id order.
func agentsDepositors(ctx context.Context, repo AgentsRepoAccess) ([]Id, error) {
	switch repo := repo.(type) {
	case *EvsRepo:
		return (&mailIngestEvsRepo{repo: repo}).Depositors(ctx)
	case agentsDepositorLister:
		return repo.Depositors(ctx)
	}
	return nil, ErrAgentsDepositsUnavailable
}

// Deposits data, one message's bytes, into repoId, an agent repo this sidecar only deposits into.
func (self *AgentsClient) depositMessage(ctx context.Context, repoId Id, data []byte) error {
	repo := self.args.Repo(repoId)
	if repo == nil {
		return ErrAgentsDepositsUnavailable
	}
	deposits, ok := repo.(agentsDepositRepo)
	if !ok {
		return ErrAgentsDepositsUnavailable
	}
	_, err := deposits.Deposit(ctx, &EvsDepositArgs{Body: bytes.NewReader(data), Size: int64(len(data))})
	return err
}

// The keyed label check of a pass: K_label read once, at the first check, and every check after it on the same key.
// A pass that derives no key confirms no label.
func (self *AgentsClient) labeler(ctx context.Context, place *agentsPlace) func(memberId Id, name AgentName, repoId Id) bool {
	var key *AgentRepoLabelKey
	read := false
	return func(memberId Id, name AgentName, repoId Id) bool {
		if !read {
			read = true
			if self.args.LabelKey != nil {
				if derived, err := self.args.LabelKey(ctx); err == nil {
					key = derived
				}
			}
		}
		if key == nil || memberId == (Id{}) || repoId == (Id{}) {
			return false
		}
		return place.authority.MemberAgentRepoLabeled(memberId, repoId, key.Mac(name))
	}
}

// Whether address names an agent repo of its member labeled with its name: what a send across members is held to
// before anything is written (ErrAgentAddressUnverified otherwise).
func (self *AgentsClient) checkAddress(ctx context.Context, place *agentsPlace, address *AgentAddress) error {
	if address == nil || address.MemberId == (Id{}) || address.RepoId == (Id{}) {
		return fmt.Errorf("%w: an address names its member and repo", ErrAgentAddressUnverified)
	}
	if _, err := ParseAgentName(string(address.Name), self.settings); err != nil {
		return err
	}
	if !self.labeler(ctx, place)(address.MemberId, address.Name, address.RepoId) {
		return ErrAgentAddressUnverified
	}
	return nil
}

// What an ingest reads.
type AgentIngestArgs struct {
	// The agents whose own repos this sidecar ingests, by name: the agents it hosts. A child with no repo of its own
	// has none.
	Agents []AgentName
	// Every agent this sidecar hosts, by the standing cards that name it, in place of naming each.
	Own bool
	// The person's me's repo too, from an untagged consented device of the member.
	Me bool
}

// What an ingest did.
type AgentIngestResult struct {
	// Messages written into an inbox, and ones found there already with their bytes.
	Ingested int
	Landed   int
	// Deposits consumed unrecorded, each alarmed.
	Refused int
	// Deposits left standing for a later pass: ones that did not open, and ones past a pass's bounds.
	Left int
}

// A read cut short at a pass's bound, the rest left for the next.
var errAgentsIngestBound = errors.New("agents: the ingest's bound for one pass")

// Ingests every deposit standing in the repos args names (see the file header's ingest and judge rows): each named
// agent's own repo, where this sidecar is its agent's or an untagged consented device of the member, and the person's
// me's where Me. A repo this host reaches no deposit ref of is passed over.
func (self *AgentsClient) IngestDeposits(ctx context.Context, args *AgentIngestArgs) (*AgentIngestResult, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: an ingest names its agents", errInvalidSettings)
	}
	place, err := self.placeWithRepo()
	if err != nil {
		return nil, err
	}
	repoIds, err := self.ingestRepos(ctx, place, args)
	if err != nil {
		return nil, err
	}
	result := &AgentIngestResult{}
	labeled := self.labeler(ctx, place)
	var firstErr error
	for _, repoId := range repoIds {
		if err := self.ingestRepo(ctx, place, repoId, labeled, result); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return result, firstErr
}

// The repos args names that this sidecar ingests: see IngestDeposits.
func (self *AgentsClient) ingestRepos(ctx context.Context, place *agentsPlace, args *AgentIngestArgs) ([]Id, error) {
	untagged := place.authority.UntaggedConsented(place.sidecarId, place.memberId)
	repoIds := []Id{}
	add := func(card *AgentCard) {
		repoId := card.AgentRepo
		if repoId == (Id{}) || !place.authority.MemberAgentRepo(place.memberId, repoId) {
			return
		}
		for _, held := range repoIds {
			if held == repoId {
				return
			}
		}
		repoIds = append(repoIds, repoId)
	}
	for _, name := range args.Agents {
		read, err := self.readCard(ctx, place, name)
		if err != nil {
			return nil, err
		}
		if read.Card == nil || read.Card.Person() || (read.Card.SidecarId != place.sidecarId && !untagged) {
			continue
		}
		add(read.Card)
	}
	if args.Own || args.Me && untagged {
		views, err := self.Cards(ctx, false)
		if err != nil {
			return nil, err
		}
		for _, view := range views {
			if view.Card.Person() && args.Me && untagged || !view.Card.Person() && args.Own && view.Card.SidecarId == place.sidecarId {
				add(view.Card)
			}
		}
	}
	return repoIds, nil
}

// Whether anybody could deposit into this member's agent repos: the member has agents, and the network a sidecar that is
// no untagged device of theirs. Where there is none a watch would lease and read for nothing.
func (self *AgentsClient) takesDeposits() (bool, error) {
	place, err := self.placeWithRepo()
	if err != nil {
		return false, err
	}
	depositors, ok := place.authority.(agentsDepositorsAuthority)
	return !ok || depositors.anyDepositor(place.memberId), nil
}

// What a state says of a network's depositors at once. An authority without it is taken to have some.
type agentsDepositorsAuthority interface {
	// Whether a standing sidecar is no untagged device of memberId. Who may deposit where is DepositAllowed's to say.
	anyDepositor(memberId Id) bool
}

// See agentsDepositorsAuthority.
func (self *agentsStateAuthority) anyDepositor(memberId Id) bool {
	for sidecarId, row := range self.state.sidecars {
		if row.GetRevokedAt() == 0 && !self.UntaggedConsented(sidecarId, memberId) {
			return true
		}
	}
	return false
}

// One repo's depositors, each one's standing deposits ingested and its settled ones consumed, at most
// IngestDepositorMaxCount depositors a pass.
func (self *AgentsClient) ingestRepo(ctx context.Context, place *agentsPlace, repoId Id, labeled func(Id, AgentName, Id) bool,
	result *AgentIngestResult) error {
	repo := self.args.Repo(repoId)
	if repo == nil {
		return nil
	}
	deposits, ok := repo.(agentsDepositRepo)
	if !ok {
		return nil
	}
	depositorIds, err := agentsDepositors(ctx, repo)
	if errors.Is(err, ErrAgentsDepositsUnavailable) {
		return nil
	}
	if err != nil {
		return err
	}
	var firstErr error
	for i, depositorId := range depositorIds {
		if self.settings.IngestDepositorMaxCount <= i {
			// the rest at the next pass
			result.Left += 1
			break
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := self.ingestDepositor(ctx, place, repoId, repo, deposits, depositorId, labeled, result); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// One depositor's ref in repoId: each standing deposit judged and settled, at most IngestDepositMaxCount a pass, then
// one CONSUME of those that settled, with the highest version below which nothing is left.
func (self *AgentsClient) ingestDepositor(ctx context.Context, place *agentsPlace, repoId Id, repo AgentsRepoAccess,
	deposits agentsDepositRepo, depositorId Id, labeled func(Id, AgentName, Id) bool, result *AgentIngestResult) error {
	settledIds := []EvsToken{}
	consumedThrough := uint64(0)
	anyLeft := false
	seen := func(deposit *EvsDeposit, settled bool) {
		if !settled {
			anyLeft = true
			result.Left += 1
			return
		}
		settledIds = append(settledIds, deposit.EntryId)
		if !anyLeft {
			consumedThrough = max(consumedThrough, deposit.Version)
		}
	}
	afterVersion := uint64(0)
	count := 0
	var readErr error
	for {
		readErr = deposits.ReadDeposits(ctx, depositorId, afterVersion, func(deposit *EvsDeposit, body io.Reader) error {
			if self.settings.IngestDepositMaxCount <= count {
				return errAgentsIngestBound
			}
			count += 1
			settled, err := self.ingestDeposit(ctx, place, repoId, repo, depositorId, deposit, body, labeled, result)
			if err != nil {
				return err
			}
			afterVersion = max(afterVersion, deposit.Version)
			seen(deposit, settled)
			return nil
		})
		var openError *EvsDepositOpenError
		if !errors.As(readErr, &openError) || openError.Deposit == nil || openError.Deposit.Version <= afterVersion || ctx.Err() != nil {
			break
		}
		if !errors.Is(openError.Err, ErrEvsSealInvalid) && !errors.Is(openError.Err, ErrEvsObjectMissing) &&
			!errors.Is(openError.Err, ErrEvsEntryRefused) {
			// a transport's failure, among others: the read stops here
			break
		}
		// a deposit whose slot or key is gone stands, alarmed, and the read goes on past it
		self.alarmSidecar(repoId, depositorId, SidecarRecordAlarmBadEntry)
		afterVersion = openError.Deposit.Version
		seen(openError.Deposit, false)
		readErr = nil
	}
	if errors.Is(readErr, errAgentsIngestBound) {
		readErr = nil
		result.Left += 1
	}
	if 0 < len(settledIds) {
		testHookBarrier("agents_deposit.consume.before", "")
		_, err := deposits.Consume(ctx, &EvsConsumeArgs{
			DepositRefId: EvsDepositRefId(repoId, depositorId), EntryIds: settledIds, ConsumedThrough: consumedThrough,
		})
		testHookBarrier("agents_deposit.consume.after", "")
		if err != nil && !IsEvsDepositConsumed(err) {
			return err
		}
	}
	return readErr
}

// Raises record_alarm reason on repoId naming sidecarId: a deposit refused or one that did not open.
func (self *AgentsClient) alarmSidecar(repoId Id, sidecarId Id, reason SidecarRecordAlarm) {
	if self.args.Alarm == nil {
		return
	}
	signerId := sidecarId
	self.args.Alarm(&RecordAlarm{Reason: reason, LogId: repoId, SidecarId: &signerId})
}

// One deposit judged and, where it is a message for repoId's agent, written (see the file header's ingest and judge
// rows). Answers whether it settled, written, found written or refused for good; an error stops the depositor's read.
func (self *AgentsClient) ingestDeposit(ctx context.Context, place *agentsPlace, repoId Id, repo AgentsRepoAccess, depositorId Id,
	deposit *EvsDeposit, body io.Reader, labeled func(Id, AgentName, Id) bool, result *AgentIngestResult) (bool, error) {
	refuse := func(reason SidecarRecordAlarm) (bool, error) {
		self.alarmSidecar(repoId, depositorId, reason)
		result.Refused += 1
		return true, nil
	}
	data, err := io.ReadAll(io.LimitReader(body, int64(self.settings.MessageMaxByteCount)+1))
	if err != nil {
		return false, err
	}
	if deposit.SignerSidecarId != depositorId {
		// a deposit ref takes only its depositor's own deposits
		return refuse(SidecarRecordAlarmBadEntry)
	}
	if !place.authority.DepositAllowed(repoId, depositorId, self.clock.Now()) {
		return refuse(SidecarRecordAlarmDepositorKind)
	}
	if self.settings.MessageMaxByteCount < len(data) {
		return refuse(SidecarRecordAlarmPathRule)
	}
	message, err := ParseAgentMessage(data, self.settings)
	if err != nil || message.Kind == AgentMessageKindSupport || message.Kind == AgentMessageKindRun || message.From.Support {
		// no message of a thread: a deposit anywhere but inbox/<thread>/
		return refuse(SidecarRecordAlarmPathRule)
	}
	if !agentsDepositFromHolds(place.authority, message, depositorId, labeled) {
		return refuse(SidecarRecordAlarmBadEntry)
	}
	to := message.To
	if to == nil || to.MemberId != place.memberId || to.RepoId != repoId || !labeled(place.memberId, to.Name, repoId) {
		return refuse(SidecarRecordAlarmPathRule)
	}
	path := message.Path()
	zero := uint64(0)
	testHookBarrier("agents_deposit.ingest.before", "")
	_, err = repo.WritePaths(ctx, &EvsWritePathsArgs{
		Writes: []*EvsPathWrite{{
			Path: path, Content: bytes.NewReader(data), IfVersion: &zero, Outside: true,
			inboxMessage: &evsInboxMessageGrant{path: path},
		}},
		// outside content, bound to no agent: no reader takes it as the member's person or an untainted run of theirs
		Tainted: true,
	})
	testHookBarrier("agents_deposit.ingest.after", "")
	switch {
	case err == nil:
		self.noteManagementDeposit(repoId, depositorId, message, data)
		result.Ingested += 1
		return true, nil
	case agentsWriteConflict(err):
		first, readErr := self.readWholeMessageFirst(ctx, repoId, repo, path)
		switch {
		case readErr == nil && bytes.Equal(first.data, data):
			// this message, written before: another device's ingest, or this one's before a crash
			result.Landed += 1
			return true, nil
		case readErr != nil && !errors.Is(readErr, errAgentMessageWithheld) && !errors.Is(readErr, ErrEvsPathAbsent):
			return false, readErr
		}
		// another message holds its id: given up, nothing written over it
		return refuse(SidecarRecordAlarmIdReuse)
	case errors.Is(err, ErrEvsInboxMessagesOnly):
		return refuse(SidecarRecordAlarmPathRule)
	}
	return false, err
}

// Whether message's from is its depositor's (see the file header's judge row, (iii)).
func agentsDepositFromHolds(authority AgentsAuthority, message *AgentMessage, depositorId Id, labeled func(Id, AgentName, Id) bool) bool {
	from := &message.From
	if from.Person {
		return authority.UntaggedConsented(depositorId, from.MemberId)
	}
	depositorMember, found := authority.MemberOf(depositorId)
	return found && depositorMember == from.MemberId && from.SidecarId == depositorId && labeled(from.MemberId, from.Name, from.RepoId)
}

// Whether a message version is an ingest's (see the file header's read row): its push tainted and bound to no agent,
// signed by a sidecar of the reader's member that is not from's own sidecar, in an agent repo of that member.
func agentMessageIngested(authority AgentsAuthority, memberId Id, repoId Id, message *AgentMessage, signer Id, provenance *EvsPushProvenance) bool {
	if provenance == nil || !provenance.Tainted || provenance.AgentId != nil || provenance.Refused || provenance.Imported {
		return false
	}
	from := &message.From
	if from.Support || (!from.Person && from.SidecarId == signer) || !authority.MemberAgentRepo(memberId, repoId) {
		return false
	}
	signerMember, found := authority.MemberOf(signer)
	return found && signerMember == memberId
}

// The verdict on a message an ingest wrote (see the file header's read row): untrusted, its sender its depositor as
// the config and the cards or the label confirm it.
func (self *agentMessageJudge) judgeDeposited(message *AgentMessage) *AgentMessageTrust {
	trust := &AgentMessageTrust{Class: AgentMessageTrustUntrusted, Deposited: true}
	from := &message.From
	if from.Person {
		// the ingester held its depositor to an untagged device the config consents for from's member
		trust.Sender.MemberId = from.MemberId
		trust.FromVerified = from.MemberId != (Id{})
		return trust
	}
	trust.Sender.SidecarId = from.SidecarId
	sidecarMember, found := self.authority.MemberOf(from.SidecarId)
	if found {
		trust.Sender.MemberId = sidecarMember
	}
	if !found || sidecarMember != from.MemberId {
		return trust
	}
	repoHolds := false
	if from.MemberId == self.memberId {
		if self.card != nil {
			if card := self.card(from.Name); card != nil && !card.Person() && card.SidecarId == from.SidecarId && card.AgentId == from.AgentId {
				repoHolds = card.AgentRepo == from.RepoId
			}
		}
	} else if self.labeled != nil {
		repoHolds = self.labeled(from.MemberId, from.Name, from.RepoId)
	}
	if repoHolds {
		trust.Sender.Name, trust.Sender.RepoId = from.Name, from.RepoId
		trust.FromVerified = true
	}
	return trust
}

// The address a deposited or another member's verified message's sender is answered at: its member, name and repo.
func (self *AgentMessageTrust) senderAddress() *AgentAddress {
	if !self.FromVerified || self.Sender.Name == "" || self.Sender.RepoId == (Id{}) {
		return nil
	}
	return &AgentAddress{MemberId: self.Sender.MemberId, Name: self.Sender.Name, RepoId: self.Sender.RepoId}
}

// What a deposit watch ingests.
type AgentDepositWatchArgs struct {
	// The ingest's repos, read at each pass.
	Ingest *AgentIngestArgs
	// Called after each pass with its error: a test's. Nil for none.
	Passed func(result *AgentIngestResult, err error)
}

// One deposit watch: see the file header's watch row. Close ends it.
type AgentDepositWatch struct {
	client *AgentsClient
	args   *AgentDepositWatchArgs
	ctx    context.Context
	cancel context.CancelFunc
	wake   chan struct{}
	done   chan struct{}

	stateLock     sync.Mutex
	subscriptions map[Id]*EvsSubscription
}

// Starts a deposit watch over args, its first pass at once.
func (self *AgentsClient) WatchDeposits(ctx context.Context, args *AgentDepositWatchArgs) (*AgentDepositWatch, error) {
	if args == nil || args.Ingest == nil {
		return nil, fmt.Errorf("%w: a deposit watch's repos", errInvalidSettings)
	}
	if _, err := self.placeWithRepo(); err != nil {
		return nil, err
	}
	watchCtx, cancel := context.WithCancel(context.Background())
	watch := &AgentDepositWatch{client: self, args: args, ctx: watchCtx, cancel: cancel, wake: make(chan struct{}, 1),
		done: make(chan struct{}), subscriptions: map[Id]*EvsSubscription{}}
	watch.signal()
	go watch.run()
	return watch, nil
}

// Ends the watch and its leases, waiting for its goroutine.
func (self *AgentDepositWatch) Close() {
	self.cancel()
	<-self.done
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for repoId, subscription := range self.subscriptions {
		subscription.Close()
		delete(self.subscriptions, repoId)
	}
}

// Ingests again now.
func (self *AgentDepositWatch) Poke() {
	self.signal()
}

// Wakes the goroutine without waiting.
func (self *AgentDepositWatch) signal() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// The watch's rounds, as AgentInboxWatch's: a pass at each signal, at most once a WatchPassMinInterval, WatchRetryWait
// after a failure, none once the watch has ended.
func (self *AgentDepositWatch) run() {
	defer close(self.done)
	settings := self.client.settings
	for self.ctx.Err() == nil {
		select {
		case <-self.ctx.Done():
		case <-self.wake:
		}
		if self.ctx.Err() != nil {
			return
		}
		result, err := self.pass()
		if self.args.Passed != nil {
			self.args.Passed(result, err)
		}
		if self.ctx.Err() != nil {
			return
		}
		wait := settings.WatchPassMinInterval
		if err != nil {
			wait = settings.WatchRetryWait
			self.signal()
		}
		if 0 < wait {
			paused := make(chan struct{})
			stop := self.client.clock.AfterFunc(wait, func() { close(paused) })
			select {
			case <-self.ctx.Done():
			case <-paused:
			}
			stop()
		}
	}
}

// One pass: each repo leased whole, then ingested.
func (self *AgentDepositWatch) pass() (*AgentIngestResult, error) {
	place, err := self.client.placeWithRepo()
	if err != nil {
		return nil, err
	}
	repoIds, err := self.client.ingestRepos(self.ctx, place, self.args.Ingest)
	if err != nil {
		return nil, err
	}
	if self.args.Ingest.Own {
		// an agent that starts while this watches has a card first
		self.lease(place.agentsRepoId, agentCardDirectory)
	}
	for _, repoId := range repoIds {
		self.lease(repoId)
	}
	testHookBarrier("agents_deposit.pass.before", place.sidecarId.String())
	return self.client.IngestDeposits(self.ctx, self.args.Ingest)
}

// Leases repoId once, whole, every ref, where paths names none: a deposit ref's change signals the watch.
func (self *AgentDepositWatch) lease(repoId Id, paths ...string) {
	self.stateLock.Lock()
	_, leased := self.subscriptions[repoId]
	self.stateLock.Unlock()
	if leased {
		return
	}
	repo := self.client.args.Repo(repoId)
	subscriber, ok := repo.(agentsRepoSubscriber)
	if repo == nil || !ok {
		return
	}
	subscription, err := subscriber.Subscribe(self.ctx, &EvsSubscribeArgs{Paths: paths, Changes: func(change *EvsRepoChange) { self.signal() }})
	if err != nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.subscriptions[repoId] != nil || self.ctx.Err() != nil {
		subscription.Close()
		return
	}
	self.subscriptions[repoId] = subscription
}

// The existing durable person envelope identifies a member, not a device.
// Remember one locally verified deposit during a live SSH exchange only.
// Replayed writes and a preexisting file never create this proof.
type agentsManagementDeposit struct {
	client *AgentsClient
	peer   Id
	repo   Id
	path   string
	digest [sha256.Size]byte
}

// Open before watching the recipient. The peer is the transport's verified device.
func (self *AgentsClient) receiveManagementDeposit(peer Id) *agentsManagementDeposit {
	proof := &agentsManagementDeposit{client: self, peer: peer}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.managementDeposits == nil {
		self.managementDeposits = map[*agentsManagementDeposit]bool{}
	}
	self.managementDeposits[proof] = true
	return proof
}

// Forget the transient witness at link closure.
func (self *agentsManagementDeposit) close() {
	if self == nil {
		return
	}
	self.client.stateLock.Lock()
	defer self.client.stateLock.Unlock()
	delete(self.client.managementDeposits, self)
	self.forgetWithLock()
}

// Clear on use, including on a change in the currently authorized command.
func (self *agentsManagementDeposit) clear() {
	if self == nil {
		return
	}
	self.client.stateLock.Lock()
	defer self.client.stateLock.Unlock()
	self.forgetWithLock()
}

// Discard all stored references to an ingested message.
func (self *agentsManagementDeposit) forgetWithLock() {
	self.repo = Id{}
	self.path = ""
	self.digest = [sha256.Size]byte{}
}

// The ingester calls this only on the first successful create, after
// checking the depositor, recipient, provenance and path.
func (self *AgentsClient) noteManagementDeposit(repo, signer Id, message *AgentMessage, data []byte) {
	if !agentManagementSubject(message.Subject) || !message.From.Person {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for proof := range self.managementDeposits {
		if proof.peer == signer {
			proof.repo = repo
			proof.path = message.Path()
			proof.digest = sha256.Sum256(data)
		}
	}
}

// A locator permits a read, never an instruction.
func (self *agentsManagementDeposit) matchesLocation(repo Id, path string) bool {
	if self == nil {
		return false
	}
	self.client.stateLock.Lock()
	defer self.client.stateLock.Unlock()
	return self.client.managementDeposits[self] && repo != (Id{}) && self.repo == repo && self.path == path
}

// Verify the entire canonical envelope against the exact signed deposit.
func (self *agentsManagementDeposit) holds(repo Id, message *AgentMessage, settings *SkillSettings) bool {
	if self == nil {
		return false
	}
	data, err := EncodeAgentMessage(message, settings)
	if err != nil {
		return false
	}
	self.client.stateLock.Lock()
	defer self.client.stateLock.Unlock()
	return self.client.managementDeposits[self] && self.repo == repo && self.path == message.Path() && self.digest == sha256.Sum256(data)
}
