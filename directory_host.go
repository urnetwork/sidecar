//go:build !ios_extension && !sidecar_http

// The team directory's composition (§16.11; RECORD-M6-13 to M6-20): what a daemon (FollowDirectory), or the follower of
// an app's own core that acts for its person (SidecarConfigFollower.hostDirectory), binds this Sidecar's one directory
// client to once the network's log stands. The sidecar_http leg composes its own read_only client beside its page. A
// team's first directory is filed by each device's evs component (team_repos.go).
//
//	switch     nothing is hosted or bound while SidecarDirectorySettings.AccessRequests is off
//	reads      the directory's cards and streams over the network's evs client, judged at the follower's newest
//	           verified state, and unavailable at a fork or once the host is gone
//	runs       a daemon and an app's own core sync on §16.11's cadence, with the erasure runner and the removal cleanup
//	           beside it. On a phone that a wake alone lets run the sync reads, and writes nothing (Sidecar.onlyWoken).
//	           A host with no loop syncs before a person's ask (DirectoryClient.syncForAsk), and to go on with a
//	           decision its person made: once a grant posted again is answered (goOnAfterGrant), and at its start
//	person     a person's own ask, a decision and a cancel are refused to a tool's and a program's call
//	           (directoryPersonCall)
//	endorse    an agent's request, or a tagged sidecar's, passes §5.4's gate (endorseAccessRequest): the answer is
//	           approval_pending until the member decides, and the agent asks again. A worker's action seals its ports
//	           afresh each time, so the ask is matched to the action already filed for its run by what the two open to.
//	           One decision endorses one request (DirectoryEndorsed.Once), and the same access asked for once that has
//	           ended takes another (DirectoryEndorsement.Ended)
//	decide     a repo's RepoGrant, or its owner's EvsShare, is signed as an act a person confirmed and filed as every
//	           signed statement is, the same bytes again after a lost answer; a worker's ApprovalDecision is signed as
//	           an approver's (record_approval_decide.go), for exactly the grant's own subject and end, which the
//	           decision's payload_sha256 fixes. The presence check is the caller's (DirectoryDecideArgs.Check): the one
//	           the log asks, and in a browser one always. A repo an admin of the network took back from its subject is
//	           given again by such an admin alone
//	reach      an approver decides the bridge_forward grant itself (§8.8), its rule found at filing, so the requester
//	           files one GrantActivate under the approval's grant_id and a repeat finds it in the log. No grant kind
//	           opens a socket, so a socket's request finds no approver and is refused before anybody is asked
//	receipt    a repo approval is taken once the log holds the statement of that hash at that position, and each
//	           decision entry is copied into the member's vault
//	worker     a daemon's item lists what this sidecar serves now: its application sockets, its published hosts and the
//	           TCP ports its active bridge maps answer
//
// Nothing here is a loop but the component's and FollowDirectory's wait. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The host's part of the directory client.
const directoryHostPartName = "host"

var (
	// No host composes the directory here now: its network's log or evs client is gone.
	ErrDirectoryHostUnavailable = errors.New("nothing hosts the directory here")
	// A reach approval for another subject or end than the grant its request carries, which the decision binds whole.
	ErrDirectoryReachTerms = errors.New("a reach approval is for the grant as the request names it")
	// A call by an agent's tool or by a program, which asks for no access as a person and decides on none.
	ErrDirectoryPersonOnly = errors.New("only a person asks for access or decides on it")
)

// What a host composes the directory over.
type DirectoryHostArgs struct {
	// The network's verified log, from its standing follower.
	Config *ConfigClient
	// The network's evs client, which reads and writes the directory.
	Evs *EvsClient
	// The device's requested grants, through which a worker's reach is asked and activated; nil asks for none.
	Grants *AclGrantFiler
	// The host's class: a daemon's announces a worker item where the team and the device turn it on. The zero value
	// binds no worker.
	Worker DirectoryWorkerHost
	// The bridge rules this sidecar filed, for the ports its worker item names; nil names none.
	Rules func(ctx context.Context) ([]*BridgeLedgerRule, error)
	// The harnesses installed here, by their identifiers; nil names none.
	Harnesses func() []string
	// Runs the sync loop, the erasure runner and the removal cleanup: a daemon's. Without it each ask syncs first.
	Sync bool
	// The requests' settings; nil takes the defaults.
	Settings *DirectoryRequestSettings
	// The erasure runner's, where Sync runs one; nil takes the defaults.
	Erasure *DirectoryErasureSettings

	// Grants for a host that starts before its follower has the rules its filer finds them by: nil as long as it has none
	grants func() *AclGrantFiler
	// whether Config still speaks for this device, nil for always: the directory reads as unavailable while it does not
	active func() bool
	// a browser: an approval takes the person's key though the log asks none of it, so that no script of a page gives a
	// repo away, and a browser without a key gives none
	keyed bool
}

// The filer of requested grants now, nil for none.
func (self *DirectoryHostArgs) grantFiler() *AclGrantFiler {
	if self.Grants == nil && self.grants != nil {
		return self.grants()
	}
	return self.Grants
}

// Has the poster of a grant tell this build's directory that it was answered.
func init() {
	directoryGrantAnswered = (*Sidecar).goOnAfterGrant
}

// Goes on with the directory decision that signed a grant, now that another post of it was answered. On its own: who
// posted may be a write of this directory, which the decision has to wait for. Nothing before this Sidecar runs or has a
// directory client, nor for a statement that grants no repo.
func (self *Sidecar) goOnAfterGrant(signed []byte) {
	envelope := &bridge.Signed{}
	if proto.Unmarshal(signed, envelope) != nil ||
		envelope.GetType() != uint32(bridge.SignedType_SIGNED_REPO_GRANT) && envelope.GetType() != uint32(bridge.SignedType_SIGNED_EVS_SHARE) {
		return
	}
	client := func() *DirectoryClient {
		self.records.stateLock.Lock()
		defer self.records.stateLock.Unlock()
		return self.records.directory
	}()
	ctx := self.ctx
	if client == nil || ctx == nil {
		return
	}
	go func() {
		if err := client.Requests().takeUpGrant(ctx, signed); err != nil && ctx.Err() == nil {
			self.log.Infof("[directory]a decision whose grant was answered waits for the next sync: %s", err)
		}
	}()
}

// The composition's seams, made once with the directory client, over whichever host stands now.
type directoryHost struct {
	sidecar *Sidecar
	client  *DirectoryClient
	args    atomic.Pointer[DirectoryHostArgs]
}

var (
	_ DirectoryStatements     = (*directoryHost)(nil)
	_ DirectoryReceipts       = (*directoryHost)(nil)
	_ DirectoryWorkerServices = (*directoryHost)(nil)
)

// Composes this Sidecar's directory over args until the answer is called: its evs and authorization state, its
// requests, its eraser and, for a daemon, its worker item and its sync loop. A second call replaces the first's args,
// and the first's answer then ends nothing of the second's. Nothing is hosted while
// SidecarDirectorySettings.AccessRequests is off.
func (self *Sidecar) HostDirectory(args *DirectoryHostArgs) (func(), error) {
	if args == nil || args.Config == nil || args.Evs == nil {
		return nil, fmt.Errorf("%w: it takes a verified log and an evs client", ErrDirectoryHostUnavailable)
	}
	if !self.settings.Directory.AccessRequests {
		return func() {}, nil
	}
	client, err := self.DirectoryClient()
	if err != nil {
		return nil, err
	}
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	cards, err := NewDirectoryEvsCards(&DirectoryEvsCardsArgs{Client: args.Evs})
	if err != nil {
		return nil, err
	}
	hosted := *args
	host := client.part(directoryHostPartName, func() any {
		return &directoryHost{sidecar: self, client: client}
	}).(*directoryHost)
	host.args.Store(&hosted)
	client.BindFormat2Gate(args.Evs.Format2Admitted)
	client.BindEraser(record.Eraser().Erase)
	client.setSyncOnAsk(!args.Sync)
	client.HoldUpkeep(func() (bool, <-chan struct{}) {
		_, changed := self.wakes.Get()
		return self.onlyWoken(), changed
	})
	self.BindDirectoryRequests(&DirectoryRequestsBinding{
		Person:     directoryPersonCall,
		Limits:     host.limits,
		Endorse:    host.endorse,
		Grant:      host.grant,
		Land:       record.Flush,
		Statements: host,
		Receipts:   host,
		Settings:   args.Settings,
	})
	// last of the seams, so a directory that reads also takes and answers requests
	client.Bind(cards, host.auth)
	if args.Worker != 0 {
		self.BindDirectoryWorker(args.Worker, host)
	}
	// the grant filer registers the same lookup for itself (AclGrantFiler.Register), which this one never displaces
	removeLookup := self.registerEffectLookup(SidecarActionAccessRequest, func(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
		return sidecarAccessRequestLookup(hosted.grantFiler())(ctx, canonical, effectKey)
	}, true)
	if removeLookup == nil {
		removeLookup = func() {}
	}
	removeComponent := func() {}
	if args.Sync {
		_, err := self.directoryErasureRunner(args.Erasure)
		if err == nil {
			_, err = self.DirectoryRemoval()
		}
		if err == nil {
			removeComponent, err = self.AddComponent(NewDirectoryComponent(client))
		}
		if err != nil {
			host.args.CompareAndSwap(&hosted, nil)
			removeLookup()
			return nil, err
		}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			host.args.CompareAndSwap(&hosted, nil)
			removeComponent()
			removeLookup()
		})
	}, nil
}

// Hosts the directory over args from the entry that first names one until ctx ends, and answers why it could not. A
// network with no team directory, a personal one or a team before its first, hosts none, and nothing is made for it.
func (self *Sidecar) FollowDirectory(ctx context.Context, args *DirectoryHostArgs) error {
	if args == nil || args.Config == nil {
		return fmt.Errorf("%w: it takes a verified log", ErrDirectoryHostUnavailable)
	}
	advanced := make(chan struct{}, 1)
	stop := args.Config.AddEntryCallback(func(entry *SidecarAuthorityEntry) {
		select {
		case advanced <- struct{}{}:
		default:
		}
	})
	defer stop()
	for {
		if _, named := NewDirectoryAuthView(args.Config.State()).Directory(); named {
			break
		}
		select {
		case <-ctx.Done():
			return nil
		case <-advanced:
		}
	}
	remove, err := self.HostDirectory(args)
	if err != nil {
		return err
	}
	defer remove()
	if !args.Sync {
		// a loop's first sync does this
		if err := self.resumeDirectoryDecisions(ctx); err != nil && ctx.Err() == nil {
			self.log.Infof("[directory]a decision made before this start waits for the next ask: %s", err)
		}
	}
	<-ctx.Done()
	return nil
}

// Hosts the network's directory over the follower's clients, in an app's own core that acts for its person. The answer
// ends it.
func (self *SidecarConfigFollower) hostDirectory(record *SidecarRecord, config *ConfigClient, evs *EvsClient) (func(), error) {
	return self.sidecar.HostDirectory(&DirectoryHostArgs{
		Config: config, Evs: evs, Sync: true, active: self.recordClientActive(config), keyed: harnessSavesInBrowser,
		grants: func() *AclGrantFiler {
			if engine := self.AclEngine(); engine != nil {
				return NewAclGrantFiler(self.sidecar, engine)
			}
			return nil
		},
	})
}

// Refuses a tool's and a program's call.
func directoryPersonCall(ctx context.Context) error {
	if _, called := HarnessCallFromContext(ctx); called || SidecarProgramCalls(ctx) {
		return ErrDirectoryPersonOnly
	}
	return nil
}

// Goes on with each decision that this device's last run left unfinished.
func (self *Sidecar) resumeDirectoryDecisions(ctx context.Context) error {
	client, err := self.DirectoryClient()
	if err != nil {
		return err
	}
	return client.Requests().takeUp(ctx, func(state *directoryDecideState) bool { return true })
}

// The host standing now, or why none does.
func (self *directoryHost) hosted() (*DirectoryHostArgs, error) {
	if args := self.args.Load(); args != nil {
		return args, nil
	}
	return nil, ErrDirectoryHostUnavailable
}

// The authorization state the directory reads by: the log's newest verified one, none at a fork.
func (self *directoryHost) auth() DirectoryAuthView {
	args, err := self.hosted()
	if err != nil || args.Config.Fork() != nil || args.active != nil && !args.active() {
		return NewDirectoryAuthView(nil)
	}
	return NewDirectoryAuthView(args.Config.State())
}

// GET /sidecar/limits over this sidecar's own api client.
func (self *directoryHost) limits(ctx context.Context) (*QuotaLimits, error) {
	if self.sidecar.sidecarApi == nil {
		return nil, ErrDirectoryHostUnavailable
	}
	return self.sidecar.sidecarApi.Limits(ctx)
}

// DirectoryEndorser over this sidecar's approval gate.
func (self *directoryHost) endorse(ctx context.Context, endorsement *DirectoryEndorsement) (*DirectoryEndorsed, error) {
	action := self.filedAccess(ctx, endorsement)
	outcome, err := self.sidecar.endorseAccessRequest(ctx, action, SidecarRiskNormal, SidecarRiskNormal,
		endorsement.RunId, endorsement.AgentId, endorsement.Decision, endorsement.Ended)
	if err != nil {
		return nil, err
	}
	channel, decisionSha256, ok := sidecarEndorsementOf(outcome)
	if !ok {
		return nil, fmt.Errorf("%w: the endorsement did not finish", ErrDirectoryRequestUnendorsed)
	}
	return &DirectoryEndorsed{Channel: channel, DecisionSha256: decisionSha256, Once: true}, nil
}

// The action the endorsement is asked with: the one this run and agent filed last for the same access, where its ports
// are sealed and so differ in their bytes at each ask, else the endorsement's own. One whose request has ended is not
// asked with again: the endorsement's own is sealed to those who decide now.
func (self *directoryHost) filedAccess(ctx context.Context, endorsement *DirectoryEndorsement) *StoredCanonicalAction {
	action := endorsement.Action
	if len(action.Action.GetSealedDetail()) == 0 {
		return action
	}
	gate, err := self.sidecar.ApprovalGate()
	if err != nil {
		return action
	}
	detail, err := self.sidecar.OpenActionDetail(action)
	if err != nil {
		return action
	}
	clearOf := func(stored *StoredCanonicalAction) *protocol.CanonicalAction {
		cleared := proto.Clone(stored.Action).(*protocol.CanonicalAction)
		cleared.SealedDetail = nil
		return cleared
	}
	asked := clearOf(action)
	for _, request := range gate.Inbox().filedRequests(SidecarActionAccessRequest, endorsement.RunId, endorsement.AgentId) {
		if !proto.Equal(clearOf(request.Action), asked) {
			continue
		}
		if filed, err := self.sidecar.OpenActionDetail(request.Action); err != nil || !proto.Equal(filed, detail) {
			continue
		}
		state, err := gate.args.Ledger.State(request.ApprovalId())
		if err != nil {
			return request.Action
		}
		actionId := request.Action.ActionId(request.ApprovalId())
		if approvalUseEnded(ctx, sidecarEndorsementEffect{ended: endorsement.Ended}, state.Outcome(actionId[:])) {
			return action
		}
		return request.Action
	}
	return action
}

// DirectoryRequestsBinding.Grant: the dial grant of a worker's asked ports, under the requests rule that takes it.
func (self *directoryHost) grant(ctx context.Context, access *DirectoryAccess) (*StoredCanonicalAction, error) {
	action, detail, err := DirectoryAccessAction(access)
	if err != nil || detail == nil {
		return nil, err
	}
	args, err := self.hosted()
	if err != nil {
		return nil, err
	}
	grants := args.grantFiler()
	if grants == nil {
		return nil, fmt.Errorf("%w: this host files no grant", ErrAclGrantFile)
	}
	return grants.Action(ctx, &protocol.CanonicalAction{Kind: uint32(SidecarActionForward)}, &AclGrantRequest{
		Subject:    access.Subject,
		GrantDst:   action.GetGrantDst(),
		GrantAllow: action.GetGrantAllow(),
		ExpiresMs:  access.ExpiresMillis,
		Detail:     detail,
	}, self.client.clock.Now())
}

// See DirectoryStatements: signed as the person's confirmed act and kept nowhere here.
func (self *directoryHost) SignRepoAccess(ctx context.Context, access *DirectoryRepoAccess) ([]byte, error) {
	args, err := self.hosted()
	if err != nil {
		return nil, err
	}
	act, err := self.sidecar.newAct(SidecarActConfirmed)
	if err != nil {
		return nil, err
	}
	act.keyed = args.keyed
	if state := args.Config.State(); state != nil && state.repoAccessBarred(access.RepoId, access.Subject, act.identity.SidecarId) {
		return nil, fmt.Errorf("%w: an admin of the network took it back, and gives it again", ErrDirectoryAccessNotGiven)
	}
	if access.OwnerBound {
		err = act.Add(bridge.SignedType_SIGNED_EVS_SHARE, &protocol.EvsShare{
			RepoId: access.RepoId.Bytes(), Subject: access.Subject.Bytes(), Expires: access.ExpiresMillis,
		})
	} else {
		err = act.Add(bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
			RepoId: access.RepoId.Bytes(), Subject: access.Subject.Bytes(), Role: protocol.RepoGrantRole(access.Role), Expires: access.ExpiresMillis,
		})
	}
	if err != nil {
		return nil, err
	}
	held, err := act.Hold(ctx, directoryDecideCheckOf(ctx))
	if err != nil {
		return nil, err
	}
	signed := held.Signed()
	if len(signed) != 1 {
		return nil, fmt.Errorf("%w: an act of one signed %d", ErrDirectoryStatementsUnbound, len(signed))
	}
	return signed[0], nil
}

// See DirectoryStatements. The statement is kept pending before it is posted, so a post whose answer was lost is made
// again with the same bytes, by this or by PostPendingStatements, and api answers both with the one entry. Until then
// it answers ErrSidecarActPending: the decision is made, and nobody is told that it was refused. So it does while the
// device that holds the network's store is away, where the pending statements keep no grant: the decision's own journal
// does, and files it at the first sync that finds the holder.
func (self *directoryHost) FileStatement(ctx context.Context, signed []byte) (uint64, error) {
	envelope := &bridge.Signed{}
	if err := proto.Unmarshal(signed, envelope); err != nil {
		return 0, fmt.Errorf("%w: a statement that does not parse", ErrDirectoryAccessNotGiven)
	}
	var header *bridge.StatementHeader
	switch envelope.GetType() {
	case uint32(bridge.SignedType_SIGNED_REPO_GRANT):
		statement := &protocol.RepoGrant{}
		if err := proto.Unmarshal(envelope.GetBody(), statement); err != nil {
			return 0, fmt.Errorf("%w: a grant that does not parse", ErrDirectoryAccessNotGiven)
		}
		header = statement.GetHeader()
	case uint32(bridge.SignedType_SIGNED_EVS_SHARE):
		statement := &protocol.EvsShare{}
		if err := proto.Unmarshal(envelope.GetBody(), statement); err != nil {
			return 0, fmt.Errorf("%w: a share that does not parse", ErrDirectoryAccessNotGiven)
		}
		header = statement.GetHeader()
	default:
		return 0, fmt.Errorf("%w: type %d grants no repo", ErrDirectoryAccessNotGiven, envelope.GetType())
	}
	pending := &sidecarPendingStatement{signed: bytes.Clone(signed), notAfterMs: header.GetNotAfterMs()}
	if args := self.args.Load(); args != nil {
		// one that landed while its answer was lost is not posted again
		if state := args.Config.State(); state != nil {
			if statementId, ok := pending.statementId(); ok {
				if position, held := state.ringFind(state.n+1, statementId); held {
					return position, nil
				}
			}
		}
	}
	if err := self.sidecar.keepPendingStatement(pending); err != nil {
		return 0, err
	}
	pin, err := self.sidecar.postPendingInOrder(ctx, pending)
	if offline, away := EvsHolderOfflineOf(err); away {
		return 0, fmt.Errorf("%w: %w", ErrSidecarActPending, offline)
	}
	if errors.Is(err, ErrSidecarActRefused) {
		position, readErr := self.landedAt(ctx, pending)
		switch {
		case readErr != nil:
			// the log may hold it all the same: the journal files it again, and is told then
			return 0, fmt.Errorf("%w: %w", ErrSidecarActPending, readErr)
		case position != 0:
			return position, nil
		}
		return 0, err
	}
	if err != nil {
		self.sidecar.retryPendingStatements()
		return 0, fmt.Errorf("%w: %w", ErrSidecarActPending, err)
	}
	return pin.GetVersion(), nil
}

// The id the log knows a pending statement by, false for bytes that do not parse.
func (self *sidecarPendingStatement) statementId() (statementId [sha256.Size]byte, ok bool) {
	id, err := self.id()
	if err != nil {
		return statementId, false
	}
	idBytes, err := hex.DecodeString(id)
	if err != nil || len(idBytes) != len(statementId) {
		return statementId, false
	}
	return [sha256.Size]byte(idBytes), true
}

// Where the log holds a statement that this device could post no more, 0 for nowhere: one that landed while its answer was
// lost is refused past its not_after, and is a grant all the same. A device that was away since knows the log only as far
// as it has read it, so one it does not know of is looked for at the log's end, and a log that can't be read that far is an
// error, never a no.
func (self *directoryHost) landedAt(ctx context.Context, pending *sidecarPendingStatement) (uint64, error) {
	authority := self.sidecar.authority()
	statements, ok := authority.(SidecarStatementAuthority)
	if !ok {
		return 0, nil
	}
	statementId, ok := pending.statementId()
	if !ok {
		return 0, nil
	}
	if position, held := statements.StatementPosition(statementId[:]); held {
		return position, nil
	}
	if follower, ok := authority.(interface {
		newestState(ctx context.Context) (*ConfigState, error)
	}); ok {
		if _, err := follower.newestState(ctx); err != nil {
			return 0, err
		}
	}
	position, _ := statements.StatementPosition(statementId[:])
	return position, nil
}

// See DirectoryStatements: this device's approval of the grant the request carries, on channel device, or presence for
// a request of its own.
func (self *directoryHost) SignReachDecision(ctx context.Context, request *StoredApprovalRequest, subject Id, expiresMillis int64) ([]byte, error) {
	action := request.Action.Action
	if !bytes.Equal(action.GetSubject(), subject.Bytes()) || action.GetExpiresMillis() != expiresMillis {
		return nil, ErrDirectoryReachTerms
	}
	approver, err := self.sidecar.ApprovalApprover()
	if err != nil {
		return nil, err
	}
	authority, identity, own, err := approver.standing()
	if err != nil {
		return nil, err
	}
	channel, _ := approverChannel(ApprovalHostDaemon, request, identity, own)
	if channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_UNSPECIFIED {
		return nil, fmt.Errorf("%w: the request's approvers do not name this device's member", ErrSidecarApprovalNotEligible)
	}
	check := directoryDecideCheckOf(ctx)
	if channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE && check == nil {
		return nil, ErrApprovalOwnRequest
	}
	uses, err := approvalDecisionUses(request, 0)
	if err != nil {
		return nil, err
	}
	pin := authority.Pin()
	if pin == nil {
		return nil, ErrSidecarActNoAuthority
	}
	return approver.signDecision(authority, identity, own, pin, request, &protocol.ApprovalDecision{
		Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), Uses: uses, Channel: uint32(channel), Version: approvalDecisionVersion1,
	}, check)
}

// See DirectoryReceipts: false while the log has not reached position, and for an entry it no longer keeps.
func (self *directoryHost) StatementHeld(ctx context.Context, statementSha256 []byte, position uint64) (bool, error) {
	args, err := self.hosted()
	if err != nil {
		return false, err
	}
	state := args.Config.State()
	if state == nil {
		return false, nil
	}
	signed, err := state.StatementAt(position)
	if errors.Is(err, ErrConfigPinAhead) || errors.Is(err, ErrConfigPinNotRetained) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	sum := sha256.Sum256(signed)
	return signed != nil && bytes.Equal(sum[:], statementSha256), nil
}

// See DirectoryReceipts: the grant component's own effect under the approval, whose decisions the log judges at the
// GrantActivate (§8.8's checks and §16.6's spend).
func (self *directoryHost) ActivateReach(ctx context.Context, request *StoredApprovalRequest, decisions [][]byte) error {
	args, err := self.hosted()
	if err != nil {
		return err
	}
	grants := args.grantFiler()
	if grants == nil || SidecarActionKind(request.Action.Action.GetKind()) != SidecarActionForward {
		return fmt.Errorf("%w: an approval that carries no grant this host files", ErrAclGrantFile)
	}
	approvalId := request.ApprovalId()
	effectKey := ApprovalEffectKey(approvalId, request.Action.ActionId(approvalId))
	spendCtx := withApprovalSpend(ctx, &ApprovalSpend{ApprovalId: approvalId, Decisions: decisions, Action: request.Action.Bytes})
	_, err = grants.Effect(request.Action).Run(spendCtx, effectKey[:])
	return err
}

// See DirectoryReceipts: a copy of each decision entry in the member's vault, which verifies there without the
// directory.
func (self *directoryHost) Record(ctx context.Context, receipt *DirectoryReceipt) error {
	opened := []*RecordOpened{}
	for _, entry := range self.client.entriesOfKinds(RecordKindDecision) {
		if !slices.ContainsFunc(receipt.Decisions, func(decision *DirectoryDecisionView) bool { return decision.EntryId == entry.EntryId }) {
			continue
		}
		body := entry.Body
		if len(entry.Sealed) != 0 {
			body = entry.Sealed
		}
		opened = append(opened, &RecordOpened{SignedBytes: entry.SignedBytes, Salt: entry.Salt, Body: body, Version: entry.Version})
	}
	if len(opened) != len(receipt.Decisions) {
		return fmt.Errorf("%w: %d of %d decision entries are read here", ErrDirectoryRequestUnknown, len(opened), len(receipt.Decisions))
	}
	copyBody, err := NewRecordCopyBody(opened)
	if err != nil {
		return err
	}
	record, err := self.sidecar.Record()
	if err != nil {
		return err
	}
	_, err = record.Writer().Append(&RecordDraft{Kind: RecordKindCopy, Source: RecordSourceObserved, NoSession: true, Body: copyBody})
	return err
}

// See DirectoryWorkerServices. What passes the item's cap of services is left out, since an item past it is refused
// whole.
func (self *directoryHost) WorkerServing(ctx context.Context) (*DirectoryWorkerServing, error) {
	args, err := self.hosted()
	if err != nil {
		return nil, err
	}
	serving := &DirectoryWorkerServing{}
	if args.Harnesses != nil {
		serving.Harnesses = args.Harnesses()
	}
	serve := func(kind DirectoryServiceKind, name string) {
		if len(serving.Services) < DirectoryServiceCount && directoryServiceNameValid(kind, name) {
			serving.Services = append(serving.Services, &DirectoryWorkerService{Kind: kind, Name: name})
		}
	}
	if component := self.sidecar.socketComponent(); component != nil {
		for _, listen := range component.Listens() {
			if listen.Namespace == SocketNamespaceApplication {
				serve(DirectoryServiceKindSocket, listen.Name)
			}
		}
	}
	for _, host := range self.sidecar.TlsPublishedHosts() {
		serve(DirectoryServiceKindTlsHost, host)
	}
	if args.Rules == nil {
		return serving, nil
	}
	rules, err := args.Rules(ctx)
	if err != nil {
		return nil, err
	}
	for _, rule := range rules {
		if rule == nil || rule.Owner != self.client.sidecarId || !rule.Active() || rule.Map.GetProtocol() != bridgeProtocolTcp {
			continue
		}
		for _, ports := range rule.Map.GetPorts() {
			for port := ports.GetFirst(); port <= max(ports.GetFirst(), ports.GetLast()) && len(serving.Services) < DirectoryServiceCount; port += 1 {
				serve(DirectoryServiceKindBridgePort, fmt.Sprintf("tcp:%d", port))
			}
		}
	}
	return serving, nil
}
