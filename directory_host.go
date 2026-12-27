//go:build !ios_extension && !sidecar_http

// The team directory in a network's own core (§16.11): what starts it wherever the network's config is followed, ur
// daemon and an app's own core alike, beside the member's record. Until the follower stands, and after it closes, the
// directory reads as none.
//
//	bound      the cards over the follower's evs client, and the authorization state as its config client has it
//	run        the client's sync loop on each client generation, and after a sync the requests' repair and receipts, the
//	           decisions' resume and a removed member's cleanup. On a phone that a wake alone lets run it reads, and
//	           writes nothing (Sidecar.onlyWoken)
//	filed      a team's directory by the first config writer's device to see none (D-TEAM-28), unattended
//	unasked    nothing: no run, and no repo that no person chose to show (SidecarDirectorySettings.AnnounceUnasked)
//	requests   a person's own request for a general repo, and the person's decision on one. An approval signs that repo's
//	           RepoGrant as their confirmed act, with the presence check the log asks, and in a browser with one always.
//	           No request is endorsed, so an agent and a tagged sidecar ask for nothing, and a tool's or a program's call
//	           neither asks nor decides
//	not given  an owner-bound repo and reach to a worker or a socket: neither is signed, and no such approval is spent
//
// It judges nothing itself: who decides is DirectoryAuthView's to say, and what a RepoGrant gives is the log's.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A call by an agent's tool or by a program, which asks for no access and decides on none.
var ErrDirectoryPersonOnly = errors.New("only a person asks for access or decides on it")

// How long filing a team's directory waits to try again, and to look at the network's tier again.
const teamDirectoryRetry = 5 * time.Minute

// One network's directory over its follower.
type hostedDirectory struct {
	sidecar *Sidecar
	config  *ConfigClient
	evs     *EvsClient
	// a browser: an approval takes the person's key though the log asks none of it, so that no script of a page gives a
	// repo away, and a browser without a key gives none
	keyed bool
}

// Starts the network's directory over the follower's clients, unless SidecarDirectorySettings.AccessRequests is off. The
// answer ends it.
func (self *SidecarConfigFollower) hostDirectory(record *SidecarRecord, config *ConfigClient, evs *EvsClient) (func(), error) {
	if !self.sidecar.settings.Directory.AccessRequests {
		return func() {}, nil
	}
	client, err := self.sidecar.DirectoryClient()
	if err != nil {
		return nil, err
	}
	cards, err := NewDirectoryEvsCards(&DirectoryEvsCardsArgs{Client: evs})
	if err != nil {
		return nil, err
	}
	hosted := &hostedDirectory{sidecar: self.sidecar, config: config, evs: evs, keyed: harnessSavesInBrowser}
	active := self.recordClientActive(config)
	client.Bind(cards, func() DirectoryAuthView {
		state := config.State()
		if state == nil || !active() {
			return DirectoryAuthUnavailable{}
		}
		return NewDirectoryAuthView(state)
	})
	client.HoldUpkeep(func() (bool, <-chan struct{}) {
		_, changed := self.sidecar.wakes.Get()
		return self.sidecar.onlyWoken(), changed
	})
	// the endorsement stays unbound: an agent's request is its person's to make
	self.sidecar.BindDirectoryRequests(&DirectoryRequestsBinding{
		Person: directoryPersonCall,
		Limits: hosted.limits,
		Land:   record.Flush,

		Statements: hosted,
		Receipts:   hosted,
	})
	if _, err := self.sidecar.DirectoryRemoval(); err != nil {
		return nil, err
	}
	remove, err := self.sidecar.AddComponent(NewDirectoryComponent(client))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(self.ctx)
	go hosted.runFiling(ctx, active)
	return func() {
		cancel()
		remove()
	}, nil
}

// Refuses a tool's and a program's call.
func directoryPersonCall(ctx context.Context) error {
	if _, called := HarnessCallFromContext(ctx); called || SidecarProgramCalls(ctx) {
		return ErrDirectoryPersonOnly
	}
	return nil
}

// GET /sidecar/limits.
func (self *hostedDirectory) limits(ctx context.Context) (*QuotaLimits, error) {
	if self.sidecar.sidecarApi == nil {
		return nil, errors.New("no api client")
	}
	return self.sidecar.sidecarApi.Limits(ctx)
}

// Files the team's directory where this device is to, until it stands.
func (self *hostedDirectory) runFiling(ctx context.Context, active func() bool) {
	clock := clockOrReal(self.sidecar.clock)
	for ctx.Err() == nil {
		if active() {
			filed, err := self.fileDirectory(ctx)
			if err != nil && ctx.Err() == nil {
				loggerOrDefault(self.sidecar.log).Infof("[directory]the team's directory is not filed yet: %s", err)
			}
			if filed {
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-clock.After(teamDirectoryRetry):
		}
	}
}

// One try: true once a directory stands that this device has nothing left to do for.
func (self *hostedDirectory) fileDirectory(ctx context.Context) (bool, error) {
	identity := self.sidecar.Identity()
	state := self.config.State()
	if identity == nil || state == nil {
		return false, nil
	}
	if existing := state.teamDirectoryRepo(); existing != nil {
		if !teamDirectoryCreatedBy(existing, identity.SidecarId) {
			return true, nil
		}
	} else {
		limits, known := self.sidecar.StorageLimits()
		if !known || limits.Tier != quotaTierTeam || !TeamDirectoryDue(state, identity.SidecarId) {
			return false, nil
		}
	}
	if err := self.sidecar.awaitFiling(ctx); err != nil {
		return false, err
	}
	if _, err := FileTeamDirectory(ctx, &TeamDirectoryArgs{
		SidecarId:     identity.SidecarId,
		State:         self.config.State,
		CatchUp:       self.config.CatchUp,
		FileStatement: self.evs.args.FileStatement,
		CreateRepo:    self.evs.CreateRepo,
	}); err != nil {
		return false, err
	}
	return true, nil
}

// See DirectoryStatements: the RepoGrant of access, signed as the person's confirmed act and kept nowhere here.
func (self *hostedDirectory) SignRepoAccess(ctx context.Context, access *DirectoryRepoAccess) ([]byte, error) {
	if access.OwnerBound {
		return nil, fmt.Errorf("%w: a repo of one member's own", ErrDirectoryAccessNotGiven)
	}
	act, err := self.sidecar.newAct(SidecarActConfirmed)
	if err != nil {
		return nil, err
	}
	act.keyed = self.keyed
	if state := self.config.State(); state != nil && state.repoAccessBarred(access.RepoId, access.Subject, act.identity.SidecarId) {
		return nil, fmt.Errorf("%w: an admin of the network took it back, and gives it again", ErrDirectoryAccessNotGiven)
	}
	if err := act.Add(bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
		RepoId:  access.RepoId.Bytes(),
		Subject: access.Subject.Bytes(),
		Role:    protocol.RepoGrantRole(access.Role),
		Expires: access.ExpiresMillis,
	}); err != nil {
		return nil, err
	}
	held, err := act.Hold(ctx, directoryDecideCheckOf(ctx))
	if err != nil {
		return nil, err
	}
	return held.Signed()[0], nil
}

// See DirectoryStatements: posted as every pending statement is, so a lost answer posts the same bytes again.
func (self *hostedDirectory) FileStatement(ctx context.Context, signedBytes []byte) (uint64, error) {
	signed := &bridge.Signed{}
	grant := &protocol.RepoGrant{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil || signed.GetType() != uint32(bridge.SignedType_SIGNED_REPO_GRANT) {
		return 0, fmt.Errorf("%w: no RepoGrant", ErrDirectoryAccessNotGiven)
	}
	if err := proto.Unmarshal(signed.GetBody(), grant); err != nil {
		return 0, fmt.Errorf("%w: a RepoGrant that does not read", ErrDirectoryAccessNotGiven)
	}
	if state := self.config.State(); state != nil {
		statementId := bridge.SignedBytesSha256(bridge.SignedPurposeAcl, bridge.SignedType_SIGNED_REPO_GRANT, signed.GetBody())
		if position, held := state.ringFind(state.n+1, statementId); held {
			return position, nil
		}
	}
	pending := &sidecarPendingStatement{signed: signedBytes, notAfterMs: grant.GetHeader().GetNotAfterMs(), stored: true}
	if err := self.sidecar.keepPendingStatement(pending); err != nil {
		return 0, err
	}
	pin, err := self.sidecar.postPendingInOrder(ctx, pending)
	if err != nil {
		return 0, err
	}
	return pin.GetVersion(), nil
}

// See DirectoryStatements. No reach is given by a directory request.
func (self *hostedDirectory) SignReachDecision(ctx context.Context, request *StoredApprovalRequest, subject Id, expiresMillis int64) ([]byte, error) {
	return nil, fmt.Errorf("%w: reach to a worker or a socket", ErrDirectoryAccessNotGiven)
}

// See DirectoryReceipts: false until this device's log reaches position.
func (self *hostedDirectory) StatementHeld(ctx context.Context, statementSha256 []byte, position uint64) (bool, error) {
	state := self.config.State()
	if state == nil {
		return false, nil
	}
	signed, err := state.StatementAt(position)
	if errors.Is(err, ErrConfigPinAhead) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	sum := sha256.Sum256(signed)
	return signed != nil && bytes.Equal(sum[:], statementSha256), nil
}

// See DirectoryReceipts. No reach is spent, as none is signed.
func (self *hostedDirectory) ActivateReach(ctx context.Context, request *StoredApprovalRequest, decisions [][]byte) error {
	return fmt.Errorf("%w: reach to a worker or a socket", ErrDirectoryAccessNotGiven)
}

// See DirectoryReceipts: the outcome is this device's own receipt (directory_receipt.go) and, for an approval, the log's
// RepoGrant. No vault entry has a kind for it, so the member's other devices read the grant and not the request.
func (self *hostedDirectory) Record(ctx context.Context, receipt *DirectoryReceipt) error {
	return nil
}
