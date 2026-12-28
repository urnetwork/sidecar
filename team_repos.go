//go:build !sidecar_http && !ios_extension

// What files a Team's directory and team record (§7.5, §8.8's RepoCreate row, §16.11; D-TEAM-28; owner decisions 171 and
// 303): each device's own evs component, with nobody asked, on every generation, from the verified config and the tier
// api names.
//
//	who       a config writer in a network api puts in the team tier. team-create's first Owner device, the one the
//	          genesis names, files at once; any other that finds a team without one waits TeamRepoOtherWait first and
//	          looks again, so two devices that are on do not file at once. Two that still do leave one directory and one
//	          live team record, since the log refuses a second of either (config_directory.go)
//	what      the directory, then the team record right after it. Each is due only while the log holds no RepoCreate of
//	          its kind, read at the log's tip, so one a Team deleted is never filed again: only a person's own command
//	          may. A team made before devices did this gets both from its next config writer's device that is on
//	cut       a stop between the two leaves the record due, which the next run files. A repo this device filed whose
//	          placement, group or activation did not end is resumed; the ones that ended are kept in the store, so a
//	          restart asks evs and gkm nothing for them
//	another's one another device filed is that device's to finish for TeamRepoOtherWait. Then each other device that
//	          administers it, whose member may be an Owner while the creator lies broken in a drawer, asks evs once
//	          whether it stands, and goes on with one that is unplaced or keying: the placement and activation as its
//	          creator would, the group where none is formed, else once this device holds the formed one's key. Where the
//	          creator formed the group and died before it delivered the key, no device can finish it: this goes on
//	          asking, TeamRepoMaxRetryWait apart, and a person deletes it and has a new one filed (ur admin directory
//	          new, ur admin record new). A directory left so holds up no team record, which needs nothing of it
//	lost      one that evs lost with its store is no unfinished one, though evs holds as little of it (§19.10): only a
//	          device that holds a copy places it again, and the close report names it to the admins where none does, who
//	          delete it and have a new one filed. Set up anew it would be off that report, and in the way of a copy that
//	          comes back later, whose keys are the old group's. So this leaves alone, until the next run, one that is
//	          unplaced though this device holds its group's key, and any it finds unplaced or keying while evs takes
//	          re-seeds
//	switch    no directory is filed while SidecarDirectorySettings.AccessRequests is off (owner decision 1490); the team
//	          record is, and a directory that stands filed is finished
//	phone     a filing waits as every unattended one does until the app may file (Sidecar.awaitFiling)
//	when      as the log moves and as api answers the limits, which it is asked every LimitsRefreshInterval
//	          (storage_limits.go). Where the log shows more than one member, which only a team's does, and api's last word
//	          is another tier, a move of the log asks again, TeamRepoTierWait apart, and so does an ask that failed. A
//	          personal network asks nothing more
//
// Nothing here creates, derives or unwraps a key.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	teamReposRecordName    = "team-repos"
	teamReposRecordVersion = 1
)

// In the order they are filed.
var teamRepoKinds = []protocol.RepoKind{protocol.RepoKind_REPO_KIND_DIRECTORY, protocol.RepoKind_REPO_KIND_TEAM_RECORD}

// The directories and team records this device saw active, its own and another's, kept in the client's store.
type teamReposRecord struct {
	Version int  `json:"version"`
	RepoIds []Id `json:"repo_ids"`
}

// Holds the client's filing of a Team's directory and team record until unlock: its own run's, or a private create's.
func (self *EvsClient) lockTeamRepos(ctx context.Context) (unlock func(), err error) {
	select {
	case self.teamRepoFiling <- struct{}{}:
		return func() { <-self.teamRepoFiling }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// One generation's filing.
type teamRepoFiler struct {
	settings *EvsSettings
	clock    Clock
	log      Logger
	store    SidecarStore
	// this device's sidecar, false before enrollment
	sidecarId func() (Id, bool)
	// the newest verified config, and what brings it to the log's tip
	state   func() *ConfigState
	catchUp func(ctx context.Context) error
	// asks api for the network's tier
	askTier func(ctx context.Context) (string, error)
	// posts a RepoCreate, and places, keys and activates its repo
	fileStatement EvsFileStatementFunction
	createRepo    func(ctx context.Context, args *EvsCreateRepoArgs) (*EvsRepo, error)
	// asks evs whether a repo another device filed stands, past its creation: errTeamRepoLost for one evs lost
	stands func(ctx context.Context, repoId Id) (bool, error)
	// holds this device's filing until unlock
	lock func(ctx context.Context) (unlock func(), err error)
	// waits until this device may file of its own accord (Sidecar.awaitFiling)
	await func(ctx context.Context) error
	// no directory is filed (SidecarDirectorySettings.AccessRequests is off)
	noDirectory bool
	// the repos this device filed or looked at that are active, nil before the store is read
	activeIds []Id
	loaded    bool
	// when this device first saw another's repo that it never saw active, by its id
	anotherTimes map[Id]time.Time
	// another's repos that evs lost, which this run leaves alone
	lostIds map[Id]bool
	// when this device first saw a filing due that is another's first, zero for none
	dueTime time.Time
	// the last failure's wait and its end
	retryWait time.Duration
	retryTime time.Time
	// the last ask of the tier for a move of the log: its time, and the log's position at the last one answered
	tierTime     time.Time
	tierPosition uint64
}

// EvsClientArgs.runTeamRepos: a pass at each move of the log, of the installed authority and of api's limits, and at the
// time the last pass named, until ctx ends.
func (self *Sidecar) runTeamRepos(ctx context.Context, client *EvsClient) {
	filer := self.newTeamRepoFiler(client)
	for {
		followed, authorityChanged, standingChanged := self.watchStandingConfig()
		tier, tierAnswered := self.watchStorageTier()
		var positionChanged <-chan struct{}
		var again <-chan time.Time
		if followed != nil {
			_, positionChanged = followed.position.Get()
			filer.state, filer.catchUp = followed.State, followed.CatchUp
			if wait := filer.pass(ctx, tier); 0 < wait {
				again = self.clock.After(wait)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-authorityChanged:
		case <-standingChanged:
		case <-positionChanged:
		case <-tierAnswered:
		case <-again:
		}
	}
}

// The installed authority's config client once its follower stands, nil before, and what closes as the authority and the
// follower move. A follower installs its authority before it stands, and until then nothing files a statement, so a pass
// between the two would fail and cost a restarted device TeamRepoRetryWait.
func (self *Sidecar) watchStandingConfig() (client *ConfigClient, authorityChanged <-chan struct{}, standingChanged <-chan struct{}) {
	authority, authorityChanged := self.watchAuthority()
	followed, ok := authority.(*ConfigAuthority)
	follower := self.ConfigFollower()
	if !ok || follower == nil {
		return nil, authorityChanged, nil
	}
	state, standingChanged := follower.state.Get()
	if state != SidecarConfigFollowerStanding {
		return nil, authorityChanged, standingChanged
	}
	return followed.client, authorityChanged, standingChanged
}

// The filing over this Sidecar and client, its config still to be set.
func (self *Sidecar) newTeamRepoFiler(client *EvsClient) *teamRepoFiler {
	filer := &teamRepoFiler{
		settings: client.settings,
		clock:    self.clock,
		log:      self.log,
		store:    client.args.Store,
		sidecarId: func() (Id, bool) {
			identity := self.currentIdentity()
			if identity == nil {
				return Id{}, false
			}
			return identity.SidecarId, true
		},
		askTier: func(ctx context.Context) (string, error) {
			if err := self.refreshStorageLimits(ctx, self.sidecarApi); err != nil {
				return "", err
			}
			tier, _ := self.watchStorageTier()
			return tier, nil
		},
		fileStatement: self.fileTeamRepoCreate,
		createRepo: func(ctx context.Context, args *EvsCreateRepoArgs) (*EvsRepo, error) {
			filed := *args
			filed.FileStatement = self.fileTeamRepoCreate
			return client.CreateRepo(ctx, &filed)
		},
		lock:        client.lockTeamRepos,
		await:       self.awaitFiling,
		noDirectory: !self.settings.Directory.AccessRequests,
	}
	filer.stands = func(ctx context.Context, repoId Id) (bool, error) {
		return self.teamRepoStands(ctx, client, filer.state(), repoId)
	}
	return filer
}

// A directory or team record that evs holds no more, or takes back from the devices that hold it (§19.10): none sets it up
// anew unasked.
var errTeamRepoLost = errors.New("evs lost the team's repo with its store, or takes back what it lost")

// Whether another device's directory or team record stands at evs: false for one its creator left unplaced or keying, and
// errTeamRepoLost for one that was lost with evs's store. The two look alike there, and are told apart by the group's key,
// which nobody holds before the repo was placed, and, where this device has none, by evs taking re-seeds, as the listing
// of the state's config repo says.
func (self *Sidecar) teamRepoStands(ctx context.Context, client *EvsClient, state *ConfigState, repoId Id) (bool, error) {
	placed, created, err := client.repoCreation(ctx, repoId)
	if created || err != nil {
		return created, err
	}
	if !placed && self.GkmRepoKeyHeld(repoId) {
		return false, errTeamRepoLost
	}
	configRepoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil {
		return false, err
	}
	listing, err := client.Repo(configRepoId).ListRefs(ctx, nil)
	if err != nil {
		return false, err
	}
	if listing.Reseeding {
		return false, errTeamRepoLost
	}
	return false, nil
}

// Whether evs holds the repo placed, and past its creation, by its repo/: neither for one unplaced, placed alone for one
// keying. A repo that is keying answers its refs as an active one does, with none.
func (self *EvsClient) repoCreation(ctx context.Context, repoId Id) (placed bool, created bool, err error) {
	repo := &protocol.EvsRepoObject{}
	err = self.http.callMessage(ctx, &evsCall{
		route:  "GET /evs/v1/repos/{repo_id}",
		method: http.MethodGet,
		path:   "/evs/v1/repos/" + evsUrlId(repoId),
		repoId: repoId,
		role:   evsScopeRead,
		retry:  true,
	}, repo)
	switch {
	case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND):
		return false, false, nil
	case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING):
		return true, false, nil
	case err != nil:
		return false, false, err
	}
	return true, repo.GetState() != protocol.EvsRepoState_EVS_REPO_KEYING, nil
}

var (
	// The Team holds a live team record, so none is filed beside it.
	ErrTeamRecordStands = errors.New("the team has a team record")
	// The Team holds a live directory, so none is filed beside it.
	ErrTeamDirectoryStands = errors.New("the team has a directory")
	// The team record is filed, and is not placed, keyed or active yet: this device's own runs go on with it.
	ErrTeamRecordUnfinished = errors.New("the team record is filed and not ready yet: this device goes on with it by itself")
	// ErrTeamRecordUnfinished for the directory.
	ErrTeamDirectoryUnfinished = errors.New("the team directory is filed and not ready yet: this device goes on with it by itself")
)

// A person's own word for a team record once the Team's stands deleted, or was never filed (§7.5; owner decision 303):
// files it by statements, which carry the person's yes, and places, keys and activates it, on an Owner's or Admin's
// consented device. The deleted one goes on to its shredding, and is restored no more once this one stands. A run cut
// short after its RepoCreate is finished by this device's own runs (runTeamRepos), and answers the record's id with
// ErrTeamRecordUnfinished. ErrRecordLogUnread before this device has read the network's config.
func (self *Sidecar) FileNewTeamRecord(ctx context.Context, client *EvsClient, statements EvsFileStatementFunction) (Id, error) {
	return self.fileNewTeamRepo(ctx, client, protocol.RepoKind_REPO_KIND_TEAM_RECORD, statements)
}

// FileNewTeamRecord for the Team's directory (§8.8, §16.11), on a consented config writer's device: the way on from one
// whose first key died with the device that made it, which no device can finish and a person deleted. What the deleted
// one held is gone with it, the marks that kept repos private among it, so no device announces a repo that stood before
// the new one unasked (DirectoryClient.MaintainRepos).
func (self *Sidecar) FileNewTeamDirectory(ctx context.Context, client *EvsClient, statements EvsFileStatementFunction) (Id, error) {
	return self.fileNewTeamRepo(ctx, client, protocol.RepoKind_REPO_KIND_DIRECTORY, statements)
}

// FileNewTeamRecord and FileNewTeamDirectory, by the repo's kind.
func (self *Sidecar) fileNewTeamRepo(ctx context.Context, client *EvsClient, kind protocol.RepoKind, statements EvsFileStatementFunction) (Id, error) {
	authority, ok := self.authority().(*ConfigAuthority)
	identity := self.currentIdentity()
	if client == nil || statements == nil || identity == nil {
		return Id{}, ErrTeamDirectoryUnwired
	}
	if !ok {
		return Id{}, ErrRecordLogUnread
	}
	unlock, err := client.lockTeamRepos(ctx)
	if err != nil {
		return Id{}, err
	}
	defer unlock()
	return fileNewTeamRepo(ctx, kind, &TeamDirectoryArgs{
		SidecarId: identity.SidecarId, State: authority.client.State, CatchUp: authority.client.CatchUp, FileStatement: statements,
		CreateRepo: func(ctx context.Context, args *EvsCreateRepoArgs) (*EvsRepo, error) {
			filed := *args
			filed.FileStatement = statements
			return client.CreateRepo(ctx, &filed)
		},
	})
}

// FileNewTeamRecord or FileNewTeamDirectory over args, this device's filing held.
func fileNewTeamRepo(ctx context.Context, kind protocol.RepoKind, args *TeamDirectoryArgs) (Id, error) {
	// what another device filed since is found first
	if err := args.CatchUp(ctx); err != nil {
		return Id{}, err
	}
	state := args.State()
	if state == nil || state.Base() == nil {
		return Id{}, ErrTeamDirectoryNoState
	}
	acl, err := state.Acl()
	if err != nil {
		return Id{}, fmt.Errorf("%w: %w", ErrTeamDirectoryNoState, err)
	}
	// only a device that administers the repo once it is filed can finish it
	files, whose := acl.TeamRecordRoleAdmin(args.SidecarId), "an Owner's or Admin's device's"
	stands, unready := ErrTeamRecordStands, ErrTeamRecordUnfinished
	if kind == protocol.RepoKind_REPO_KIND_DIRECTORY {
		files, whose = state.IsConfigWriter(args.SidecarId) && acl.Consented(args.SidecarId), "a consented admin device's"
		stands, unready = ErrTeamDirectoryStands, ErrTeamDirectoryUnfinished
	}
	if !files {
		return Id{}, fmt.Errorf("%w: a new %s is %s to file", ErrTeamDirectoryNotWriter, teamRepoName(kind), whose)
	}
	if standing := state.teamRepo(kind); standing != nil && !teamRepoDeleted(standing) {
		filer := ""
		if teamRepoCreatedBy(standing, args.SidecarId) {
			// a person asks again after a run whose answer was lost, and is told that it is the one they filed
			filer = ", which this device filed"
		}
		return Id{}, fmt.Errorf("%w: %s%s", stands, Id(standing.GetRepoId()), filer)
	}
	args.InPlaceOfDeleted = true
	result, err := fileTeamRepo(ctx, args, kind)
	// the log shows this device's own as filed also where the answer to its RepoCreate was lost
	own := result != nil && (result.Filed || teamRepoCreatedBy(args.State().teamRepo(kind), args.SidecarId))
	if err != nil {
		if own {
			return result.RepoId, fmt.Errorf("%w (%s: %w)", unready, result.RepoId, err)
		}
		return Id{}, err
	}
	if !own {
		return Id{}, fmt.Errorf("%w: %s, which another device filed just now", stands, result.RepoId)
	}
	return result.RepoId, nil
}

// One look at the config: files or resumes what this device is to, and answers how long until the next look that no
// change brings, zero for none.
func (self *teamRepoFiler) pass(ctx context.Context, tier string) time.Duration {
	sidecarId, enrolled := self.sidecarId()
	state := self.state()
	if !enrolled || state == nil || state.Base() == nil || !state.IsConfigWriter(sidecarId) {
		self.dueTime = time.Time{}
		return 0
	}
	now := self.clock.Now()
	due := slices.ContainsFunc(teamRepoKinds, func(kind protocol.RepoKind) bool { return self.due(state, sidecarId, kind) })
	var wait time.Duration
	if due {
		due, wait = self.files(ctx, state, sidecarId, tier, now)
	} else {
		self.dueTime = time.Time{}
	}
	unfinished := slices.ContainsFunc(teamRepoKinds, func(kind protocol.RepoKind) bool { return self.unfinished(state, sidecarId, kind) })
	for _, kind := range teamRepoKinds {
		if _, left, another := self.anothers(state, sidecarId, kind, now); another && left <= 0 {
			unfinished = true
		} else if another && (wait == 0 || left < wait) {
			wait = left
		}
	}
	if !due && !unfinished {
		return wait
	}
	if left := self.retryTime.Sub(now); 0 < left {
		return left
	}
	if err := self.file(ctx, sidecarId, due); err != nil {
		if ctx.Err() != nil {
			return 0
		}
		self.retryWait = min(max(self.settings.TeamRepoRetryWait, 2*self.retryWait), self.settings.TeamRepoMaxRetryWait)
		self.retryTime = self.clock.Now().Add(self.retryWait)
		self.log.Warningf("[team]filing the team's directory and team record goes again in %s: %v", self.retryWait, err)
		return self.retryWait
	}
	self.retryWait, self.retryTime = 0, time.Time{}
	return wait
}

// Whether a team repo of kind is this device's to file, as far as the log says (teamRepoDue).
func (self *teamRepoFiler) due(state *ConfigState, sidecarId Id, kind protocol.RepoKind) bool {
	return !(self.noDirectory && kind == protocol.RepoKind_REPO_KIND_DIRECTORY) && teamRepoDue(state, sidecarId, kind)
}

// Whether this device files what is due now, and else how long until it looks again, zero for the next change.
func (self *teamRepoFiler) files(ctx context.Context, state *ConfigState, sidecarId Id, tier string, now time.Time) (bool, time.Duration) {
	if position := state.Pin().GetVersion(); tier != quotaTierTeam && 1 < len(state.MemberIds()) && self.tierPosition < position {
		if left := self.tierTime.Add(self.settings.TeamRepoTierWait).Sub(now); !self.tierTime.IsZero() && 0 < left {
			return false, left
		}
		self.tierTime = now
		asked, err := self.askTier(ctx)
		if err != nil {
			// asked again with no further move of the log
			self.log.Infof("[team]the network's tier did not read: %v", err)
			return false, self.settings.TeamRepoTierWait
		}
		tier, self.tierPosition = asked, position
	}
	if tier != quotaTierTeam {
		self.dueTime = time.Time{}
		return false, 0
	}
	if bytes.Equal(state.Genesis().GetOwnerSidecarId(), sidecarId.Bytes()) {
		return true, 0
	}
	if self.dueTime.IsZero() {
		self.dueTime = now
	}
	if left := self.dueTime.Add(self.settings.TeamRepoOtherWait).Sub(now); 0 < left {
		return false, left
	}
	return true, 0
}

// Files what is still due at the log's tip, where due allows it, and resumes what this device filed, the directory
// first. One of another device's that fails is answered once the rest had its turn.
func (self *teamRepoFiler) file(ctx context.Context, sidecarId Id, due bool) error {
	// before the lock, which a person's own command asks for
	if err := self.await(ctx); err != nil {
		return err
	}
	unlock, err := self.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	// what another device filed, or a Team deleted, since this device last read is filed no second time
	if err := self.catchUp(ctx); err != nil {
		return err
	}
	args := &TeamDirectoryArgs{SidecarId: sidecarId, State: self.state, CatchUp: self.catchUp, FileStatement: self.fileStatement, CreateRepo: self.createRepo}
	var anothersErr error
	for _, kind := range teamRepoKinds {
		state := self.state()
		anotherId, left, another := self.anothers(state, sidecarId, kind, self.clock.Now())
		if another = another && left <= 0; another {
			stands, err := self.stands(ctx, anotherId)
			if errors.Is(err, errTeamRepoLost) {
				if self.lostIds == nil {
					self.lostIds = map[Id]bool{}
				}
				self.lostIds[anotherId] = true
				self.log.Infof("[team]the %s %s is left to the devices that hold a copy of it: %v", teamRepoName(kind), anotherId, err)
				continue
			}
			if err != nil {
				anothersErr = errors.Join(anothersErr, fmt.Errorf("%s of another device: %w", teamRepoName(kind), err))
				continue
			}
			if stands {
				if err := self.keepActive(anotherId); err != nil {
					return err
				}
				continue
			}
			self.log.Infof("[team]the %s %s was left unfinished by the device that filed it: this one goes on with it", teamRepoName(kind), anotherId)
		}
		if !another && !(due && self.due(state, sidecarId, kind)) && !self.unfinished(state, sidecarId, kind) {
			continue
		}
		args.FinishAnothers = another
		result, err := fileTeamRepo(ctx, args, kind)
		if err != nil && another {
			anothersErr = errors.Join(anothersErr, err)
			continue
		}
		if err != nil {
			return errors.Join(anothersErr, err)
		}
		// one deleted since the look, or no longer this device's to administer, was not finished
		if result.Active {
			if err := self.keepActive(result.RepoId); err != nil {
				return err
			}
		}
	}
	return anothersErr
}

// Whether the state holds a live repo of kind that this device filed and never saw active.
func (self *teamRepoFiler) unfinished(state *ConfigState, sidecarId Id, kind protocol.RepoKind) bool {
	repo := state.teamRepo(kind)
	if repo == nil || teamRepoDeleted(repo) || !teamRepoCreatedBy(repo, sidecarId) {
		return false
	}
	repoId, err := IdFromBytes(repo.GetRepoId())
	return err == nil && !slices.Contains(self.active(), repoId)
}

// The live repo of kind that another device filed, this device administers and never saw active or lost, and how long
// that device is still left to finish it; another false for none.
func (self *teamRepoFiler) anothers(state *ConfigState, sidecarId Id, kind protocol.RepoKind, now time.Time) (repoId Id, left time.Duration, another bool) {
	repo := state.teamRepo(kind)
	if repo == nil || teamRepoDeleted(repo) || teamRepoCreatedBy(repo, sidecarId) {
		return Id{}, 0, false
	}
	repoId, err := IdFromBytes(repo.GetRepoId())
	if err != nil || self.lostIds[repoId] || slices.Contains(self.active(), repoId) || !EvsRepoAdminIn(state, repoId, sidecarId) {
		return Id{}, 0, false
	}
	seenTime, seen := self.anotherTimes[repoId]
	if !seen {
		seenTime = now
		if self.anotherTimes == nil {
			self.anotherTimes = map[Id]time.Time{}
		}
		self.anotherTimes[repoId] = seenTime
	}
	return repoId, seenTime.Add(self.settings.TeamRepoOtherWait).Sub(now), true
}

// The repos the store holds as active. A record that does not read holds none: each is resumed again, which evs and gkm
// answer as the first time.
func (self *teamRepoFiler) active() []Id {
	if self.loaded {
		return self.activeIds
	}
	reader, err := self.store.Open(teamReposRecordName)
	if err != nil {
		if errors.Is(err, ErrSidecarStoreAbsent) {
			self.loaded = true
		}
		return nil
	}
	defer reader.Close()
	content, err := io.ReadAll(reader)
	if err != nil {
		return nil
	}
	self.loaded = true
	record := &teamReposRecord{}
	if err := json.Unmarshal(content, record); err == nil && record.Version == teamReposRecordVersion {
		self.activeIds = record.RepoIds
	}
	return self.activeIds
}

// Keeps repoId as active.
func (self *teamRepoFiler) keepActive(repoId Id) error {
	activeIds := self.active()
	if slices.Contains(activeIds, repoId) {
		return nil
	}
	record := &teamReposRecord{Version: teamReposRecordVersion, RepoIds: append(slices.Clone(activeIds), repoId)}
	content, err := json.Marshal(record)
	if err != nil {
		return err
	}
	writer, err := self.store.Create(teamReposRecordName)
	if err != nil {
		return fmt.Errorf("the record of the team's repos: %w", err)
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return fmt.Errorf("the record of the team's repos: %w", err)
	}
	if err := writer.Commit(); err != nil {
		return fmt.Errorf("the record of the team's repos: %w", err)
	}
	self.activeIds, self.loaded = record.RepoIds, true
	return nil
}
