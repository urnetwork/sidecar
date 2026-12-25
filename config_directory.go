//go:build !ios_extension

// The team directory's creation and its settings (TEAM-M6-10; D-TEAM-28, I-20, §8.8, §16.11):
//
//	create    after the config's first base, team-create's first Owner device files RepoCreate{repo_id, kind
//	          directory}, becoming the repo's admin beside every config writer, then places it, forms its group and
//	          activates it (EvsClient.CreateRepo); an admin device that finds a team network with none files it the
//	          same way. Only a config writer files it; api and readers refuse a second live one in a network, and api
//	          one outside the team tier, which readers cannot see, so of two filers exactly one directory lands and the
//	          other finds it and files nothing. A row of one, deleted or not, ends this filing: only a person's own
//	          command files the next once the Team's is deleted (ur admin directory new; team_repos.go)
//	record    right after the directory's, the same device files RepoCreate{repo_id, kind team_record} the same way
//	          (owner decision 303), and an admin device that finds a team whose access log holds none files it. A
//	          RepoDelete of it stands: a row of one, deleted or not, ends the filing, so a Team that deleted it has
//	          declined it until a person files the next (ur admin record new). Readers refuse a second live one
//	resume    a directory or team record this device filed whose placement, group or activation a kill cut short goes
//	          on where it stopped: evs answers a retried create and activation as the first, and gkm resumes the
//	          group's KF1
//	settings  ServiceSettings.directory {runs: auto | prompt | off (auto), workers: on | off (on)}, signed by an
//	          Owner or Admin (the head check's signer row), rides the config head alone and is honored from M6; a
//	          value this build does not know reads as off, announcing nothing, so a writer ahead of this reader never
//	          widens what it announces. A reader that cannot open the head, a rows-only one, knows none
//
// The directory's token scopes are ACL's AclExchangeScopes (§8.10's directory row). Which networks are teams is api's
// to say (the tier), never the log's, so a caller files only in a network it knows is a team. What files both unasked
// is team_repos.go's.
//
// Nothing here creates, derives or unwraps a key.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// No verified state to judge the directory at, or none past base 1, after which alone the directory is filed.
	ErrTeamDirectoryNoState = errors.New("team directory: no verified state past base 1")
	// This device is no config writer, which alone files the directory (§8.8).
	ErrTeamDirectoryNotWriter = errors.New("team directory: only a config writer files the directory")
	// No statement poster or repo creator is wired, so nothing is filed.
	ErrTeamDirectoryUnwired = errors.New("team directory: no statement poster or repo creator")
)

// A team network's directory settings as a device honors them: never an unspecified value.
type ConfigDirectorySettings struct {
	// auto, prompt or off.
	Runs protocol.DirectoryRunsMode
	// on or off.
	Workers protocol.DirectoryWorkersMode
}

// ServiceSettings.directory as the newest base's config head holds it, with §16.11's defaults, auto and on, where it
// is unset, and off for a value this build does not know; false at a reader that could not open the head.
func (self *ConfigState) DirectorySettings() (*ConfigDirectorySettings, bool) {
	settings, known := self.HeadSettings()
	if !known {
		return nil, false
	}
	return configDirectorySettingsOf(settings.GetDirectory()), true
}

// What a device honors of a head's directory settings: the defaults where they say nothing, and off for a mode this
// device does not know.
func configDirectorySettingsOf(directory *protocol.ServiceDirectorySettings) *ConfigDirectorySettings {
	honored := &ConfigDirectorySettings{
		Runs:    protocol.DirectoryRunsMode_DIRECTORY_RUNS_MODE_AUTO,
		Workers: protocol.DirectoryWorkersMode_DIRECTORY_WORKERS_MODE_ON,
	}
	switch runs := directory.GetRuns(); runs {
	case protocol.DirectoryRunsMode_DIRECTORY_RUNS_MODE_UNSPECIFIED:
	case protocol.DirectoryRunsMode_DIRECTORY_RUNS_MODE_AUTO, protocol.DirectoryRunsMode_DIRECTORY_RUNS_MODE_PROMPT,
		protocol.DirectoryRunsMode_DIRECTORY_RUNS_MODE_OFF:
		honored.Runs = runs
	default:
		honored.Runs = protocol.DirectoryRunsMode_DIRECTORY_RUNS_MODE_OFF
	}
	switch workers := directory.GetWorkers(); workers {
	case protocol.DirectoryWorkersMode_DIRECTORY_WORKERS_MODE_UNSPECIFIED:
	case protocol.DirectoryWorkersMode_DIRECTORY_WORKERS_MODE_ON, protocol.DirectoryWorkersMode_DIRECTORY_WORKERS_MODE_OFF:
		honored.Workers = workers
	default:
		honored.Workers = protocol.DirectoryWorkersMode_DIRECTORY_WORKERS_MODE_OFF
	}
	return honored
}

// The directory's row in the state, the live one or else a deleted or shredded one, nil for none: any one keeps a device
// from filing a directory unasked.
func (self *ConfigState) teamDirectoryRepo() *protocol.AclRepo {
	return self.teamRepo(protocol.RepoKind_REPO_KIND_DIRECTORY)
}

// The row of the directory or the team record in the state, nil for none: the live one, else one that is deleted or
// shredded. A Team that deleted one and filed another holds both rows.
func (self *ConfigState) teamRepo(kind protocol.RepoKind) *protocol.AclRepo {
	acl, err := self.Acl()
	if err != nil {
		return nil
	}
	var found *protocol.AclRepo
	for _, repo := range acl.Rows().GetRepos() {
		if repo.GetKind() != kind {
			continue
		}
		if found == nil {
			found = repo
			continue
		}
		// readers refuse a second live one; the lowest id names it alike everywhere if a writer lied
		if deleted := teamRepoDeleted(repo); deleted != teamRepoDeleted(found) {
			if !deleted {
				found = repo
			}
		} else if bytes.Compare(repo.GetRepoId(), found.GetRepoId()) < 0 {
			found = repo
		}
	}
	return found
}

// Whether the row's repo is deleted and not restored.
func teamRepoDeleted(repo *protocol.AclRepo) bool {
	deletion := repo.GetDeletion()
	return deletion != nil && deletion.GetDeletedAt() != 0 && deletion.GetRestoredAt() == 0
}

// Whether the sidecar, in a network its caller knows is a team, should file the directory now: the state is past
// base 1, holds no directory row, and the sidecar writes config heads (§8.8's RepoCreate row).
func TeamDirectoryDue(state *ConfigState, sidecarId Id) bool {
	return teamRepoDue(state, sidecarId, protocol.RepoKind_REPO_KIND_DIRECTORY)
}

// Whether the sidecar, in a network its caller knows is a team, should file the team record now: as TeamDirectoryDue,
// with no team_record row of any standing, so one a Team deleted is never filed again unasked (owner decision 303).
func TeamRecordDue(state *ConfigState, sidecarId Id) bool {
	return teamRepoDue(state, sidecarId, protocol.RepoKind_REPO_KIND_TEAM_RECORD)
}

// TeamDirectoryDue and TeamRecordDue, by the repo's kind.
func teamRepoDue(state *ConfigState, sidecarId Id, kind protocol.RepoKind) bool {
	if state == nil || state.Base() == nil || !state.IsConfigWriter(sidecarId) {
		return false
	}
	// rows that do not read say nothing of what was filed
	_, err := state.Acl()
	return err == nil && state.teamRepo(kind) == nil
}

// What FileTeamDirectory and FileTeamRecord read and file with: on a daemon, its ConfigClient and EvsClient.
type TeamDirectoryArgs struct {
	// This device's sidecar.
	SidecarId Id
	// The newest verified config state, nil before one verifies (ConfigClient.State).
	State func() *ConfigState
	// Brings State to the log's tip (ConfigClient.CatchUp), after a RepoCreate the log refused.
	CatchUp func(ctx context.Context) error
	// The core's poster (EvsClientArgs.FileStatement): signs the RepoCreate under a fresh header, posts it, and
	// answers once it lands or is refused.
	FileStatement EvsFileStatementFunction
	// Places, keys and activates a filed repo: EvsClient.CreateRepo, always called with ResumeRepoId.
	CreateRepo func(ctx context.Context, args *EvsCreateRepoArgs) (*EvsRepo, error)
	// Goes on with a repo another device filed as well, where this device administers it: its caller found it unplaced
	// or keying, its creator gone (team_repos.go).
	FinishAnothers bool
	// A person's own word for a new directory or team record in place of the one the Team deleted, whose RepoDelete stands
	// without it (§8.8; owner decision 303).
	InPlaceOfDeleted bool
}

// What FileTeamDirectory or FileTeamRecord did.
type TeamDirectoryResult struct {
	// The network's directory, or its team record.
	RepoId Id
	// This call filed its RepoCreate; false when the state already held one, this device's or another's.
	Filed bool
	// This call's CreateRepo placed and activated the repo, or found it active; false for one left as it stood, another
	// device's or a deleted one.
	Active bool
}

// Files the team network's directory from this device, or finds the one that stands (see the file header). A
// directory this device filed is resumed through CreateRepo until it is active; one another filed is left to its
// creator. Only a config writer past base 1 files; a RepoCreate the log refuses is answered by the directory that
// then stands, the race's winner, or by its refusal when none does.
func FileTeamDirectory(ctx context.Context, args *TeamDirectoryArgs) (*TeamDirectoryResult, error) {
	return fileTeamRepo(ctx, args, protocol.RepoKind_REPO_KIND_DIRECTORY)
}

// Files the team network's team record from this device, or finds the one its log holds, as FileTeamDirectory does. One
// the Team deleted is answered as it is and files nothing: its RepoDelete stands (owner decision 303).
func FileTeamRecord(ctx context.Context, args *TeamDirectoryArgs) (*TeamDirectoryResult, error) {
	return fileTeamRepo(ctx, args, protocol.RepoKind_REPO_KIND_TEAM_RECORD)
}

// What the errors of a filing call its repo.
func teamRepoName(kind protocol.RepoKind) string {
	if kind == protocol.RepoKind_REPO_KIND_TEAM_RECORD {
		return "team record"
	}
	return "team directory"
}

// The barrier before a filing's RepoCreate, each kind's under its own name, which the barriers' inventory reads.
func teamRepoFilingBarrier(kind protocol.RepoKind, sidecarId Id) {
	if kind == protocol.RepoKind_REPO_KIND_TEAM_RECORD {
		testHookBarrier("team_record.file.before", sidecarId.String())
		return
	}
	testHookBarrier("team_directory.file.before", sidecarId.String())
}

// The barrier once a filing's RepoCreate landed. See teamRepoFilingBarrier.
func teamRepoFiledBarrier(kind protocol.RepoKind, sidecarId Id) {
	if kind == protocol.RepoKind_REPO_KIND_TEAM_RECORD {
		testHookBarrier("team_record.file.after", sidecarId.String())
		return
	}
	testHookBarrier("team_directory.file.after", sidecarId.String())
}

// FileTeamDirectory and FileTeamRecord, by the repo's kind.
func fileTeamRepo(ctx context.Context, args *TeamDirectoryArgs, kind protocol.RepoKind) (*TeamDirectoryResult, error) {
	if args == nil || args.State == nil || args.FileStatement == nil || args.CreateRepo == nil {
		return nil, ErrTeamDirectoryUnwired
	}
	name := teamRepoName(kind)
	state := args.State()
	if state == nil || state.Base() == nil {
		return nil, ErrTeamDirectoryNoState
	}
	if _, err := state.Acl(); err != nil {
		return nil, fmt.Errorf("%s: %w: %w", name, ErrTeamDirectoryNoState, err)
	}
	if existing := state.teamRepo(kind); existing != nil && !(args.InPlaceOfDeleted && teamRepoDeleted(existing)) {
		return resumeTeamRepo(ctx, args, existing)
	}
	if !state.IsConfigWriter(args.SidecarId) {
		return nil, fmt.Errorf("%s: %w: %s at %d", name, ErrTeamDirectoryNotWriter, args.SidecarId, state.Pin().GetVersion())
	}

	repoId := NewEvsRepoId()
	create := &protocol.RepoCreate{RepoId: repoId.Bytes(), Kind: kind}
	teamRepoFilingBarrier(kind, args.SidecarId)
	if err := args.FileStatement(ctx, bridge.SignedType_SIGNED_REPO_CREATE, create); err != nil {
		// another filer's may have landed first: the log refuses a second, and its repo answers this one
		if args.CatchUp != nil {
			if catchUpErr := args.CatchUp(ctx); catchUpErr != nil {
				return nil, errors.Join(fmt.Errorf("%s: RepoCreate: %w", name, err), catchUpErr)
			}
		}
		if after := args.State(); after != nil {
			if existing := after.teamRepo(kind); existing != nil && !(args.InPlaceOfDeleted && teamRepoDeleted(existing)) {
				return resumeTeamRepo(ctx, args, existing)
			}
		}
		return nil, fmt.Errorf("%s: RepoCreate: %w", name, err)
	}
	teamRepoFiledBarrier(kind, args.SidecarId)
	if _, err := args.CreateRepo(ctx, &EvsCreateRepoArgs{Kind: kind, ResumeRepoId: &repoId}); err != nil {
		return &TeamDirectoryResult{RepoId: repoId, Filed: true}, fmt.Errorf("%s: the repo: %w", name, err)
	}
	return &TeamDirectoryResult{RepoId: repoId, Filed: true, Active: true}, nil
}

// The directory or team record that stands: resumed through CreateRepo where this device filed it, or finishes another's
// and administers it, and it is not deleted; else left as it is.
func resumeTeamRepo(ctx context.Context, args *TeamDirectoryArgs, repo *protocol.AclRepo) (*TeamDirectoryResult, error) {
	name := teamRepoName(repo.GetKind())
	repoId, err := IdFromBytes(repo.GetRepoId())
	if err != nil {
		return nil, fmt.Errorf("%s: a row of %d bytes: %w", name, len(repo.GetRepoId()), err)
	}
	result := &TeamDirectoryResult{RepoId: repoId}
	finishes := args.FinishAnothers && EvsRepoAdminIn(args.State(), repoId, args.SidecarId)
	if teamRepoDeleted(repo) || !finishes && !teamRepoCreatedBy(repo, args.SidecarId) {
		return result, nil
	}
	if _, err := args.CreateRepo(ctx, &EvsCreateRepoArgs{Kind: repo.GetKind(), ResumeRepoId: &repoId}); err != nil {
		return result, fmt.Errorf("%s: resuming the repo: %w", name, err)
	}
	result.Active = true
	return result, nil
}

// Whether the sidecar filed the repo's RepoCreate: the admin row its creation wrote, which names the signer, while
// it stands; a removed creator resumes nothing, as when a removal took its row out (QD-743).
func teamRepoCreatedBy(repo *protocol.AclRepo, sidecarId Id) bool {
	for _, admin := range repo.GetAdmins() {
		if AclRepoAdminStands(admin) && bytes.Equal(admin.GetSidecarId(), sidecarId.Bytes()) && bytes.Equal(admin.GetSigner(), sidecarId.Bytes()) {
			return true
		}
	}
	return false
}
