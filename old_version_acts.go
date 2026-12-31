//go:build !ios_extension && !sidecar_http

// A person's own acts on the old versions of their files, for a host that runs the core itself: an app, and ur.io's page
// Worker, and for ur daemon's methods (old_version_daemon_methods.go), which the apps over it call (§11.7's "Dropped
// history"; D-UI-111, DESIGN-UI.md ST19; decision 1451). Only a person's: `ur history` is the same in a terminal, and an
// agent has the dry run alone (D-MCP-32).
//
//	places   the repositories that hold files and whose old versions this device may delete (AclState.MayDrop): general
//	         ones, in file mode. Mail, saved logins and records keep themselves and are no person's files here. A git
//	         repository is none: a drop is refused on a git-mode ref, and what Git LFS keeps for one has no old versions
//	files    each file with old versions and the most they take (EvsRepo.OldVersions). Where the history is too long for
//	         that, Counted is false, and the person finds the file in its folder (Folder)
//	check    the server's dry run of what a drop of one file, or of the files shown below one folder, takes and leaves.
//	         It changes nothing. What stays is told by ids, whose sentences are `ur history drop`'s
//	delete   the drop of what was checked, by the check's id. As in ur the person types the name (Confirm), and the word
//	         now where the seven days are left out. Where a browser runs this, whoever runs its page could type both, so
//	         their presence key confirms it first, over the check, the name and the time (harness_save.go), in a
//	         window that is told by the check itself what is deleted (harness_save_facts_old_versions.go)
//	stop     a drop's cancel, up to a minute before it runs. Stopping deletes nothing, and still takes the presence key in
//	         a browser, whose window is told which deletion: whoever runs the page would keep what the person wants gone
//
// Names are the person's own: they go to their own screen and into no log (I-13). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// Why old versions weren't shown, checked, deleted or kept: identifiers.
const (
	OldVersionsCodeChanged       = "changed"
	OldVersionsCodeGone          = "gone"
	OldVersionsCodeHolderOffline = "holder_offline"
	OldVersionsCodeLimit         = "limit"
	OldVersionsCodeLocked        = "locked"
	OldVersionsCodeNotAllowed    = "not_allowed"
	OldVersionsCodeNothing       = "nothing"
	OldVersionsCodeStorageFull   = "storage_full"
	OldVersionsCodeTooLarge      = "too_large"
	OldVersionsCodeTooLate       = "too_late"
	OldVersionsCodeTyped         = "typed"
	OldVersionsCodeUnavailable   = "unavailable"
	OldVersionsCodeUnfollowed    = "unfollowed"
	OldVersionsCodeUnlock        = "unlock"
)

// What a drop leaves, each the sentence of its name in evs_drop_preview.go: identifiers.
const (
	OldVersionsStaysSmallFiles    = "small_files"
	OldVersionsStaysFullCopies    = "full_copies"
	OldVersionsStaysMayFullCopies = "may_full_copies"
	OldVersionsStaysOffline       = "offline_devices"
	OldVersionsStaysUndoCopies    = "undo_copies"
)

// The repositories asked at once how they are kept.
const oldVersionsModeReadCount = 8

// An act that isn't a person's own.
var ErrOldVersionsUnconfirmed = errors.New("evs: only a person deletes old versions")

// The place's history is locked by an admin.
var ErrOldVersionsLocked = errors.New("evs: the history of this place is locked")

// A place whose files' old versions this device may delete.
type OldVersionsPlace struct {
	RepoId Id `json:"repo_id"`
	// The person's own name for it, else its title in the team's directory, else "".
	Name string `json:"name,omitempty"`
	// An admin keeps every version there: nothing can be deleted.
	Locked bool `json:"locked,omitempty"`
}

// What the page starts with.
type OldVersionsPlaces struct {
	Places []*OldVersionsPlace `json:"places"`
	// This device opens a git repository, whose old versions no drop takes.
	HasGit bool `json:"has_git,omitempty"`
	// A repository couldn't be read now, so a place may be missing.
	Unread bool `json:"unread,omitempty"`
}

// The files of a place.
type OldVersionsFiles struct {
	// Whether the old versions were counted. Files is empty where they weren't, which doesn't say that there are none.
	Counted bool                  `json:"counted"`
	Files   []*EvsOldVersionsFile `json:"files,omitempty"`
}

// A file or a folder of a place, as its folder lists it.
type OldVersionsEntry struct {
	Path   string `json:"path"`
	Folder bool   `json:"folder,omitempty"`
}

// What a check is asked.
type OldVersionsCheckArgs struct {
	RepoId Id `json:"repo_id"`
	// The file or the folder the person chose.
	Path string `json:"path"`
	// A folder's files with old versions, as the person was shown them. Empty for a file.
	Files []string `json:"files,omitempty"`
	// A folder whose files weren't counted: each file that is in it now.
	WholeFolder bool `json:"whole_folder,omitempty"`
}

// One file of a check.
type OldVersionsCheckedFile struct {
	Path         string `json:"path"`
	VersionCount int64  `json:"version_count"`
	Removed      bool   `json:"removed,omitempty"`
}

// A completed dry run, for a person before they agree.
type OldVersionsCheck struct {
	// What Delete names.
	CheckId string `json:"check_id"`
	// What the person types.
	Confirm      string                    `json:"confirm"`
	Files        []*OldVersionsCheckedFile `json:"files"`
	VersionCount uint64                    `json:"version_count"`
	// What is freed, and of it what goes a little later, being too young.
	FreedByteCount uint64 `json:"freed_byte_count"`
	YoungByteCount uint64 `json:"young_byte_count,omitempty"`
	// What stays: small files' content, and what lies packed with others.
	SmallByteCount  uint64 `json:"small_byte_count,omitempty"`
	PackedByteCount uint64 `json:"packed_byte_count,omitempty"`
	// Content that a version that is kept has too.
	SharedByteCount uint64 `json:"shared_byte_count,omitempty"`
	// Changes that this device made to the deleted files among them and never stored: they go too, and nobody else has them.
	UnsentCount int `json:"unsent_count,omitempty"`
	// The signed times of the oldest and the newest version it takes, 0 for not known.
	OldestMs int64 `json:"oldest_ms,omitempty"`
	NewestMs int64 `json:"newest_ms,omitempty"`
	// OldVersionsStays* values, in the order they are said.
	Stays []string `json:"stays"`
}

// What Delete is asked.
type OldVersionsDeleteArgs struct {
	// Their own act.
	Confirmed bool   `json:"-"`
	RepoId    Id     `json:"repo_id"`
	CheckId   string `json:"check_id"`
	// The name as the person typed it.
	Confirm string `json:"confirm"`
	// Without the seven days, for which the person typed the word now.
	Now        bool   `json:"now,omitempty"`
	ConfirmNow string `json:"confirm_now,omitempty"`
}

// What a drop did.
type OldVersionsDeleted struct {
	// It has several where the files are many. A drop that stopped short names those that stand.
	DropIds []string `json:"drop_ids"`
	// When it runs. Until a minute before it can be stopped.
	RunsAtMs int64 `json:"runs_at_ms,omitempty"`
	// It took small files, whose content stays sealed.
	SmallFilesStay bool `json:"small_files_stay,omitempty"`
}

// One drop of a place.
type OldVersionsDrop struct {
	DropId string `json:"drop_id"`
	// A SidecarDropState.
	State    string `json:"state"`
	RunsAtMs int64  `json:"runs_at_ms,omitempty"`
	// Whether Stop still takes it.
	CanStop bool `json:"can_stop,omitempty"`
	// Its time has passed, and it waits because the server can't tell whether it already ran.
	Unsure         bool   `json:"unsure,omitempty"`
	FreedByteCount uint64 `json:"freed_byte_count,omitempty"`
	// The files this device can name that it lists.
	Paths []string `json:"paths,omitempty"`
}

// The acts of one screen. Safe for concurrent use.
type OldVersionActs struct {
	owner *Sidecar
}

// The acts for a screen that opens now.
func (self *Sidecar) OldVersionActs() *OldVersionActs {
	return &OldVersionActs{owner: self}
}

// err's code, "" for one that is no refusal: the network's answer is missing.
func OldVersionsRefusalOf(err error) string {
	if err == nil {
		return ""
	}
	for _, known := range []struct {
		err  error
		code string
	}{
		{err: ErrOldVersionsUnconfirmed, code: OldVersionsCodeNotAllowed},
		{err: ErrOldVersionsLocked, code: OldVersionsCodeLocked},
		{err: ErrSidecarActPresence, code: OldVersionsCodeUnlock},
		{err: ErrEvsHolderOffline, code: OldVersionsCodeHolderOffline},
		{err: ErrEvsDropConfirm, code: OldVersionsCodeTyped},
		{err: ErrEvsDropRefused, code: OldVersionsCodeNotAllowed},
		{err: ErrEvsDropStale, code: OldVersionsCodeChanged},
		{err: ErrEvsDropPreviewMissing, code: OldVersionsCodeChanged},
		{err: ErrEvsDropListMismatch, code: OldVersionsCodeChanged},
		{err: ErrEvsDropNotPending, code: OldVersionsCodeGone},
		{err: ErrEvsDropState, code: OldVersionsCodeTooLate},
		{err: ErrEvsDropTooLarge, code: OldVersionsCodeTooLarge},
		{err: ErrEvsDropUnlinked, code: OldVersionsCodeUnfollowed},
		{err: ErrEvsDropPath, code: OldVersionsCodeNothing},
		{err: ErrEvsPathAbsent, code: OldVersionsCodeNothing},
		{err: ErrSidecarNoIdentity, code: OldVersionsCodeUnavailable},
		{err: ErrComputeComponentUnavailable, code: OldVersionsCodeUnavailable},
	} {
		if errors.Is(err, known.err) {
			return known.code
		}
	}
	if refused := (*EvsError)(nil); errors.As(err, &refused) {
		switch limitKey := refused.Quota.GetLimitKey(); {
		case limitKey == quotaLimitKeyDropsPerDay || limitKey == quotaLimitKeyDropPreviewsPerDay || limitKey == quotaLimitKeyDropUploadBytesPerDay:
			return OldVersionsCodeLimit
		case refused.Quota != nil:
			return OldVersionsCodeStorageFull
		case refused.Status == 403:
			return OldVersionsCodeNotAllowed
		}
	}
	return ""
}

// What the acts ask evs with and as whom, refused on a device that has no identity or no evs yet.
func (self *OldVersionActs) client() (*EvsClient, *SidecarIdentity, error) {
	identity, client := self.owner.Identity(), self.owner.EvsClient()
	if identity == nil {
		return nil, nil, ErrSidecarNoIdentity
	}
	if client == nil {
		return nil, nil, ErrComputeComponentUnavailable
	}
	return client, identity, nil
}

// The repository, where this device may delete old versions in it; locked refuses a drop there and no stop.
func (self *OldVersionActs) repo(repoId Id) (repo *EvsRepo, locked bool, err error) {
	client, identity, err := self.client()
	if err != nil {
		return nil, false, err
	}
	state, err := self.owner.verifiedConfigState()
	if err != nil {
		return nil, false, err
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, false, err
	}
	if !oldVersionsPlaceRow(state.Repo(repoId)) || !acl.MayDrop(identity.SidecarId, repoId, self.owner.clock.Now()).Allowed {
		return nil, false, fmt.Errorf("%w: this device may not delete old versions there", ErrEvsDropRefused)
	}
	return client.Repo(repoId), !acl.RepoLockAllowsDrop(repoId, false), nil
}

// A standing repository of files or of git, and no inbox.
func oldVersionsPlaceRow(row *protocol.AclRepo) bool {
	return row.GetKind() == protocol.RepoKind_REPO_KIND_GENERAL && row.GetInbox() == protocol.RepoInbox_REPO_INBOX_NONE && aclRepoRowStands(row)
}

// The places, by name, those without one last.
func (self *OldVersionActs) Places(ctx context.Context) (*OldVersionsPlaces, error) {
	client, identity, err := self.client()
	if err != nil {
		return nil, err
	}
	state, err := self.owner.verifiedConfigState()
	if err != nil {
		return nil, err
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	network := &harnessSidecarNetwork{sidecar: self.owner}
	now := self.owner.clock.Now()
	repoIds := []Id{}
	for _, repoId := range acl.RepoIds() {
		if !oldVersionsPlaceRow(state.Repo(repoId)) {
			continue
		}
		read, installed := network.Allow(protocol.AclAction_ACL_ACTION_READ, AclResource{Kind: AclResourceRepo, RepoId: repoId}, now)
		if installed && read.Allowed {
			repoIds = append(repoIds, repoId)
		}
	}
	modes, unread, err := self.modes(ctx, client, repoIds)
	if err != nil {
		return nil, err
	}
	places := &OldVersionsPlaces{Places: []*OldVersionsPlace{}, Unread: unread}
	names := self.names(ctx)
	for _, repoId := range repoIds {
		switch modes[repoId] {
		case protocol.EvsRefMode_EVS_REF_GIT:
			places.HasGit = true
		case protocol.EvsRefMode_EVS_REF_FILE:
			if acl.MayDrop(identity.SidecarId, repoId, now).Allowed {
				places.Places = append(places.Places, &OldVersionsPlace{
					RepoId: repoId, Name: names[repoId], Locked: !acl.RepoLockAllowsDrop(repoId, false),
				})
			}
		}
	}
	slices.SortFunc(places.Places, func(a *OldVersionsPlace, b *OldVersionsPlace) int {
		if (a.Name == "") != (b.Name == "") {
			return cmp.Compare(len(b.Name), len(a.Name))
		}
		return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), a.RepoId.Cmp(b.RepoId))
	})
	return places, nil
}

// How each repository's main ref is kept, from what earlier reads saw, else asked now, oldVersionsModeReadCount at once.
// unread says that some weren't answered, and the error is for none that were.
func (self *OldVersionActs) modes(ctx context.Context, client *EvsClient, repoIds []Id) (modes map[Id]protocol.EvsRefMode, unread bool, err error) {
	modes = client.HeldMainRefModes(repoIds)
	asked := []Id{}
	for _, repoId := range repoIds {
		if _, held := modes[repoId]; !held {
			asked = append(asked, repoId)
		}
	}
	answers, errs := make([]protocol.EvsRefMode, len(asked)), make([]error, len(asked))
	turns := make(chan struct{}, oldVersionsModeReadCount)
	reads := sync.WaitGroup{}
	for i, repoId := range asked {
		reads.Add(1)
		go func() {
			defer reads.Done()
			turns <- struct{}{}
			defer func() { <-turns }()
			answers[i], errs[i] = self.mode(ctx, client.Repo(repoId))
		}()
	}
	reads.Wait()
	for i, repoId := range asked {
		if errs[i] != nil {
			unread, err = true, errs[i]
			continue
		}
		modes[repoId] = answers[i]
	}
	if unread && len(modes) == 0 || ctx.Err() != nil {
		return nil, true, cmp.Or(ctx.Err(), err)
	}
	return modes, unread, nil
}

// How the main ref of repo is kept, unspecified for one that nothing was written to.
func (self *OldVersionActs) mode(ctx context.Context, repo *EvsRepo) (protocol.EvsRefMode, error) {
	refId, err := repo.resolveRefId(ctx, nil, nil)
	if err != nil {
		return 0, err
	}
	head, err := repo.readHeadSummary(ctx, refId, true)
	if err != nil {
		return 0, err
	}
	if head.Version == 0 || head.Head.GetDeleted() {
		return protocol.EvsRefMode_EVS_REF_MODE_UNSPECIFIED, nil
	}
	return head.Head.GetRefMode(), nil
}

// What the places are called: the person's own names, over the titles in the team's directory. A name that can't be read
// now is left out, since it only labels.
func (self *OldVersionActs) names(ctx context.Context) map[Id]string {
	names := map[Id]string{}
	if directory, err := self.owner.DirectoryClient(); err == nil {
		shown, _ := directory.List(&DirectoryFilter{Kind: DirectoryAnnouncementKindRepo})
		for _, item := range shown {
			names[recordIdOf(item.Announcement.GetWhere().GetRepoId())] = item.Announcement.GetWhat().GetTitle()
		}
	}
	if setup, err := self.owner.GitHostSetup(); err == nil {
		own, _ := setup.RepositoryNames(ctx)
		for repoId, name := range own {
			names[repoId] = name
		}
	}
	return names
}

// The place's files with old versions, the most first.
func (self *OldVersionActs) Files(ctx context.Context, repoId Id) (*OldVersionsFiles, error) {
	repo, _, err := self.repo(repoId)
	if err != nil {
		return nil, err
	}
	old, err := repo.OldVersions(ctx, nil)
	if errors.Is(err, ErrEvsOldVersionsTooLong) {
		return &OldVersionsFiles{}, nil
	}
	if err != nil {
		return nil, err
	}
	return &OldVersionsFiles{Counted: true, Files: old.Files}, nil
}

// What is in a folder of the place, "" for the top, folders first.
func (self *OldVersionActs) Folder(ctx context.Context, repoId Id, folder string) ([]*OldVersionsEntry, error) {
	repo, _, err := self.repo(repoId)
	if err != nil {
		return nil, err
	}
	listing, err := repo.List(ctx, &EvsReadArgs{Path: folder})
	if err != nil {
		return nil, err
	}
	entries := make([]*OldVersionsEntry, 0, len(listing.Entries))
	for _, listed := range listing.Entries {
		entry := &OldVersionsEntry{Path: string(listed.Name), Folder: listed.Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY}
		if folder != "" {
			entry.Path = folder + "/" + entry.Path
		}
		entries = append(entries, entry)
	}
	slices.SortFunc(entries, func(a *OldVersionsEntry, b *OldVersionsEntry) int {
		if a.Folder != b.Folder {
			if a.Folder {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Path, b.Path)
	})
	return entries, nil
}

// The dry run of what the person chose: see the file header.
func (self *OldVersionActs) Check(ctx context.Context, args *OldVersionsCheckArgs) (*OldVersionsCheck, error) {
	repo, locked, err := self.repo(args.RepoId)
	if err != nil {
		return nil, err
	}
	if locked {
		return nil, ErrOldVersionsLocked
	}
	asked := &EvsDropPreviewArgs{Paths: []string{args.Path}, Recursive: args.WholeFolder}
	if 0 < len(args.Files) {
		asked = &EvsDropPreviewArgs{Paths: args.Files, Under: args.Path}
	}
	preview, err := repo.DropHistoryPreview(ctx, asked)
	if err != nil {
		return nil, err
	}
	if err := preview.Nothing(); err != nil {
		return nil, err
	}
	return oldVersionsCheckOf(preview), nil
}

// A drop's dry run in the app's form: the counts, the files by their paths and the dates of the versions that go.
func oldVersionsCheckOf(preview *EvsDropPreview) *OldVersionsCheck {
	check := &OldVersionsCheck{
		CheckId: hex.EncodeToString(preview.PreviewId), Confirm: EvsDropConfirmText(preview), VersionCount: preview.OldVersionCount(),
		FreedByteCount: preview.FreedBytes, YoungByteCount: preview.YoungBytes, SmallByteCount: preview.InlineBytes,
		PackedByteCount: preview.PackedBytes, SharedByteCount: preview.SharedBytes, UnsentCount: preview.UnsentCount, Stays: []string{},
	}
	for _, lineage := range preview.Lineages {
		versions := lineage.OldVersions()
		file := &OldVersionsCheckedFile{
			Path: lineage.Path, VersionCount: int64(len(versions)), Removed: lineage.DropPath.GetBoundary() == EvsDropBoundaryRemoved,
		}
		check.Files = append(check.Files, file)
		for _, version := range versions {
			if version.Time.IsZero() {
				continue
			}
			at := version.Time.UnixMilli()
			if check.OldestMs == 0 || at < check.OldestMs {
				check.OldestMs = at
			}
			check.NewestMs = max(check.NewestMs, at)
		}
	}
	slices.SortStableFunc(check.Files, func(a *OldVersionsCheckedFile, b *OldVersionsCheckedFile) int { return strings.Compare(a.Path, b.Path) })
	if 0 < preview.InlineBytes {
		check.Stays = append(check.Stays, OldVersionsStaysSmallFiles)
	}
	switch preview.FullCopies {
	case "":
	case EvsDropFullCopies:
		check.Stays = append(check.Stays, OldVersionsStaysFullCopies)
	default:
		check.Stays = append(check.Stays, OldVersionsStaysMayFullCopies)
	}
	check.Stays = append(check.Stays, OldVersionsStaysOffline, OldVersionsStaysUndoCopies)
	return check
}

// Has the person's presence key confirm an act on the place where a browser runs this, over content and the lines that
// factsOf makes of it. An app and ur asked them before.
func (self *OldVersionActs) confirm(
	ctx context.Context, repoId Id, content any, factsOf func(place *oldVersionsNamedPlace) ([]*ApprovalLine, error),
) error {
	saving := &harnessSaving{save: HarnessSaveOldVersions}
	gate, err := self.owner.openHarnessSave(saving)
	if err != nil {
		return err
	}
	if !gate.waits(nil) {
		return nil
	}
	if saving.facts, err = factsOf(&oldVersionsNamedPlace{repoId: repoId, name: self.names(ctx)[repoId]}); err != nil {
		return err
	}
	if saving.content, err = oldVersionsConfirmed(repoId, content, saving.facts); err != nil {
		return err
	}
	// a place is the network's, which the question names, and in no vault
	return gate.confirm(ctx, Id{})
}

// What the person's key confirms of an act: the place, what is asked for, and the lines that they read.
func oldVersionsConfirmed(repoId Id, content any, facts []*ApprovalLine) ([]byte, error) {
	return json.Marshal([]any{repoId, content, facts})
}

// Deletes what a check of this screen showed: see the file header. With an error the answer names the drops that stand.
func (self *OldVersionActs) Delete(ctx context.Context, args *OldVersionsDeleteArgs) (*OldVersionsDeleted, error) {
	if !args.Confirmed {
		return nil, ErrOldVersionsUnconfirmed
	}
	repo, locked, err := self.repo(args.RepoId)
	if err != nil {
		return nil, err
	}
	if locked {
		return nil, ErrOldVersionsLocked
	}
	// one text for the check, so that what the person's key confirms is the same whichever way it was given
	asked := *args
	asked.CheckId = ToolIdDigits(args.CheckId)
	args = &asked
	previewId, err := hex.DecodeString(args.CheckId)
	if err != nil {
		return nil, ErrEvsDropPreviewMissing
	}
	drop := &EvsDropHistoryArgs{PreviewId: previewId, ConfirmPath: args.Confirm, Now: args.Now, ConfirmNow: args.ConfirmNow}
	// what the drop would refuse is refused before the person is asked for their key
	if err := repo.dropConfirmed(drop); err != nil {
		return nil, err
	}
	if err := self.confirm(ctx, args.RepoId, args, func(place *oldVersionsNamedPlace) ([]*ApprovalLine, error) {
		preview := repo.client.dropPreview(args.RepoId, previewId)
		if preview == nil {
			return nil, ErrEvsDropPreviewMissing
		}
		if args.Now {
			return oldVersionsDeleteFacts(preview, place, 0, 0)
		}
		runsAtMs := self.owner.clock.Now().UnixMilli() + DefaultEvsFormatSettings().DropWindowMs()
		return oldVersionsDeleteFacts(preview, place, runsAtMs, runsAtMs-repo.client.settings.DropCancelMargin.Milliseconds())
	}); err != nil {
		return nil, err
	}
	result, err := repo.DropHistory(ctx, drop)
	if result == nil {
		return nil, err
	}
	deleted := &OldVersionsDeleted{DropIds: []string{}, SmallFilesStay: 0 < result.InlineBytes}
	for _, push := range result.Pushes {
		deleted.DropIds = append(deleted.DropIds, push.DropId.String())
		deleted.RunsAtMs = max(deleted.RunsAtMs, push.NotBefore.UnixMilli())
	}
	return deleted, err
}

// The place's drops, the newest first.
func (self *OldVersionActs) Drops(ctx context.Context, repoId Id) ([]*OldVersionsDrop, error) {
	repo, _, err := self.repo(repoId)
	if err != nil {
		return nil, err
	}
	known, err := repo.KnownPaths(ctx, nil)
	if err != nil {
		return nil, err
	}
	listed, err := repo.Drops(ctx, &EvsDropsArgs{KnownPaths: known})
	if err != nil {
		return nil, err
	}
	refId, err := repo.resolveRefId(ctx, nil, nil)
	if err != nil {
		return nil, err
	}
	stopBy := self.owner.clock.Now().Add(repo.client.settings.DropCancelMargin).UnixMilli()
	drops := []*OldVersionsDrop{}
	for _, drop := range listed {
		dropId, err := IdFromBytes(drop.Status.GetDropId())
		state, known := SidecarDropStateOf(drop.Status.GetState())
		if err != nil || !known || !bytes.Equal(drop.Status.GetRefId(), refId.Bytes()) {
			continue
		}
		pending := state == SidecarDropPending
		drops = append(drops, &OldVersionsDrop{
			DropId: dropId.String(), State: string(state), RunsAtMs: drop.Status.GetNotBeforeMs(), FreedByteCount: drop.Status.GetFreedBytes(),
			CanStop: pending && stopBy < drop.Status.GetNotBeforeMs(), Unsure: pending && drop.WaitText() != "", Paths: drop.Paths,
		})
	}
	slices.Reverse(drops)
	return drops, nil
}

// Stops a drop that hasn't run: every version stays.
func (self *OldVersionActs) Stop(ctx context.Context, repoId Id, dropId Id, confirmed bool) error {
	if !confirmed {
		return ErrOldVersionsUnconfirmed
	}
	repo, _, err := self.repo(repoId)
	if err != nil {
		return err
	}
	if err := self.confirm(ctx, repoId, dropId, func(place *oldVersionsNamedPlace) ([]*ApprovalLine, error) {
		drops, err := self.Drops(ctx, repoId)
		if err != nil {
			return nil, err
		}
		at := slices.IndexFunc(drops, func(drop *OldVersionsDrop) bool { return drop.DropId == dropId.String() })
		switch {
		case at < 0 || drops[at].State != string(SidecarDropPending):
			return nil, ErrEvsDropNotPending
		case !drops[at].CanStop:
			return nil, fmt.Errorf("%w: too close to the drop's window end", ErrEvsDropState)
		}
		return oldVersionsStopFacts(drops[at], place), nil
	}); err != nil {
		return err
	}
	_, err = repo.CancelDrop(ctx, &EvsCancelDropArgs{DropId: dropId})
	return err
}
