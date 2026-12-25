//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The git-lfs tip check (§11.11's tip check and journal rows; R-EVS-20, D-EVS-28, D-EVS-41, FI-2, FI-9, FS-73;
// EVS2-M10-27). git-lfs uploads only objects of commits the remote's old tip does not reach, so a force push to an
// ancestor, a new ref or tag at old history, an import, `--no-verify` and GIT_LFS_SKIP_PUSH upload nothing: §11.16
// rejected trusting pre-push for that. So for every git-mode update from old to new, through any listener or
// git-remote-ur, the daemon takes R(new) less R(old) (evs_lfs_required.go), old being the tip the push's TIP CAS names,
// none for a new ref or the first push after a DELETE, and reads each object's newest ur/lfs version, by a head read
// wherever the store's cache shows none:
//
//	fresh    a creation or touch signed under LfsFreshAge (5 days) ago: nothing to write
//	stale    older: one protecting touch of them all, in one ur/lfs push (parts as the sender needs), retried as the
//	         journal's pushes are, whose 200 comes before the git push's POST, each naming the version read so a prune
//	         that read it fails path-level CAS; a 409 rereads the path, a newer version counting as fresh
//	missing  absent or removed: `ng <ref> lfs objects missing`, nothing published, the journal entry dropped, the
//	         hook printing `git lfs push --object-id <remote> <oid>...` and up to LfsMissingShownCount (20) oids, each
//	         with a path that needs it and when its prune committed
//	again    before a push id's first POST when the check is over LfsCheckMaxAge (1 h) old, a shared ref's push, an owned
//	         ref's from the queue and each push of an import alike: the push may have waited for hours, or the computer
//	         slept, and past 2 days of that a prune may take what the check found fresh. Ages are read by evsLfsAge
//	owned    an owned ref, accepted at once, is checked before its first POST, where a missing object holds its entry,
//	         `ur status` naming the objects and the command, until `ur evs retry` after their upload, or a later tip
//	         that does not need them
//
// The check and the git push are two commits ordered by the journal, never merged: git-mode refs commit only on TIP.
// Ordinary pushes write no touch, since their objects were just uploaded and read as fresh. `ur evs import` first
// uploads, through the store, each object the imported tip requires that <dir>'s own git-lfs store holds, touches a stale
// one the store alone holds as the check does, and refuses to go on where neither store holds one, or where the network
// has no store for them. An import whose objects went while it ran stops before the push that would follow, and the same
// command stores them from <dir> again.
//
// The check runs while the network is in §19.11's format2 gate (EvsClient.Format2Admitted), which git-lfs's store
// rides: outside it a push is published as before M10. The plaintext paths it prints go to the pushing client's own
// terminal, never a log (I-13).
//
// Desktop legs only. Package-level functions are safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// How long ago at was, by now: the longer of what the running clock and the wall clock say, since the running clock
// stands still while a computer sleeps and the wall clock may be set back. An age read too long costs one touch or one
// more look; one read too short would leave an object to a prune.
func evsLfsAge(now time.Time, at time.Time) time.Duration {
	return max(now.Sub(at), now.Round(0).Sub(at.Round(0)))
}

// What git hears for an update the check refuses.
const evsLfsTipCheckRefusal = "lfs objects missing"

// The check found objects the store does not hold: the update is refused and nothing is published.
var ErrEvsLfsObjectsMissing = errors.New("evs: git-lfs objects missing")

// Objects an import's tip needs went from the store between two of its pushes. The next run of the import stores them from
// its source again, or finds that nobody holds them (ErrEvsLfsObjectsMissing), so this alone gives no branch up.
var errEvsImportLfsWent = errors.New("evs: git-lfs objects went from the network's store while the import ran")

// One check's inputs.
type EvsLfsTipCheckArgs struct {
	Mount *EvsLocalRepo
	Store *EvsLfsStore
	// The tip the push's TIP CAS names; nil for a new ref or the first push after a DELETE.
	Old *EvsGitOid
	New EvsGitOid
}

// What one check found.
type EvsLfsTipCheckResult struct {
	// The objects the new tip needs that the store does not hold, by oid, each with a path and its prune's time.
	Missing []*EvsLfsMissingObject
	// How many required objects were fresh, and how many the check touched.
	FreshCount   int
	TouchedCount int
	CheckedAt    time.Time
}

// An object a tip needs that the store does not hold.
type EvsLfsMissingObject struct {
	Requirement *EvsLfsRequirement
	// zero when the store never held it
	RemovedAt time.Time
}

// Runs the check: see the file header. An error other than the result's Missing is the store's or git's, which refuses
// the update as any publish error would.
func EvsLfsTipCheck(ctx context.Context, args *EvsLfsTipCheckArgs) (*EvsLfsTipCheckResult, error) {
	settings := args.Store.settings
	required, err := EvsLfsRequiredDiff(ctx, &EvsLfsGitRepo{Git: args.Mount.git, Dir: args.Mount.BareDir, Settings: settings}, args.Old, args.New)
	if err != nil {
		return &EvsLfsTipCheckResult{CheckedAt: args.Store.clock.Now()}, err
	}
	return evsLfsProtect(ctx, args.Store, required, false)
}

// Holds what a tip about to be published requires against a prune that read the store before that tip stood: the check's
// fresh, stale and missing rows over required. fresh reads every object's version from evs, and none from the store's cache.
func evsLfsProtect(ctx context.Context, store *EvsLfsStore, required []*EvsLfsRequirement, fresh bool) (*EvsLfsTipCheckResult, error) {
	settings := store.settings
	result := &EvsLfsTipCheckResult{CheckedAt: store.clock.Now()}
	if len(required) == 0 {
		return result, nil
	}
	oids := make([]EvsLfsOid, 0, len(required))
	byOid := map[EvsLfsOid]*EvsLfsRequirement{}
	for _, requirement := range required {
		oids = append(oids, requirement.Oid)
		byOid[requirement.Oid] = requirement
	}
	newest, err := store.Newest(ctx, oids, fresh)
	if err != nil {
		return nil, err
	}
	stale := []*EvsLfsObject{}
	for _, object := range newest {
		switch {
		case !object.Present():
			result.Missing = append(result.Missing, &EvsLfsMissingObject{Requirement: byOid[object.Oid], RemovedAt: object.removedAt()})
		case evsLfsAge(result.CheckedAt, object.SignedAt) < settings.LfsFreshAge:
			result.FreshCount += 1
		default:
			stale = append(stale, object)
		}
	}
	if 0 < len(result.Missing) || len(stale) == 0 {
		return result, nil
	}
	_, err = store.Touch(ctx, stale)
	var conflict *EvsPathConflictError
	switch {
	case errors.As(err, &conflict):
		// another touch or a prune moved one: read them again, a newer version counting as fresh
		staleOids := make([]EvsLfsOid, 0, len(stale))
		for _, object := range stale {
			staleOids = append(staleOids, object.Oid)
		}
		reread, err := store.Newest(ctx, staleOids, true)
		if err != nil {
			return nil, err
		}
		again := []*EvsLfsObject{}
		for i, object := range reread {
			switch {
			case !object.Present():
				result.Missing = append(result.Missing, &EvsLfsMissingObject{Requirement: byOid[object.Oid], RemovedAt: object.removedAt()})
			case stale[i].Version < object.Version:
				result.FreshCount += 1
			default:
				again = append(again, object)
			}
		}
		if 0 < len(result.Missing) || len(again) == 0 {
			return result, nil
		}
		if _, err := store.Touch(ctx, again); err != nil {
			return nil, err
		}
		result.TouchedCount = len(again)
	case err != nil:
		return nil, err
	default:
		result.TouchedCount = len(stale)
	}
	return result, nil
}

// The lines the hook prints for a check that found missing objects, refName's: the command that uploads them and up to
// LfsMissingShownCount objects, each with a path that needs it and when its prune committed.
func EvsLfsMissingLines(refName string, missing []*EvsLfsMissingObject, settings *EvsSettings) []string {
	oids := make([]string, 0, len(missing))
	for _, object := range missing {
		oids = append(oids, object.Requirement.Oid.String())
	}
	lines := []string{
		fmt.Sprintf("ur: %s: %d git-lfs object(s) this push needs are not stored; upload them, then push again:", refName, len(missing)),
		"ur:   git lfs push --object-id <remote> " + strings.Join(oids, " "),
	}
	for i, object := range missing {
		if settings.LfsMissingShownCount <= i {
			lines = append(lines, fmt.Sprintf("ur:   and %d more", len(missing)-i))
			break
		}
		line := fmt.Sprintf("ur:   %s needed by %s", object.Requirement.Oid, object.Requirement.Path)
		if !object.RemovedAt.IsZero() {
			line += ", pruned " + object.RemovedAt.UTC().Format(time.RFC3339)
		}
		lines = append(lines, line)
	}
	return lines
}

// The receiver's git-lfs store, made once.
func (self *EvsGitReceiver) lfsStore() *EvsLfsStore {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.lfs == nil {
		self.lfs = NewEvsLfsStore(self.repo)
	}
	return self.lfs
}

// The check of an update from old to new on this receiver's mount, nil while the network is outside the format2 gate
// or for a deletion, and in the sidecar_testhooks build where FS-73's twin switched it off (evs_lfs_tipcheck_testhooks.go).
func (self *EvsGitReceiver) lfsTipCheck(ctx context.Context, old *EvsGitOid, new *EvsGitOid) (*EvsLfsTipCheckResult, error) {
	if new == nil || !self.client.Format2Admitted() || evsLfsTipCheckSwitchedOff(self.mount) {
		return nil, nil
	}
	return EvsLfsTipCheck(ctx, &EvsLfsTipCheckArgs{Mount: self.mount, Store: self.lfsStore(), Old: old, New: *new})
}

// The again row: checked, or the check made anew where it is over LfsCheckMaxAge old, with ErrEvsLfsObjectsMissing where
// an object went since.
func (self *EvsGitReceiver) lfsTipCheckAgain(ctx context.Context, checked *EvsLfsTipCheckResult, old *EvsGitOid, new *EvsGitOid) (*EvsLfsTipCheckResult, error) {
	if checked == nil || evsLfsAge(self.clock.Now(), checked.CheckedAt) <= self.settings.LfsCheckMaxAge {
		return checked, nil
	}
	again, err := self.lfsTipCheck(ctx, old, new)
	if err == nil && again != nil && 0 < len(again.Missing) {
		err = ErrEvsLfsObjectsMissing
	}
	return again, err
}

// The code git config ends with where nothing sets what it was asked for.
const evsGitConfigUnset = 1

// The folders in which git-lfs may keep the objects of dir, a repository or a checkout: its own, and, by git's word, those of
// the repository that a linked worktree is of, or where lfs.storage puts them. A dir that is gone has none. An error is no
// word of git's on dir, and the folders beside it are not all.
func evsLfsObjectsDirs(ctx context.Context, git *EvsGitRunner, dir string) ([]string, error) {
	dirs := []string{filepath.Join(dir, ".git", "lfs", "objects"), filepath.Join(dir, "lfs", "objects")}
	// with none of the person's own configuration where git refuses that, one with a broken line, say
	envs := [][]string{nil}
	if home, err := os.UserHomeDir(); err == nil {
		// git-lfs reads it, and it may name one folder for all their repositories
		envs = [][]string{{"HOME=" + home}, nil}
	}
	asks := func(args ...string) (string, error) {
		for _, env := range envs {
			out, err := git.RunWith(ctx, &EvsGitRunArgs{Dir: dir, Args: args, Env: env})
			if err != nil && !evsGitRefused(err) {
				return "", err
			}
			if code, _ := EvsGitExitCode(err); err == nil || code == evsGitConfigUnset {
				return filepath.FromSlash(strings.TrimRight(string(out), "\r\n")), nil
			}
		}
		return "", nil
	}
	within := func(base string, path string) string {
		if filepath.IsAbs(path) {
			return path
		}
		return filepath.Join(base, path)
	}
	common, err := asks("rev-parse", "--git-common-dir")
	if err != nil || common == "" {
		return dirs, err
	}
	common = within(dir, common)
	// git-lfs takes it as it is written, a ~ too, and an empty one as none
	storage, err := asks("config", "--get", "lfs.storage")
	if err != nil {
		return dirs, err
	}
	if storage == "" {
		storage = "lfs"
	}
	return append(dirs, filepath.Join(within(common, storage), "objects")), nil
}

// What an import's tip requires, which its pushes look at again.
type evsImportLfs struct {
	store     *EvsLfsStore
	required  []*EvsLfsRequirement
	checkedAt time.Time
}

// The again row for a push of an import. An object that went since the uploads ends the run before the push that would
// have brought a tip to evs without it.
func (self *evsImporter) lookAtLfsAgain(ctx context.Context) error {
	lfs := self.lfs
	if lfs == nil || evsLfsAge(lfs.store.clock.Now(), lfs.checkedAt) <= self.settings.LfsCheckMaxAge {
		return nil
	}
	checked, err := evsLfsProtect(ctx, lfs.store, lfs.required, false)
	if err != nil {
		return err
	}
	if 0 < len(checked.Missing) {
		oids := make([]string, 0, len(checked.Missing))
		for _, object := range checked.Missing {
			oids = append(oids, object.Requirement.Oid.String())
		}
		return fmt.Errorf("%w; run the same import again, which stores them from its source: %d of them, %s", errEvsImportLfsWent,
			len(oids), strings.Join(oids[:min(len(oids), self.settings.LfsMissingShownCount)], " "))
	}
	lfs.checkedAt = checked.CheckedAt
	return nil
}

// Whether dir's git-lfs store holds an object that required does not name, which the import leaves there. What cannot be
// looked at stops no import.
func (self *evsImporter) leavesLfs(ctx context.Context, dir string, required []*EvsLfsRequirement) bool {
	objectsDirs, err := evsLfsObjectsDirs(ctx, self.mount.git, dir)
	if err != nil {
		return false
	}
	brought := map[string]bool{}
	for _, requirement := range required {
		brought[requirement.Oid.String()] = true
	}
	left := false
	for _, objectsDir := range objectsDirs {
		filepath.WalkDir(objectsDir, func(path string, entry fs.DirEntry, err error) error {
			if left = left || err == nil && !entry.IsDir() && len(entry.Name()) == hex.EncodedLen(len(EvsLfsOid{})) && !brought[entry.Name()]; left || ctx.Err() != nil {
				return fs.SkipAll
			}
			return nil
		})
	}
	return left
}

// An import's uploads (§11.11's import row): each object the imported tip requires that one of dirs' git-lfs stores holds,
// stored or touched before the first push. An object neither store holds refuses the import by its name, as the tip check
// refuses a push. An import is run once and its source is then put away, so one that needs objects waits to know the
// gate, and is refused outside it, where no store takes them: pushed without them it would read as whole, and the
// person could delete the only copy. A locked repo's objects are versioned, so it takes them there too.
func (self *evsImporter) uploadLfs(ctx context.Context, dirs []string, tip EvsGitOid) error {
	required, err := EvsLfsRequired(ctx, &EvsLfsGitRepo{Git: self.mount.git, Dir: self.mount.BareDir, Settings: self.settings}, tip)
	if err != nil {
		return err
	}
	self.lfsLeft = self.leavesLfs(ctx, self.record.Dir, required)
	if len(required) == 0 {
		return nil
	}
	admitted, err := self.repo.client.awaitFormat2Admitted(ctx, self.settings.ImportGateWaitTimeout)
	if err != nil {
		return err
	}
	if !admitted {
		state, err := self.repo.client.verifier.config()
		if err != nil {
			return err
		}
		if state.Repo(self.repo.repoId).GetLock() != protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_LOCKED {
			return fmt.Errorf("%w: %w: the imported tip needs %d git-lfs object(s), and git-lfs files need storage format 2, "+
				"which this network does not have yet; the import stops here, so keep the source", ErrEvsImportRefused,
				ErrEvsFormatUnsupported, len(required))
		}
	}
	objectsDirs := []string{}
	for _, dir := range dirs {
		of, err := evsLfsObjectsDirs(ctx, self.mount.git, dir)
		if err != nil {
			return err
		}
		objectsDirs = append(objectsDirs, of...)
	}
	store := NewEvsLfsStore(self.repo)
	if admitted {
		// from before the first upload, so the look again comes no later than the oldest of them asks
		self.lfs = &evsImportLfs{store: store, required: required, checkedAt: store.clock.Now()}
	}
	elsewhere := []*EvsLfsRequirement{}
	for _, requirement := range required {
		text := requirement.Oid.String()
		held := false
		for _, objectsDir := range objectsDirs {
			path := filepath.Join(objectsDir, text[0:2], text[2:4], text)
			if _, err := os.Stat(path); err != nil {
				continue
			}
			_, err := store.UploadFile(ctx, requirement.Oid, requirement.Size, path)
			if errors.Is(err, ErrEvsLfsObjectInvalid) {
				// a broken copy: another place may hold it whole
				continue
			}
			if err != nil {
				return err
			}
			held = true
			break
		}
		if !held {
			elsewhere = append(elsewhere, requirement)
		}
	}
	if len(elsewhere) == 0 {
		return nil
	}
	missing := []string{}
	if admitted {
		// one the store alone holds may be one nothing has needed for longer than the window, which a prune that began
		// before this import takes out unless its version moves first
		checked, err := evsLfsProtect(ctx, store, elsewhere, true)
		if err != nil {
			return err
		}
		for _, object := range checked.Missing {
			missing = append(missing, object.Requirement.Oid.String())
		}
	} else {
		// a locked repo's, which no prune takes from
		oids := make([]EvsLfsOid, 0, len(elsewhere))
		for _, requirement := range elsewhere {
			oids = append(oids, requirement.Oid)
		}
		newest, err := store.Newest(ctx, oids, true)
		if err != nil {
			return err
		}
		for _, object := range newest {
			if !object.Present() {
				missing = append(missing, object.Oid.String())
			}
		}
	}
	if 0 < len(missing) {
		// oids alone: an error may reach a log, where no path is named (I-13)
		return fmt.Errorf("%w: neither the source nor the network's store holds %d of them: %s", ErrEvsLfsObjectsMissing,
			len(missing), strings.Join(missing[:min(len(missing), self.settings.LfsMissingShownCount)], " "))
	}
	return nil
}
