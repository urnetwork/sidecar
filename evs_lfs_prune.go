//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The git-lfs store's daily prune (§11.11's prune row; R-EVS-20, D-EVS-41, I-EVS-9, FS-73; EVS2-M10-28). Daily, an
// indexer or another device holding every ref runs it (reading 10; evs_lfs_prune_host.go): a second prune loses at
// path-level CAS harmlessly.
//
//	start    s, the clock at the start, and N, the store's window at s (evs_lfs_settings.go), never under 7 days; a
//	         window that can't be told prunes nothing (ErrEvsLfsWindowUnsure)
//	tips     every git-mode ref's head read from evs at s (ur/lfs itself no tip), each held to a tip the mount holds at
//	         that version, synced first where it lacks one (EvsLfsMountTips); a ref still lacking its tip refuses the
//	         prune (ErrEvsLfsPruneRefMissing), since a tip it cannot see could need an object, and so does a host
//	         that takes back what a loss cost it (ErrEvsLfsPruneReseeding), whose listing may lack another device's ref
//	required R(tip) for each tip of that read, and R(c) for each commit of the window: one whose committer date, or the
//	         time_ms of the push that introduced it (reading 9; evs_lfs_prune_pushes.go), is after s - N, and one that
//	         was a ref's tip at s - N, though it is none now
//	remove   each object on ur/lfs whose newest version, its last upload or touch, was signed before s - N and that
//	         nothing above requires, in pushes of LfsPruneRemoveCount objects at most, each removal naming its version,
//	         so a concurrent touch wins at path-level CAS: the prune then reruns from its start read, at most
//	         LfsPruneRerunCount times; barriers evs.lfs.prune.start, before the start's reads, and
//	         evs.lfs.prune.remove, after them and before the removal, hold a prune where a schedule races it
//	refuse   the host's own reasons not to run (EvsLfsPruneArgs.Refuse) are asked at the start and again before each
//	         removing push. A refusal, a read that fails and a commit of the window the mount no longer holds each end
//	         the prune with its error, before the first removal with nothing removed
//	purge    deletes the content a minute after the removal commits (§11.13); a repo locked since keeps it, its
//	         removal a versioned one
//
// R reads every tip and every commit in the window, so the prune runs off the daemon's foreground work. Plaintext paths
// never reach a log (I-13): only oids and counts do.
//
// Desktop legs only. Package-level functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// A git-mode ref evs holds whose tip the pruning device does not hold, even after a sync: nothing is removed.
	ErrEvsLfsPruneRefMissing = errors.New("evs: a git-lfs prune on a device missing a ref's tip")
	// The host of the store takes back what a loss cost it, so a ref another device holds, whose tip needs an object, may
	// not be listed yet: nothing is removed.
	ErrEvsLfsPruneReseeding = errors.New("evs: a git-lfs prune while devices send the store back what it lost")
	// Every rerun lost path-level CAS to a concurrent touch or prune.
	ErrEvsLfsPruneBusy = errors.New("evs: a git-lfs prune lost to concurrent writes every time")
	// A commit pushed within the window that the pruning device's repository no longer holds, so what it requires cannot
	// be told: nothing is removed.
	ErrEvsLfsPruneCommitMissing = errors.New("evs: a git-lfs prune on a device missing a recent commit")
)

// One git-mode ref as the prune's start read found it: its id and name, its head's version at evs, and the tip the
// device holds of it at that version, nil when it holds none.
type EvsLfsPruneTip struct {
	RefId   Id
	RefName []byte
	Version uint64
	Tip     *EvsGitOid
	// The ref's newest version deletes it: it has no tip, and what was pushed to it within the window still counts.
	Deleted bool
}

// The commits that the pushes since introduced, by their pushes' time_ms (reading 9), and those that were tips as since
// passed and are none now, over the refs tips names.
type EvsLfsPushedFunction func(ctx context.Context, tips []*EvsLfsPruneTip, since time.Time) ([]EvsGitOid, error)

// What one prune runs on. Every field but Refuse, Alarm and the test's is required.
type EvsLfsPruneArgs struct {
	Store *EvsLfsStore
	// R's repository: the mount's bare repository, read by the system git.
	Git *EvsLfsGitRepo
	// Every git-mode ref's head at evs and the tip the device holds of it, read at the start: a device that holds
	// every ref syncs a tip it lacks before it answers, and leaves Tip nil where it still lacks one.
	Tips func(ctx context.Context) ([]*EvsLfsPruneTip, error)
	// The commits pushes introduced within the window, and the tips they moved away from (EvsLfsMountPushedSince).
	PushedSince EvsLfsPushedFunction
	// Whether a settings version's signer held repo admin at its auth position (EvsLfsRepoAdmin).
	IsAdmin EvsLfsAdminFunction
	// Why nothing may be removed now, nil for nothing: asked after the start's clock read, and before each removing
	// push. nil refuses never.
	Refuse func(ctx context.Context) error
	// Alarms: a settings version no admin signed. nil discards.
	Alarm func(err error)
	// a test's: called after the start's clock read, and between the reads and the removal, where a racing write lands
	afterStart   func(ctx context.Context)
	beforeRemove func(ctx context.Context)
}

// What one prune did: oids and counts, never a path.
type EvsLfsPruneResult struct {
	Start  time.Time
	Window time.Duration
	// Tips and commits of the window whose objects were kept.
	TipCount    int
	CommitCount int
	// Objects the store held, those required, those too young, and those removed with their stored bytes.
	ObjectCount      int
	RequiredCount    int
	YoungCount       int
	Removed          []EvsLfsOid
	RemovedByteCount int64
	// Reruns after a lost CAS.
	RerunCount int
}

// The prune: see the file header. An error leaves in the result what was removed before it.
func EvsLfsPrune(ctx context.Context, args *EvsLfsPruneArgs) (*EvsLfsPruneResult, error) {
	result := &EvsLfsPruneResult{}
	if args.Store == nil || args.Git == nil || args.Tips == nil || args.PushedSince == nil || args.IsAdmin == nil {
		return result, fmt.Errorf("%w: a git-lfs prune needs its store, repository, tips, pushes and admins", errInvalidSettings)
	}
	settings := args.Store.settings
	for attempt := 0; attempt <= settings.LfsPruneRerunCount; attempt += 1 {
		err := evsLfsPruneOnce(ctx, args, result)
		var conflict *EvsPathConflictError
		if errors.As(err, &conflict) {
			// a touch or another prune moved an object after the start read: from the start again
			result.RerunCount += 1
			continue
		}
		return result, err
	}
	return result, ErrEvsLfsPruneBusy
}

// One run from its start read, what it removes added to result.
func evsLfsPruneOnce(ctx context.Context, args *EvsLfsPruneArgs, result *EvsLfsPruneResult) error {
	store := args.Store
	refuse := func() error {
		if args.Refuse == nil {
			return nil
		}
		return args.Refuse(ctx)
	}
	start := store.clock.Now()
	// after the start's clock read, before any read: a schedule holds a prune between its start and its removal here
	testHookBarrier("evs.lfs.prune.start", EvsKeyId(store.repo.repoId))
	if args.afterStart != nil {
		args.afterStart(ctx)
	}
	if err := refuse(); err != nil {
		return err
	}
	window, err := store.Window(ctx, args.IsAdmin, args.Alarm)
	if err != nil {
		return err
	}
	window = max(window, store.settings.LfsPruneWindowFloor)
	result.Start, result.Window = start, window
	since := start.Add(-window)

	refs, err := args.Tips(ctx)
	if err != nil {
		return err
	}
	refs = slices.DeleteFunc(slices.Clone(refs), func(ref *EvsLfsPruneTip) bool { return bytes.Equal(ref.RefName, EvsLfsRefName) })
	tips := []EvsGitOid{}
	for _, ref := range refs {
		switch {
		case ref.Deleted:
		case ref.Tip == nil:
			return fmt.Errorf("%w: a ref at version %d", ErrEvsLfsPruneRefMissing, ref.Version)
		default:
			tips = append(tips, *ref.Tip)
		}
	}
	commits, err := evsLfsCommitsSince(ctx, args.Git, tips, since)
	if err != nil {
		return err
	}
	pushed, err := args.PushedSince(ctx, refs, since)
	if err != nil {
		return err
	}
	commits = append(commits, pushed...)
	slices.SortFunc(commits, func(a EvsGitOid, b EvsGitOid) int { return bytes.Compare(a[:], b[:]) })
	commits = slices.Compact(commits)
	required, err := evsLfsRequiredBy(ctx, args.Git, tips, commits)
	if err != nil {
		return err
	}

	oids, err := store.List(ctx)
	if err != nil {
		return err
	}
	result.TipCount, result.CommitCount = len(tips), len(commits)
	result.ObjectCount, result.RequiredCount, result.YoungCount = len(oids)+len(result.Removed), 0, 0
	objects, err := store.Newest(ctx, oids, true)
	if err != nil {
		return err
	}
	stale := []*EvsLfsObject{}
	for _, object := range objects {
		switch {
		case !object.Present():
		case required[object.Oid]:
			result.RequiredCount += 1
		case !object.SignedAt.Before(since):
			result.YoungCount += 1
		default:
			stale = append(stale, object)
		}
	}
	// after every read and before the removal: a schedule holds a prune here while a touch or another prune lands
	testHookBarrier("evs.lfs.prune.remove", EvsKeyId(store.repo.repoId))
	if args.beforeRemove != nil {
		args.beforeRemove(ctx)
	}
	for batch := range slices.Chunk(stale, max(1, store.settings.LfsPruneRemoveCount)) {
		if err := refuse(); err != nil {
			return err
		}
		if _, err := store.RemoveMany(ctx, batch); err != nil {
			return err
		}
		for _, object := range batch {
			result.Removed = append(result.Removed, object.Oid)
			result.RemovedByteCount += object.ByteCount
		}
	}
	return nil
}

// The prune's start read on a mount (EvsLfsPruneArgs.Tips): every git-mode ref evs lists for repo, at its head's version
// there, held to the tip the mount's sync engine applied at that version, the ref replayed first where the mount has not
// applied it, as a device holding every ref syncs a tip it lacks. A ref whose replay fails or still leaves it without
// that version's tip, one the mount applied to another chain, and one the mount holds that the listing leaves out or
// gives another mode, answers no tip, so the prune refuses (ErrEvsLfsPruneRefMissing) rather than remove what that tip
// could need. So does one whose version there the mount is past: evs has not taken all of it back. While the host's
// reseed gate is on (§19.10) nothing vouches for a ref this mount never held, and there are no tips
// (ErrEvsLfsPruneReseeding). A deleted ref has no tip, and is held to its deletion alike, since what was pushed to it
// lately counts.
func EvsLfsMountTips(mount *EvsLocalRepo, repo *EvsRepo) func(ctx context.Context) ([]*EvsLfsPruneTip, error) {
	return func(ctx context.Context) ([]*EvsLfsPruneTip, error) {
		engine := mount.Sync()
		if engine == nil {
			return nil, fmt.Errorf("%w: a mount with no sync engine", errInvalidSettings)
		}
		listing, err := repo.ListRefs(ctx, nil)
		if err != nil {
			return nil, err
		}
		if listing.Reseeding {
			return nil, ErrEvsLfsPruneReseeding
		}
		listed := map[Id]bool{}
		// the refs whose version the mount is past, at the version it holds
		past := map[Id]*EvsLfsPruneTip{}
		tips := []*EvsLfsPruneTip{}
		for _, summary := range listing.Refs {
			if summary.GetRefMode() != protocol.EvsRefMode_EVS_REF_GIT {
				continue
			}
			refId, err := IdFromBytes(summary.GetRefId())
			if err != nil {
				return nil, fmt.Errorf("%w: a listed ref's id", ErrEvsReplyInvalid)
			}
			listed[refId] = true
			version := summary.GetVersion()
			ref, err := engine.GitRef(ctx, refId)
			if err != nil {
				return nil, err
			}
			if ref.Version < version {
				// what fails here shows as the version the mount still lacks
				if err := engine.Replay(ctx, refId); err != nil && ctx.Err() != nil {
					return nil, ctx.Err()
				}
				if ref, err = engine.GitRef(ctx, refId); err != nil {
					return nil, err
				}
			}
			pruneTip := &EvsLfsPruneTip{RefId: refId, RefName: ref.Name, Version: version}
			tips = append(tips, pruneTip)
			if version < ref.Version {
				past[refId] = &EvsLfsPruneTip{RefId: refId, RefName: ref.Name, Version: ref.Version}
			}
			switch {
			case ref.Version < version || ref.StuckAt != 0:
				// not applied, or stopped at a version this device refuses
			case ref.Version == version && !bytes.Equal(ref.Chain[:], summary.GetChain()):
				// another history than the one this mount applied
			case ref.Version == version && ref.Deleted:
				pruneTip.Deleted = summary.GetDeleted()
			default:
				tip, held, err := engine.TipAt(ctx, refId, version)
				if err != nil {
					return nil, err
				}
				if held && !summary.GetDeleted() {
					pruneTip.Tip = &tip
				}
				// a ref deleted at the listing and re-created since has no tip there, as its own log says
				pruneTip.Deleted = !held && summary.GetDeleted()
			}
		}
		if 0 < len(past) {
			// a push since the listing, which the next one shows, or versions evs lost
			again, err := repo.ListRefs(ctx, nil)
			if err != nil {
				return nil, err
			}
			for _, summary := range again.Refs {
				refId, err := IdFromBytes(summary.GetRefId())
				if err != nil {
					return nil, fmt.Errorf("%w: a listed ref's id", ErrEvsReplyInvalid)
				}
				if tip := past[refId]; tip != nil && tip.Version <= summary.GetVersion() {
					delete(past, refId)
				}
			}
			for _, tip := range past {
				tips = append(tips, tip)
			}
		}
		held, err := engine.GitRefs()
		if err != nil {
			return nil, err
		}
		for _, ref := range held {
			if ref.Version != 0 && ref.Mode == protocol.EvsRefMode_EVS_REF_GIT && !listed[ref.RefId] {
				tips = append(tips, &EvsLfsPruneTip{RefId: ref.RefId, RefName: ref.Name, Version: ref.Version})
			}
		}
		return tips, nil
	}
}

// The commits reachable from tips whose committer date is after since: `git rev-list --since`, which stops a walk at
// commits older than since. One dated later that stands behind an older one was pushed with a date ahead of its push,
// whose own time PushedSince takes.
func evsLfsCommitsSince(ctx context.Context, repo *EvsLfsGitRepo, tips []EvsGitOid, since time.Time) ([]EvsGitOid, error) {
	return evsLfsRevList(ctx, repo, tips, nil, "--since="+strconv.FormatInt(since.Unix(), 10))
}

// The commits `git rev-list` answers for those reachable from tips and from none of before, each a commit or an annotated
// tag the repository holds.
func evsLfsRevList(ctx context.Context, repo *EvsLfsGitRepo, tips []EvsGitOid, before []EvsGitOid, options ...string) ([]EvsGitOid, error) {
	if len(tips) == 0 {
		return nil, nil
	}
	// on stdin: a repo's refs outnumber what a command line holds
	input := &bytes.Buffer{}
	for _, tip := range tips {
		fmt.Fprintf(input, "%s\n", tip)
	}
	for _, oid := range before {
		fmt.Fprintf(input, "^%s\n", oid)
	}
	gitArgs := append(append([]string{"rev-list"}, options...), "--stdin")
	out, err := repo.Git.RunWith(ctx, &EvsGitRunArgs{Dir: repo.Dir, Args: gitArgs, Input: input, Env: repo.Env})
	if err != nil {
		return nil, err
	}
	commits := []EvsGitOid{}
	for _, line := range strings.Fields(string(out)) {
		oid, err := evsGitOidDecodeHex([]byte(line))
		if err != nil {
			return nil, err
		}
		commits = append(commits, oid)
	}
	return commits, nil
}

// Every object on ur/lfs, by oid: its two fan-out levels listed from the root, the settings file and anything that is
// no object's path skipped.
func (self *EvsLfsStore) List(ctx context.Context) ([]EvsLfsOid, error) {
	isHexName := func(name []byte, length int) bool {
		if len(name) != length {
			return false
		}
		for _, character := range name {
			if !('0' <= character && character <= '9' || 'a' <= character && character <= 'f') {
				return false
			}
		}
		return true
	}
	list := func(path string) (*EvsListing, error) {
		listing, err := self.repo.List(ctx, &EvsReadArgs{RefName: EvsLfsRefName, Path: path, Fresh: true})
		if errors.Is(err, ErrEvsPathAbsent) {
			return &EvsListing{}, nil
		}
		return listing, err
	}
	root, err := list("")
	if err != nil {
		return nil, err
	}
	oids := []EvsLfsOid{}
	for _, first := range root.Entries {
		if first.Kind != protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY || !isHexName(first.Name, 2) {
			continue
		}
		middle, err := list(string(first.Name))
		if err != nil {
			return nil, err
		}
		for _, second := range middle.Entries {
			if second.Kind != protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY || !isHexName(second.Name, 2) {
				continue
			}
			leaves, err := list(string(first.Name) + "/" + string(second.Name))
			if err != nil {
				return nil, err
			}
			for _, leaf := range leaves.Entries {
				if leaf.Kind != protocol.EvsEntryKind_EVS_ENTRY_FILE || !isHexName(leaf.Name, 64) {
					continue
				}
				oid, err := EvsLfsOidDecodeHex(string(leaf.Name))
				if err != nil {
					continue
				}
				oids = append(oids, oid)
			}
		}
	}
	return oids, nil
}
