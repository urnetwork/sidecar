//go:build !ios_extension && !sidecar_http

// A same-id repo's later versions, replayed as writes under version checks (§11.12's same-id row, §11.11's queue row,
// D-TEST-20; FS-133): the source's history past each ref's fork goes into the destination's repo as this device's
// own writes, as a write queue delivers its pushes, since evs takes the source's signed pushes by its migrate route
// only into an arriving repo (evsservice/migrate.go: "by a write queue, never by this row"), and its push check takes
// a statement only from the writing sidecar's token.
//
//	refs      each ref the source holds past its fork, as the source lists it now (cut over, so it takes no more),
//	          checked before anything is written: a file-mode shared ref is replayed here, a git-mode one goes
//	          through the git merge (storage_migrate_merge_git.go: oids kept, a branch whose tip the destination's
//	          contains taking nothing, another history imported as <branch>-<device>), and any other ref, an owned
//	          or a deposit one, or one the source deleted past its fork, refuses the replay, ErrStorageMergeRefused
//	paths     file by file: every path the source's head lists, then every path the destination's lists that the
//	          source removed past the fork; for each, the source's versions committed past the fork, oldest first,
//	          each written held to the destination's path version (EvsPathWrite.IfVersion), starting from the
//	          version the path stood at at the fork, which both stores share
//	conflict  a version check that fails is a path the destination changed past the fork: a diverged repo's merge
//	          (KeepBoth) writes the source's newest beside it under its name suffixed with the source's, "report
//	          (Pixel).txt", and goes on; a repo that extended the destination at its detection stops,
//	          ErrStorageMergeConflict, which reopens it as diverged. A push that met only an index file or a directory
//	          other writers moved is no such check: it starts over, and one that stays overtaken pauses the move
//	resume    a rerun checks that the destination's versions after the fork match the start of the source's own
//	          later versions in order, by content, mode or removal, and continues from the matching prefix. Where they
//	          start with all of the source's, what follows is the destination's people's own and stands
//	versions  a version this device ignores under the repo's prefix rules, or one evs no longer serves, is passed
//	          over, so the replay launders nothing a reader would refuse
//
// A path created and removed past the fork, which neither head lists, leaves no trace in the destination (the
// files merge's older-versions rule: they stay with the source, which keep both or an export carries).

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

	"github.com/urnetwork/sidecar/protocol"
)

// One ref a replay writes: its name and the version past which the source's history moves.
type storageMigrateReplayed struct {
	name  []byte
	since uint64
	mode  protocol.EvsRefMode
}

// See the file header.
func storageMigrateReplay(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
	forkOf := map[Id]*StorageMigrateFork{}
	for _, fork := range args.Forks {
		forkOf[fork.RefId] = fork
	}
	listing, err := args.Source.ListRefs(ctx, nil)
	if err != nil {
		return nil, err
	}
	lfsRefId, err := args.Source.RefIdOf(ctx, EvsLfsRefName)
	if err != nil {
		return nil, err
	}
	// the source's git-lfs store where nothing in it moved past the fork
	var lfsUnmoved *storageMigrateReplayed
	replayed := []*storageMigrateReplayed{}
	for _, head := range listing.Refs {
		refId, err := IdFromBytes(head.GetRefId())
		if err != nil {
			return nil, fmt.Errorf("%w: a listed ref's id", ErrEvsReplyInvalid)
		}
		since := uint64(0)
		if fork := forkOf[refId]; fork != nil {
			since = fork.Version
		}
		if head.GetVersion() <= since {
			if refId == lfsRefId && head.GetVersion() != 0 && !head.GetDeleted() {
				lfsUnmoved = &storageMigrateReplayed{name: EvsLfsRefName, since: since, mode: head.GetRefMode()}
			}
			continue
		}
		switch {
		case head.GetRefKind() != protocol.EvsRefKind_EVS_REF_SHARED:
			return nil, fmt.Errorf("%w: a %s ref's versions, which only its owner writes", ErrStorageMergeRefused, head.GetRefKind())
		case head.GetDeleted():
			return nil, fmt.Errorf("%w: a ref the source deleted past its fork", ErrStorageMergeRefused)
		case head.GetRefMode() == protocol.EvsRefMode_EVS_REF_GIT:
			if err := storageMergeGitCheck(args); err != nil {
				return nil, err
			}
		case head.GetRefMode() != protocol.EvsRefMode_EVS_REF_FILE:
			return nil, fmt.Errorf("%w: a ref of mode %s", ErrStorageMergeRefused, head.GetRefMode())
		}
		name, err := args.Source.prefixRefName(ctx, refId)
		if err != nil {
			return nil, err
		}
		if bytes.Equal(name, EvsIndexRefName) {
			// each store builds its own
			continue
		}
		replayed = append(replayed, &storageMigrateReplayed{name: name, since: since, mode: head.GetRefMode()})
	}
	if lfsUnmoved != nil && slices.ContainsFunc(replayed, func(ref *storageMigrateReplayed) bool {
		return ref.mode == protocol.EvsRefMode_EVS_REF_GIT
	}) {
		// a tip past the fork may need an object both held at it, which the destination alone may have pruned since
		replayed = append(replayed, lfsUnmoved)
	}
	slices.SortStableFunc(replayed, func(a, b *storageMigrateReplayed) int { return storageMergeFilesFirst(a.mode, b.mode) })
	result := &StorageMergeResult{}
	for _, ref := range replayed {
		if ref.mode == protocol.EvsRefMode_EVS_REF_GIT {
			if err := storageMergeGitRef(ctx, args, ref.name, result); err != nil {
				return nil, err
			}
			continue
		}
		if bytes.Equal(ref.name, EvsLfsRefName) {
			// its settings are replayed as any file is, but its objects never change: they are carried as a merge does,
			// and the destination prunes its own
			if err := storageMigrateReplayPath(ctx, args, ref, evsLfsSettingsName, result); err != nil {
				return nil, err
			}
			if err := storageMergeFilesRef(ctx, args, ref.name, result); err != nil {
				return nil, err
			}
			continue
		}
		if err := storageMigrateReplayRef(ctx, args, ref, result); err != nil {
			return nil, err
		}
	}
	return result, nil
}

// One file-mode ref's replay: the source's head paths, then the destination's the source removed.
func storageMigrateReplayRef(ctx context.Context, args *StorageMergeArgs, ref *storageMigrateReplayed, result *StorageMergeResult) error {
	err := storageMergeWalk(ctx, args.Source, ref.name, func(filePath string) error {
		return storageMigrateReplayPath(ctx, args, ref, filePath, result)
	})
	if err != nil {
		return err
	}
	return storageMergeWalk(ctx, args.Destination, ref.name, func(filePath string) error {
		history, err := args.Source.History(ctx, &EvsReadArgs{RefName: ref.name, Path: filePath})
		if errors.Is(err, ErrEvsPathAbsent) {
			return nil
		}
		if err != nil {
			return err
		}
		if len(history.Versions) == 0 || !history.Versions[0].Removed {
			// standing in the source: its walk took it
			return nil
		}
		return storageMigrateReplayPath(ctx, args, ref, filePath, result)
	})
}

// One path's versions past the fork (see the file header's paths, conflict and resume rows).
func storageMigrateReplayPath(ctx context.Context, args *StorageMergeArgs, ref *storageMigrateReplayed, filePath string, result *StorageMergeResult) error {
	history, err := args.Source.History(ctx, &EvsReadArgs{RefName: ref.name, Path: filePath})
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	later := []*EvsHistoryVersion{}
	reachedFork := false
	atFork := uint64(0)
	for _, version := range history.Versions {
		if version.CommitVersion <= ref.since {
			reachedFork = true
			if !version.Removed {
				atFork = version.Version
			}
			break
		}
		if version.Ignored || version.State == "collected" || version.State == "dropped" {
			continue
		}
		later = append(later, version)
	}
	if len(later) == 0 {
		return nil
	}
	if !reachedFork && !history.Whole {
		return fmt.Errorf("%w: a path whose history past the fork is longer than one walk reads", ErrStorageMergeRefused)
	}
	slices.Reverse(later)
	start, expected, conflict, err := storageMigrateReplayResume(ctx, args, ref, filePath, atFork, later)
	if err != nil {
		return err
	}
	for i := start; !conflict && i < len(later); i += 1 {
		version := later[i]
		if version.Removed && expected == 0 {
			continue
		}
		write := &EvsPathWrite{
			Path: filePath, Remove: version.Removed, Options: storageMergeWriteOptions(ref.name, filePath, EvsVersioningKeepSetting),
		}
		held := expected
		write.IfVersion = &held
		var content *Blob
		if !version.Removed {
			blob, info, err := storageMergeReadBlob(ctx, args.Source, args.Store, ref.name, filePath, version.Version)
			if err != nil {
				return err
			}
			content = blob
			write.Content, write.Mode = blob, info.Mode
		}
		written, err := args.Destination.WritePaths(ctx, &EvsWritePathsArgs{RefName: ref.name, Writes: []*EvsPathWrite{write}, insists: true})
		if content != nil {
			content.Close()
		}
		if storageMergeConflicted(err) {
			conflict = true
			break
		}
		if err != nil {
			return err
		}
		result.Written += 1
		expected = written.PathVersions[0]
		if version.Removed {
			expected = 0
		}
	}
	if !conflict || bytes.Equal(ref.name, EvsLfsRefName) {
		// the destination's git-lfs settings stay where both changed them: nothing reads a copy beside them
		return nil
	}
	if !args.KeepBoth {
		return fmt.Errorf("%w: a path the destination changed", ErrStorageMergeConflict)
	}
	// both changed it: the source's newest beside the destination's, a removal leaving the destination's alone
	newest := later[len(later)-1]
	if newest.Removed {
		return nil
	}
	return storageMergeWriteBeside(ctx, args, ref.name, filePath, newest.Version, result)
}

// Where a rerun goes on for a path: past the prefix it already replayed, held to the destination's newest version.
func storageMigrateReplayResume(ctx context.Context, args *StorageMergeArgs, ref *storageMigrateReplayed, filePath string, atFork uint64, later []*EvsHistoryVersion) (int, uint64, bool, error) {
	history, err := args.Destination.History(ctx, &EvsReadArgs{RefName: ref.name, Path: filePath})
	if errors.Is(err, ErrEvsPathAbsent) {
		return 0, 0, atFork != 0, nil
	}
	if err != nil {
		return 0, 0, false, err
	}
	if len(history.Versions) == 0 || history.Versions[0].CommitVersion <= ref.since {
		// the destination holds the path as both did at the fork
		return 0, atFork, false, nil
	}
	replayed := 0
	for _, held := range history.Versions {
		if held.CommitVersion <= ref.since {
			break
		}
		replayed++
	}
	if replayed == len(history.Versions) && !history.Whole {
		return 0, 0, true, nil
	}
	for i, sourceVersion := range later[:min(replayed, len(later))] {
		destinationVersion := history.Versions[replayed-1-i]
		if destinationVersion.kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY || destinationVersion.Ignored || destinationVersion.State == "collected" || destinationVersion.State == "dropped" ||
			sourceVersion.Removed != destinationVersion.Removed {
			return 0, 0, true, nil
		}
		if sourceVersion.Removed {
			continue
		}
		source, err := storageMergeFileInfo(ctx, args.Source, ref.name, filePath, sourceVersion.Version)
		if err != nil {
			return 0, 0, false, err
		}
		destination, err := storageMergeFileInfo(ctx, args.Destination, ref.name, filePath, destinationVersion.Version)
		if err != nil {
			return 0, 0, false, err
		}
		if source.GitOid != destination.GitOid || source.Mode != destination.Mode {
			return 0, 0, true, nil
		}
	}
	if len(later) < replayed {
		// a change or a removal made there past all of the source's, which nothing is left to write over
		return len(later), 0, false, nil
	}
	newest := history.Versions[0]
	if newest.Removed {
		return replayed, 0, false, nil
	}
	return replayed, newest.Version, false, nil
}

// Whether err is a version check's refusal: evs's 409 PATH_CONFLICT, or the planner's own moved path. A write that the
// destination's other writers overtook (evsWriteOvertaken) says nothing of its path: taken for a refusal, it gave a file
// that only the source changed a copy beside it, let a deletion go, or reopened a clash nobody has. One that stays
// overtaken though it starts over (insists) is the merge's error, on which the move pauses.
func storageMergeConflicted(err error) bool {
	if evsWriteOvertaken(err) {
		return false
	}
	var conflict *EvsPathConflictError
	return errors.As(err, &conflict) || errors.Is(err, ErrEvsPathMoved) || IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT)
}

// Visits every file of refName's head, a directory listed at a time, depth first in name order. A ref with no root
// visits nothing.
func storageMergeWalk(ctx context.Context, repo *EvsRepo, refName []byte, visit func(filePath string) error) error {
	return storageMergeWalkBy(ctx, repo.List, refName, visit)
}

// storageMergeWalk's walk, each directory listed by list: the repo's List, or a kind's own listing where List refuses
// the kind (listeners_merge.go).
func storageMergeWalkBy(ctx context.Context, list func(context.Context, *EvsReadArgs) (*EvsListing, error), refName []byte,
	visit func(filePath string) error) error {
	var walk func(directory string) error
	walk = func(directory string) error {
		listing, err := list(ctx, &EvsReadArgs{RefName: refName, Path: directory})
		if errors.Is(err, ErrEvsPathAbsent) {
			return nil
		}
		if err != nil {
			return err
		}
		entries := slices.Clone(listing.Entries)
		slices.SortFunc(entries, func(a *EvsListEntry, b *EvsListEntry) int { return strings.Compare(string(a.Name), string(b.Name)) })
		for _, entry := range entries {
			child := string(entry.Name)
			if directory != "" {
				child = directory + "/" + child
			}
			switch entry.Kind {
			case protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY:
				if err := walk(child); err != nil {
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
	return walk("")
}

// A file version's content as a Blob in store's scratch past the default budget, with its info: version 0 is the
// newest.
func storageMergeReadBlob(ctx context.Context, repo *EvsRepo, store SidecarStore, refName []byte, filePath string, version uint64) (*Blob, *EvsFileInfo, error) {
	writer := NewBlobWriter(store, nil)
	var info *EvsFileInfo
	var err error
	if version == 0 {
		info, err = repo.ReadHead(ctx, &EvsReadArgs{RefName: refName, Path: filePath}, writer)
	} else {
		info, err = repo.ReadVersion(ctx, &EvsReadArgs{RefName: refName, Path: filePath, Version: version}, writer)
	}
	if err != nil {
		writer.Abort()
		return nil, nil, err
	}
	blob, err := writer.Blob()
	if err != nil {
		return nil, nil, err
	}
	return blob, info, nil
}

// A file version's verified metadata, discarding its content. Version 0 reads the head.
func storageMergeFileInfo(ctx context.Context, repo *EvsRepo, refName []byte, filePath string, version uint64) (*EvsFileInfo, error) {
	if version == 0 {
		return repo.ReadHead(ctx, &EvsReadArgs{RefName: refName, Path: filePath}, io.Discard)
	}
	return repo.ReadVersion(ctx, &EvsReadArgs{RefName: refName, Path: filePath, Version: version}, io.Discard)
}

// A path's name with the source's suffix before its extension, as a kept-both file is named: "notes/report.txt" with
// "Pixel" is "notes/report (Pixel).txt", and a name with no extension, or a dot file, takes it at its end.
func StorageMergeBesideName(filePath string, sourceLabel string) string {
	directory, name := path.Split(filePath)
	extension := path.Ext(name)
	if extension == name || strings.HasPrefix(name, ".") && strings.Count(name, ".") == 1 {
		extension = ""
	}
	return directory + strings.TrimSuffix(name, extension) + " (" + sourceLabel + ")" + extension
}

// Whether an earlier run of this merge wrote info's content at filePath, by the destination's history: this device's
// push since that run began. What stands there now is what the destination's people made of it, a change, a removal or a
// rename, so a resume that wrote it again would bring back a file they deleted or put a copy beside one they changed.
func storageMergeLanded(ctx context.Context, args *StorageMergeArgs, refName []byte, filePath string, info *EvsFileInfo) (bool, error) {
	if args.BeganMillis == 0 {
		return false, nil
	}
	identity := args.Destination.Client().args.Identity()
	if identity == nil {
		return false, nil
	}
	history, err := args.Destination.History(ctx, &EvsReadArgs{RefName: refName, Path: filePath})
	if errors.Is(err, ErrEvsPathAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, version := range history.Versions {
		if version.Removed || version.kind != protocol.EvsEntryKind_EVS_ENTRY_FILE || version.State != "kept" ||
			version.SignerSidecarId != identity.SidecarId || version.Time.UnixMilli() < args.BeganMillis {
			continue
		}
		held, err := storageMergeFileInfo(ctx, args.Destination, refName, filePath, version.Version)
		if errors.Is(err, ErrEvsErased) {
			// erased there since, which nothing brings back
			return true, nil
		}
		if mailMergeGone(err) || errors.Is(err, ErrEvsCollected) {
			// nothing left to tell it by: the source's comes over as one that never arrived
			continue
		}
		if err != nil {
			return false, err
		}
		if held.GitOid == info.GitOid && held.Mode == info.Mode {
			return true, nil
		}
	}
	return false, nil
}

// storageMergeLanded of a small content held in memory, as storageMergeCreateBytes writes one.
func storageMergeLandedBytes(ctx context.Context, args *StorageMergeArgs, refName []byte, filePath string, content []byte) (bool, error) {
	if args.BeganMillis == 0 {
		return false, nil
	}
	oid, err := EvsGitBlobOid(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		return false, err
	}
	return storageMergeLanded(ctx, args, refName, filePath, &EvsFileInfo{GitOid: oid, Mode: EvsGitModeFile})
}

// The source's version of filePath written beside the destination's under its suffixed name, create-only: a rerun
// finds its own copy there by content and mode; another file of that name refuses the merge.
func storageMergeWriteBeside(ctx context.Context, args *StorageMergeArgs, refName []byte, filePath string, version uint64, result *StorageMergeResult) error {
	if args.SourceLabel == "" {
		return fmt.Errorf("%w: the source has no name to suffix a kept copy with", ErrStorageMergeRefused)
	}
	beside := StorageMergeBesideName(filePath, args.SourceLabel)
	blob, info, err := storageMergeReadBlob(ctx, args.Source, args.Store, refName, filePath, version)
	if err != nil {
		return err
	}
	defer blob.Close()
	if landed, err := storageMergeLanded(ctx, args, refName, beside, info); err != nil {
		return err
	} else if landed {
		result.Beside += 1
		return nil
	}
	outcome, err := storageMergeCreate(ctx, args, refName, beside, blob, info, EvsVersioningKeepSetting)
	if err != nil {
		return err
	}
	if outcome == storageMergeOther {
		return fmt.Errorf("%w: the kept copy's name is another file's", ErrStorageMergeRefused)
	}
	result.Beside += 1
	return nil
}

// What a create-only write found.
type storageMergeOutcome int

const (
	// The path was absent and now holds the content.
	storageMergeCreated storageMergeOutcome = iota
	// The path holds the same content already: a rerun's own write, or the same change on both sides.
	storageMergeSame
	// The path holds other content or a directory, which stays.
	storageMergeOther
)

// The options a merge writes a file of refName with. ur/lfs takes its store's writes alone, so its files are written as
// the store does: an object versionless, the settings versioned.
func storageMergeWriteOptions(refName []byte, filePath string, versioning string) *EvsWriteOptions {
	options := &EvsWriteOptions{Versioning: versioning}
	if bytes.Equal(refName, EvsLfsRefName) {
		options.Reserved = EvsReservedLfs
		if filePath == evsLfsSettingsName {
			options.Versioning = EvsVersioningOn
		}
	}
	return options
}

// A create-only write of blob at filePath, judged by the content and mode the destination then holds.
func storageMergeCreate(ctx context.Context, args *StorageMergeArgs, refName []byte, filePath string, blob BlobSource, info *EvsFileInfo, versioning string) (storageMergeOutcome, error) {
	absent, options := uint64(0), storageMergeWriteOptions(refName, filePath, versioning)
	_, err := args.Destination.WritePaths(ctx, &EvsWritePathsArgs{RefName: refName, Writes: []*EvsPathWrite{{
		Path: filePath, Content: blob, Mode: info.Mode, IfVersion: &absent, Options: options,
	}}, insists: true})
	if err == nil {
		return storageMergeCreated, nil
	}
	if options.Reserved == EvsReservedLfs && errors.Is(err, ErrEvsFormatUnsupported) {
		return storageMergeOther, fmt.Errorf("%w: %w", ErrStorageMergeRefused, err)
	}
	if !storageMergeConflicted(err) {
		return storageMergeOther, err
	}
	held, err := storageMergeFileInfo(ctx, args.Destination, refName, filePath, 0)
	if errors.Is(err, ErrEvsTokenInvalid) {
		// a directory stands there, and stays as another file would
		return storageMergeOther, nil
	}
	if err != nil {
		return storageMergeOther, err
	}
	if held.GitOid == info.GitOid && held.Mode == info.Mode {
		return storageMergeSame, nil
	}
	return storageMergeOther, nil
}
