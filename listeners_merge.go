//go:build !ios_extension && !sidecar_http

// The listeners repo's merge (DESIGN-COMPUTE §26.6's Visibility paragraph and writers row, D-LSTN-14; DESIGN §11.12's
// merge table, FS-133's listeners case; storage-listeners-community): an island's listeners repo merged into the
// destination's, a singleton, as the union of its files, each at its own device's path.
//
//	union     each s/<sidecar_id> is its own device's, and a reader takes a version only where its push's signer is the
//	          sidecar its path names (§26.6's writers row), so a merge, which writes as this device, carries this
//	          device's own file alone: written create-only where the destination holds none, nothing where it holds the
//	          same, and the destination's kept where it holds another, which this device's publisher replaces at its
//	          next write. Every other device's file stays with the source, for each device writes its own into the
//	          destination, its current store once the migration cuts over, at its next write
//	          (ListenersSettings.PublishRefreshInterval at the latest), a device away meanwhile showing by the live ask
//	          as a device whose file the repo does not hold yet does. Written for another, it would read to every
//	          reader as a forged version, and alarm
//	checked   every path is judged before anything is written: a path that is no device's file, s/<canonical id>,
//	          refuses the merge (ErrStorageMergeRefused), as mailcfg's merge refuses a path that is no record. This
//	          device's own file is carried only where its newest version's signer is this device and it parses for it
//	          within the format's bound (ListenersSettings.FileMaxByteCount), so the merge launders nothing a reader
//	          would refuse; one that does not is left behind, its publisher writing a fresh one
//	whole     where a device gives its whole store over (StorageMergeArgs.LeaveBehind; decision 1347) nothing is carried
//	          and nothing is missing: the destination's list counts, and this device files its own file there anew. A
//	          path that is no device's file is left behind and named
//	compare   with Compare nothing is written: this device's own file is missing where the destination holds none
//	same id   a diverged same-id repo takes the same union. A proven extension updates the mover's own path only
//	          when it changed after the fork and the destination has not since changed it. An identical retry is
//	          kept. Only a file's newest version is a list (§26.6), and replay would put this device's signature on
//	          other devices' files
//
// The format's bound is the default settings', as the agents merge's card bound is
// (DefaultSkillSettings): a merge is given the storage settings alone, and a format's limits are alike on every device.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// Registers the listeners repo's merge in the process's registry.
func init() {
	RegisterStorageMerge(protocol.RepoKind_REPO_KIND_LISTENERS, storageMergeListeners)
}

// See the file header.
func storageMergeListeners(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
	identity := args.Destination.Client().args.Identity()
	if identity == nil {
		return nil, fmt.Errorf("%w: no identity to judge a file's device by", ErrStorageMergeRefused)
	}
	writer := identity.SidecarId
	settings := DefaultListenersSettings()
	result := &StorageMergeResult{}
	var own []byte
	var source *EvsFileInfo
	err := storageMergeWalkBy(ctx, args.Source.listListenersFiles, EvsMainRefName, func(filePath string) error {
		sidecarId, ok := listenersFilePathSidecar(filePath)
		if !ok && args.LeaveBehind {
			result.leaveBehind(filePath)
			return nil
		}
		if !ok {
			return fmt.Errorf("%w: a listeners path that is no device's file", ErrStorageMergeRefused)
		}
		if sidecarId != writer || args.LeaveBehind {
			// a device's own, which it writes into the destination itself
			return nil
		}
		content := &listenersCappedBuffer{max: settings.FileMaxByteCount}
		info, err := args.Source.ReadHead(ctx, &EvsReadArgs{RefName: EvsMainRefName, Path: filePath, MaxByteCount: int64(settings.FileMaxByteCount)}, content)
		switch {
		case content.refused, errors.Is(err, ErrEvsReadTooLarge), errors.Is(err, ErrEvsPathAbsent):
			// past the format's bound, which no reader takes, or gone since the walk listed it
			return nil
		case err != nil:
			return err
		case info.SignerSidecarId != writer:
			// a version a reader would alarm on, which this device's write would launder
			return nil
		}
		if _, err := ParseListenersFile(content.Bytes(), writer, settings); err != nil {
			return nil
		}
		own, source = content.Bytes(), info
		return nil
	})
	if err != nil {
		return nil, err
	}
	if own == nil {
		return result, nil
	}
	if args.Compare {
		held := &listenersCappedBuffer{max: settings.FileMaxByteCount}
		_, err := args.Destination.ReadHead(ctx, &EvsReadArgs{
			RefName: EvsMainRefName, Path: ListenersFilePath(writer), Fresh: true, MaxByteCount: int64(settings.FileMaxByteCount),
		}, held)
		switch {
		case errors.Is(err, ErrEvsPathAbsent):
			result.Missing = 1
		case err != nil && !held.refused && !errors.Is(err, ErrEvsReadTooLarge):
			return nil, err
		}
		return result, nil
	}
	// as the publisher writes it (listenersSidecarFiles.WriteListenersFile): versionless where the store takes format 2
	versioning := EvsVersioningKeepSetting
	if args.Destination.Client().Format2Admitted() {
		versioning = EvsVersioningOff
	}
	var outcome storageMergeOutcome
	if args.Source.RepoId() == args.Destination.RepoId() && !args.KeepBoth {
		outcome, err = listenersMergeExtension(ctx, args, source, own, versioning, settings)
	} else {
		outcome, err = storageMergeCreateBytes(ctx, args, EvsMainRefName, ListenersFilePath(writer), own, versioning)
	}
	if err != nil {
		return nil, err
	}
	result.count(outcome)
	return result, nil
}

// A same-id extension uses the common head T21 verified, never the wall clock in a file. Recheck a
// destination that moved since detection and hold the write to that path version, removals included.
func listenersMergeExtension(ctx context.Context, args *StorageMergeArgs, source *EvsFileInfo, content []byte,
	versioning string, settings *ListenersSettings) (storageMergeOutcome, error) {
	var fork *StorageMigrateFork
	for _, candidate := range args.Forks {
		if candidate != nil && candidate.RefId == source.RefId {
			fork = candidate
			break
		}
	}
	if fork == nil || fork.Mode != protocol.EvsRefMode_EVS_REF_FILE || fork.Kind != protocol.EvsRefKind_EVS_REF_SHARED ||
		source.CommitVersion > fork.SourceVersion {
		return storageMergeOther, ErrStorageMergeConflict
	}
	if source.CommitVersion <= fork.Version {
		return storageMergeOther, nil
	}
	if fork.DestinationVersion != fork.Version {
		return storageMergeOther, ErrStorageMergeConflict
	}
	path := ListenersFilePath(source.SignerSidecarId)
	read := &EvsReadArgs{RefName: EvsMainRefName, Path: path, Fresh: true, MaxByteCount: int64(settings.FileMaxByteCount)}
	held := &listenersCappedBuffer{max: settings.FileMaxByteCount}
	info, err := args.Destination.ReadHead(ctx, read, held)
	base := uint64(0)
	switch {
	case errors.Is(err, ErrEvsPathAbsent):
		// An absent path may have been removed after detection. Never recreate over such a removal.
		read.NewestLife = true
		history, err := args.Destination.listenersFileHistory(ctx, read)
		if err != nil && !errors.Is(err, ErrEvsPathAbsent) {
			return storageMergeOther, err
		}
		if history != nil && len(history.Versions) != 0 {
			newest := history.Versions[0]
			if !newest.Removed || newest.CommitVersion > fork.Version {
				return storageMergeOther, ErrStorageMergeConflict
			}
			base = newest.Version
		}
	case held.refused, errors.Is(err, ErrEvsReadTooLarge):
		return storageMergeOther, ErrStorageMergeConflict
	case err != nil:
		return storageMergeOther, err
	case info.SignerSidecarId == source.SignerSidecarId && bytes.Equal(held.Bytes(), content):
		return storageMergeSame, nil
	case info.CommitVersion > fork.Version:
		return storageMergeOther, ErrStorageMergeConflict
	default:
		base = info.Version
	}
	_, err = args.Destination.WritePaths(ctx, &EvsWritePathsArgs{RefName: EvsMainRefName, Writes: []*EvsPathWrite{{
		Path: path, Content: BlobOf(content), IfBaseVersion: &base, Options: &EvsWriteOptions{Versioning: versioning},
	}}})
	if storageMergeConflicted(err) {
		return storageMergeOther, ErrStorageMergeConflict
	}
	if err != nil {
		return storageMergeOther, err
	}
	return storageMergeCreated, nil
}

// The names a listeners repo's directory lists, for the merge's walk and the viewer (listeners_view.go), which judge
// every listed path by its name and read each file they take by its named slot (ReadHead): List past the kind's refusal
// of a generic view (EvsRepo.checkListenersGenericView), which guards a caller that would take a listed entry as a
// verified slot, and still waiting for signed config to name the repo's kind.
func (self *EvsRepo) listListenersFiles(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	if _, err := self.listenersRepoState(); err != nil {
		return nil, err
	}
	return self.list(ctx, args)
}

// The history of one named slot on main, which a same-id extension reads for a removal since the fork and the viewer for
// a file no longer listed: History past the kind's refusal of a generic view, for a canonical slot on main alone in a listeners repo, as ReadHead reads one
// (EvsRepo.checkListenersRepoRead).
func (self *EvsRepo) listenersFileHistory(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	view, err := self.listenersRepoState()
	if err != nil {
		return nil, err
	}
	if view != nil {
		refId, err := self.resolveRefId(ctx, args.RefName, args.RefId)
		if err != nil {
			return nil, err
		}
		if err := self.checkListenersRepoRead(ctx, refId, args); err != nil {
			return nil, err
		}
	}
	return self.history(ctx, args)
}

// The sidecar a listeners repo's path is the file of, s/<canonical id>, and whether it is one.
func listenersFilePathSidecar(filePath string) (Id, bool) {
	name, ok := strings.CutPrefix(filePath, listenersFilePathPrefix)
	if !ok || name == "" || strings.Contains(name, "/") {
		return Id{}, false
	}
	sidecarId, err := ParseId(name)
	if err != nil || sidecarId.String() != name {
		return Id{}, false
	}
	return sidecarId, true
}
