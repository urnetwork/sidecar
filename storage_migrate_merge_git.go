//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// A git-mode ref's merge (§11.12's merge table's git row, DESIGN-UI ST8 and D-UI-6; FS-133), on the desktop legs,
// whose import runs through a mount's sync engine (evs_local_import.go). Nothing wires it yet: no program gives the
// migration engine a scratch directory and a git, and a move's client of the destination has no mounts. So
// storageMergeGitCheck refuses on every device, ur's daemon included, and a clash offers no merge of git's history (owner
// decision 1744):
//
//	export    the source's ref rebuilt as plain git into a scratch repository under the engine's ScratchDir (the
//	          export's own oids, evs_export.go), fresh each run since export takes no directory that holds one; a ref
//	          some version of which export refused or rewrote over an erased blob refuses the merge, as its oids
//	          would not be kept
//	compare   the destination's ref of the same name exported beside it and fetched in: none, and the source's comes
//	          over under its own name; the same tip, or one whose history contains the source's, and nothing moves;
//	          any other, a branch or tag with a different history, comes over as <name>-<device> (D-UI-6's
//	          main-sam-phone), refnames taking no spaces: the source's name with each byte a refname refuses turned
//	          into a hyphen
//	import    `ur evs import`'s run (EvsRepo.Import, oids kept), which resumes its own record after a kill and
//	          refuses a shared target another tip holds, so a rerun takes what the last run brought, and a
//	          same-named ref the source fast-forwarded comes over suffixed too: import moves no shared ref another
//	          device's tip holds (8.2.6's refuse row), which leaves the fast-forward to the person (incomplete)
//	resume    a ref that an earlier run of the move brought whole is left as the destination's people have it since,
//	          deleted, committed on or rewritten (StorageMergeArgs.GitRefBrought): the migration's record notes each
//	          one as its import ends
//	replay    a same-id repo that extended the destination takes a git ref only where the destination lacks it or
//	          holds its history already; any other stops the replay, ErrStorageMergeConflict, which reopens it as a
//	          clash whose merge suffixes the ref
//
// It needs the scratch directory and the system git by absolute paths, and a destination client with a mount registry
// to import through; without them a git ref refuses its repo's merge before anything is written.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Sets the git merge's hooks the general merge and the replay call on this leg.
func init() {
	storageMergeGitReady = storageMergeGitPreflight
	storageMergeGitRef = storageMergeGit
}

// Whether args can run a git merge (see the file header's last paragraph).
func storageMergeGitPreflight(args *StorageMergeArgs) error {
	if !filepath.IsAbs(args.ScratchDir) || !filepath.IsAbs(args.GitPath) {
		return fmt.Errorf("%w: %w: a git merge's scratch directory and git by absolute paths", ErrStorageMergeRefused, errStorageMergeNoGit)
	}
	client := args.Destination.Client()
	client.stateLock.Lock()
	_, importer := client.localTier.(evsLocalImporter)
	client.stateLock.Unlock()
	if !importer {
		return fmt.Errorf("%w: %w: no mount registry the destination's import runs through", ErrStorageMergeRefused, errStorageMergeNoGit)
	}
	return nil
}

// A refname's suffix from the source's name: each byte git refuses in a refname, and a space, turned into a hyphen,
// none doubled or at an end.
func storageMergeGitSuffix(label string) string {
	out := strings.Builder{}
	hyphen := false
	for _, r := range label {
		switch {
		case 'a' <= r && r <= 'z', 'A' <= r && r <= 'Z', '0' <= r && r <= '9', r == '_':
			out.WriteRune(r)
			hyphen = false
		case !hyphen && out.Len() != 0:
			out.WriteByte('-')
			hyphen = true
		}
	}
	return strings.TrimRight(out.String(), "-")
}

// A ref's name for its copy beside the destination's: main with "sam-phone" is main-sam-phone.
func StorageMergeGitBesideName(refName []byte, sourceLabel string) []byte {
	suffix := storageMergeGitSuffix(sourceLabel)
	if suffix == "" {
		suffix = "moved"
	}
	return []byte(string(refName) + "-" + suffix)
}

// The tip of repo's ref of refName as plain git, exported into dir; nil where the repo holds none, or it is deleted or
// empty.
func storageMergeGitTip(ctx context.Context, repo *EvsRepo, refName []byte, dir string) (*EvsGitOid, error) {
	refId, err := repo.RefIdOf(ctx, refName)
	if err != nil {
		return nil, err
	}
	listing, err := repo.ListRefs(ctx, nil)
	if err != nil {
		return nil, err
	}
	held := false
	for _, head := range listing.Refs {
		if listedId, err := IdFromBytes(head.GetRefId()); err == nil && listedId == refId {
			held = !head.GetDeleted() && head.GetVersion() != 0
		}
	}
	if !held {
		return nil, nil
	}
	exported, err := repo.Export(ctx, &EvsExportArgs{Dir: dir, RefNames: [][]byte{refName}})
	if err != nil {
		return nil, err
	}
	for _, ref := range exported.Refs {
		if ref.GitRef == EvsGitRefOfName(refName) && ref.Tip != (EvsGitOid{}) {
			tip := ref.Tip
			return &tip, nil
		}
	}
	return nil, nil
}

// What a migration's record notes a brought ref by: the first half of the SHA-256, in hex, of the repo it went into, the
// tip that was brought and the ref's name in the source. A source that moved on since, as one in use again after a stop
// for room, has another tip and so another mark.
func storageMergeGitMark(destinationId Id, refName []byte, tip EvsGitOid) string {
	sum := sha256.Sum256(slices.Concat(destinationId.Bytes(), tip[:], refName))
	return hex.EncodeToString(sum[:sha256.Size/2])
}

// The target of this ref's import that an earlier run of the merge left unfinished, nil for none. What stands there is
// that import's own cut, which goes on, and no other history that the ref would meet.
func storageMergeGitUnfinished(args *StorageMergeArgs, sourceDir string, tip EvsGitOid) ([]byte, error) {
	records, err := evsImportRecords(args.Destination.Client().args.Store, args.Destination.RepoId())
	if err != nil {
		return nil, err
	}
	for _, record := range records {
		// the directory is this migration's and this ref's alone
		if record.Dir == sourceDir && record.SourceTip == tip.String() {
			return record.Target, nil
		}
	}
	return nil, nil
}

// See the file header.
func storageMergeGit(ctx context.Context, args *StorageMergeArgs, refName []byte, result *StorageMergeResult) error {
	if err := storageMergeGitPreflight(args); err != nil {
		return err
	}
	refKey := sha256.Sum256(refName)
	dir := filepath.Join(args.ScratchDir, "storage-merge", args.MigrationId.String(), hex.EncodeToString(refKey[:8]))
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	home := filepath.Join(dir, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	sourceDir, destinationDir := filepath.Join(dir, "source"), filepath.Join(dir, "destination")
	exported, err := args.Source.Export(ctx, &EvsExportArgs{Dir: sourceDir, RefNames: [][]byte{refName}})
	if err != nil {
		return err
	}
	gitRef := EvsGitRefOfName(refName)
	var source *EvsExportedRef
	for _, ref := range exported.Refs {
		if ref.GitRef == gitRef {
			source = ref
		}
	}
	if source == nil || source.Tip == (EvsGitOid{}) {
		// nothing stands on the ref to bring
		return nil
	}
	if len(source.Refused) != 0 || source.Rewritten != 0 {
		return fmt.Errorf("%w: a git ref whose oids export could not keep", ErrStorageMergeRefused)
	}
	mark := storageMergeGitMark(args.Destination.RepoId(), refName, source.Tip)
	if args.GitRefBrought != nil && args.GitRefBrought(mark) {
		// brought whole by an earlier run: what the destination's people did with it since, a deletion or commits of
		// their own on it, stands
		return nil
	}
	runner, err := NewEvsGitRunner(ctx, args.GitPath, home, args.Source.Client().settings, nil)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrStorageMergeRefused, err)
	}
	target, err := storageMergeGitUnfinished(args, sourceDir, source.Tip)
	if err != nil {
		return err
	}
	var destinationTip *EvsGitOid
	if target == nil {
		target = refName
		if destinationTip, err = storageMergeGitTip(ctx, args.Destination, refName, destinationDir); err != nil {
			return err
		}
	}
	if destinationTip != nil {
		if *destinationTip == source.Tip {
			return nil
		}
		// a try knows nothing of the one before, so git may be silent for the longest at once
		fetch := &EvsGitRunArgs{Dir: sourceDir, SilentTimeout: runner.settings.GitFetchSilentMaxTimeout,
			Args: []string{"fetch", "--no-tags", "--progress", destinationDir, gitRef + ":refs/ur-merge/destination"}}
		if _, err := runner.RunWith(ctx, fetch); err != nil {
			return err
		}
		_, err := runner.Run(ctx, sourceDir, "merge-base", "--is-ancestor", source.Tip.String(), destinationTip.String())
		var exit *EvsGitExitError
		switch {
		case err == nil:
			// the destination's history holds the source's already
			return nil
		case !errors.As(err, &exit) || exit.Code != 1:
			return err
		}
		if !args.KeepBoth {
			return fmt.Errorf("%w: a git ref the destination moved on", ErrStorageMergeConflict)
		}
		target = StorageMergeGitBesideName(refName, args.SourceLabel)
		besideTip, err := storageMergeGitTip(ctx, args.Destination, target, filepath.Join(dir, "beside"))
		if err != nil {
			return err
		}
		if besideTip != nil && *besideTip == source.Tip {
			return nil
		}
	}
	_, err = args.Destination.Import(ctx, &EvsImportArgs{Dir: sourceDir, Ref: gitRef, Target: target, StoreExport: true})
	if errors.Is(err, ErrEvsImportRefused) || errors.Is(err, ErrEvsNotBuilt) {
		return fmt.Errorf("%w: %w", ErrStorageMergeRefused, err)
	}
	if err != nil {
		return err
	}
	result.Refs += 1
	if args.NoteGitRef != nil {
		return args.NoteGitRef(mark)
	}
	return nil
}
