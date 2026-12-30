//go:build !ios_extension

// The old versions a file-mode ref keeps, by path, for the page that lets a person delete them (§11.7's "Dropped
// history"; DESIGN-UI.md ST19; I-13): what `ur status` counts (evs_storage_status.go), but of the versions below each
// file's newest alone, of removed files too, and without what a drop already takes.
//
//	counted   a file's versions but the one that stands, each at the padded size its entry states. A version kept as a
//	          difference takes less, so a sum is the most that a drop can free, and the dry run says how much it is
//	removed   every version of a file whose removal stands, under the name its directory's rows gave it. A removed
//	          directory removes what is below it
//	left out  a file whose newest version is versionless, which no drop takes, and whose replaced versions are gone; the
//	          search index's own files; what a drop lists that is neither cancelled nor refused; and all that a DELETE of
//	          the ref ended
//	dropping  a file with versions in such a drop's list
//	bound     a ref of more than EvsSettings.OldVersionsPushCount versions isn't walked (ErrEvsOldVersionsTooLong): the
//	          walk reads each push's record, OldVersionsReadCount at once
//
// The history is walked from version 1 and verified as export walks it. Names stay on the device. Safe for concurrent
// use.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A ref whose history is too long to be counted on a device.
var ErrEvsOldVersionsTooLong = errors.New("evs: this history is too long to count its old versions here")

// One file's old versions.
type EvsOldVersionsFile struct {
	// As this device names it. Never logged (I-13).
	Path string `json:"path"`
	// How many there are and the most they take.
	VersionCount int    `json:"version_count"`
	ByteCount    uint64 `json:"byte_count"`
	// Whether the file itself is gone from the ref.
	Removed bool `json:"removed,omitempty"`
	// Whether a drop already took some of its versions or waits to, which are not counted here.
	Dropping bool `json:"dropping,omitempty"`
}

// A ref's old versions.
type EvsOldVersions struct {
	RefId Id
	// Those with any, the most bytes first.
	Files []*EvsOldVersionsFile
}

// One version of a path as the walk finds it.
type evsOldVersion struct {
	version    uint64
	byteCount  uint64
	versioning uint32
	// the drops that list it
	dropIds []string
}

// A path as the walk follows it, across its lives and the ref's path epochs.
type evsOldVersionsPath struct {
	versions []*evsOldVersion
	stands   bool
}

// The walk's state.
type evsOldVersionsWalk struct {
	repo  *EvsRepo
	keys  *evsReadKeys
	epoch uint64
	// each named path's raw names by its token path in the walk's epoch, the root's none
	names map[string][][]byte
	// the files by their names (evsExportKey)
	paths map[string]*evsOldVersionsPath
	// the drops that a cancel in the history ended
	cancelled map[string]bool
}

// A walk of repo's history that has read nothing yet and knows the root's names alone.
func newEvsOldVersionsWalk(repo *EvsRepo) *evsOldVersionsWalk {
	return &evsOldVersionsWalk{
		repo: repo, keys: newEvsReadKeys(repo), names: map[string][][]byte{"": {}}, paths: map[string]*evsOldVersionsPath{},
		cancelled: map[string]bool{},
	}
}

// The old versions of refName, nil main: see the file header.
func (self *EvsRepo) OldVersions(ctx context.Context, refName []byte) (*EvsOldVersions, error) {
	if err := self.admitContent(ctx, evsContentName, ""); err != nil {
		return nil, err
	}
	refId, err := self.resolveRefId(ctx, refName, nil)
	if err != nil {
		return nil, err
	}
	// the read in flight from the head's ask to its pin, so a raise meanwhile keeps the chains that place it
	done := self.client.pins.beginRead(self.repoId, refId)
	defer done()
	pinned, err := self.pinnedHead(ctx, refId)
	if err != nil {
		return nil, err
	}
	if limit := self.client.settings.OldVersionsPushCount; 0 < limit && uint64(limit) < pinned.Version {
		return nil, fmt.Errorf("%w: %d versions", ErrEvsOldVersionsTooLong, pinned.Version)
	}
	head, err := self.verifiedHistory(ctx, pinned)
	if err != nil {
		return nil, err
	}
	old := &EvsOldVersions{RefId: refId}
	if head == nil {
		// nothing was written yet
		return old, nil
	}
	walk := newEvsOldVersionsWalk(self)
	readCount := max(1, self.client.settings.OldVersionsReadCount)
	for start := 0; start < len(head.Statements); start += readCount {
		statements := head.Statements[start:min(len(head.Statements), start+readCount)]
		payloads, err := self.oldVersionsPayloads(ctx, head, statements)
		if err != nil {
			return nil, err
		}
		for i, statement := range statements {
			if err := walk.apply(ctx, statement, payloads[i]); err != nil {
				return nil, err
			}
		}
	}
	ended, err := self.oldVersionsEndedDrops(ctx, walk)
	if err != nil {
		return nil, err
	}
	for _, file := range walk.files(ended) {
		shown, err := self.oldVersionsShown(ctx, file.Path)
		if err != nil {
			return nil, err
		}
		if shown {
			old.Files = append(old.Files, file)
		}
	}
	return old, nil
}

// Whether the caller may be shown a path: not the search index's files, not a private thread's archive, and not what the
// guard on the call keeps from it.
func (self *EvsRepo) oldVersionsShown(ctx context.Context, path string) (bool, error) {
	if strings.HasPrefix(path, indexFileModePrefix) || self.admitContent(ctx, evsContentName, path) != nil {
		return false, nil
	}
	if err := self.checkThreadArchive(ctx, path); errors.Is(err, ErrEvsPathAbsent) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return true, nil
}

// The pushes' records of statements, read at once, nil for a DELETE's.
func (self *EvsRepo) oldVersionsPayloads(ctx context.Context, head *EvsVerifiedHead, statements []*EvsVerifiedStatement) ([]*EvsCheckedPayload, error) {
	readCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	payloads := make([]*EvsCheckedPayload, len(statements))
	errs := make([]error, len(statements))
	reads := sync.WaitGroup{}
	for i, statement := range statements {
		if statement.Statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_DELETE) != 0 {
			continue
		}
		reads.Add(1)
		go func() {
			defer reads.Done()
			if payloads[i], errs[i] = self.pushContentOf(readCtx, head, statement, true); errs[i] != nil {
				cancel()
			}
		}()
	}
	reads.Wait()
	// the read that failed, not those it ended
	var failed error
	for _, err := range errs {
		if err != nil && (failed == nil || errors.Is(failed, context.Canceled)) {
			failed = err
		}
	}
	return payloads, failed
}

// The drops that take nothing: cancelled in the history, or cancelled or refused by evs's own list. With no list, what a
// drop names counts as taken.
func (self *EvsRepo) oldVersionsEndedDrops(ctx context.Context, walk *evsOldVersionsWalk) (map[string]bool, error) {
	ended := walk.cancelled
	if !walk.dropped() {
		return ended, nil
	}
	table, err := self.dropTable(ctx)
	if err != nil {
		return nil, err
	}
	for _, status := range table.statuses {
		if state, ok := SidecarDropStateOf(status.GetState()); ok && (state == SidecarDropCancelled || state == SidecarDropRefused) {
			ended[string(status.GetDropId())] = true
		}
	}
	return ended, nil
}

// Whether any version is in a drop's list.
func (self *evsOldVersionsWalk) dropped() bool {
	for _, path := range self.paths {
		for _, version := range path.versions {
			if 0 < len(version.dropIds) {
				return true
			}
		}
	}
	return false
}

// Follows one push.
func (self *evsOldVersionsWalk) apply(ctx context.Context, statement *EvsVerifiedStatement, payload *EvsCheckedPayload) error {
	push := statement.Statement.Push
	if push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_DELETE) != 0 {
		self.names, self.paths = map[string][][]byte{"": {}}, map[string]*evsOldVersionsPath{}
		return nil
	}
	if err := self.enter(ctx, max(1, push.GetPathEpoch())); err != nil {
		return err
	}
	// a directory's rows come before what is below it. A name once learned stays: its token names nothing else
	for _, change := range payload.Changes {
		names, named := self.names[string(change.TokenPath.Bytes())]
		if !named || change.Elided {
			continue
		}
		if !change.WritesEntry() {
			self.remove(names)
			continue
		}
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
			return fmt.Errorf("%w: an entry that does not parse", ErrEvsEntryRefused)
		}
		if entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY) {
			self.write(names, entry)
			continue
		}
		if err := self.openRows(ctx, names, entry.GetNames(), push.GetGeneration()); err != nil {
			return err
		}
	}
	if payload.Drop != nil {
		self.drop(payload.Drop)
	}
	return nil
}

// Carries the names over to a new path epoch, whose tokens are others.
func (self *evsOldVersionsWalk) enter(ctx context.Context, epoch uint64) error {
	if epoch == self.epoch {
		return nil
	}
	if self.epoch != 0 {
		names := make(map[string][][]byte, len(self.names))
		for _, pathNames := range self.names {
			tokenPath, err := self.keys.tokenPathIn(ctx, pathNames, epoch)
			if err != nil {
				return err
			}
			names[string(tokenPath.Bytes())] = pathNames
		}
		self.names = names
	}
	self.epoch = epoch
	return nil
}

// Takes the names that the rows of the directory directoryNames give, written by a push of pushGeneration.
func (self *evsOldVersionsWalk) openRows(ctx context.Context, directoryNames [][]byte, table *protocol.EvsNameTable, pushGeneration uint64) error {
	rows, err := EvsOpenNameTable(table, self.epoch, pushGeneration, func(epoch uint64, generation uint64) (*EvsManifestKey, *EvsPathKey, EvsToken, error) {
		nameKey, err := self.keys.manifest(ctx, generation)
		if err != nil {
			return nil, nil, EvsToken{}, err
		}
		pathKey, err := self.keys.path(ctx, epoch)
		if err != nil {
			return nil, nil, EvsToken{}, err
		}
		tokenPath, err := self.keys.tokenPathIn(ctx, directoryNames, epoch)
		if err != nil {
			return nil, nil, EvsToken{}, err
		}
		return nameKey, pathKey, tokenPath.Last(), nil
	})
	if err != nil {
		return err
	}
	for _, row := range rows {
		names := append(slices.Clone(directoryNames), row.Name)
		tokenPath, err := self.keys.tokenPathIn(ctx, names, self.epoch)
		if err != nil {
			return err
		}
		self.names[string(tokenPath.Bytes())] = names
	}
	return nil
}

// A file's new version.
func (self *evsOldVersionsWalk) write(names [][]byte, entry *protocol.EvsEntryVersion) {
	key := evsExportKey(names)
	path := self.paths[key]
	if path == nil {
		path = &evsOldVersionsPath{}
		self.paths[key] = path
	}
	path.stands = true
	path.versions = append(path.versions, &evsOldVersion{
		version: entry.GetVersion(), byteCount: entry.GetPaddedSize(), versioning: entry.GetVersioning(),
	})
}

// The removal of a file, or of a directory with what is below it.
func (self *evsOldVersionsWalk) remove(names [][]byte) {
	key := evsExportKey(names)
	if path := self.paths[key]; path != nil {
		path.stands = false
	}
	for pathKey, path := range self.paths {
		if strings.HasPrefix(pathKey, key+"\x00") {
			path.stands = false
		}
	}
}

// What a drop lists, or a drop that a cancel ended.
func (self *evsOldVersionsWalk) drop(drop *EvsCheckedDrop) {
	if drop.Cancel() {
		self.cancelled[string(drop.History.GetCancelsDropId())] = true
		return
	}
	dropId := string(drop.History.GetDropId())
	for _, lineage := range drop.History.GetPaths() {
		for _, source := range lineage.GetLineage() {
			if source.GetEpoch() != self.epoch {
				continue
			}
			tokenPath, err := ParseEvsChangedTokenPath(source.GetTokenPath())
			if err != nil {
				continue
			}
			names := self.names[string(tokenPath.Bytes())]
			if names == nil || self.paths[evsExportKey(names)] == nil {
				continue
			}
			for _, version := range self.paths[evsExportKey(names)].versions {
				if version.version < lineage.GetThroughVersion() {
					version.dropIds = append(version.dropIds, dropId)
				}
			}
		}
	}
}

// The files with old versions, the most bytes first; ended are the drops that take nothing.
func (self *evsOldVersionsWalk) files(ended map[string]bool) []*EvsOldVersionsFile {
	files := []*EvsOldVersionsFile{}
	for key, path := range self.paths {
		old := path.versions
		if path.stands {
			newest := old[len(old)-1]
			if newest.versioning != uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT) {
				continue
			}
			old = old[:len(old)-1]
		}
		file := &EvsOldVersionsFile{Path: strings.ReplaceAll(key, "\x00", "/"), Removed: !path.stands}
		for _, version := range old {
			switch {
			case version.versioning != uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT):
				// its content went as it was replaced
			case slices.ContainsFunc(version.dropIds, func(dropId string) bool { return !ended[dropId] }):
				file.Dropping = true
			default:
				file.VersionCount += 1
				file.ByteCount += version.byteCount
			}
		}
		if 0 < file.VersionCount {
			files = append(files, file)
		}
	}
	slices.SortFunc(files, func(a *EvsOldVersionsFile, b *EvsOldVersionsFile) int {
		return cmp.Or(cmp.Compare(b.ByteCount, a.ByteCount), strings.Compare(a.Path, b.Path))
	})
	return files
}
