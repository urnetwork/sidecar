//go:build !sidecar_http && !ios_extension

// The files of a takeout: Files/<folder>/<path> for each storage folder of the person, as they stand now, main's files in
// the folder itself and those of another ref in one named after it.
//
//	list     a directory at a time from the store, and the versions of its files a batch at a time. The search index isn't
//	         asked, which may be behind or say nothing
//	read     the newest version at the moment it is copied
//	links    a symbolic link is a text file with what it points to: a copy's own links could lead anywhere
//	older    counted alone, once for each version of a ref

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The most files whose versions one request asks for.
const takeoutVersionCount = 64

// The files' part of a takeout, with how many old versions it came across in each storage folder.
type takeoutFilesSection struct {
	sidecar *Sidecar
	// how many old versions each ref has, by its repo, its id and its version: counting reads its whole history
	oldCounts map[string]int64
}

// Says that this section is the files.
func (self *takeoutFilesSection) partKind() TakeoutPartKind {
	return TakeoutPartFiles
}

// Visits every file of the person's storage folders, and notes the folders that this copy leaves out and why.
func (self *takeoutFilesSection) walk(ctx context.Context, walk takeoutWalk) error {
	list, err := self.sidecar.takeoutRepos(ctx)
	if err != nil {
		return err
	}
	walk.leave(TakeoutLeftMembers, list.members)
	for _, left := range []struct {
		kind  TakeoutLeftKind
		names []string
	}{{kind: TakeoutLeftElsewhere, names: list.closed}, {kind: TakeoutLeftTeam, names: list.team}, {kind: TakeoutLeftTeamClosed, names: list.teamClosed}} {
		for _, name := range left.names {
			walk.leaveNamed(left.kind, name)
		}
	}
	if 0 < len(list.unsure) {
		walk.missing("", "what others in your Team made", int64(len(list.unsure)), list.unsureErr)
		for _, repoId := range list.unsure {
			walk.unknown((&takeoutRepo{repoId: repoId}).key(TakeoutPartFiles))
		}
	}
	names := newTakeoutNames()
	begun := false
	for _, repo := range list.repos {
		standing, ok, err := repo.refs(ctx, walk, TakeoutPartFiles)
		if err != nil {
			return err
		}
		if !ok || standing.isGit() {
			continue
		}
		// one with no branch that stands says it here too, since nobody knows then what it is of
		repo.leaveRefs(walk, standing)
		if len(standing.Refs) == 0 {
			continue
		}
		if !begun {
			begun = true
			if err := walk.visit(takeoutPartReadme(TakeoutPartFiles)); err != nil {
				return err
			}
		}
		for index, ref := range standing.Refs {
			folder := takeoutPartFolder(TakeoutPartFiles) + "/" + strings.ReplaceAll(repo.title, "/", "_")
			if string(ref.Name) != string(EvsMainRefName) {
				folder += " (" + strings.ReplaceAll(string(ref.Name), "/", "_") + ")"
			}
			files := &takeoutRefFiles{
				repo: repo.repo, refName: ref.Name, erased: standing.erased(), walk: walk, names: names, folder: folder,
				key: repo.key(TakeoutPartFiles) + fmt.Sprintf("%04d/", index),
			}
			if err := files.directory(ctx, ""); err != nil {
				return err
			}
			count, err := self.oldCount(ctx, repo, ref)
			if err != nil {
				return err
			}
			walk.leave(TakeoutLeftOldVersions, count)
		}
	}
	return nil
}

// How many old versions the files of a ref have. For a history too long to read here it is the number of its writes, each
// of which made one or more. 0 where that can't be said.
func (self *takeoutFilesSection) oldCount(ctx context.Context, repo *takeoutRepo, ref *evsStandingRef) (int64, error) {
	key := fmt.Sprintf("%x/%x/%d", repo.repoId[:], ref.Head.GetRefId(), ref.Head.GetVersion())
	if count, ok := self.oldCounts[key]; ok {
		return count, nil
	}
	count := int64(0)
	old, err := repo.repo.OldVersions(ctx, ref.Name)
	switch {
	case ctx.Err() != nil:
		return 0, ctx.Err()
	case errors.Is(err, ErrEvsOldVersionsTooLong):
		count = int64(ref.Head.GetVersion())
	case takeoutAway(err):
		return 0, err
	case err == nil:
		for _, file := range old.Files {
			count += int64(file.VersionCount)
		}
	}
	self.oldCounts[key] = count
	return count, nil
}

// The files of one ref as things of a copy.
type takeoutRefFiles struct {
	repo    *EvsRepo
	refName []byte
	erased  string
	walk    takeoutWalk
	names   *takeoutNames
	// where they go, and what their keys begin with
	folder string
	key    string
}

// A path's order in a key: a directory's files come before what follows the directory by name.
func takeoutPathKey(path string) string {
	return strings.ReplaceAll(path, "/", "\x00")
}

// Visits what is in the directory at path and below it.
func (self *takeoutRefFiles) directory(ctx context.Context, path string) error {
	listing, err := self.repo.List(ctx, &EvsReadArgs{RefName: self.refName, Path: path})
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil
	}
	if err != nil {
		if ctx.Err() != nil || takeoutAway(err) {
			return err
		}
		name, key := self.folder, self.key
		if path != "" {
			name, key = name+"/"+path, key+takeoutPathKey(path+"/")
		}
		self.walk.missing(key, name, 0, err)
		return nil
	}
	below := func(name []byte) string {
		if path == "" {
			return string(name)
		}
		return path + "/" + string(name)
	}
	entries := slices.Clone(listing.Entries)
	slices.SortFunc(entries, func(a *EvsListEntry, b *EvsListEntry) int { return slices.Compare(a.Name, b.Name) })
	for len(entries) != 0 {
		if entries[0].Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
			if err := self.directory(ctx, below(entries[0].Name)); err != nil {
				return err
			}
			entries = entries[1:]
			continue
		}
		paths := []string{}
		for _, entry := range entries[:min(len(entries), takeoutVersionCount)] {
			if entry.Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
				break
			}
			paths = append(paths, below(entry.Name))
		}
		entries = entries[len(paths):]
		versions, err := self.repo.takeoutVersions(ctx, self.refName, paths)
		if err != nil {
			if ctx.Err() != nil || takeoutAway(err) {
				return err
			}
			for _, path := range paths {
				self.walk.unread(self.key+takeoutPathKey(path), self.folder+"/"+path, err)
			}
			continue
		}
		for index, version := range versions {
			if version == nil {
				// gone since the listing
				continue
			}
			if err := self.walk.visit(self.item(paths[index], version)); err != nil {
				return err
			}
		}
	}
	return nil
}

// One version of a file as a thing in the copy, under a name every system can hold.
func (self *takeoutRefFiles) item(path string, version *takeoutVersion) *takeoutItem {
	original := self.folder + "/" + path
	item := &takeoutItem{
		key: self.key + takeoutPathKey(path), name: self.names.path(original), stamp: fmt.Sprint(version.version), erased: self.erased,
		byteCount: version.byteCount, time: version.time, packed: takeoutPacked(path),
		write: func(ctx context.Context, out io.Writer) error {
			_, err := self.repo.ReadHead(ctx, &EvsReadArgs{RefName: self.refName, Path: path}, out)
			return err
		},
	}
	if item.name != original {
		item.original = original
	}
	return item
}

// One file as it stands.
type takeoutVersion struct {
	version   uint64
	byteCount int64
	time      time.Time
}

// The newest version of each of paths, nil for one that doesn't stand. Nothing of their content is read. One that evs has
// something else of, as a removal that this device's rules pass over, is the read's to judge: its version is a number that
// changes with it, and its size isn't known.
func (self *EvsRepo) takeoutVersions(ctx context.Context, refName []byte, paths []string) ([]*takeoutVersion, error) {
	refId, err := self.resolveRefId(ctx, refName, nil)
	if err != nil {
		return nil, err
	}
	result, err := self.read(ctx, refId, paths, 0, false)
	if err != nil {
		return nil, err
	}
	defer result.objects.close()
	ruled, err := self.prefixRuled()
	if err != nil {
		return nil, err
	}
	versions := make([]*takeoutVersion, len(paths))
	for index, verified := range result.replies {
		if verified.Absent {
			continue
		}
		if verified.Removal != nil {
			ignored := false
			if ruled != nil {
				if ignored, err = ruled.ignored(ctx, self, result, index); err != nil {
					return nil, err
				}
			}
			if ignored {
				versions[index] = &takeoutVersion{version: verified.Removal.GetPathVersion()}
			}
			continue
		}
		if verified.Base != nil || verified.Entry == nil || verified.Statement == nil {
			versions[index] = &takeoutVersion{version: result.head.Version}
			continue
		}
		push := verified.Statement.Push
		version := &takeoutVersion{version: verified.Entry.GetVersion(), time: time.UnixMilli(push.GetTimeMs())}
		versions[index] = version
		// without them the size alone isn't known
		manifest, err := result.keys.manifest(ctx, push.GetGeneration())
		if err != nil {
			continue
		}
		open := EvsOpenFields
		if versioning := verified.Entry.GetVersioning(); versioning != 0 {
			open = func(manifest *EvsManifestKey, sealed []byte) (*protocol.EvsSealedFields, error) {
				return EvsOpenFieldsFormat2(manifest, sealed, versioning)
			}
		}
		if fields, err := open(manifest, verified.Entry.GetSealedFields()); err == nil {
			version.byteCount = int64(fields.GetSize())
		}
	}
	return versions, nil
}

// The endings of files that are packed already.
var takeoutPackedEndings = map[string]bool{
	"7z": true, "aac": true, "apk": true, "avi": true, "avif": true, "br": true, "bundle": true, "bz2": true, "docx": true, "epub": true,
	"flac": true, "gif": true, "gz": true, "heic": true, "heif": true, "ipa": true, "jar": true, "jpeg": true, "jpg": true, "m4a": true,
	"m4v": true, "mkv": true, "mov": true, "mp3": true, "mp4": true, "odt": true, "ogg": true, "opus": true, "png": true, "pptx": true,
	"rar": true, "tgz": true, "webm": true, "webp": true, "woff2": true, "xlsx": true, "xz": true, "zip": true, "zst": true,
}

// Whether a file's ending says that it is compressed already, so that an archive doesn't compress it again.
func takeoutPacked(path string) bool {
	at := strings.LastIndexByte(path, '.')
	return 0 <= at && takeoutPackedEndings[strings.ToLower(path[at+1:])]
}
