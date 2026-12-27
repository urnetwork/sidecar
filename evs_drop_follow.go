//go:build !ios_extension

// A drop that follows a file's renames back (§11.7's cli row: --follow; R-EVS-26, FS-93): the paths the file had before,
// each a lineage of its own in the same drop, shown with the rest of the dry run before the person agrees.
//
//	file      a file keeps its file_id across a rename, and a new file, a copy too, takes a fresh one. The file followed
//	          is the one the named path holds now, or held last
//	step      a life of the path that began in a push that also removed a path whose last version has the same file_id
//	          was a rename from that path, and the walk goes on there. A merge is one push like any other: what counts is
//	          what it removed and created on this ref
//	name      a push names what it removes by token alone. The name comes from the ref's listings, else from the rows of
//	          the pushes before it, read back at most DropFollowPushCount of them, and counts only where its token, made
//	          with this device's key, is the removed one: no name is taken on evs's word
//	reused    a drop takes every version of a path that evs can follow, whichever file they were of. So an earlier path
//	          that another file has used too is left out and said (EvsDropLeftOut), never dropped on the quiet; a person
//	          who names it themselves drops it whole
//	older     a drop reaches a path back to the change of path keys before its newest life (evs_drop_list.go). A life of the
//	          file that ended before that is not in it, and this is said, whether the path is an earlier one or was named
//	unknown   a file that was created in a push which also removed something this device can't name or read may have had
//	          a path before that. This is said too, since a person who drops a secret must know what stays
//	moved     evs keeps a file_id across a move only where a git push removed and created the same content. A file that
//	          was moved and changed in one push, or moved in a repo with no git, is a new file, and nothing is found
//	          before that. Stays says so
//	guard     each path found is asked of the content guard as a named one is; one it refuses counts as unknown
//
// The act drops the dry run's own lineages (evs_drop_push.go), so what was shown is what goes.
//
// On every leg but ios_extension. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// Why an earlier path of a followed file is not in the drop, or may not be: a sentence for a person.
	EvsDropLeftOutReused  = "another file has used this path too, so its old versions stay. To delete them all, name the path itself"
	EvsDropLeftOutUnread  = "some of its versions can't be read here and may be another file's, so they stay. To delete them all, name the path itself"
	EvsDropLeftOutOlder   = "the file's versions there are from before the keys of this repository's paths changed, and a drop can't reach them, so they stay"
	EvsDropLeftOutUnknown = "it may have had an earlier path that can't be found or read here. If you know the path, name it too"
	// What a followed drop never finds.
	EvsDropFollowMoved = "Only moves that a git push kept as moves are followed. A file that was moved and changed in one push, or moved without git, counts as a new file, and its path before that isn't found. If you know the path, name it too."

	// The pushes one dry run reads to name removed paths, and the statements it looks through to choose them.
	evsDropFollowPushCount    = 1024
	evsDropFollowVersionCount = 65536
)

// A path that a followed drop leaves out.
type EvsDropLeftOut struct {
	// The earlier path, or "" where its name is not known.
	Path string
	// The path the file had after it.
	LaterPath string
	Reason    string
}

// One life of a path, from its creation to its removal or its newest version.
type evsDropLife struct {
	newest *EvsHistoryVersion
	// nil where the walk ended before it
	creation *EvsHistoryVersion
}

// The lives in versions, newest first.
func evsDropLives(versions []*EvsHistoryVersion) []*evsDropLife {
	lives := []*evsDropLife{}
	var life *evsDropLife
	for _, version := range versions {
		if version.Removed {
			life = nil
			continue
		}
		if life == nil {
			life = &evsDropLife{newest: version}
			lives = append(lives, life)
		}
		if version.Created {
			life.creation = version
			life = nil
		}
	}
	return lives
}

// What one dry run learns as it follows.
type evsDropFollower struct {
	repo    *EvsRepo
	refName []byte
	refId   Id
	keys    *evsReadKeys
	// read at the first push that is followed
	head *EvsVerifiedHead
	// each push that created a followed file, by its version of the ref
	versionRemovals map[uint64]*evsDropRemovals
	// what is left of evsDropFollowPushCount and evsDropFollowVersionCount
	pushCount    int
	versionCount uint64
	// The components of every path of the dry run: the likeliest names of what was moved.
	names map[string]bool
}

// What one push removed.
type evsDropRemovals struct {
	epoch   uint64
	version uint64
	// the push was not read whole, so it may have removed more
	unread bool
	paths  []*evsDropRemovedPath
	// the names known below each parent's token path, by the child's token
	parentNames map[string]map[EvsToken]string
	// the parents that were offered the drop's own names, and those whose listing was offered
	offered map[string]bool
	listed  map[string]bool
	// the version of the ref that names were last read back to
	readBack uint64
	// nothing more can be learned of the names
	ended bool
}

// One path a push removed.
type evsDropRemovedPath struct {
	tokenPath EvsTokenPath
	// its last version
	version uint64
	// once named
	path string
	// once read: what its last version was
	read bool
	file evsDropFile
}

// What a version of a path was.
type evsDropFile struct {
	// it could be read
	known bool
	// a file's, zero for a folder
	fileId Id
}

// The lineages of the earlier paths of the files that named hold, each path once and none that named holds, and what
// was left out. It closes what it made where it fails.
func (self *EvsRepo) dropFollow(ctx context.Context, refName []byte, refId Id, named []*EvsDropLineage, budget *BlobBudget) (found []*EvsDropLineage, leftOut []*EvsDropLeftOut, err error) {
	defer func() {
		if err != nil {
			for _, lineage := range found {
				lineage.Close()
			}
			found, leftOut = nil, nil
		}
	}()
	follower := &evsDropFollower{
		repo: self, refName: refName, refId: refId, keys: newEvsReadKeys(self), versionRemovals: map[uint64]*evsDropRemovals{},
		pushCount: evsDropFollowPushCount, versionCount: evsDropFollowVersionCount, names: map[string]bool{},
	}
	// the versions walked of each path that was looked at
	pathVersions := map[string][]*EvsHistoryVersion{}
	for _, lineage := range named {
		pathVersions[lineage.Path] = lineage.Versions
		follower.addNames(lineage.Path)
	}
	leaveOut := func(path string, laterPath string, reason string) {
		left := EvsDropLeftOut{Path: path, LaterPath: laterPath, Reason: reason}
		if !slices.ContainsFunc(leftOut, func(other *EvsDropLeftOut) bool { return *other == left }) {
			leftOut = append(leftOut, &left)
		}
	}
	// a file's earlier path, from which it was moved to laterPath
	type step struct {
		path      string
		laterPath string
		fileId    Id
		// the later path's creation, whose push removed path
		creation *EvsHistoryVersion
	}
	steps := []*step{}
	// adds a step for each life in versions of the path that is the file's
	follow := func(path string, versions []*EvsHistoryVersion, fileId Id) error {
		for _, life := range evsDropLives(versions) {
			lifeId, known, err := follower.lifeFileId(ctx, path, life)
			if err != nil {
				return err
			}
			if !known || lifeId != fileId || life.creation == nil {
				continue
			}
			from, unknown, err := follower.renamedFrom(ctx, path, life.creation, fileId)
			switch {
			case err != nil:
				return err
			case from != "":
				steps = append(steps, &step{path: from, laterPath: path, fileId: fileId, creation: life.creation})
			case unknown:
				leaveOut("", path, EvsDropLeftOutUnknown)
			}
		}
		return nil
	}
	for _, lineage := range named {
		lives := evsDropLives(lineage.Versions)
		if len(lives) == 0 {
			continue
		}
		fileId, known, err := follower.lifeFileId(ctx, lineage.Path, lives[0])
		if err != nil {
			return found, leftOut, err
		}
		if !known {
			leaveOut("", lineage.Path, EvsDropLeftOutUnknown)
			continue
		}
		if err := follow(lineage.Path, lineage.Versions, fileId); err != nil {
			return found, leftOut, err
		}
	}
	for 0 < len(steps) {
		next := steps[0]
		steps = steps[1:]
		if versions, seen := pathVersions[next.path]; seen {
			if !evsDropReaches(versions, next.creation) {
				leaveOut(next.path, next.laterPath, EvsDropLeftOutOlder)
			}
			continue
		}
		walk, err := self.dropWalk(ctx, refName, next.path)
		if err != nil {
			return found, leftOut, err
		}
		pathVersions[next.path] = walk.versions
		if !evsDropReaches(walk.versions, next.creation) {
			leaveOut(next.path, next.laterPath, EvsDropLeftOutOlder)
			continue
		}
		reused, unread := false, false
		for _, life := range evsDropLives(walk.versions) {
			lifeId, known, err := follower.lifeFileId(ctx, next.path, life)
			if err != nil {
				return found, leftOut, err
			}
			unread = unread || !known
			reused = reused || known && lifeId != next.fileId
		}
		switch {
		case reused:
			leaveOut(next.path, next.laterPath, EvsDropLeftOutReused)
		case unread:
			leaveOut(next.path, next.laterPath, EvsDropLeftOutUnread)
		default:
			if DefaultEvsFormatSettings().DropMaxPathCount <= len(named)+len(found) {
				return found, leftOut, fmt.Errorf("%w: more than %d paths", ErrEvsDropTooLarge, DefaultEvsFormatSettings().DropMaxPathCount)
			}
			lineage, err := self.dropLineage(ctx, refName, next.path, budget)
			if err != nil {
				return found, leftOut, err
			}
			found = append(found, lineage)
			lineage.LaterPath = next.laterPath
			if !evsDropSameVersions(lineage.Versions, walk.versions) {
				return found, leftOut, fmt.Errorf("%w: a path was written while the drop was made", ErrEvsDropListMismatch)
			}
		}
		// the file is followed on through a path that is left out: what is before it may be the file's alone
		if err := follow(next.path, walk.versions, next.fileId); err != nil {
			return found, leftOut, err
		}
	}
	return found, leftOut, nil
}

// Whether versions, walked of a path, reach the life that a move ended: they hold the path's removal by the push that
// made creation, the version the file has at its later path.
func evsDropReaches(versions []*EvsHistoryVersion, creation *EvsHistoryVersion) bool {
	return slices.ContainsFunc(versions, func(version *EvsHistoryVersion) bool {
		return version.Removed && version.CommitVersion == creation.CommitVersion && version.PushId == creation.PushId
	})
}

// Whether two walks of a path are of the same versions.
func evsDropSameVersions(a []*EvsHistoryVersion, b []*EvsHistoryVersion) bool {
	return slices.EqualFunc(a, b, func(a *EvsHistoryVersion, b *EvsHistoryVersion) bool {
		return a.Version == b.Version && a.CommitVersion == b.CommitVersion && a.PushId == b.PushId && a.Removed == b.Removed &&
			bytes.Equal(a.EntrySha256, b.EntrySha256)
	})
}

// Offers path's components as names.
func (self *evsDropFollower) addNames(path string) {
	for _, name := range strings.Split(path, "/") {
		self.names[name] = true
	}
}

// The file_id of a life of path: its creation's, else, where that can't be read, its newest version's. False where
// neither can be, or where this device doesn't follow the creation.
func (self *evsDropFollower) lifeFileId(ctx context.Context, path string, life *evsDropLife) (Id, bool, error) {
	for _, version := range []*EvsHistoryVersion{life.creation, life.newest} {
		if version == nil || version.Ignored {
			continue
		}
		files, err := self.files(ctx, []*evsReadPath{{path: path, version: version.Version, commitVersion: version.CommitVersion, prevPushId: version.PushId.Bytes()}})
		if err != nil {
			return Id{}, false, err
		}
		if files[0].known {
			return files[0].fileId, true, nil
		}
	}
	return Id{}, false, nil
}

// What each version asked for was, not known for one that evs doesn't serve as asked: another version, or one whose
// entry a drop withheld.
func (self *evsDropFollower) files(ctx context.Context, paths []*evsReadPath) ([]evsDropFile, error) {
	result, err := self.repo.readPaths(ctx, self.refId, paths, false)
	if err != nil {
		return nil, err
	}
	defer result.objects.close()
	files := make([]evsDropFile, len(paths))
	for index, verified := range result.replies {
		entry := verified.Entry
		if entry == nil || entry.GetVersion() != paths[index].version || verified.Drop != nil && verified.Drop.Withheld {
			continue
		}
		if entry.GetKind() == uint32(protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY) {
			files[index].known = true
			continue
		}
		if len(entry.GetSealedFields()) == 0 {
			continue
		}
		manifest, err := result.keys.manifest(ctx, verified.Statement.Push.GetGeneration())
		if err != nil {
			return nil, err
		}
		fields, err := EvsOpenFieldsFormat2(manifest, entry.GetSealedFields(), entry.GetVersioning())
		if err != nil {
			return nil, err
		}
		fileId, err := IdFromBytes(fields.GetFileId())
		if err != nil {
			return nil, err
		}
		files[index] = evsDropFile{known: true, fileId: fileId}
	}
	return files, nil
}

// The path that the push of creation, a version of path, renamed to it: "" for none. unknown says that the push removed
// something that could be it.
func (self *evsDropFollower) renamedFrom(ctx context.Context, path string, creation *EvsHistoryVersion, fileId Id) (from string, unknown bool, err error) {
	removals, err := self.removalsOf(ctx, creation)
	if err != nil {
		return "", false, err
	}
	self.addNames(path)
	for {
		if err := self.resolve(ctx, removals); err != nil {
			return "", false, err
		}
		unread := []*evsDropRemovedPath{}
		for _, removed := range removals.paths {
			if removed.path != "" && !removed.read {
				unread = append(unread, removed)
			}
		}
		for chunk := range slices.Chunk(unread, max(1, DefaultEvsFormatSettings().ReadMaxPathCount)) {
			paths := []*evsReadPath{}
			for _, removed := range chunk {
				paths = append(paths, &evsReadPath{path: removed.path, version: removed.version})
			}
			files, err := self.files(ctx, paths)
			if err != nil {
				return "", false, err
			}
			for index, removed := range chunk {
				removed.read, removed.file = true, files[index]
			}
		}
		unknown = removals.unread
		for _, removed := range removals.paths {
			if !removed.file.known {
				unknown = true
				continue
			}
			if removed.file.fileId != fileId || removed.path == path {
				continue
			}
			if self.repo.checkThreadArchive(ctx, removed.path) != nil || self.repo.admitContent(ctx, evsContentName, removed.path) != nil {
				return "", true, ctx.Err()
			}
			return removed.path, false, nil
		}
		if removals.ended || !slices.ContainsFunc(removals.paths, func(removed *evsDropRemovedPath) bool { return removed.path == "" }) {
			return "", unknown, nil
		}
		if err := self.readBack(ctx, removals); err != nil {
			return "", false, err
		}
	}
}

// The statement at a version of the ref, verified on its own, nil where the log serves none.
func (self *evsDropFollower) statementAt(ctx context.Context, version uint64) (*EvsVerifiedStatement, error) {
	if self.head == nil {
		head, err := self.repo.readHeadAlone(ctx, self.refId, false)
		if err != nil {
			return nil, err
		}
		self.head = head
	}
	if statement, ok := self.head.StatementAt(version); ok {
		return statement, nil
	}
	statements, err := self.repo.client.readLog(ctx, self.repo.repoId, self.refId, version, version)
	if err != nil {
		return nil, err
	}
	for _, read := range statements {
		if read.GetVersion() != version || len(read.GetStatement()) == 0 {
			continue
		}
		verified, err := self.repo.client.verifier.verifyAlone(ctx, read.GetStatement(), self.repo.repoId, self.refId, version)
		if err != nil {
			return nil, err
		}
		return &EvsVerifiedStatement{Version: version, Statement: verified}, nil
	}
	return nil, nil
}

// What the push of creation removed, read once.
func (self *evsDropFollower) removalsOf(ctx context.Context, creation *EvsHistoryVersion) (*evsDropRemovals, error) {
	if removals := self.versionRemovals[creation.CommitVersion]; removals != nil {
		return removals, nil
	}
	removals := &evsDropRemovals{
		version: creation.CommitVersion, readBack: creation.CommitVersion, parentNames: map[string]map[EvsToken]string{},
		offered: map[string]bool{}, listed: map[string]bool{},
	}
	statement, err := self.statementAt(ctx, creation.CommitVersion)
	if err != nil {
		return nil, err
	}
	if statement == nil || !bytes.Equal(statement.Statement.Push.GetPushId(), creation.PushId.Bytes()) {
		removals.unread, removals.ended = true, true
		self.versionRemovals[creation.CommitVersion] = removals
		return removals, nil
	}
	removals.epoch = max(1, statement.Statement.Push.GetPathEpoch())
	content, err := self.repo.pushContentWalkedOf(ctx, self.head, statement, true)
	switch {
	case errors.Is(err, ErrEvsObjectMissing):
		removals.unread, removals.ended = true, true
	case err != nil:
		return nil, err
	default:
		defer content.Close()
		if err := content.EachChange(func(change *EvsCheckedChange) error {
			if !change.WritesEntry() && 0 < len(change.TokenPath) {
				removals.paths = append(removals.paths, &evsDropRemovedPath{tokenPath: slices.Clone(change.TokenPath), version: change.Change.GetBaseEntryVersion()})
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	self.versionRemovals[creation.CommitVersion] = removals
	return removals, nil
}

// The names a parent's children are wanted for: the token path of each parent, by its bytes, of a removed path that has
// no name.
func (self *evsDropRemovals) wantedParents() map[string]EvsTokenPath {
	parents := map[string]EvsTokenPath{}
	for _, removed := range self.paths {
		if removed.path != "" {
			continue
		}
		for depth := range removed.tokenPath {
			parent := removed.tokenPath[:depth]
			if self.parentNames[string(parent.Bytes())][removed.tokenPath[depth]] == "" {
				parents[string(parent.Bytes())] = parent
			}
		}
	}
	return parents
}

// Keeps name as that of the child of parent whose token it makes in the removals' epoch, whether or not it is wanted.
func (self *evsDropRemovals) offer(pathKey *EvsPathKey, parent EvsTokenPath, name []byte) error {
	token, err := EvsPathToken(pathKey, parent.Last(), name)
	if err != nil {
		return err
	}
	key := string(parent.Bytes())
	if self.parentNames[key] == nil {
		self.parentNames[key] = map[EvsToken]string{}
	}
	self.parentNames[key][token] = string(name)
	return nil
}

// Names each removed path whose components are all known.
func (self *evsDropRemovals) name() {
	for _, removed := range self.paths {
		if removed.path != "" {
			continue
		}
		names := []string{}
		for depth, token := range removed.tokenPath {
			name := self.parentNames[string(removed.tokenPath[:depth].Bytes())][token]
			if name == "" {
				break
			}
			names = append(names, name)
		}
		if len(names) == len(removed.tokenPath) {
			removed.path = strings.Join(names, "/")
		}
	}
}

// Names what it can from what is at hand: the components of the drop's own paths, then what each folder of a removed
// path holds now.
func (self *evsDropFollower) resolve(ctx context.Context, removals *evsDropRemovals) error {
	if len(removals.wantedParents()) == 0 {
		removals.name()
		return nil
	}
	pathKey, err := self.keys.path(ctx, removals.epoch)
	if err != nil {
		return err
	}
	for {
		progress := false
		for key, parent := range removals.wantedParents() {
			if !removals.offered[key] {
				removals.offered[key], progress = true, true
				for name := range self.names {
					if err := removals.offer(pathKey, parent, []byte(name)); err != nil {
						return err
					}
				}
			}
			// a folder's own name may come with another one's listing
			directory, named := removals.pathOf(parent)
			if !named || removals.listed[key] {
				continue
			}
			removals.listed[key], progress = true, true
			listing, err := self.repo.listingAt(ctx, self.refId, directory)
			if errors.Is(err, ErrEvsOverlayBase) {
				continue
			}
			if err != nil {
				return err
			}
			for name := range listing.rows {
				if err := removals.offer(pathKey, parent, []byte(name)); err != nil {
					return err
				}
			}
		}
		if !progress {
			break
		}
	}
	removals.name()
	return nil
}

// The path of a folder by its token path, where each of its names is known.
func (self *evsDropRemovals) pathOf(tokenPath EvsTokenPath) (string, bool) {
	names := []string{}
	for depth, token := range tokenPath {
		name := self.parentNames[string(tokenPath[:depth].Bytes())][token]
		if name == "" {
			return "", false
		}
		names = append(names, name)
	}
	return strings.Join(names, "/"), true
}

// Reads the pushes before the removals' for the names of what they created, newest first, until every removed path is
// named or nothing is left to read. A push of the same path epoch is read only where it changed a folder whose names are
// wanted; one of an older epoch names its paths by other tokens, so each name in it is tried in every such folder.
func (self *evsDropFollower) readBack(ctx context.Context, removals *evsDropRemovals) error {
	pathKey, err := self.keys.path(ctx, removals.epoch)
	if err != nil {
		return err
	}
	for !removals.ended {
		parents := removals.wantedParents()
		if len(parents) == 0 {
			return nil
		}
		count := min(uint64(evsDropFollowPage), removals.readBack-1, self.versionCount)
		if count == 0 || self.pushCount <= 0 {
			removals.ended = true
			return nil
		}
		first := removals.readBack - count
		statements, err := self.repo.client.readLog(ctx, self.repo.repoId, self.refId, first, removals.readBack-1)
		if err != nil {
			return err
		}
		removals.readBack = first
		self.versionCount -= count
		slices.SortFunc(statements, func(a *protocol.EvsReadStatement, b *protocol.EvsReadStatement) int {
			if a.GetVersion() < b.GetVersion() {
				return 1
			}
			return -1
		})
		learned := false
		for _, read := range statements {
			if read.GetVersion() < first || removals.version <= read.GetVersion() || self.pushCount <= 0 {
				continue
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			opened, err := self.readRows(ctx, removals, pathKey, parents, read)
			if err != nil {
				return err
			}
			learned = learned || opened
		}
		if learned {
			removals.name()
			if len(removals.wantedParents()) != len(parents) || slices.ContainsFunc(removals.paths, func(removed *evsDropRemovedPath) bool { return removed.path != "" && !removed.read }) {
				// what is named now may be the file
				return nil
			}
		}
	}
	return nil
}

// The statements one read of the log asks for.
const evsDropFollowPage = 64

// Offers the names that one push gave, where it may hold a wanted one: whether it was read.
func (self *evsDropFollower) readRows(ctx context.Context, removals *evsDropRemovals, pathKey *EvsPathKey, parents map[string]EvsTokenPath, read *protocol.EvsReadStatement) (bool, error) {
	parsed, err := ParseEvsStatementFormat2(read.GetStatement())
	if err != nil {
		// the log's page served something else than a statement: it names nothing
		return false, nil
	}
	push := parsed.Push
	epoch := max(1, push.GetPathEpoch())
	if push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH|protocol.EvsPushFlag_EVS_PUSH_DELETE) != 0 {
		return false, nil
	}
	if epoch == removals.epoch {
		wanted := false
		for _, parent := range parents {
			if len(parsed.Changes) == 0 {
				wanted = wanted || evsTokenPathsTouch(parent, parsed.ChangedPrefixes)
				continue
			}
			wanted = wanted || slices.ContainsFunc(parsed.Changes, func(change *EvsCheckedChange) bool { return change.TokenPath.Equal(parent) })
		}
		if !wanted {
			return false, nil
		}
	}
	verified, err := self.repo.client.verifier.verifyAlone(ctx, read.GetStatement(), self.repo.repoId, self.refId, read.GetVersion())
	if err != nil {
		return false, err
	}
	self.pushCount -= 1
	content, err := self.repo.pushContentWalkedOf(ctx, self.head, &EvsVerifiedStatement{Version: read.GetVersion(), Statement: verified}, true)
	if errors.Is(err, ErrEvsObjectMissing) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer content.Close()
	manifest, err := self.keys.manifest(ctx, epoch)
	if err != nil {
		return false, err
	}
	pushPathKey, err := self.keys.path(ctx, epoch)
	if err != nil {
		return false, err
	}
	err = content.EachChange(func(change *EvsCheckedChange) error {
		if !change.WritesEntry() || change.Elided() {
			return nil
		}
		if _, wanted := parents[string(change.TokenPath.Bytes())]; epoch == removals.epoch && !wanted {
			return nil
		}
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
			return fmt.Errorf("%w: a push record's entry", ErrEvsEntryRefused)
		}
		for _, row := range entry.GetNames().GetNames() {
			token, err := EvsTokenFromBytes(row.GetToken())
			if err != nil {
				return err
			}
			name, err := EvsNameOpen(manifest, pushPathKey, change.TokenPath.Last(), token, row.GetSealedName())
			if err != nil {
				return err
			}
			if epoch == removals.epoch {
				if err := removals.offer(pathKey, change.TokenPath, name); err != nil {
					return err
				}
				continue
			}
			for _, parent := range parents {
				if err := removals.offer(pathKey, parent, name); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return true, err
}
