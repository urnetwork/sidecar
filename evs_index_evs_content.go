//go:build !ios_extension

// A general repo's ref as the index's builders read it (indexContentRef over EvsRepo; DESIGN-DETAILS 1.2.6; §11.14's
// companion and coverage rows; DESIGN-COMPUTE §39.5): what a git push's companion, a backfill and a rebuild take the
// ref's pushes, paths and names from. Nothing is asked of a clone or a mirror, so any device that reads the repo can.
//
//	head     evs's own, never a cached one
//	pushes   from evs's log, each statement verified and its record checked against it. A push names its paths by token,
//	         so their names come from the listings of the directories they sit in, and those of a path that no longer
//	         stands from the names the index holds (known): a path neither gives was never indexed, and is no change
//	         anybody can name
//	state    the path at the ref's head: evs gives no older one. A builder that pins the ref lower sees by the version's
//	         push that the path changed again, and leaves it to that push
//	ahead    a builder says which paths it goes through next, and their small files are read ReadMaxPathCount at a time
//	         (evs_read_together.go): thousands of files saved while the computer was off were a read each (FILE-1). What
//	         such a read leaves, a large file or a removal, is read by itself as it is asked for
//	drops    each DROP that evs's table names on the ref, its statement read from the log and its signer judged as a
//	         reader judges it. Its lineages name token paths, so its names come from the files the index holds (indexed):
//	         a path none of them names has no posting to take. An ended drop leaves the table after 30 days
//	binary   a file is read into the device's sealed store only as far as shows that it is no text
//
// Paths and text are this device's plaintext and go into no log or error (I-13). Not safe for concurrent use: one build
// at a time, and close ends it.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// A content ref whose files' names the index keeps beside their text (§39.5).
type indexNamedContent interface {
	// The names that the pushes at versions changed, as they stand, but those a later push wrote over.
	NamesOf(ctx context.Context, refKey []byte, versions map[uint64]bool) (*evsNamesSince, error)
	// Every name that stands at refVersion, the ref's head.
	NamesAt(ctx context.Context, refKey []byte, refVersion uint64) ([]*FileName, error)
	// Visits each version in (afterVersion, throughVersion], newest first, with its push's signer and signed time.
	Signers(ctx context.Context, afterVersion uint64, throughVersion uint64, visit func(version uint64, signer Id, signedTimeMs int64)) error
	// What the pushes at versions owe the index, as a companion's journal holds it.
	Units(ctx context.Context, refKey []byte, versions map[uint64]bool) ([]*indexJournalUnit, error)
}

// A content ref that reads several of a builder's paths at a time.
type indexAheadContent interface {
	// Says which paths State is asked for next, in their order; one may be passed over.
	Ahead(paths []string)
}

// Tells content which of paths its builder asks for next, where it reads several at a time.
func indexReadAhead(content indexContentRef, paths []string) {
	if ahead, ok := content.(indexAheadContent); ok {
		ahead.Ahead(paths)
	}
}

// One ref of a repo. See the file header.
type indexEvsContent struct {
	repo   *EvsRepo
	refId  Id
	format *IndexFormatSettings
	// The names an index holds of the ref, for the paths a push removed. Nil knows none.
	known func(ctx context.Context) ([]string, error)
	// Every path a file of the index names on the ref, one that no longer stands among them (indexViewPaths). Nil knows
	// none, and no DROP is named.
	indexed func(ctx context.Context) ([]string, error)
	// What State gave last, which the next State or close ends.
	open *Blob
	// The paths still ahead, what the last read of several brought and nobody asked for yet, and its reader.
	ahead    []string
	prepared map[string]*indexContentState
	together *evsTogether
}

var _ indexContentRef = (*indexEvsContent)(nil)
var _ indexNamedContent = (*indexEvsContent)(nil)
var _ indexDropContent = (*indexEvsContent)(nil)
var _ indexAheadContent = (*indexEvsContent)(nil)

// A ref of repo, whose index holds the names known answers.
func newIndexEvsContent(repo *EvsRepo, refId Id, known func(ctx context.Context) ([]string, error)) *indexEvsContent {
	return &indexEvsContent{repo: repo, refId: refId, format: DefaultIndexFormatSettings(), known: known}
}

// See indexContentRef.
func (self *indexEvsContent) RefId() Id {
	return self.refId
}

// See indexContentRef.
func (self *indexEvsContent) Head(ctx context.Context) (*indexContentHead, error) {
	head, err := self.repo.readHeadAlone(ctx, self.refId, true)
	if err != nil {
		return nil, err
	}
	at := indexHeadOfEvs(head)
	return &indexContentHead{version: at.version, signedTimeMs: at.signedTimeMs}, nil
}

// Ends the text State gave last, and what was read ahead.
func (self *indexEvsContent) close() {
	self.closeOpen()
	self.Ahead(nil)
	if self.together != nil {
		self.together.close()
		self.together = nil
	}
}

// Ends the text State gave last.
func (self *indexEvsContent) closeOpen() {
	if self.open != nil {
		self.open.Close()
		self.open = nil
	}
}

// See indexAheadContent. What was read ahead before is let go of: it may be older than the pin these are read for.
func (self *indexEvsContent) Ahead(paths []string) {
	self.ahead = nil
	seen := map[string]bool{}
	for _, path := range paths {
		if !seen[path] {
			seen[path] = true
			self.ahead = append(self.ahead, path)
		}
	}
	self.dropPrepared()
}

// Lets go of the texts read ahead that nobody asked for.
func (self *indexEvsContent) dropPrepared() {
	for _, state := range self.prepared {
		if content, ok := state.content.(*Blob); ok {
			content.Close()
		}
	}
	self.prepared = nil
}

// The state of a path ahead, read with those that follow it; nil for one to read by itself. No error of theirs is this
// path's: the read by itself gives its own.
func (self *indexEvsContent) aheadState(ctx context.Context, path string) *indexContentState {
	if state := self.prepared[path]; state != nil {
		delete(self.prepared, path)
		return state
	}
	index := slices.Index(self.ahead, path)
	if index < 0 {
		return nil
	}
	paths := self.ahead[index:min(len(self.ahead), index+max(1, DefaultEvsFormatSettings().ReadMaxPathCount))]
	self.ahead = self.ahead[index+len(paths):]
	// a protected path is judged by its own read
	paths = slices.DeleteFunc(slices.Clone(paths), ThreadArchiveProtectedPath)
	if len(paths) < 2 {
		return nil
	}
	self.dropPrepared()
	if self.together == nil {
		self.together = self.repo.togetherOf(self.refId)
	}
	client, prepared := self.repo.client, map[string]*indexContentState{}
	budget := client.newBlobBudget()
	if err := self.together.read(ctx, paths, 0, func(index int, release func(out io.Writer) (*EvsFileInfo, error)) {
		sniff := &indexSniffWriter{settings: self.format, reads: true}
		var info *EvsFileInfo
		content, err := writeBlob(client.args.Store, budget, func(writer *BlobWriter) error {
			sniff.out = writer
			var err error
			info, err = release(sniff)
			return err
		})
		if err != nil {
			return
		}
		client.notePushTime(self.repo.repoId, info.Time)
		state := indexEvsContentState(info, content)
		if sniff.binary {
			content.Close()
			state.content, state.byteCount = bytes.NewReader(sniff.head), uint64(len(sniff.head))
		}
		prepared[paths[index]] = state
	}); err != nil {
		return nil
	}
	self.prepared = prepared
	state := prepared[path]
	delete(prepared, path)
	return state
}

// The state of a file version whose text was read, of a version no ERASE or drop took.
func indexEvsContentState(info *EvsFileInfo, content *Blob) *indexContentState {
	return &indexContentState{
		version: info.Version, commitVersion: info.CommitVersion, content: content, byteCount: uint64(content.Size()),
		// a push whose record says nothing of its run reads as a tainted one's
		tainted: info.Provenance == nil || info.Provenance.Tainted, outside: info.Provenance != nil && info.Provenance.Imported,
	}
}

// See indexContentRef.
func (self *indexEvsContent) Pushes(ctx context.Context, afterVersion uint64, throughVersion uint64) ([]*indexContentPush, error) {
	return self.pushes(ctx, afterVersion, throughVersion, nil)
}

// The ref's pushes in (afterVersion, throughVersion] that want takes, nil for all, oldest first.
func (self *indexEvsContent) pushes(ctx context.Context, afterVersion uint64, throughVersion uint64, want func(version uint64, signer Id) bool) ([]*indexContentPush, error) {
	read := []*indexContentPush{}
	changing := []*EvsVerifiedStatement{}
	if err := self.repo.eachLogged(ctx, self.refId, afterVersion+1, throughVersion, func(signer Id, statement *EvsVerifiedStatement) (bool, error) {
		if want != nil && !want(statement.Version, signer) {
			return true, nil
		}
		push := &indexContentPush{version: statement.Version, signedTimeMs: statement.Statement.Push.GetTimeMs(), signer: signer, statement: statement.Statement}
		push.deletesRef = statement.Statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_DELETE) != 0
		read = append(read, push)
		changing = append(changing, statement)
		return true, nil
	}); err != nil {
		return nil, err
	}
	slices.Reverse(read)
	slices.Reverse(changing)
	head := &EvsVerifiedHead{RepoId: self.repo.repoId, RefId: self.refId, Version: throughVersion}
	named := make([]*evsNamesPush, 0, len(read))
	for batch := range slices.Chunk(changing, DefaultEvsFormatSettings().ReadMaxPathCount) {
		payloads, err := self.repo.pushPayloads(ctx, head, batch)
		if err != nil {
			return nil, err
		}
		for index, statement := range batch {
			push, err := self.repo.namesPush(ctx, head, statement, payloads[index])
			if err != nil {
				return nil, err
			}
			named = append(named, push)
		}
	}
	if err := self.nameChanges(ctx, read, named); err != nil {
		return nil, err
	}
	return read, nil
}

// Gives each push its changes by the names this device can say, and one with no name for what it cannot.
func (self *indexEvsContent) nameChanges(ctx context.Context, pushes []*indexContentPush, named []*evsNamesPush) error {
	keys := newEvsReadKeys(self.repo)
	epochs := map[uint64]*evsNamesToken{}
	indexTokens := map[uint64]EvsToken{}
	for _, push := range named {
		if len(push.paths) == 0 {
			continue
		}
		if epochs[push.epoch] == nil {
			epochs[push.epoch] = &evsNamesToken{}
			tokenPath, err := keys.tokenPathIn(ctx, [][]byte{evsReservedIndexDirectory}, push.epoch)
			if err != nil {
				return err
			}
			indexTokens[push.epoch] = tokenPath.Last()
		}
		for index, tokenPath := range push.paths {
			epochs[push.epoch].add(tokenPath, push.created[index])
		}
	}
	if len(epochs) == 0 {
		return nil
	}
	since := &evsNamesSince{created: map[string]bool{}, standing: map[string]map[string]protocol.EvsEntryKind{}}
	names := []string{}
	if err := self.repo.namesUnder(ctx, self.refId, keys, "", epochs, since, &names); err != nil {
		return err
	}
	// what a push took away, by the token path it took
	type removal struct {
		push   *indexContentPush
		change *indexContentChange
	}
	removals := map[*evsNamesToken][]*removal{}
	for index, push := range named {
		root := epochs[push.epoch]
		for at, tokenPath := range push.paths {
			change := &indexContentChange{created: push.created[at]}
			if len(tokenPath) == 0 {
				// the root's own row, which is no path
				continue
			}
			node := root.at(tokenPath)
			switch {
			case tokenPath[0] == indexTokens[push.epoch]:
				change.path = string(evsReservedIndexDirectory) + "/"
				pushes[index].changesHead = true
			case node.name != "":
				change.path = node.name
			case push.removed[at]:
				removals[node] = append(removals[node], &removal{push: pushes[index], change: change})
			}
			pushes[index].changes = append(pushes[index].changes, change)
		}
	}
	if len(removals) == 0 || self.known == nil {
		return nil
	}
	held, err := self.known(ctx)
	if err != nil {
		return err
	}
	for _, name := range held {
		if err := ctx.Err(); err != nil {
			return err
		}
		components := [][]byte{}
		for component := range strings.SplitSeq(name, "/") {
			components = append(components, []byte(component))
		}
		for epoch, root := range epochs {
			tokenPath, err := keys.tokenPathIn(ctx, components, epoch)
			if err != nil {
				return err
			}
			for depth := range tokenPath {
				node := root.at(tokenPath[:depth+1])
				if node == nil {
					break
				}
				for _, taken := range removals[node] {
					if taken.change.path == "" {
						taken.change.path = name
					} else {
						// a directory, whose removal took each path below it
						taken.push.changes = append(taken.push.changes, &indexContentChange{path: name})
					}
				}
			}
		}
	}
	return nil
}

// See indexContentRef, and the file header's state row.
func (self *indexEvsContent) State(ctx context.Context, path string, refVersion uint64) (*indexContentState, error) {
	self.closeOpen()
	if state := self.aheadState(ctx, path); state != nil {
		self.open, _ = state.content.(*Blob)
		return state, nil
	}
	sniff := &indexSniffWriter{settings: self.format}
	var info *EvsFileInfo
	content, err := writeBlob(self.repo.client.args.Store, self.repo.client.newBlobBudget(), func(writer *BlobWriter) error {
		sniff.out = writer
		var err error
		info, err = self.repo.ReadHead(ctx, &EvsReadArgs{RefId: &self.refId, Path: path, Provenance: true}, sniff)
		return err
	})
	switch {
	case err == nil:
		self.open = content
		return indexEvsContentState(info, content), nil
	case errors.Is(err, ErrEvsPathAbsent), errors.Is(err, errIndexSniffedBinary), errors.Is(err, ErrEvsObjectMissing), errors.Is(err, ErrEvsErased),
		errors.Is(err, ErrEvsEntryRefused), errors.Is(err, ErrEvsSealInvalid), errors.Is(err, ErrEvsTokenInvalid):
		// the last also for a directory, which a push names for its own row
	default:
		return nil, err
	}
	state, entryErr := self.entry(ctx, path)
	if entryErr != nil || state.version == 0 || state.removed {
		return state, entryErr
	}
	if errors.Is(err, errIndexSniffedBinary) {
		state.content, state.byteCount = bytes.NewReader(sniff.head), uint64(len(sniff.head))
		return state, nil
	}
	state.unopenable = true
	return state, nil
}

// What stands at path by its entry alone, with none of its content.
func (self *indexEvsContent) entry(ctx context.Context, path string) (*indexContentState, error) {
	result, err := self.repo.read(ctx, self.refId, []string{path}, 0, false)
	if errors.Is(err, ErrEvsPathAbsent) {
		return &indexContentState{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer result.objects.close()
	verified := result.replies[0]
	switch {
	case verified.Removal != nil:
		return &indexContentState{version: verified.Removal.GetPathVersion(), commitVersion: verified.Removal.GetRemovalVersion(), removed: true}, nil
	case verified.Absent && verified.WalkedRemoval != nil && len(verified.WalkedRemoval.ChangePath) == len(verified.TokenPath):
		// the path's own removal, whose marker evs keeps no more
		return &indexContentState{version: verified.WalkedRemoval.Change.GetBaseEntryVersion() + 1, commitVersion: verified.WalkedRemoval.CommitVersion, removed: true}, nil
	case verified.Absent, verified.Entry == nil, verified.Base != nil,
		verified.Entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE):
		// no file, which owes the index no text
		return &indexContentState{}, nil
	}
	provenance, err := evsProvenanceRead(ctx, self.repo, result, verified)
	if err != nil {
		return nil, err
	}
	return &indexContentState{
		version: verified.Entry.GetVersion(), commitVersion: verified.CommitVersion,
		tainted: provenance == nil || provenance.Tainted, outside: provenance != nil && provenance.Imported,
	}, nil
}

// See indexContentRef: the ref's head is the one version whose paths evs lists.
func (self *indexEvsContent) Paths(ctx context.Context, refVersion uint64, visit func(path string, byteCount uint64) error) error {
	files, err := self.NamesAt(ctx, make([]byte, indexIdByteCount), refVersion)
	if err != nil {
		return err
	}
	for _, file := range files {
		if file.Kind == "folder" {
			continue
		}
		if err := visit(file.Path, file.Size); err != nil {
			return err
		}
	}
	return nil
}

// See indexDropContent, and the file header's drops row. What evs's table names and the log does not hold, or no reader
// follows, is no DROP.
func (self *indexEvsContent) Drops(ctx context.Context, afterVersion uint64, throughVersion uint64) ([]*indexContentDrop, error) {
	if self.indexed == nil {
		return nil, nil
	}
	listed, err := self.repo.dropStatuses(ctx)
	if err != nil {
		return nil, err
	}
	versionStatuses := map[uint64]*protocol.EvsDropStatus{}
	for _, status := range listed {
		if bytes.Equal(status.GetRefId(), self.refId.Bytes()) && afterVersion < status.GetVersion() && status.GetVersion() <= throughVersion {
			versionStatuses[status.GetVersion()] = status
		}
	}
	if len(versionStatuses) == 0 {
		return nil, nil
	}
	head, err := self.repo.readHeadAlone(ctx, self.refId, true)
	if err != nil {
		return nil, err
	}
	names, err := self.indexed(ctx)
	if err != nil {
		return nil, err
	}
	keys := newEvsReadKeys(self.repo)
	drops := []*indexContentDrop{}
	for _, version := range slices.Sorted(maps.Keys(versionStatuses)) {
		statement, err := self.repo.dropStatement(ctx, head, versionStatuses[version])
		if err == nil {
			err = evsDropSignedBy(self.repo.client.verifier, statement.Statement, self.repo.repoId, false)
		}
		if errors.Is(err, ErrEvsDropNotPending) || errors.Is(err, ErrEvsStatementRefused) {
			continue
		}
		if err != nil {
			return nil, err
		}
		content, err := self.repo.pushContentElided(ctx, head, statement)
		if err != nil {
			return nil, err
		}
		payload := content.Payload
		content.Close()
		if payload.Drop == nil || payload.Drop.Cancel() {
			continue
		}
		paths, err := indexDroppedPathsNamed(ctx, keys, payload.Drop.History, names)
		if err != nil {
			return nil, err
		}
		drops = append(drops, &indexContentDrop{version: version, signedTimeMs: statement.Statement.Push.GetTimeMs(), paths: paths})
	}
	return drops, nil
}

// The paths among names whose lineage a DROP's body holds whole: each name's token path, one an epoch the body names,
// looked up among the lineages' (evsDropLineageNamed).
func indexDroppedPathsNamed(ctx context.Context, keys *evsReadKeys, history *protocol.EvsDropHistory, names []string) ([]*indexDroppedPath, error) {
	// by epoch, then token path
	epochPaths := map[uint64]map[string]*protocol.EvsDropPath{}
	for _, path := range history.GetPaths() {
		for _, entry := range path.GetLineage() {
			if epochPaths[entry.GetEpoch()] == nil {
				epochPaths[entry.GetEpoch()] = map[string]*protocol.EvsDropPath{}
			}
			epochPaths[entry.GetEpoch()][string(bytes.Join(entry.GetTokenPath(), nil))] = path
		}
	}
	dropped := []*indexDroppedPath{}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		components, err := evsPathNames(name)
		if err != nil {
			// no path of the ref
			continue
		}
		epochTokens := map[uint64]EvsTokenPath{}
		var path *protocol.EvsDropPath
		for epoch, tokenPaths := range epochPaths {
			tokenPath, err := keys.tokenPathIn(ctx, components, epoch)
			if err != nil {
				return nil, err
			}
			epochTokens[epoch] = tokenPath
			if found := tokenPaths[string(tokenPath.Bytes())]; found != nil {
				path = found
			}
		}
		if path == nil || !evsDropLineageNamed(path, func(epoch uint64) (EvsTokenPath, error) { return epochTokens[epoch], nil }) {
			continue
		}
		taken := &indexDroppedPath{path: name, through: path.GetThroughVersion()}
		if path.GetBoundary() == EvsDropBoundaryWritten {
			taken.kept = path.GetThroughVersion() - 1
		}
		dropped = append(dropped, taken)
	}
	return dropped, nil
}

// See indexNamedContent.
func (self *indexEvsContent) NamesOf(ctx context.Context, refKey []byte, versions map[uint64]bool) (*evsNamesSince, error) {
	if len(versions) == 0 {
		return &evsNamesSince{complete: true}, nil
	}
	first, last := indexVersionRange(versions)
	return self.repo.readNamesPast(ctx, self.refId, refKey, &evsNamesSinceRef{pushes: map[uint64]*evsNamesPush{}}, &evsNamesRead{
		after: first - 1, through: last, below: true, covered: func(version uint64, _ Id) bool { return !versions[version] },
	})
}

// The lowest and highest of versions, which are some.
func indexVersionRange(versions map[uint64]bool) (uint64, uint64) {
	first, last := uint64(0), uint64(0)
	for version := range versions {
		if first == 0 || version < first {
			first = version
		}
		last = max(last, version)
	}
	return first, last
}

// See indexNamedContent.
func (self *indexEvsContent) Signers(ctx context.Context, afterVersion uint64, throughVersion uint64, visit func(version uint64, signer Id, signedTimeMs int64)) error {
	return self.repo.eachLogged(ctx, self.refId, afterVersion+1, throughVersion, func(signer Id, statement *EvsVerifiedStatement) (bool, error) {
		visit(statement.Version, signer, statement.Statement.Push.GetTimeMs())
		return true, nil
	})
}

// See indexNamedContent. The log does not say what a push moved, so a file it moved is a new one.
func (self *indexEvsContent) Units(ctx context.Context, refKey []byte, versions map[uint64]bool) ([]*indexJournalUnit, error) {
	if len(versions) == 0 {
		return nil, nil
	}
	first, last := indexVersionRange(versions)
	pushes, err := self.pushes(ctx, first-1, last, func(version uint64, _ Id) bool { return versions[version] })
	if err != nil {
		return nil, err
	}
	units := []*indexJournalUnit{}
	for _, push := range pushes {
		unit := &indexJournalUnit{refId: self.refId, version: push.version, signedTimeMs: push.signedTimeMs, stripped: true}
		if push.deletesRef {
			unit.documents = append(unit.documents, &indexJournalDocument{key: [indexIdByteCount]byte(self.refId), version: push.version, refTombstone: true})
		}
		for _, change := range push.changes {
			if change.path == "" || strings.HasPrefix(change.path, string(evsReservedIndexDirectory)+"/") {
				continue
			}
			key, err := indexDocKey(refKey, self.refId, []byte(change.path), 0)
			if err != nil {
				return nil, err
			}
			unit.documents = append(unit.documents, &indexJournalDocument{key: key, name: change.path, whole: true, created: change.created})
		}
		units = append(units, unit)
	}
	return units, nil
}

// See indexNamedContent.
func (self *indexEvsContent) NamesAt(ctx context.Context, refKey []byte, refVersion uint64) ([]*FileName, error) {
	files, err := self.repo.namesListed(ctx, self.refId, refKey, refVersion)
	if errors.Is(err, errEvsIndexMoved) {
		return nil, errors.Join(errIndexCollected, err)
	}
	return files, err
}

// A file that is no text, whose rest nobody reads.
var errIndexSniffedBinary = errors.New("index content is no text")

// Passes a file on to out until its first bytes show that it is no text (indexSniff), keeping those.
type indexSniffWriter struct {
	settings *IndexFormatSettings
	out      *BlobWriter
	head     []byte
	// takes the rest of a binary, a small file's, and passes none of it on, where else the write fails
	reads  bool
	binary bool
	text   bool
}

// See io.Writer.
func (self *indexSniffWriter) Write(data []byte) (int, error) {
	if !self.text && !self.binary {
		self.head = append(self.head, data[:min(len(data), self.settings.SniffByteCount-len(self.head))]...)
		if len(self.head) == self.settings.SniffByteCount {
			if _, self.text = indexSniff(self.head, self.settings); !self.text {
				if !self.reads {
					return 0, errIndexSniffedBinary
				}
				self.binary = true
			}
		}
	}
	if self.binary {
		return len(data), nil
	}
	return self.out.Write(data)
}
