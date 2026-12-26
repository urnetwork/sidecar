//go:build !ios_extension

// Export's git side (§11.12's export row, §11.7's mode table): a plain bare repository written object by object as
// git's loose objects, with no git process, so what an export writes depends only on what it reads: no local time, map
// order or locale reaches a byte, and two exporters of one history give equal oids.
//
// A blob is read back streamed (CopyBlob): inflated a piece at a time into the caller's writer, its header, size and
// oid checked as ReadGitObject checks them, so a history diff's base over 1 MiB is never whole in memory (§11's evs
// working set row; owner decision 814). ReadGitObject reads an object whole, for commits, trees and tags.
//
// A tree is rebuilt from a state, each path's raw names with its mode and blob oid, nested directories written
// first; a file-mode ref's version becomes one commit (§11.7's export column): tree the state at that version, parent
// the previous version's commit, author and committer the signer's client as <client_id>@ur.invalid with the push's
// time_ms in UTC, message "ur push <push_id hex>\n". An erased or expired entry's content renders as a stub blob
// naming its token path and entry hash, so the tree keeps the path (EVS1-M2-32's stub): §11.12's retention row's
// {token path, entry hash, erased}, the blob `ur-erased <token path hex> <entry hash hex>\n` under its entry version's
// mode. A version is erased where its read answers ErrEvsErased, a key a committed ERASE destroyed, judged as every
// read judges a key gone from its slot (evs_read_erased.go), and export goes on past it; a key gone that no ERASE
// names alarms tamper and ends the export.
//
// On every leg; only a desktop host runs it. Not safe for concurrent use.

package sidecar

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The git modes export writes for a tree and the files it knows.
const (
	evsGitModeTree uint32 = 0o40000
)

// The email domain every evs committer has (owner decision 81).
const evsCommitterDomain = "@ur.invalid"

// An export that cannot finish: a path whose name no listing gives, a blob no push carries, or a target that holds a
// repository or a file under a name an export writes.
var ErrEvsExport = errors.New("evs: export")

// One path of a state: its raw names, mode and blob.
type evsExportPath struct {
	names [][]byte
	mode  uint32
	oid   EvsGitOid
}

// A tree's state: every file path, by its names joined with a NUL, which no name holds.
type evsExportState map[string]*evsExportPath

// The file an export keeps in its folder until it is whole, by which a second run knows what it may make anew.
const evsExportUnfinishedName = "ur-export-unfinished"

// Where an export keeps the originals of what it rewrites over an erased blob, inside its folder, so that they go with
// what a stop left of it.
const evsExportOriginalsName = "ur-export-originals"

// What an export makes in its folder, the one thing that makes it a repository last.
var evsExportNames = []string{"objects", "refs", "config", "packed-refs", evsExportOriginalsName, "HEAD"}

// The folders exports of this process write now. A second export into one would take what the first has written for what
// a stopped one left, and remove it, and the first would then call a repository whole that lacks it.
var evsExportFolders evsExportFolderSet

// Folders by what the disk says of them, so one named two ways is one.
type evsExportFolderSet struct {
	stateLock sync.Mutex
	infos     []os.FileInfo
}

// Makes the folder at dir where there is none, and takes it for one export: what gives it back, or ErrEvsExport while
// another export writes there.
func (self *evsExportFolderSet) enter(dir string) (leave func(), err error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if slices.ContainsFunc(self.infos, func(taken os.FileInfo) bool { return os.SameFile(taken, info) }) {
		return nil, fmt.Errorf("%w: another export writes into this folder, which has to end first", ErrEvsExport)
	}
	self.infos = append(self.infos, info)
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.infos = slices.DeleteFunc(self.infos, func(taken os.FileInfo) bool { return taken == info })
	}, nil
}

// Writes git's loose objects and refs into a bare repository. It keeps nothing per object: the repository's files
// answer what it holds, so an export's memory does not grow with its history (DESIGN-DETAILS 8.2.7).
//
// An export stopped part way must never pass for a whole one: git takes a folder with no HEAD for no repository, so HEAD
// is written last, after every object and every ref. The refs go together into packed-refs, where two branches whose
// names differ only in case stay two on a disk that tells no case apart. Before HEAD, everything else is on the disk to
// stay, and HEAD is before the export ends: a person may delete the repo on an export's word, and a power failure must
// leave neither a repository of empty files nor, once it ended, a folder that git takes for none.
type evsGitObjectWriter struct {
	dir      string
	refsOids map[string]EvsGitOid
	// evsExportSyncFile and evsExportSyncFolder
	syncFile   func(file *os.File) error
	syncFolder func(dir string) error
}

// A new bare repository at dir, with no HEAD until finish: an objects store and refs. dir may hold what an export that
// stopped part way left, which goes first, since something may have been erased from the repo since; it is refused where
// it holds a repository, or a file of anybody's under a name an export writes.
func newEvsGitObjectWriter(dir string) (*evsGitObjectWriter, error) {
	if _, err := os.Lstat(filepath.Join(dir, "HEAD")); err == nil {
		return nil, fmt.Errorf("%w: the target holds a repository already", ErrEvsExport)
	}
	unfinished := filepath.Join(dir, evsExportUnfinishedName)
	_, err := os.Lstat(unfinished)
	again := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, name := range evsExportNames {
		path := filepath.Join(dir, name)
		if again {
			if err := os.RemoveAll(path); err != nil {
				return nil, err
			}
		} else if _, err := os.Lstat(path); err == nil {
			return nil, fmt.Errorf("%w: the target holds something named %s already", ErrEvsExport, name)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	const words = "This export has not finished, and git does not take this folder for a repository.\n" +
		"Run the same ur evs export again to make it anew.\n"
	if err := os.WriteFile(unfinished, []byte(words), 0o644); err != nil {
		return nil, err
	}
	for _, sub := range []string{"objects", "refs/heads", "refs/tags", "refs/notes"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			return nil, err
		}
	}
	config := "[core]\n\trepositoryformatversion = 0\n\tbare = true\n"
	writer := &evsGitObjectWriter{dir: dir, refsOids: map[string]EvsGitOid{}, syncFile: evsExportSyncFile, syncFolder: evsExportSyncFolder}
	if err := evsExportWriteFile(filepath.Join(dir, "config"), []byte(config), writer.syncFile); err != nil {
		return nil, err
	}
	return writer, nil
}

// Writes data as the file at path and has sync take it to the disk.
func evsExportWriteFile(path string, data []byte, sync func(file *os.File) error) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err == nil {
		err = sync(file)
	}
	return errors.Join(err, file.Close())
}

// Makes the folder a repository: its refs, then HEAD, naming main, which the file that said it was unfinished becomes in
// one step, so no stop leaves a folder that is both or neither.
func (self *evsGitObjectWriter) finish() error {
	packed := &bytes.Buffer{}
	for _, gitRef := range slices.Sorted(maps.Keys(self.refsOids)) {
		oid := self.refsOids[gitRef]
		fmt.Fprintf(packed, "%s %s\n", hex.EncodeToString(oid[:]), gitRef)
	}
	if 0 < packed.Len() {
		if err := evsExportWriteFile(filepath.Join(self.dir, "packed-refs"), packed.Bytes(), self.syncFile); err != nil {
			return err
		}
	}
	if err := self.syncFolder(filepath.Join(self.dir, "objects")); err != nil {
		return err
	}
	unfinished := filepath.Join(self.dir, evsExportUnfinishedName)
	if err := evsExportWriteFile(unfinished, []byte("ref: refs/heads/main\n"), (*os.File).Sync); err != nil {
		return err
	}
	head := filepath.Join(self.dir, "HEAD")
	if err := os.Rename(unfinished, head); err != nil {
		return err
	}
	// the new name too, or a power failure takes the repository back after the export was said to be done
	if err := self.syncFolder(filepath.Join(self.dir, "objects")); err != nil {
		return errors.Join(err, os.Rename(head, unfinished))
	}
	return nil
}

// Writes an object of kind whose content is in memory, answering its oid.
func (self *evsGitObjectWriter) write(kind string, content []byte) (EvsGitOid, error) {
	return self.writeFrom(kind, bytes.NewReader(content), int64(len(content)))
}

// Writes an object of kind and size from content, streamed through zlib, answering its oid. An object already
// written is not written again.
func (self *evsGitObjectWriter) writeFrom(kind string, content io.Reader, size int64) (EvsGitOid, error) {
	temp, err := os.CreateTemp(filepath.Join(self.dir, "objects"), "tmp-")
	if err != nil {
		return EvsGitOid{}, err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	compressor, release := evsGitCompressors.writer(temp)
	defer release()
	digest := sha1.New()
	header := fmt.Appendf(nil, "%s %d\x00", kind, size)
	digest.Write(header)
	compressor.Write(header)
	copied, err := io.Copy(io.MultiWriter(compressor, digest), content)
	if err != nil {
		return EvsGitOid{}, err
	}
	if copied != size {
		return EvsGitOid{}, fmt.Errorf("%w: an object of %d bytes where %d were promised", ErrEvsExport, copied, size)
	}
	if err := compressor.Close(); err != nil {
		return EvsGitOid{}, err
	}
	oid := EvsGitOid(digest.Sum(nil))
	if self.has(oid) {
		return oid, nil
	}
	hexOid := hex.EncodeToString(oid[:])
	objectDir := filepath.Join(self.dir, "objects", hexOid[:2])
	if err := os.MkdirAll(objectDir, 0o755); err != nil {
		return EvsGitOid{}, err
	}
	if err := self.syncFile(temp); err != nil {
		return EvsGitOid{}, err
	}
	if err := temp.Close(); err != nil {
		return EvsGitOid{}, err
	}
	if err := os.Rename(temp.Name(), filepath.Join(objectDir, hexOid[2:])); err != nil {
		return EvsGitOid{}, err
	}
	return oid, nil
}

// export's object sink and source (EvsGitObjectSink, EvsGitObjectSource): loose objects, each readable once
// written, so nothing is ever pending and a flush has nothing to do.
func (self *evsGitObjectWriter) WriteGitObject(kind string, content []byte) (EvsGitOid, error) {
	return self.write(kind, content)
}

// Writes a loose object streamed from content.
func (self *evsGitObjectWriter) WriteGitObjectFrom(kind string, content io.Reader, size int64) (EvsGitOid, error) {
	return self.writeFrom(kind, content, size)
}

// Whether the repository holds oid as a loose object.
func (self *evsGitObjectWriter) HasGitObject(oid EvsGitOid) bool {
	return self.has(oid)
}

// Nothing: a loose object is readable once written.
func (self *evsGitObjectWriter) PendingGitObject(oid EvsGitOid) (string, []byte, bool) {
	return "", nil, false
}

// Nothing to flush: see PendingGitObject.
func (self *evsGitObjectWriter) Flush(ctx context.Context) error {
	return nil
}

// A loose object's kind and bytes, its header and its hash checked: ErrEvsGitObjectMissing for one not written. It
// holds the object whole, so a blob's content is read through CopyBlob.
func (self *evsGitObjectWriter) ReadGitObject(ctx context.Context, oid EvsGitOid) (string, []byte, error) {
	hexOid := hex.EncodeToString(oid[:])
	file, err := os.Open(filepath.Join(self.dir, "objects", hexOid[:2], hexOid[2:]))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil, ErrEvsGitObjectMissing
	}
	if err != nil {
		return "", nil, err
	}
	defer file.Close()
	decompressor, err := zlib.NewReader(file)
	if err != nil {
		return "", nil, fmt.Errorf("%w: a loose object that does not inflate", ErrEvsExport)
	}
	defer decompressor.Close()
	object, err := io.ReadAll(decompressor)
	if err != nil {
		return "", nil, fmt.Errorf("%w: a loose object that does not inflate", ErrEvsExport)
	}
	header, content, found := bytes.Cut(object, []byte{0})
	kind, size, sized := strings.Cut(string(header), " ")
	if !found || !sized || size != fmt.Sprint(len(content)) || evsGitObjectOid(kind, content) != oid {
		return "", nil, fmt.Errorf("%w: a loose object that is not its oid", ErrEvsExport)
	}
	return kind, content, nil
}

// Streams a loose blob's content to out as it inflates, answering its size (EvsGitBlobSource): its header parsed and
// stripped, its kind held to a blob, and its size and oid, SHA-1 over header and content, checked as ReadGitObject
// checks them once the last byte is read (owner decision 814). ErrEvsGitObjectMissing for one not written,
// ErrEvsGitObjectInvalid for an object of another kind, ErrEvsExport for one that does not inflate or is not its oid,
// and out's own error as it is; out may hold the bytes of an object that then fails its check, which the caller drops.
func (self *evsGitObjectWriter) CopyBlob(ctx context.Context, oid EvsGitOid, out io.Writer) (int64, error) {
	hexOid := hex.EncodeToString(oid[:])
	file, err := os.Open(filepath.Join(self.dir, "objects", hexOid[:2], hexOid[2:]))
	if errors.Is(err, os.ErrNotExist) {
		return 0, ErrEvsGitObjectMissing
	}
	if err != nil {
		return 0, err
	}
	defer file.Close()
	decompressor, err := zlib.NewReader(file)
	if err != nil {
		return 0, fmt.Errorf("%w: a loose object that does not inflate", ErrEvsExport)
	}
	defer decompressor.Close()
	inflated := bufio.NewReader(decompressor)
	// `<kind> <size>` and a NUL, within the reader's buffer
	header, err := inflated.ReadSlice(0)
	switch {
	case errors.Is(err, bufio.ErrBufferFull), err == io.EOF:
		return 0, fmt.Errorf("%w: a loose object that is not its oid", ErrEvsExport)
	case err != nil:
		return 0, fmt.Errorf("%w: a loose object that does not inflate", ErrEvsExport)
	}
	kind, sizeText, sized := strings.Cut(string(header[:len(header)-1]), " ")
	size, err := strconv.ParseInt(sizeText, 10, 64)
	if !sized || err != nil || strconv.FormatInt(size, 10) != sizeText {
		return 0, fmt.Errorf("%w: a loose object that is not its oid", ErrEvsExport)
	}
	if kind != evsGitBlobKind {
		return 0, fmt.Errorf("%w: a loose object that is no blob", ErrEvsGitObjectInvalid)
	}
	blobHash, err := newEvsGitBlobHash(size)
	if err != nil {
		return 0, fmt.Errorf("%w: a loose object that is not its oid", ErrEvsExport)
	}
	piece := make([]byte, 32*1024)
	copied := int64(0)
	for {
		count, readErr := inflated.Read(piece)
		if 0 < count {
			// a byte past the header's size is refused before out sees it
			if _, err := blobHash.Write(piece[:count]); err != nil {
				return copied, fmt.Errorf("%w: a loose object that is not its oid", ErrEvsExport)
			}
			if _, err := out.Write(piece[:count]); err != nil {
				return copied, err
			}
			copied += int64(count)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return copied, fmt.Errorf("%w: a loose object that does not inflate", ErrEvsExport)
		}
	}
	if read, err := blobHash.Oid(); err != nil || read != oid {
		return copied, fmt.Errorf("%w: a loose object that is not its oid", ErrEvsExport)
	}
	return copied, nil
}

// Whether an object is in the repository.
func (self *evsGitObjectWriter) has(oid EvsGitOid) bool {
	hexOid := hex.EncodeToString(oid[:])
	_, err := os.Stat(filepath.Join(self.dir, "objects", hexOid[:2], hexOid[2:]))
	return err == nil
}

// Points a ref, refs/heads/<b>, refs/tags/<t> or refs/notes/ur, at oid, from finish on.
func (self *evsGitObjectWriter) setRef(gitRef string, oid EvsGitOid) error {
	if !strings.HasPrefix(gitRef, "refs/") || !evsExportGitTakes(gitRef) {
		return fmt.Errorf("%w: a ref of a name git does not take", ErrEvsExport)
	}
	self.refsOids[gitRef] = oid
	return nil
}

// Writes the trees of a state, nested directories first, and answers the root tree's oid. Every blob it names must
// be written already.
func (self *evsGitObjectWriter) writeTree(state evsExportState) (EvsGitOid, error) {
	type node struct {
		files    []EvsGitTreeEntry
		children map[string]*node
	}
	root := &node{children: map[string]*node{}}
	for _, path := range state {
		at := root
		for _, name := range path.names[:len(path.names)-1] {
			child := at.children[string(name)]
			if child == nil {
				child = &node{children: map[string]*node{}}
				at.children[string(name)] = child
			}
			at = child
		}
		if !self.has(path.oid) {
			return EvsGitOid{}, fmt.Errorf("%w: a tree naming a blob not written", ErrEvsExport)
		}
		at.files = append(at.files, EvsGitTreeEntry{Mode: path.mode, Name: path.names[len(path.names)-1], Oid: path.oid})
	}
	var write func(at *node) (EvsGitOid, error)
	write = func(at *node) (EvsGitOid, error) {
		tree := &EvsGitTree{Entries: slices.Clone(at.files)}
		names := []string{}
		for name := range at.children {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			oid, err := write(at.children[name])
			if err != nil {
				return EvsGitOid{}, err
			}
			tree.Entries = append(tree.Entries, EvsGitTreeEntry{Mode: evsGitModeTree, Name: []byte(name), Oid: oid})
		}
		encoded, err := tree.Encode()
		if err != nil {
			return EvsGitOid{}, err
		}
		return self.write("tree", encoded)
	}
	return write(root)
}

// A file-mode version's commit (§11.7): tree, the previous version's commit as parent, the signer's client as author
// and committer at the push's time in UTC, message "ur push <push_id hex>\n". Every field comes from the signed
// statement, so two exporters give one oid.
func evsFileModeCommit(tree EvsGitOid, parent *EvsGitOid, clientId Id, timeMs int64, pushId Id) ([]byte, error) {
	ident := &EvsGitIdent{
		Name:        []byte(clientId.String()),
		Email:       []byte(clientId.String() + evsCommitterDomain),
		TimeSeconds: max(0, timeMs/1000),
		TimeZone:    "+0000",
	}
	identBytes, err := ident.Encode()
	if err != nil {
		return nil, err
	}
	commit := &EvsGitCommit{
		TreeOid:   tree,
		Author:    identBytes,
		Committer: identBytes,
		Message:   []byte("ur push " + hex.EncodeToString(pushId[:]) + "\n"),
	}
	if parent != nil {
		commit.ParentOids = []EvsGitOid{*parent}
	}
	return commit.Encode()
}

// The stub an erased or expired entry's content exports as: its token path and its entry hash, so the path keeps its
// place and the stub says what it stands for.
func evsExportErasedStub(tokenPath EvsTokenPath, entrySha256 []byte) []byte {
	return []byte("ur-erased " + hex.EncodeToString(tokenPath.Bytes()) + " " + hex.EncodeToString(entrySha256) + "\n")
}

// Writes the stub of the version change wrote, one whose key a committed ERASE destroyed, and answers its oid.
func (self *evsGitObjectWriter) writeErasedStub(change *EvsCheckedChange) (EvsGitOid, error) {
	return self.write("blob", evsExportErasedStub(change.TokenPath, change.Change.GetEntrySha256()))
}

// A file-mode ref, version by version (§11.7's export column): each push's changes replayed, in their list's order,
// onto the state the version before it left, so a directory's delta, its parent's included and the root's first,
// comes before the paths it names; every path's raw names are opened from the row its parent's delta added, checked
// against its token (§11.7's name row), from the root's down (question evs1-m2-24-root-directory-names, option 1);
// each version is one commit (evsFileModeCommit). A removal takes the path and everything below it out. A ref that
// ever cut over to another path epoch refuses: its paths' names would be carried across the map, which this draft
// does not follow (DESIGN-DETAILS 9.2.7).
//
// Under the repo's prefix write rules the tree of each commit holds effective versions (DESIGN-DETAILS 16.2.5's export
// row): every change is judged with its entry, a directory's delta against the rows this replay follows, and one this
// device ignores is not applied. It is alarmed prefix_rule and reported in EvsExportedRef.Ignored, as 8.5 reports a
// refused version, never left out in silence. A set this device cannot read refuses the export.
func (self *EvsRepo) exportFileRef(ctx context.Context, writer *evsGitObjectWriter, head *EvsVerifiedHead, gitRef string) (*EvsExportedRef, []*evsExportNote, error) {
	judge, err := self.prefixJudge()
	if err != nil {
		return nil, nil, err
	}
	keys := newEvsReadKeys(self)
	state := evsExportState{}
	// each standing path's names by its token path's bytes, the root's none, and its kind where a row gave one
	names := map[string][][]byte{"": {}}
	kinds := map[string]protocol.EvsEntryKind{}
	// the names rows of ignored deltas gave, which name an ignored change's path and no path of the tree
	ignoredNames := map[string][][]byte{}
	ignored := []*EvsExportRefusal{}
	forget := func(tokenPath EvsTokenPath) {
		prefix := string(tokenPath.Bytes())
		for key := range names {
			if strings.HasPrefix(key, prefix) && key != "" {
				delete(names, key)
				delete(kinds, key)
			}
		}
	}
	var tip *EvsGitOid
	notes := []*evsExportNote{}
	// format 2's pointers and stubs, decided before any commit is written (evs_export_format2.go)
	var scan *evsExportFormat2
	if self.client.format2Reader() != nil {
		if scan, err = self.exportFormat2Scan(ctx, head); err != nil {
			return nil, nil, err
		}
	}
	for _, statement := range head.Statements {
		push := statement.Statement.Push
		flags := push.GetFlags()
		switch {
		case flags&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) != 0 || 1 < push.GetPathEpoch():
			return nil, nil, fmt.Errorf("%w: a file-mode ref past a path epoch, whose names this draft does not carry across its map", ErrEvsExport)
		case flags&uint32(protocol.EvsPushFlag_EVS_PUSH_DELETE) != 0:
			state = evsExportState{}
			names = map[string][][]byte{"": {}}
			kinds = map[string]protocol.EvsEntryKind{}
			ignoredNames = map[string][][]byte{}
			tip = nil
			continue
		}
		// a one-part push's record, or a push in parts' every part, a re-seeded push's reseed records included
		// (QD-818), its changes joined in part order as one push's
		var payload *EvsCheckedPayload
		if scan != nil {
			payload, err = self.pushContentDropped(ctx, head, statement, scan.held)
		} else {
			payload, err = self.pushContent(ctx, head, statement)
		}
		if err != nil {
			return nil, nil, err
		}
		epoch := max(1, push.GetPathEpoch())
		nameKey, err := keys.manifest(ctx, epoch)
		if err != nil {
			return nil, nil, err
		}
		pathKey, err := keys.path(ctx, epoch)
		if err != nil {
			return nil, nil, err
		}
		fieldsKey, err := keys.manifest(ctx, push.GetGeneration())
		if err != nil {
			return nil, nil, err
		}
		ignoredCount := 0
		noteLines := []string{}
		// A removal can follow its parent's directory delta or removal in the same push. Keep the names
		// of its explicit removals from the preceding version while applying changes in signed order.
		removalNames := map[string][][]byte{}
		for _, change := range payload.Changes {
			if !change.WritesEntry() {
				key := string(change.TokenPath.Bytes())
				if pathNames, named := names[key]; named {
					removalNames[key] = pathNames
				}
			}
		}
		for _, change := range payload.Changes {
			key := string(change.TokenPath.Bytes())
			pathNames, named := names[key]
			if !named && !change.WritesEntry() {
				pathNames, named = removalNames[key]
			}
			changeIgnored := false
			if judge != nil {
				held := func(token EvsToken) (protocol.EvsEntryKind, bool) {
					kind, ok := kinds[key+string(token[:])]
					return kind, ok
				}
				if changeIgnored, err = judge.replayIgnored(ctx, self, head.RefId, statement.Statement, change, held); err != nil {
					return nil, nil, err
				}
			}
			if changeIgnored && !named {
				// a path only an ignored delta named
				pathNames, named = ignoredNames[key]
			}
			if !named {
				return nil, nil, fmt.Errorf("%w: a path whose name no directory's row gives", ErrEvsExport)
			}
			if changeIgnored {
				ignoredCount += 1
			}
			if !change.WritesEntry() {
				if changeIgnored {
					continue
				}
				for stateKey, path := range state {
					if evsNamesHavePrefix(path.names, pathNames) {
						delete(state, stateKey)
					}
				}
				forget(change.TokenPath)
				continue
			}
			if change.Elided {
				// a file's, as a drop takes no directory: its drop's stub, where its content would have exported
				if changeIgnored || len(pathNames) == 0 || bytes.Equal(pathNames[0], []byte(evsExportSkippedDirectory)) {
					continue
				}
				line, err := self.exportFormat2Elided(ctx, writer, scan, statement, change, pathNames, state)
				if err != nil {
					return nil, nil, err
				}
				noteLines = append(noteLines, line)
				continue
			}
			entry := &protocol.EvsEntryVersion{}
			if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
				return nil, nil, fmt.Errorf("%w: an entry that does not parse", ErrEvsEntryRefused)
			}
			if entry.GetKind() == uint32(protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY) {
				for _, removed := range entry.GetNames().GetRemovedTokens() {
					child, err := EvsTokenFromBytes(removed)
					if err != nil {
						return nil, nil, err
					}
					if !changeIgnored {
						forget(append(slices.Clone(change.TokenPath), child))
					}
				}
				for _, row := range entry.GetNames().GetNames() {
					child, err := EvsTokenFromBytes(row.GetToken())
					if err != nil {
						return nil, nil, err
					}
					name, err := EvsNameOpen(nameKey, pathKey, change.TokenPath.Last(), child, row.GetSealedName())
					if err != nil {
						self.client.alarm(self.repoId, head.RefId, SidecarEvsAlarmTamper, "", nil)
						return nil, nil, err
					}
					if changeIgnored {
						ignoredNames[key+string(child[:])] = append(slices.Clone(pathNames), name)
						continue
					}
					names[key+string(child[:])] = append(slices.Clone(pathNames), name)
					kinds[key+string(child[:])] = protocol.EvsEntryKind(row.GetKind())
				}
				continue
			}
			if changeIgnored {
				continue
			}
			if len(pathNames) == 0 || bytes.Equal(pathNames[0], []byte(evsExportSkippedDirectory)) {
				continue
			}
			// Keep archive names and bytes out of historical trees too, even after expiry.
			if err := self.checkThreadArchive(ctx, string(bytes.Join(pathNames, []byte("/")))); err != nil {
				if errors.Is(err, ErrEvsPathAbsent) {
					continue
				}
				return nil, nil, err
			}
			if scan != nil {
				written, line, err := self.exportFormat2File(ctx, writer, head, scan, statement, change, entry, fieldsKey, pathNames, state)
				if err != nil {
					return nil, nil, err
				}
				if line != "" {
					noteLines = append(noteLines, line)
				}
				if written {
					continue
				}
			}
			file, err := self.exportBlob(ctx, writer, head, keys, statement, change, string(bytes.Join(pathNames, []byte("/"))))
			erased := errors.Is(err, ErrEvsErased)
			if err != nil && !erased {
				return nil, nil, err
			}
			if !erased && file == nil {
				return nil, nil, fmt.Errorf("%w: a file-mode change of no file", ErrEvsExport)
			}
			fields, err := EvsOpenFields(fieldsKey, entry.GetSealedFields())
			if err != nil {
				self.client.alarm(self.repoId, head.RefId, SidecarEvsAlarmTamper, "", nil)
				return nil, nil, err
			}
			var oid EvsGitOid
			if erased {
				// a version whose key a committed ERASE destroyed: its stub, under its entry version's mode (§11.12's
				// retention row), and the replay goes on
				if oid, err = writer.writeErasedStub(change); err != nil {
					return nil, nil, err
				}
			} else {
				oid = file.oid
			}
			state[evsExportKey(pathNames)] = &evsExportPath{names: pathNames, mode: fields.GetMode(), oid: oid}
		}
		if 0 < ignoredCount {
			signerId, _ := IdFromBytes(push.GetSignerSidecarId())
			pushId, _ := IdFromBytes(push.GetPushId())
			judge.alarm(self.repoId, head.RefId, signerId, "", statement.Version, &pushId, SidecarEvsAlarmDetailIgnored, ignoredCount)
			ignored = append(ignored, &EvsExportRefusal{Version: statement.Version, Reason: fmt.Sprintf("ignored: prefix rule (%d changes)", ignoredCount)})
		}
		treeOid, err := writer.writeTree(state)
		if err != nil {
			return nil, nil, err
		}
		commitBytes, err := evsFileModeCommit(treeOid, tip, Id(push.GetClientId()), push.GetTimeMs(), Id(push.GetPushId()))
		if err != nil {
			return nil, nil, err
		}
		commitOid, err := writer.write("commit", commitBytes)
		if err != nil {
			return nil, nil, err
		}
		tip = &commitOid
		notes = append(notes, &evsExportNote{commit: commitOid, statement: statement, lines: noteLines})
	}
	if scan != nil {
		if err := self.exportFormat2Exact(head, scan); err != nil {
			return nil, nil, err
		}
	}
	if tip == nil {
		return nil, notes, nil
	}
	if err := writer.setRef(gitRef, *tip); err != nil {
		return nil, nil, err
	}
	return &EvsExportedRef{GitRef: gitRef, Tip: *tip, Versions: head.Version, Ignored: ignored}, notes, nil
}
