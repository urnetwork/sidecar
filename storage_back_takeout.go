//go:build !sidecar_http && !ios_extension

// A takeout as it is brought back (storage_bring_back.go): the folders that ur takeout writes, or the .zip files of them. It
// is a copy for people, with no keys, no signatures and no history, so all of it comes in as something new:
//
//	Files/<name>                    a repo's files, against the repo of that name that is here
//	Sessions, Programs,             files, into a repo of their own each
//	Notes and settings
//	Repositories/<name>.bundle      git's history, which no device brings in yet (storage_back_git.go)
//	Mail, Logins                    into the person's own mailbox (storage_back_mail.go)
//
// Nothing proves who made a takeout or what of it was changed since: each file comes in marked as from outside, so what an
// agent does after reading one asks as it does after any other content from outside. Anybody who can read the picked files can
// read them there; who can read them here is judged as for an export.

package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	storageBackIndexName  = "index.csv"
	storageBackReadmeName = "README.txt"
)

// The folders of a takeout.
var storageBackTakeoutFolders = []string{"Files", "Repositories", "Mail", "Logins", "Sessions", "Programs", "Notes and settings"}

// One folder read over another: what the first has not is the second's.
type storageBackOver struct {
	storageImportReadOnly
	first  StorageFolder
	second StorageFolder
}

// Opens a file from the first set of files, and from the second where the first doesn't have it.
func (self *storageBackOver) OpenFile(name string) (io.ReadCloser, int64, error) {
	file, byteCount, err := self.first.OpenFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return self.second.OpenFile(name)
	}
	return file, byteCount, err
}

// Visits the files of both sets under a prefix, the first set's where both have a name.
func (self *storageBackOver) ListFiles(prefix string, visit func(name string, byteCount int64) error) error {
	seen := map[string]bool{}
	if err := self.first.ListFiles(prefix, func(name string, byteCount int64) error {
		seen[name] = true
		return visit(name, byteCount)
	}); err != nil {
		return err
	}
	return self.second.ListFiles(prefix, func(name string, byteCount int64) error {
		if seen[name] {
			return nil
		}
		return visit(name, byteCount)
	})
}

// What a folder holds under one directory.
type storageBackUnder struct {
	storageImportReadOnly
	folder    StorageFolder
	directory string
}

// Opens a file inside the folder.
func (self *storageBackUnder) OpenFile(name string) (io.ReadCloser, int64, error) {
	return self.folder.OpenFile(self.directory + "/" + name)
}

// Visits the files under a prefix inside the folder, named from the folder on.
func (self *storageBackUnder) ListFiles(prefix string, visit func(name string, byteCount int64) error) error {
	inside := self.directory
	if prefix != "" {
		inside += "/" + prefix
	}
	return self.folder.ListFiles(inside, func(name string, byteCount int64) error {
		return visit(strings.TrimPrefix(name, self.directory+"/"), byteCount)
	})
}

// A takeout's files, open.
type storageBackTakeout struct {
	files StorageFolder
	sizes map[string]int64
	// what a file was called in Sidecar, by its name in the takeout, for one that has another there
	originals map[string]string
	madeAtMs  int64
	// what its files hash to by their names and sizes: the same takeout again is the same
	id Id
	// the files that no part is made of
	unknown int64
}

// The takeout that picked holds, by itself, in one folder of it or in .zip files, nil where it holds none.
func openStorageBackTakeout(ctx context.Context, picked StorageFolder, zips *storageBackZips) (*storageBackTakeout, error) {
	files := picked
	if zips != nil {
		files = &storageBackOver{first: zips, second: picked}
	}
	for range 2 {
		tops, sizes := map[string]bool{}, map[string]int64{}
		if err := files.ListFiles("", func(name string, byteCount int64) error {
			top, _, inside := strings.Cut(name, "/")
			if inside {
				tops[top] = true
			}
			sizes[name] = byteCount
			if storageBackZipFileMaxCount < len(sizes) {
				return fmt.Errorf("%w: more than %d files", ErrStorageExportInvalid, storageBackZipFileMaxCount)
			}
			return ctx.Err()
		}); err != nil {
			return nil, err
		}
		_, isIndexed := sizes[storageBackIndexName]
		isTakeout := slices.ContainsFunc(storageBackTakeoutFolders, func(folder string) bool {
			_, explained := sizes[folder+"/"+storageBackReadmeName]
			return tops[folder] && (isIndexed || explained)
		})
		if isTakeout {
			takeout := &storageBackTakeout{files: files, sizes: sizes, originals: map[string]string{}}
			return takeout, takeout.read(ctx, zips != nil)
		}
		inside := ""
		for top := range tops {
			if _, indexed := sizes[top+"/"+storageBackIndexName]; indexed {
				if inside != "" {
					return nil, nil
				}
				inside = top
			}
		}
		if inside == "" {
			return nil, nil
		}
		files = &storageBackUnder{folder: files, directory: inside}
	}
	return nil, nil
}

// Holds the files to the index and reads what it says of them.
func (self *storageBackTakeout) read(ctx context.Context, zipped bool) error {
	names := []string{}
	for name := range self.sizes {
		if top, _, inside := strings.Cut(name, "/"); inside && slices.Contains(storageBackTakeoutFolders, top) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	hash := sha256.New()
	for _, name := range names {
		fmt.Fprintf(hash, "%q %d\n", name, self.sizes[name])
	}
	self.id = Id(hash.Sum(nil)[:len(Id{})])
	err := storageBackTable(self.files, storageBackIndexName, func(line map[string]string) error {
		name := storageBackTableText(line["file"])
		if name == "" {
			return ctx.Err()
		}
		byteCount, err := strconv.ParseInt(line["bytes"], 10, 64)
		held, stands := self.sizes[name]
		if err != nil || !stands || held != byteCount {
			// a file, or a whole .zip file, that wasn't picked with the others
			return fmt.Errorf("%w: a file of the takeout is missing or of another size", ErrStorageExportInvalid)
		}
		if original := storageBackTableText(line["name in Sidecar"]); original != "" {
			self.originals[name] = original
		}
		return ctx.Err()
	})
	if err != nil && !errors.Is(err, errStorageBackNoTable) {
		return err
	}
	self.madeAtMs = self.made()
	return ctx.Err()
}

// When it was made, by its README, 0 where that doesn't say.
func (self *storageBackTakeout) made() int64 {
	file, _, err := self.files.OpenFile(storageBackReadmeName)
	if err != nil {
		return 0
	}
	defer file.Close()
	text, err := io.ReadAll(io.LimitReader(file, 1024*1024))
	if err != nil {
		return 0
	}
	for line := range strings.Lines(string(text)) {
		if rest, isMade := strings.CutPrefix(line, "Made from "); isMade {
			if at, err := time.Parse("2006-01-02 15:04", rest[:min(len(rest), len("2006-01-02 15:04"))]); err == nil {
				return at.UnixMilli()
			}
		}
	}
	return 0
}

// Reads every file to its end, so that a damaged one is found before anything is compared. told hears of what was read.
func (self *storageBackTakeout) check(ctx context.Context, told func(byteCount int64)) error {
	for name, byteCount := range self.sizes {
		if strings.EqualFold(path.Ext(name), storageBackZipSuffix) && !strings.Contains(name, "/") {
			// an archive's own files are read, each to its checksum
			told(byteCount)
			continue
		}
		file, _, err := self.files.OpenFile(name)
		if err != nil {
			return err
		}
		read, err := io.Copy(io.Discard, &storageBackReader{ctx: ctx, reader: file})
		file.Close()
		if err != nil {
			return err
		}
		if read != byteCount {
			return fmt.Errorf("%w: a file that changed while it was read", ErrStorageExportInvalid)
		}
		told(byteCount)
	}
	return nil
}

// A reader that ends with its context.
type storageBackReader struct {
	ctx    context.Context
	reader io.Reader
}

// Reads on only while the context stands.
func (self *storageBackReader) Read(p []byte) (int, error) {
	if err := self.ctx.Err(); err != nil {
		return 0, err
	}
	return self.reader.Read(p)
}

// A file of folder as a blob, which the caller closes, and its SHA-256.
func storageBackFolderBlob(ctx context.Context, folder StorageFolder, name string, store SidecarStore) (*Blob, [sha256.Size]byte, error) {
	file, _, err := folder.OpenFile(name)
	if err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	defer file.Close()
	writer, hash := NewBlobWriter(store, nil), sha256.New()
	if _, err := io.Copy(io.MultiWriter(writer, hash), &storageBackReader{ctx: ctx, reader: file}); err != nil {
		writer.Abort()
		return nil, [sha256.Size]byte{}, err
	}
	blob, err := writer.Blob()
	return blob, [sha256.Size]byte(hash.Sum(nil)), err
}

// The files under a folder of a takeout as a repo's main ref.
type storageBackFolderTree struct {
	takeout *storageBackTakeout
	folder  string
}

// The files' names there, by their names in the repo.
func (self *storageBackFolderTree) paths() map[string]string {
	folder := self.folder
	if original := self.takeout.original(self.folder); original != "" {
		folder = original
	}
	paths := map[string]string{}
	for name := range self.takeout.sizes {
		inside, ok := strings.CutPrefix(name, self.folder+"/")
		if !ok || inside == storageBackReadmeName && !strings.HasPrefix(self.folder, "Files/") {
			// the takeout's own word on the folder
			continue
		}
		if original, changed := strings.CutPrefix(self.takeout.originals[name], folder+"/"); changed && storageFolderNameValid(original) {
			inside = original
		}
		paths[inside] = name
	}
	return paths
}

// Visits the takeout's files of one folder in path order, with each one's size and git id.
func (self *storageBackFolderTree) walk(ctx context.Context, visit func(file *storageBackFile) error) error {
	paths := self.paths()
	filePaths := []string{}
	for filePath := range paths {
		filePaths = append(filePaths, filePath)
	}
	slices.Sort(filePaths)
	for _, filePath := range filePaths {
		name := paths[filePath]
		content, byteCount, err := self.takeout.files.OpenFile(name)
		if err != nil {
			return err
		}
		oid, err := EvsGitBlobOid(&storageBackReader{ctx: ctx, reader: content}, byteCount)
		content.Close()
		if err != nil {
			return err
		}
		if err := visit(&storageBackFile{refName: EvsMainRefName, path: filePath, oid: oid, byteCount: byteCount}); err != nil {
			return err
		}
	}
	return nil
}

// One file's content from the takeout, marked as tainted since it came from outside.
func (self *storageBackFolderTree) open(ctx context.Context, file *storageBackFile, store SidecarStore) (*Blob, storageBackMarks, error) {
	name, ok := self.paths()[file.path]
	if !ok {
		return nil, storageBackMarks{}, fs.ErrNotExist
	}
	blob, _, err := storageBackFolderBlob(ctx, self.takeout.files, name, store)
	return blob, storageBackMarks{tainted: true}, err
}

// What folder was called in Sidecar where its name there is another, "" else, told by a file in it.
func (self *storageBackTakeout) original(folder string) string {
	depth := strings.Count(folder, "/") + 1
	for name, original := range self.originals {
		parts := strings.SplitN(original, "/", depth+1)
		if strings.HasPrefix(name, folder+"/") && len(parts) == depth+1 {
			if named := strings.Join(parts[:depth], "/"); named != folder {
				return named
			}
		}
	}
	return ""
}

// The folders and files that parts are made of, in name order.
func (self *storageBackTakeout) parts() []*storageBackPart {
	folders := map[string]*storageBackPart{}
	add := func(folder string, kind string, name string, way storageBackWay) {
		if folders[folder] == nil {
			folders[folder] = &storageBackPart{
				StorageBringBackPart: StorageBringBackPart{Key: folder, Kind: kind, Name: name, State: StorageBringBackMissing}, Folder: folder, Way: way,
			}
		}
	}
	self.unknown = 0
	for name := range self.sizes {
		parts := strings.Split(name, "/")
		if len(parts) == 1 || len(parts) == 2 && parts[1] == storageBackReadmeName {
			continue
		}
		switch parts[0] {
		case "Files":
			if len(parts) < 3 {
				self.unknown += 1
				continue
			}
			folder := parts[0] + "/" + parts[1]
			title := parts[1]
			if original := self.original(folder); original != "" {
				title = path.Base(original)
			}
			add(folder, StorageBroughtRepositories, title, storageBackWayFiles)
		case "Sessions", "Programs", "Notes and settings":
			kind := StorageBroughtSettings
			switch parts[0] {
			case "Sessions":
				kind = StorageBroughtVault
			case "Programs":
				kind = StorageBroughtAgents
			}
			add(parts[0], kind, parts[0], storageBackWayFiles)
		case "Repositories":
			if len(parts) == 2 && strings.HasSuffix(name, ".bundle") {
				title := strings.TrimSuffix(parts[1], ".bundle")
				if original := self.originals[name]; original != "" {
					title = strings.TrimSuffix(path.Base(original), ".bundle")
				}
				add(name, StorageBroughtRepositories, title, storageBackWayGit)
			} else if !strings.Contains(parts[1], ".lfs") {
				self.unknown += 1
			}
		case "Mail":
			if 4 <= len(parts) {
				add(parts[0]+"/"+parts[1], StorageBroughtMail, parts[1], storageBackWayMail)
			}
		case "Logins":
			switch parts[1] {
			case "logins.csv":
				add(name, StorageBroughtVault, "", storageBackWayLogins)
			case "in trash.csv":
				add(name, StorageBroughtVault, "", storageBackWayLogins)
				folders[name].Erased = true
			default:
				self.unknown += 1
			}
		default:
			self.unknown += 1
		}
	}
	parts := []*storageBackPart{}
	for _, part := range folders {
		parts = append(parts, part)
	}
	slices.SortFunc(parts, func(a, b *storageBackPart) int { return cmp.Compare(a.Key, b.Key) })
	return parts
}

// The files of the copied git-lfs store of a bundle, under the names that git-lfs gives them.
func (self *storageBackTakeout) lfsObjects(bundle string) map[string]string {
	objects := map[string]string{}
	prefix := strings.TrimSuffix(bundle, ".bundle") + ".lfs/objects/"
	for name := range self.sizes {
		inside, ok := strings.CutPrefix(name, prefix)
		oid := path.Base(inside)
		if ok && len(oid) == 2*sha256.Size && strings.Trim(oid, "0123456789abcdef") == "" {
			objects["lfs/objects/"+oid[:2]+"/"+oid[2:4]+"/"+oid] = name
		}
	}
	return objects
}

// The repo that is here under name, nil for none, and the ref that name says beside it: "notes (dev)" is notes' dev where
// no repo is called that whole.
func (self *Sidecar) storageBackNamed(name string) (*Id, []byte) {
	names, ok := self.StandingRepoNames()
	if !ok {
		return nil, nil
	}
	find := func(name string) *Id {
		var found *Id
		for repoId, held := range names {
			if strings.ReplaceAll(held, "/", "_") == strings.ReplaceAll(name, "/", "_") && (found == nil || repoId.Cmp(*found) < 0) {
				found = &repoId
			}
		}
		return found
	}
	if found := find(name); found != nil {
		return found, nil
	}
	at := strings.LastIndex(name, " (")
	if at <= 0 || !strings.HasSuffix(name, ")") {
		return nil, nil
	}
	return find(name[:at]), []byte(name[at+2 : len(name)-1])
}
