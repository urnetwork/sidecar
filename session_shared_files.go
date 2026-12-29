//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// The files of another harness's session, for the copy that goes on with it (session_shared.go): those that git tracks in
// the session's folder, as they are there now. git isn't run and its folder isn't written to: the names come from its
// index, read here, and only a plain file inside the folder is read, by a path without a link.
//
//	folder    the session's own. Where that is inside a repository, what is tracked beside it isn't copied
//	index     versions 2 to 4, of SHA-1 or SHA-256. One that is split over two files, or that doesn't read, gives no
//	          names: the copy then has what was said and no files
//	size      each file and all of them are bounded, so that the copy's folder has room for work. What doesn't fit is
//	          counted, as is a file with a secret that this device knows, and its person sees the number

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

const (
	sharedIndexByteCount     = 256 * 1024 * 1024
	sharedFileByteCount      = 8 * 1024 * 1024
	sharedFileMaxCount       = 20000
	sharedGitFileByteCount   = 4096
	sharedIndexStatByteCount = 40
	sharedIndexModeAt        = 24
	sharedIndexNameMask      = 0x0fff
)

var errSharedIndex = errors.New("an index of git's that isn't read here")

// The folder and the names of what git tracks in it, in order. One with no folder has none.
type sharedFiles struct {
	root  *os.Root
	names []string
	// folders of the names, by whether each is a plain one
	folders map[string]bool
}

// Opens the files of folder, "" for none. A folder that isn't in a repository, or that is gone, has no files.
func openSharedFiles(folder string) (*sharedFiles, error) {
	files := &sharedFiles{folders: map[string]bool{".": true}}
	if folder == "" {
		return files, nil
	}
	indexPath, inside := sharedIndexPath(folder)
	if indexPath == "" {
		return files, nil
	}
	content, err := sharedReadFile(indexPath, sharedIndexByteCount)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, errSharedIndex) {
		return files, nil
	}
	if err != nil {
		return nil, err
	}
	names, err := sharedIndexNames(content)
	if err != nil {
		return files, nil
	}
	if files.root, err = os.OpenRoot(folder); err != nil {
		return nil, err
	}
	for _, name := range names {
		if inside != "" {
			var held bool
			if name, held = strings.CutPrefix(name, inside+"/"); !held {
				continue
			}
		}
		if sharedNameTaken(name) {
			files.names = append(files.names, name)
		}
	}
	return files, nil
}

// Closes the session's folder, where it was opened.
func (self *sharedFiles) close() {
	if self.root != nil {
		self.root.Close()
	}
}

// A path that stays inside its folder and out of git's own, whatever the index says.
func sharedNameTaken(name string) bool {
	return fs.ValidPath(name) && name != "." && filepath.IsLocal(filepath.FromSlash(name)) && !strings.ContainsAny(name, "\\\x00") &&
		!slices.ContainsFunc(strings.Split(name, "/"), func(part string) bool { return strings.EqualFold(part, ".git") })
}

// Where the index of folder's repository is, "" for none, and folder's path from the repository's own.
func sharedIndexPath(folder string) (indexPath string, inside string) {
	for at := folder; ; at = filepath.Dir(at) {
		place := filepath.Join(at, ".git")
		info, err := os.Lstat(place)
		if err == nil && info.Mode().IsRegular() {
			// a second worktree of a repository names its own folder of git's
			content, err := sharedReadFile(place, sharedGitFileByteCount)
			target, named := strings.CutPrefix(strings.TrimSpace(string(content)), "gitdir: ")
			if err != nil || !named {
				return "", ""
			}
			if place = filepath.FromSlash(target); !filepath.IsAbs(place) {
				place = filepath.Join(at, place)
			}
		}
		if err == nil && (info.IsDir() || info.Mode().IsRegular()) {
			relative, err := filepath.Rel(at, folder)
			if err != nil {
				return "", ""
			}
			if relative = filepath.ToSlash(relative); relative == "." {
				relative = ""
			}
			return filepath.Join(place, "index"), relative
		}
		if filepath.Dir(at) == at {
			return "", ""
		}
	}
}

// A plain file whole, errSharedIndex for one past byteCount or of another kind.
func sharedReadFile(name string, byteCount int64) ([]byte, error) {
	file, err := os.OpenFile(name, os.O_RDONLY|gitOpenNoWaitFlag, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return sharedReadOpen(file, byteCount)
}

// Reads a regular file of at most the given size, and refuses anything else.
func sharedReadOpen(file *os.File, byteCount int64) ([]byte, error) {
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || byteCount < info.Size() {
		return nil, errSharedIndex
	}
	content, err := io.ReadAll(io.LimitReader(file, byteCount+1))
	if err == nil && byteCount < int64(len(content)) {
		err = errSharedIndex
	}
	return content, err
}

// The names of the plain files in an index of git's, each once.
func sharedIndexNames(content []byte) ([]string, error) {
	refused := func(what string) ([]string, error) { return nil, fmt.Errorf("%w: %s", errSharedIndex, what) }
	hashSize, ok := sharedIndexHash(content)
	if !ok || len(content) < gitIndexHeaderSize+hashSize || string(content[:4]) != gitIndexSignature {
		return refused("no index")
	}
	version, count := binary.BigEndian.Uint32(content[4:]), binary.BigEndian.Uint32(content[8:])
	if version < 2 || 4 < version {
		return refused("version")
	}
	body := content[:len(content)-hashSize]
	at, name := gitIndexHeaderSize, ""
	names := []string{}
	for range count {
		start, fixed := at, sharedIndexStatByteCount+hashSize+2
		if len(body)-at < fixed {
			return refused("cut")
		}
		mode := binary.BigEndian.Uint32(body[at+sharedIndexModeAt:])
		flags := binary.BigEndian.Uint16(body[at+fixed-2:])
		if at += fixed; 3 <= version && flags&gitIndexExtendedFlag != 0 {
			at += 2
		}
		if len(body) < at {
			return refused("cut")
		}
		kept := ""
		if version == 4 {
			// the name goes on from the one before, without its last bytes
			strip, read := sharedIndexNumber(body[at:])
			if read == 0 || uint64(len(name)) < strip {
				return refused("name")
			}
			at += read
			kept = name[:len(name)-int(strip)]
		}
		end := bytes.IndexByte(body[at:], 0)
		if end < 0 {
			return refused("name")
		}
		name = kept + string(body[at:at+end])
		if at += end + 1; version < 4 {
			// each entry fills whole eights, from its own start
			at = start + (at-start+7)/8*8
		}
		// a conflict has a name more than once
		if (mode == EvsGitModeFile || mode == EvsGitModeExecutable) && (len(names) == 0 || names[len(names)-1] != name) {
			names = append(names, name)
		}
	}
	for at < len(body) {
		if len(body)-at < gitIndexExtensionHead {
			return refused("extension")
		}
		size := uint64(binary.BigEndian.Uint32(body[at+4:]))
		if uint64(len(body)-at-gitIndexExtensionHead) < size || string(body[at:at+4]) == "link" {
			return refused("split")
		}
		at += gitIndexExtensionHead + int(size)
	}
	return names, nil
}

// How long an index's hashes are, told by the one at its end. An index may be written without that one, all zero.
func sharedIndexHash(content []byte) (int, bool) {
	if size := len(content) - sha1.Size; 0 < size {
		if sum := sha1.Sum(content[:size]); bytes.Equal(sum[:], content[size:]) || bytes.Equal(content[size:], make([]byte, sha1.Size)) {
			return sha1.Size, true
		}
	}
	if size := len(content) - sha256.Size; 0 < size {
		if sum := sha256.Sum256(content[:size]); bytes.Equal(sum[:], content[size:]) {
			return sha256.Size, true
		}
	}
	return 0, false
}

// A number as version 4 writes one, and how many bytes it took, 0 for none.
func sharedIndexNumber(content []byte) (uint64, int) {
	value := uint64(0)
	for i, each := range content {
		if 8 < i {
			break
		}
		if 0 < i {
			value += 1
		}
		if value = value<<7 | uint64(each&0x7f); each&0x80 == 0 {
			return value, i + 1
		}
	}
	return 0, 0
}

// name, or the first like it that no file has.
func (self *sharedFiles) freeName(name string) string {
	free := name
	for i := 2; slices.ContainsFunc(self.names, func(held string) bool { return strings.EqualFold(strings.Split(held, "/")[0], free) }); i += 1 {
		extension := path.Ext(name)
		free = fmt.Sprintf("%s-%d%s", strings.TrimSuffix(name, extension), i, extension)
	}
	return free
}

// Whether every folder above name is a plain one: a link there could lead to a file that git doesn't track.
func (self *sharedFiles) plainAbove(name string) bool {
	folder := path.Dir(name)
	if plain, known := self.folders[folder]; known {
		return plain
	}
	info, err := self.root.Lstat(filepath.FromSlash(folder))
	plain := err == nil && info.IsDir() && self.plainAbove(folder)
	self.folders[folder] = plain
	return plain
}

// One file, nil for one that isn't copied. tooLarge says it is for its size.
func (self *sharedFiles) read(name string, byteCount int64) (content []byte, tooLarge bool, err error) {
	if !self.plainAbove(name) {
		return nil, false, nil
	}
	info, err := self.root.Lstat(filepath.FromSlash(name))
	if err != nil || !info.Mode().IsRegular() {
		// gone since, or something else stands there
		return nil, false, nil
	}
	if byteCount < info.Size() {
		return nil, true, nil
	}
	file, err := self.root.OpenFile(filepath.FromSlash(name), os.O_RDONLY|gitOpenNoWaitFlag, 0)
	if err != nil {
		return nil, false, nil
	}
	defer file.Close()
	if opened, err := file.Stat(); err != nil || !os.SameFile(info, opened) {
		return nil, false, nil
	}
	content, err = sharedReadOpen(file, byteCount)
	if errors.Is(err, errSharedIndex) {
		return nil, true, nil
	}
	return content, false, err
}

// Copies the files into workspace, up to half of what it holds, but those that held takes for their secrets. How many it
// copied, and how many it left out: too large, too many or held.
func (self *sharedFiles) copyTo(ctx context.Context, workspace *harnessWorkspace, held func(content []byte) bool) (copied int, left int, err error) {
	room := workspace.CapByteCount() / 2
	for _, name := range self.names {
		if err := ctx.Err(); err != nil {
			return copied, left, err
		}
		if sharedFileMaxCount <= copied {
			left += 1
			continue
		}
		content, tooLarge, err := self.read(name, min(room, sharedFileByteCount))
		if err != nil {
			return copied, left, err
		}
		if tooLarge {
			left += 1
			continue
		}
		if content == nil {
			continue
		}
		if held(content) {
			left += 1
			continue
		}
		_, err = workspace.WriteFile(name, content)
		switch {
		case errors.Is(err, ErrHarnessWorkspacePath):
			// a name that no session's folder takes
			continue
		case errors.Is(err, ErrHarnessWorkspaceFull):
			left += 1
			continue
		case err != nil:
			return copied, left, err
		}
		room -= int64(len(content))
		copied += 1
	}
	return copied, left, nil
}
