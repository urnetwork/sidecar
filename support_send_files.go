//go:build !ios_extension && !sidecar_http

// On-disk attachment input for app support messages (AN-39). The caller keeps its authorized storage root open
// across both reads. The check retains the file descriptor and records its identity and bounded SHA-256.
// Readback uses the same descriptor and commits a private SidecarStoreWriter after verifying the copied bytes
// and revalidating the source name.

package sidecar

import (
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
)

// One checked input under the caller's open root. Either seal or close takes ownership of its descriptor.
type supportSendFile struct {
	root     *os.Root
	relative string
	index    int
	info     os.FileInfo
	sha256   [sha256.Size]byte
	source   atomic.Pointer[os.File]
}

// Checks a file under the authorized storage root, within the support settings' file count and size. The caller
// must seal the returned input or close it.
func checkSupportSendFile(root *os.Root, relative string, index int, settings *SupportSettings) (*supportSendFile, error) {
	if root == nil || settings == nil || index < 0 || settings.FileMaxCount <= index ||
		supportSendFilePathMaxByteCount < len(relative) || !filepath.IsLocal(relative) {
		return nil, supportFileRefused(index)
	}
	// Cleaning a parent component could hide a link or a missing directory in the supplied path.
	for part := range strings.SplitSeq(filepath.ToSlash(relative), "/") {
		if part == ".." {
			return nil, supportFileRefused(index)
		}
	}
	relative, ok := supportRootRelative(root.Name(), relative)
	if !ok {
		return nil, supportFileRefused(index)
	}
	file, info := openSupportSendFile(root, relative)
	if file == nil {
		return nil, supportFileRefused(index)
	}
	defer func() {
		if file != nil {
			file.Close()
		}
	}()
	if info.Size() < 0 || settings.FileMaxByteCount < info.Size() {
		return nil, supportFileRefused(index)
	}
	input := &supportSendFile{root: root, relative: relative, index: index, info: info}
	sum, err := input.copyFrom(file, io.Discard)
	if err != nil {
		return nil, err
	}
	if !input.namedFileMatches() {
		return nil, supportFileRefused(index)
	}
	input.sha256 = sum
	input.source.Store(file)
	file = nil
	return input, nil
}

// Closes an input the caller is finished with. An in-flight seal owns the descriptor and closes it itself.
func (self *supportSendFile) close() {
	if file := self.source.Swap(nil); file != nil {
		file.Close()
	}
}

// Takes the checked source and a new, private sealed writer. It consumes the input once and closes both resources,
// discarding the stage on a failed readback. The final name check precedes Commit, which publishes the checked bytes.
func (self *supportSendFile) seal(stage SidecarStoreWriter) error {
	file := self.source.Swap(nil)
	if file != nil {
		defer file.Close()
	}
	if stage != nil {
		defer stage.Close()
	}
	if file == nil {
		return supportFileRefused(self.index)
	}
	if stage == nil {
		return ErrSidecarStoreFailed
	}
	if !self.namedFileMatches() {
		return supportFileRefused(self.index)
	}
	sum, err := self.copyFrom(file, stage)
	if err != nil {
		return err
	}
	if sum != self.sha256 || !self.namedFileMatches() {
		return supportFileRefused(self.index)
	}
	return stage.Commit()
}

// Observes the source name without following links and compares it with the pinned descriptor's identity.
func (self *supportSendFile) namedFileMatches() bool {
	named, info := openSupportSendFile(self.root, self.relative)
	if named == nil {
		return false
	}
	defer named.Close()
	return self.sameFile(info)
}

// Whether this is still the regular file and metadata that the check began with.
func (self *supportSendFile) sameFile(info os.FileInfo) bool {
	return info != nil && info.Mode().IsRegular() && os.SameFile(self.info, info) &&
		self.info.Size() == info.Size() && self.info.ModTime().Equal(info.ModTime())
}

// Streams from offset zero up to the checked size, then checks for trailing bytes and descriptor changes.
func (self *supportSendFile) copyFrom(file *os.File, destination io.Writer) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	stream := supportSendFileStream{reader: io.NewSectionReader(file, 0, self.info.Size()), index: self.index}
	digest := sha256.New()
	count, err := io.Copy(io.MultiWriter(digest, destination), stream)
	if err != nil {
		return sum, err
	}
	if count != self.info.Size() {
		return sum, supportFileRefused(self.index)
	}
	var extra [1]byte
	if count, err := file.ReadAt(extra[:], self.info.Size()); count != 0 || err != io.EOF {
		return sum, supportFileRefused(self.index)
	}
	if info, err := file.Stat(); err != nil || !self.sameFile(info) {
		return sum, supportFileRefused(self.index)
	}
	digest.Sum(sum[:0])
	return sum, nil
}

// Reports a source read failure by file index without exposing a filesystem error's path.
type supportSendFileStream struct {
	reader *io.SectionReader
	index  int
}

// Supplies bytes to the check or the sealed staging writer.
func (self supportSendFileStream) Read(data []byte) (int, error) {
	count, err := self.reader.Read(data)
	if err != nil && err != io.EOF {
		return count, supportFileRefused(self.index)
	}
	return count, err
}
