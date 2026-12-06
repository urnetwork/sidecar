//go:build !ios_extension && !sidecar_http

// On-disk attachment input for app support messages (AN-39). The caller keeps its authorized storage root open
// across both reads. The check records the identity and SHA-256 of the bounded stream. Readback writes into a private
// SidecarStoreWriter and commits only after verifying the source and contents.

package sidecar

import (
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// One checked input under the caller's open root. It owns no open file.
type supportSendFile struct {
	root     *os.Root
	relative string
	index    int
	info     os.FileInfo
	sha256   [sha256.Size]byte
}

// Checks a file under the authorized storage root, within the support settings' file count and size.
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
	defer file.Close()
	if info.Size() < 0 || settings.FileMaxByteCount < info.Size() {
		return nil, supportFileRefused(index)
	}
	input := &supportSendFile{root: root, relative: relative, index: index, info: info}
	sum, err := input.copyFrom(file, io.Discard)
	if err != nil {
		return nil, err
	}
	input.sha256 = sum
	return input, nil
}

// Owns one new, private sealed writer. It closes the writer on every path and commits only after the entire
// readback matches the check. Close discards an uncommitted write.
func (self *supportSendFile) seal(stage SidecarStoreWriter) error {
	if stage == nil {
		return ErrSidecarStoreFailed
	}
	defer stage.Close()
	file, info := openSupportSendFile(self.root, self.relative)
	if file == nil {
		return supportFileRefused(self.index)
	}
	defer file.Close()
	if !self.sameFile(info) {
		return supportFileRefused(self.index)
	}
	sum, err := self.copyFrom(file, stage)
	if err != nil {
		return err
	}
	if sum != self.sha256 {
		return supportFileRefused(self.index)
	}
	return stage.Commit()
}

// Whether this is still the regular file and metadata that the check began with.
func (self *supportSendFile) sameFile(info os.FileInfo) bool {
	return info != nil && info.Mode().IsRegular() && os.SameFile(self.info, info) &&
		self.info.Size() == info.Size() && self.info.ModTime().Equal(info.ModTime())
}

// Streams up to the checked size, then looks for a trailing byte and reopens the name without following links.
func (self *supportSendFile) copyFrom(file *os.File, destination io.Writer) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	stream := io.LimitReader(supportSendFileStream{file: file, index: self.index}, self.info.Size())
	digest := sha256.New()
	count, err := io.Copy(io.MultiWriter(digest, destination), stream)
	if err != nil {
		return sum, err
	}
	if count != self.info.Size() {
		return sum, supportFileRefused(self.index)
	}
	var extra [1]byte
	if count, err := file.Read(extra[:]); count != 0 || err != io.EOF {
		return sum, supportFileRefused(self.index)
	}
	if info, err := file.Stat(); err != nil || !self.sameFile(info) {
		return sum, supportFileRefused(self.index)
	}
	named, info := openSupportSendFile(self.root, self.relative)
	if named == nil {
		return sum, supportFileRefused(self.index)
	}
	defer named.Close()
	if !self.sameFile(info) {
		return sum, supportFileRefused(self.index)
	}
	digest.Sum(sum[:0])
	return sum, nil
}

// Reports a source read failure by file index without exposing a filesystem error's path.
type supportSendFileStream struct {
	file  *os.File
	index int
}

// Supplies bytes to the check or the sealed staging writer.
func (self supportSendFileStream) Read(data []byte) (int, error) {
	count, err := self.file.Read(data)
	if err != nil && err != io.EOF {
		return count, supportFileRefused(self.index)
	}
	return count, err
}
