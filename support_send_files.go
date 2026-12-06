//go:build !ios_extension && !sidecar_http

// On-disk attachment input for app support messages (AN-39). The caller owns the authorized storage root and keeps it
// open across both reads. The check consumes a bounded stream and records its identity and SHA-256. The next read
// checks the identity again and verifies the bytes before the caller can commit them.

package sidecar

import (
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"runtime"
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

// Checks the bytes a caller consumes under its app storage root. The consumer reads within the call and must finish
// the stream before returning success. The support settings limit the file's position in the message and its size.
func checkSupportSendFile(root *os.Root, relative string, index int, settings *SupportSettings, consume func(io.Reader) error) (*supportSendFile, error) {
	// On JavaScript os.Root cannot enforce containment during concurrent filesystem changes.
	if runtime.GOOS == "js" || root == nil || settings == nil || index < 0 || settings.FileMaxCount <= index || !filepath.IsLocal(relative) {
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
	input := &supportSendFile{root: root, relative: relative, index: index}
	input.info = input.namedInfo()
	if input.info == nil || input.info.Size() < 0 || settings.FileMaxByteCount < input.info.Size() {
		return nil, supportFileRefused(index)
	}
	sum, err := input.consume(consume)
	if err != nil {
		return nil, err
	}
	input.sha256 = sum
	return input, nil
}

// Reads the checked file back into the caller's staging destination. The caller discards the destination on failure
// and commits it only after the digest and final path checks succeed.
func (self *supportSendFile) read(consume func(io.Reader) error) error {
	sum, err := self.consume(consume)
	if err != nil {
		return err
	}
	if sum != self.sha256 {
		return supportFileRefused(self.index)
	}
	return nil
}

// The named regular file, with every directory component checked for links. The open itself stays under os.Root.
func (self *supportSendFile) namedInfo() os.FileInfo {
	directory := "."
	for part := range strings.SplitSeq(filepath.Dir(self.relative), string(filepath.Separator)) {
		directory = filepath.Join(directory, part)
		info, err := self.root.Lstat(directory)
		if err != nil || !info.IsDir() {
			return nil
		}
	}
	info, err := self.root.Lstat(self.relative)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	return info
}

// Whether this is still the regular file and metadata that the check began with.
func (self *supportSendFile) sameFile(info os.FileInfo) bool {
	return info != nil && info.Mode().IsRegular() && os.SameFile(self.info, info) &&
		self.info.Size() == info.Size() && self.info.ModTime().Equal(info.ModTime())
}

// Consumes up to the checked size, then looks for a trailing byte and rechecks the opened and named file.
func (self *supportSendFile) consume(consume func(io.Reader) error) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	if consume == nil || !self.sameFile(self.namedInfo()) {
		return sum, supportFileRefused(self.index)
	}
	file, err := self.root.Open(self.relative)
	if err != nil {
		return sum, supportFileRefused(self.index)
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || !self.sameFile(info) || !self.sameFile(self.namedInfo()) {
		return sum, supportFileRefused(self.index)
	}

	limited := &io.LimitedReader{R: file, N: self.info.Size()}
	digest := sha256.New()
	stream := &supportSendFileStream{reader: io.TeeReader(limited, digest), index: self.index}
	if err := consume(stream); err != nil {
		return sum, err
	}
	if stream.refusal != nil || limited.N != 0 {
		return sum, supportFileRefused(self.index)
	}
	var extra [1]byte
	if count, err := file.Read(extra[:]); count != 0 || err != io.EOF {
		return sum, supportFileRefused(self.index)
	}
	if info, err := file.Stat(); err != nil || !self.sameFile(info) || !self.sameFile(self.namedInfo()) {
		return sum, supportFileRefused(self.index)
	}
	digest.Sum(sum[:0])
	return sum, nil
}

// Reports a source read failure by file index without exposing a filesystem error's path.
type supportSendFileStream struct {
	reader  io.Reader
	index   int
	refusal *SupportRefusalError
}

// Supplies bytes to the check or staging destination, keeping a read failure for the entire pass.
func (self *supportSendFileStream) Read(data []byte) (int, error) {
	if self.refusal != nil {
		return 0, self.refusal
	}
	count, err := self.reader.Read(data)
	if err != nil && err != io.EOF {
		self.refusal = supportFileRefused(self.index)
		return count, self.refusal
	}
	return count, err
}
