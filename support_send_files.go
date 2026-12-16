//go:build !ios_extension && !sidecar_http

// A message's files read from storage in pieces (AN-39; QD-641, storage over RAM), so that a phone never holds one
// whole on their way to the outbox: an app names each by its place beneath a root it opened, a directory of its own
// storage (SupportSendArgs.FileRoot and FileSources), and Send checks, scans and seals it with Send's own checks and
// limits (support_client.go). Each file is three reads of one descriptor, held from its check until its seal or close:
//
//	check  the place: a local relative name of at most FilePathMaxByteCount bytes with no .., opened beneath the root
//	       by a walk that never follows a link (support_send_files_unix.go), a regular file of one link and at most
//	       FileMaxByteCount bytes; then its bytes streamed once for their SHA-256 and their type, PNG or JPEG by its
//	       signature, else UTF-8 text with no NUL, as supportFileType types bytes in memory, else file_refused
//	scan   a text file's bytes read whole for the secret scan, which reads every text whole (§28.7), one file at a
//	       time and cleared after, refused where they are not the bytes the check hashed
//	seal   the bytes streamed into the outbox's sealed writer, checked against the check's SHA-256, and the name
//	       checked again before the writer commits, while the descriptor is still open, so a file changed, grown,
//	       replaced or removed between check and send is refused file_refused and nothing of it is kept
//
// A refusal names the file's index and never its place or the OS's error. Only darwin and linux, iOS and Android among
// them, have the no-follow walk; elsewhere every name is refused (support_send_files_other.go).
//
// The authority and cleanup contract with an app (the sdk's SidecarSupportMessage): the app copies what the person
// picked into a directory of its own storage and names that directory as the root; the core reads beneath it alone,
// never moves or removes a file there, and holds its own sealed copy of each file in the outbox once Send answers
// queued or approval_pending, so the app removes its copies once Send has answered, or keeps them to send again after
// secret_warned.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"unicode/utf8"
)

// A file a message reads from storage: its name, which the body and the card show, and its place beneath the root the
// message names (SupportSendArgs.FileRoot).
type SupportFileSource struct {
	// A base name: not empty, no separator or NUL.
	Name string
	// Relative to the root, with no .. and no link anywhere along it.
	Path string
}

// One checked input under the caller's open root. Either seal or close takes ownership of its descriptor.
type supportSendFile struct {
	root     *os.Root
	relative string
	index    int
	info     os.FileInfo
	sha256   [sha256.Size]byte
	// supportFileTypeText, Png or Jpeg, as the check's stream typed it
	fileType uint32
	source   atomic.Pointer[os.File]
}

// Checks a file under the authorized storage root, within the support settings' file count, size and place bounds,
// and types its bytes as supportFileType would. The caller must seal the returned input or close it.
func checkSupportSendFile(root *os.Root, relative string, index int, settings *SupportSettings) (*supportSendFile, error) {
	if root == nil || settings == nil || index < 0 || settings.FileMaxCount <= index {
		return nil, supportFileRefused(index)
	}
	relative, ok := supportSendFileRelative(root, relative, settings)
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
	sniffer := &supportFileTypeSniffer{text: true}
	sum, err := input.copyFrom(file, sniffer)
	if err != nil {
		return nil, err
	}
	fileType, ok := sniffer.fileType()
	if !ok || !input.namedFileMatches() {
		return nil, supportFileRefused(index)
	}
	input.sha256 = sum
	input.fileType = fileType
	input.source.Store(file)
	file = nil
	return input, nil
}

// relative as a place beneath root a check may open, cleaned: local, within FilePathMaxByteCount, and with no ..
// anywhere, since cleaning one away could hide a link or a missing directory in what was named.
func supportSendFileRelative(root *os.Root, relative string, settings *SupportSettings) (string, bool) {
	if settings.FilePathMaxByteCount < len(relative) || !filepath.IsLocal(relative) {
		return "", false
	}
	for part := range strings.SplitSeq(filepath.ToSlash(relative), "/") {
		if part == ".." {
			return "", false
		}
	}
	return supportRootRelative(root.Name(), relative)
}

// Closes an input the caller is finished with. An in-flight seal owns the descriptor and closes it itself.
func (self *supportSendFile) close() {
	if file := self.source.Swap(nil); file != nil {
		file.Close()
	}
}

// The checked bytes whole, for the secret scan: read again through the held descriptor and refused unless they are
// the bytes the check hashed, so the scan reads what the seal will send. The input stays held for its seal.
func (self *supportSendFile) readChecked() ([]byte, error) {
	file := self.source.Load()
	if file == nil {
		return nil, supportFileRefused(self.index)
	}
	buffer := bytes.NewBuffer(make([]byte, 0, self.info.Size()))
	sum, err := self.copyFrom(file, buffer)
	if err != nil {
		clear(buffer.Bytes())
		return nil, err
	}
	if sum != self.sha256 || !self.namedFileMatches() {
		clear(buffer.Bytes())
		return nil, supportFileRefused(self.index)
	}
	return buffer.Bytes(), nil
}

// Takes the checked source and a new, private sealed writer. It consumes the input once and closes both resources,
// discarding the stage on a failed readback. The final name check precedes Commit, which publishes the checked bytes.
func (self *supportSendFile) seal(stage SidecarStoreWriter) error {
	if stage != nil {
		defer stage.Close()
	}
	return self.sealWith(func(fill func(io.Writer) error) error {
		if stage == nil {
			return ErrSidecarStoreFailed
		}
		if err := fill(stage); err != nil {
			return err
		}
		return stage.Commit()
	})
}

// seal's work through write, which opens a store's writer, has fill stream the checked bytes into it, and commits it
// only where fill answered nil: the input consumed once, its descriptor held open through write's commit and closed
// after, so no other file can take its identity before what the last name check saw is published.
func (self *supportSendFile) sealWith(write func(fill func(io.Writer) error) error) error {
	file := self.source.Swap(nil)
	if file == nil {
		return supportFileRefused(self.index)
	}
	defer file.Close()
	return write(func(destination io.Writer) error {
		if !self.namedFileMatches() {
			return supportFileRefused(self.index)
		}
		sum, err := self.copyFrom(file, destination)
		if err != nil {
			return err
		}
		if sum != self.sha256 || !self.namedFileMatches() {
			return supportFileRefused(self.index)
		}
		return nil
	})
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

// Supplies bytes to the check, the scan's read or the sealed staging writer.
func (self supportSendFileStream) Read(data []byte) (int, error) {
	count, err := self.reader.Read(data)
	if err != nil && err != io.EOF {
		return count, supportFileRefused(self.index)
	}
	return count, err
}

// A check's stream typed as supportFileType types bytes in memory (supportFileTypeOf): its first bytes, as many as the
// longer signature, and whether every byte so far is UTF-8 with no NUL, a rune a write's end cuts carried into the
// next. It holds at most a signature's and a rune's bytes.
type supportFileTypeSniffer struct {
	head  []byte
	carry []byte
	text  bool
}

// Takes the next piece of the stream; never fails.
func (self *supportFileTypeSniffer) Write(data []byte) (int, error) {
	if room := len(supportPngSignature) - len(self.head); 0 < room {
		self.head = append(self.head, data[:min(room, len(data))]...)
	}
	if self.text {
		self.text = self.valid(data)
	}
	return len(data), nil
}

// Whether data, after what the last write carried, is UTF-8 with no NUL so far, carrying a rune its end cuts.
func (self *supportFileTypeSniffer) valid(data []byte) bool {
	if 0 <= bytes.IndexByte(data, 0) {
		return false
	}
	if 0 < len(self.carry) {
		// the cut rune completed from data's first bytes, or still cut where data is shorter than its rest
		need := min(utf8.UTFMax-len(self.carry), len(data))
		joined := append(self.carry, data[:need]...)
		if !utf8.FullRune(joined) {
			self.carry = joined
			return true
		}
		r, size := utf8.DecodeRune(joined)
		if r == utf8.RuneError && size == 1 {
			return false
		}
		data = data[size-len(self.carry):]
		self.carry = self.carry[:0]
	}
	// a rune the end cuts starts within the last UTFMax-1 bytes
	end := len(data)
	for back := 1; back < utf8.UTFMax && back <= len(data); back += 1 {
		if utf8.RuneStart(data[len(data)-back]) {
			if !utf8.FullRune(data[len(data)-back:]) {
				end = len(data) - back
			}
			break
		}
	}
	if !utf8.Valid(data[:end]) {
		return false
	}
	self.carry = append(self.carry, data[end:]...)
	return true
}

// The stream's type once it has ended, false for none: a rune still cut at the end is no UTF-8.
func (self *supportFileTypeSniffer) fileType() (uint32, bool) {
	return supportFileTypeOf(self.head, self.text && len(self.carry) == 0)
}

// Opens root for a message's files from storage: absolute, a directory. A refusal names index, the first such file.
func openSupportFileRoot(root string, index int) (*os.Root, error) {
	if root == "" || !filepath.IsAbs(root) {
		return nil, supportFileRefused(index)
	}
	opened, err := os.OpenRoot(root)
	if err != nil {
		return nil, supportFileRefused(index)
	}
	return opened, nil
}

// Checks one file a message would read from storage as Send's check opens it, without reading its bytes: an app's
// first answer as the person adds it (the sdk's AddFile), the whole check still Send's. file_refused naming index for
// a root that is no absolute directory, a name a body cannot show, a place that is not local, too long or climbs, a
// link anywhere along it, a missing file, one of another kind or more than one link, and one past FileMaxByteCount.
func SupportCheckFileSource(root string, source *SupportFileSource, index int, settings *SupportSettings) error {
	if source == nil || !supportFileNameAccepted(source.Name) || index < 0 || settings.FileMaxCount <= index {
		return supportFileRefused(index)
	}
	opened, err := openSupportFileRoot(root, index)
	if err != nil {
		return err
	}
	defer opened.Close()
	relative, ok := supportSendFileRelative(opened, source.Path, settings)
	if !ok {
		return supportFileRefused(index)
	}
	file, info := openSupportSendFile(opened, relative)
	if file == nil {
		return supportFileRefused(index)
	}
	file.Close()
	if info.Size() < 0 || settings.FileMaxByteCount < info.Size() {
		return supportFileRefused(index)
	}
	return nil
}

// The files a message reads from storage, as bytes, for a caller that must carry them in a request: ur daemon's
// support.send from the sdk's remote backend, whose request bound holds them. Each is checked as Send checks it,
// counted from firstIndex in the message's order; then, once every file passed and their bytes together are at most
// maxByteCount, each is read whole and refused unless it is the bytes the check hashed. A file whose bytes pass the
// bound is refused file_refused naming its index before any file is read whole, and more files than FileMaxCount as
// Send refuses them.
func SupportReadFileSources(root string, sources []*SupportFileSource, firstIndex int, maxByteCount int64, settings *SupportSettings) ([]*SupportFile, error) {
	if len(sources) == 0 {
		return nil, nil
	}
	if settings.FileMaxCount < firstIndex+len(sources) {
		return nil, supportRefused(SupportRefusalFileRefused)
	}
	opened, err := openSupportFileRoot(root, firstIndex)
	if err != nil {
		return nil, err
	}
	defer opened.Close()
	checked := make([]*supportSendFile, 0, len(sources))
	defer func() {
		for _, file := range checked {
			file.close()
		}
	}()
	total := int64(0)
	for i, source := range sources {
		index := firstIndex + i
		if source == nil || !supportFileNameAccepted(source.Name) {
			return nil, supportFileRefused(index)
		}
		file, err := checkSupportSendFile(opened, source.Path, index, settings)
		if err != nil {
			return nil, err
		}
		checked = append(checked, file)
		if total += file.info.Size(); maxByteCount < total {
			return nil, supportFileRefused(index)
		}
	}
	files := make([]*SupportFile, 0, len(sources))
	for i, file := range checked {
		data, err := file.readChecked()
		if err != nil {
			for _, read := range files {
				clear(read.Data)
			}
			return nil, err
		}
		files = append(files, &SupportFile{Name: sources[i].Name, Data: data})
	}
	return files, nil
}

// The answer to a message a caller refuses itself, before any core or daemon sees it, in the shape SendAnswer gives the
// same refusal: the sdk's remote backend refusing a file past the daemon's request bound, file_refused naming it.
// Only for refusals no State gate gives, which carry no reason.
func SupportRefusalAnswer(refusal *SupportRefusalError) *SupportSendAnswer {
	return &SupportSendAnswer{Refusal: string(refusal.Refusal), Detail: refusal.Error(), Refused: supportRefusalViewOf(refusal)}
}
