//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// Reading and rewriting one of an attached harness's files (DESIGN-COMPUTE §37.13's there row; D-SCRUB-8). Reading and
// rewriting are one pass, so what a person is told and what is then masked come from the same rules:
//
//	reach    every path is opened under its home (os.Root), and a link is never followed: a swap would leave what it
//	         points at as written
//	swap     the masked text goes to a new file beside the old, 0600 until it is whole, takes the old one's mode and
//	         time, which harnesses sort and clean up by, is read back and must hold no value, parse as before and keep
//	         its lines, and then takes the old one's name. The old text is kept nowhere
//	late     the swap goes ahead only where the file is still the one that was read. What a harness wrote to the old
//	         file between that check and the swap is masked and added to the new one
//	failed   a file that can't be rewritten whole stays as it is

package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
	"time"
)

// What the file that takes a store's place is called until it does: its store's id and this ending.
const (
	scrubStoreTempPrefix = ".ur-redact-"
	scrubStoreTempEnding = ".tmp"
)

// Whether a file's name is one a rewrite gives the text that is to replace a store.
func scrubStoreIsTemp(name string) bool {
	base := path.Base(name)
	return strings.HasPrefix(base, scrubStoreTempPrefix) && strings.HasSuffix(base, scrubStoreTempEnding)
}

var (
	// the store is refused for the reason beside it
	errScrubStoreRefused = errors.New("redaction: a harness's file can't be rewritten")
	// the file changed under the rewrite, or is open: it is tried again
	errScrubStoreHeld = errors.New("redaction: a harness's file is in use")
)

// One pass over a file.
type scrubStorePass struct {
	scrubStoreTally
	// each version the file names, in the order they stand
	versions []string
	lines    int
	// the lines that are JSON objects
	objects int
	// why the file can't be rewritten, empty where it can
	refused string
}

// Refuses the file for reason, the first one kept.
func (self *scrubStorePass) refuse(reason string) {
	if self.refused == "" {
		self.refused = reason
	}
}

// Whether the file holds a value anywhere.
func (self *scrubStorePass) holds() bool {
	return 0 < self.count+self.left
}

// Reads one file as place says and writes it masked to out. An error is the reader's, the writer's or ctx's; what keeps
// the file from being rewritten is the pass's refused.
func (self *scrubStoreMatcher) pass(ctx context.Context, in io.Reader, out io.Writer, place scrubStorePlace, shape *scrubStoreShape) (*scrubStorePass, error) {
	pass := &scrubStorePass{}
	var err error
	switch place.format {
	case scrubStoreFormatLines:
		err = self.passLines(ctx, in, out, shape, pass)
	case scrubStoreFormatDocument, scrubStoreFormatText:
		if place.format == scrubStoreFormatText {
			shape = nil
		}
		err = self.passWhole(ctx, in, out, shape, pass)
	case scrubStoreFormatDatabase:
		pass.refuse(RedactionStoreReasonDatabase)
		err = self.passStream(ctx, in, pass)
	default:
		pass.refuse(RedactionStoreReasonFormat)
		err = self.passStream(ctx, in, pass)
	}
	return pass, err
}

// One JSON object a line.
func (self *scrubStoreMatcher) passLines(ctx context.Context, in io.Reader, out io.Writer, shape *scrubStoreShape, pass *scrubStorePass) error {
	reader := bufio.NewReaderSize(in, self.stores.OverlapByteCount)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, err := scrubStoreReadLine(reader, self.stores.LineByteCount)
		if errors.Is(err, bufio.ErrTooLong) {
			pass.refuse(RedactionStoreReasonSize)
			return self.passStream(ctx, io.MultiReader(bytes.NewReader(line), reader), pass)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if len(line) == 0 {
			if 0 < pass.lines && pass.objects == 0 {
				pass.refuse(RedactionStoreReasonFormat)
			}
			return nil
		}
		pass.lines += 1
		body := bytes.TrimRight(line, "\r\n")
		masked := body
		if trimmed := bytes.TrimSpace(body); 0 < len(trimmed) && trimmed[0] == '{' && scrubStoreIsJson(body) {
			pass.objects += 1
			if version := shape.version(body); version != "" && !slices.Contains(pass.versions, version) {
				pass.versions = append(pass.versions, version)
			}
			var maskErr error
			if masked, maskErr = self.maskJson(body, shape, &pass.scrubStoreTally); maskErr != nil {
				pass.refuse(RedactionStoreReasonFormat)
				masked = body
			}
		} else {
			masked = self.maskText(body, &pass.scrubStoreTally)
		}
		if _, err := out.Write(masked); err != nil {
			return err
		}
		if _, err := out.Write(line[len(body):]); err != nil {
			return err
		}
	}
}

// One text or JSON document, read whole. shape nil reads a document as free.
func (self *scrubStoreMatcher) passWhole(ctx context.Context, in io.Reader, out io.Writer, shape *scrubStoreShape, pass *scrubStorePass) error {
	data, err := io.ReadAll(io.LimitReader(in, self.stores.TextByteCount+1))
	if err != nil {
		return err
	}
	if self.stores.TextByteCount < int64(len(data)) {
		pass.refuse(RedactionStoreReasonSize)
		return self.passStream(ctx, io.MultiReader(bytes.NewReader(data), in), pass)
	}
	masked := data
	switch {
	case scrubStoreIsJson(data):
		var maskErr error
		if masked, maskErr = self.maskJson(data, shape, &pass.scrubStoreTally); maskErr != nil {
			pass.refuse(RedactionStoreReasonFormat)
			masked = data
		}
	case shape != nil || bytes.IndexByte(data, 0) >= 0:
		// a document that does not parse, or bytes that are no text a marker can stand in
		pass.refuse(RedactionStoreReasonFormat)
		self.maskText(data, &pass.scrubStoreTally)
	default:
		masked = self.maskText(data, &pass.scrubStoreTally)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err = out.Write(masked)
	return err
}

// Looks for the values in a file that is not going to be rewritten, a window at a time.
func (self *scrubStoreMatcher) passStream(ctx context.Context, in io.Reader, pass *scrubStorePass) error {
	return self.windows(ctx, in, func(window []byte, fresh int) bool {
		for _, match := range self.find(window) {
			// a match inside the overlap was counted with the window before
			if fresh < match.end {
				pass.count += 1
				pass.note(match)
			}
		}
		return true
	})
}

// Whether a file holds a value as written: the search's first look.
func (self *scrubStoreMatcher) quick(ctx context.Context, in io.Reader) (bool, error) {
	held := false
	err := self.windows(ctx, in, func(window []byte, fresh int) bool {
		held = held || self.holdsAsWritten(window)
		return !held
	})
	return held, err
}

// Gives visit each window of in, overlapping the one before by its first fresh bytes, until it answers false.
func (self *scrubStoreMatcher) windows(ctx context.Context, in io.Reader, visit func(window []byte, fresh int) bool) error {
	if self.buffer == nil {
		self.buffer = make([]byte, self.window())
	}
	buffer, fresh := self.buffer, 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		read, err := io.ReadFull(in, buffer[fresh:])
		end := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !end {
			return err
		}
		if !visit(buffer[:fresh+read], fresh) || end {
			return nil
		}
		fresh = copy(buffer, buffer[len(buffer)-self.overlap:])
	}
}

// The next line of reader with its newline, or what is left at the end of it; bufio.ErrTooLong with what was read past
// byteCount.
func scrubStoreReadLine(reader *bufio.Reader, byteCount int) ([]byte, error) {
	line := []byte{}
	for {
		part, err := reader.ReadSlice('\n')
		line = append(line, part...)
		if byteCount < len(line) {
			return line, bufio.ErrTooLong
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return line, err
		}
	}
}

// The version the lines of in name last, empty where none names one: read alone, so a long session is read fast.
func scrubStoreLastVersion(ctx context.Context, in io.Reader, shape *scrubStoreShape, stores *ScrubStoreSettings) string {
	reader := bufio.NewReaderSize(in, stores.OverlapByteCount)
	last := ""
	for ctx.Err() == nil {
		line, err := scrubStoreReadLine(reader, stores.LineByteCount)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrTooLong) || len(line) == 0 {
			break
		}
		if version := shape.version(line); version != "" {
			last = version
		}
	}
	return last
}

// One file about to be rewritten.
type scrubStoreRewrite struct {
	home  *os.Root
	name  string
	id    string
	place scrubStorePlace
	shape *scrubStoreShape
	// why what a pass found may not be swapped in, empty where it may
	refusal func(pass *scrubStorePass) string
	// whether the file may be swapped now: asked once before the work and once at its end, with no file of ours open
	// where the system would call that another's use
	free func() bool
	// runs swap, having kept what the pass masked
	commit func(pass *scrubStorePass, swap func() error) error
}

// Rewrites the file in place (the file's comment). errScrubStoreHeld where it is in use or changed; errScrubStoreRefused
// with the pass's reason where it can't be; either way the file is as it was.
func (self *scrubStoreMatcher) rewrite(ctx context.Context, rewrite *scrubStoreRewrite) (*scrubStorePass, error) {
	refuse := func(pass *scrubStorePass, reason string) (*scrubStorePass, error) {
		pass.refuse(reason)
		return pass, errScrubStoreRefused
	}
	temp := path.Join(path.Dir(rewrite.name), scrubStoreTempPrefix+rewrite.id+scrubStoreTempEnding)
	// one a crash left behind goes, whatever becomes of the file: it lacks this rewrite's values alone
	_ = rewrite.home.Remove(temp)
	before, err := rewrite.home.Lstat(rewrite.name)
	if err != nil {
		return &scrubStorePass{}, err
	}
	links, owned := scrubStoreFileOwner(rewrite.home, rewrite.name, before)
	if !before.Mode().IsRegular() || 1 < links {
		return refuse(&scrubStorePass{}, RedactionStoreReasonLinked)
	}
	if !owned {
		return refuse(&scrubStorePass{}, RedactionStoreReasonPermission)
	}
	if !rewrite.free() {
		return &scrubStorePass{}, errScrubStoreHeld
	}
	in, err := rewrite.home.Open(rewrite.name)
	if err != nil {
		return refuse(&scrubStorePass{}, RedactionStoreReasonPermission)
	}
	defer in.Close()
	if opened, err := in.Stat(); err != nil || !os.SameFile(before, opened) {
		return &scrubStorePass{}, errScrubStoreHeld
	}
	out, err := rewrite.home.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return refuse(&scrubStorePass{}, RedactionStoreReasonPermission)
	}
	swapped := false
	defer func() {
		out.Close()
		if !swapped {
			_ = rewrite.home.Remove(temp)
		}
	}()
	buffered := bufio.NewWriterSize(out, self.stores.OverlapByteCount)
	pass, err := self.pass(ctx, io.LimitReader(in, before.Size()), buffered, rewrite.place, rewrite.shape)
	if err != nil {
		return pass, err
	}
	if pass.refused == "" {
		pass.refuse(rewrite.refusal(pass))
	}
	if pass.refused != "" {
		return pass, errScrubStoreRefused
	}
	if pass.count == 0 {
		// nothing a marker may stand for is left, so there is nothing to swap in
		return pass, nil
	}
	if err := errors.Join(buffered.Flush(), out.Chmod(before.Mode().Perm()), out.Sync()); err != nil {
		return refuse(pass, RedactionStoreReasonPermission)
	}
	if err := self.check(ctx, out, rewrite, pass); err != nil {
		return pass, err
	}
	if err := out.Close(); err != nil {
		return refuse(pass, RedactionStoreReasonPermission)
	}
	if err := rewrite.home.Chtimes(temp, time.Time{}, before.ModTime()); err != nil {
		return refuse(pass, RedactionStoreReasonPermission)
	}
	if runtime.GOOS == "windows" {
		// a name can't be taken from a file that is open
		in.Close()
	}
	err = rewrite.commit(pass, func() error {
		now, err := rewrite.home.Lstat(rewrite.name)
		if err != nil || !os.SameFile(before, now) || now.Size() != before.Size() || !now.ModTime().Equal(before.ModTime()) || !rewrite.free() {
			return errScrubStoreHeld
		}
		return rewrite.home.Rename(temp, rewrite.name)
	})
	if errors.Is(err, errScrubStoreHeld) {
		return pass, err
	}
	if err != nil {
		return refuse(pass, RedactionStoreReasonPermission)
	}
	swapped = true
	scrubStoreSyncFolder(rewrite.home, path.Dir(rewrite.name))
	return pass, self.late(ctx, in, before.Size(), rewrite, pass)
}

// Reads the masked file back: it holds no value a marker may stand for, and reads as the file it takes the place of.
func (self *scrubStoreMatcher) check(ctx context.Context, out *os.File, rewrite *scrubStoreRewrite, pass *scrubStorePass) error {
	if _, err := out.Seek(0, io.SeekStart); err != nil {
		return err
	}
	again, err := self.pass(ctx, out, io.Discard, rewrite.place, rewrite.shape)
	if err != nil {
		return err
	}
	if again.refused != "" || again.count != 0 || again.lines != pass.lines || again.objects != pass.objects || !slices.Equal(again.versions, pass.versions) {
		pass.refuse(RedactionStoreReasonFormat)
		return errScrubStoreRefused
	}
	return nil
}

// Adds to the new file what its harness wrote to the old one after size bytes, masked.
func (self *scrubStoreMatcher) late(ctx context.Context, in *os.File, size int64, rewrite *scrubStoreRewrite, pass *scrubStorePass) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	info, err := in.Stat()
	if err != nil || info.Size() <= size {
		return err
	}
	added := make([]byte, info.Size()-size)
	if _, err := in.ReadAt(added, size); err != nil {
		return err
	}
	masked := &bytes.Buffer{}
	more, err := self.pass(ctx, bytes.NewReader(added), masked, rewrite.place, rewrite.shape)
	if err != nil || more.refused != "" {
		// whatever it is, it stands in the file as text, and none of it is lost
		more = &scrubStorePass{}
		masked = bytes.NewBuffer(self.maskText(added, &more.scrubStoreTally))
	}
	out, err := rewrite.home.OpenFile(rewrite.name, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := out.Write(masked.Bytes()); err != nil {
		return err
	}
	pass.count += more.count
	pass.left += more.left
	return out.Sync()
}
