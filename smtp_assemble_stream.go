//go:build !sidecar_http && !ios_extension

// Assembly's body as a stream (R-EVS-14, owner decision 815): MAIL's message is read at offsets, never held whole,
// and the wire body is a view of it where it may go as it is, else a blob the assembly writes, one budget a message.
//
//	lines     a bare LF is made CRLF and a bare CR refused as smtpNormalizeLines does, a body with no bare LF taken in
//	          place and one with any written again
//	7-bit     smtpBodySafe's test made as the body passes; a body that passes goes as it is, and one that does not is
//	          made 7-bit entity by entity as smtpWireEntity always made it: a multipart's parts found by their
//	          delimiter lines, each part's header taken whole, at most mailHeaderMaxByteCount, and its body a view
//	          made 7-bit in its turn; an enclosed message/rfc822 the same, which no encoding may cover whole; a leaf
//	          decoded from its transfer encoding and encoded again as it passes
//	hash      the relaxed body's SHA-256 (RFC 6376 §3.4.4) and the lines a DATA transaction stuffs, both counted in one
//	          pass once the body is final, so no rendering reads the body again
//
// A part whose header runs past mailHeaderMaxByteCount is refused, where the whole message's assembly would have held
// it. Off the sidecar_http leg, as assembly is.

package sidecar

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"mime/quotedprintable"
	"strings"
)

// The blobs one message's assembly writes, one budget for them all: in store past it, or in memory alone where store
// is nil, a sender's in a test. Each blob a body is read from stays until the wire message's close.
type smtpWireBlobs struct {
	store  SidecarStore
	budget *BlobBudget
	blobs  []*Blob
}

// The blobs of one assembly over store, budget nil for evs's default; nil store keeps them in memory.
func newSmtpWireBlobs(store SidecarStore, budget *BlobBudget) *smtpWireBlobs {
	switch {
	case store == nil:
		budget = NewBlobBudget(math.MaxInt64)
	case budget == nil:
		budget = NewBlobBudget(DefaultEvsSettings().DeltaBaseMemoryByteCount)
	}
	return &smtpWireBlobs{store: store, budget: budget}
}

// A blob of what write writes, kept until close.
func (self *smtpWireBlobs) write(write func(out io.Writer) error) (*Blob, error) {
	blob, err := writeBlob(self.store, self.budget, func(writer *BlobWriter) error {
		return write(writer)
	})
	if err != nil {
		return nil, err
	}
	self.blobs = append(self.blobs, blob)
	return blob, nil
}

// Closes every blob written.
func (self *smtpWireBlobs) close() {
	for _, blob := range self.blobs {
		blob.Close()
	}
	self.blobs = nil
}

// A message's header block, its lines made CRLF as smtpNormalizeLines makes them, and the offset in source its body
// starts at, past the first empty line (CRLF or a bare LF); source's end for a message that is all header. Only the
// first mailHeaderMaxByteCount is read: a header past it is refused, as is a bare CR in it.
func smtpSourceHeader(source BlobSource) ([]byte, int64, error) {
	prefix, err := mailSourcePrefix(source, mailHeaderMaxByteCount+2)
	if err != nil {
		return nil, 0, err
	}
	headerEnd, bodyAt := -1, 0
	for at := 0; at < len(prefix) && at <= mailHeaderMaxByteCount; {
		if prefix[at] == '\n' {
			headerEnd, bodyAt = at, at+1
			break
		}
		if prefix[at] == '\r' && at+1 < len(prefix) && prefix[at+1] == '\n' {
			headerEnd, bodyAt = at, at+2
			break
		}
		next := bytes.IndexByte(prefix[at:], '\n')
		if next < 0 {
			break
		}
		at += next + 1
	}
	if headerEnd < 0 {
		if int64(len(prefix)) < source.Size() {
			return nil, 0, fmt.Errorf("%w: a header block past %d octets", ErrSmtpAssemble, mailHeaderMaxByteCount)
		}
		header, err := smtpNormalizeLines(prefix)
		return header, source.Size(), err
	}
	header, err := smtpNormalizeLines(prefix[:headerEnd])
	return header, int64(bodyAt), err
}

// Whether body, read forward, holds a bare LF, a bare CR refused: whether it must be written again with its lines
// made CRLF. The byte before it is an LF, the end of the header's empty line.
func smtpSourceBareLf(body BlobSource) (bool, error) {
	source := NewBlobReader(body)
	defer source.Close()
	reader := bufio.NewReaderSize(source, 32*1024)
	previous := byte('\n')
	bareLf := false
	for {
		octet, err := reader.ReadByte()
		if err == io.EOF {
			break
		}
		if err != nil {
			return false, err
		}
		switch {
		case previous == '\r' && octet != '\n':
			return false, fmt.Errorf("%w: a bare CR", ErrSmtpAssemble)
		case octet == '\n' && previous != '\r':
			bareLf = true
		}
		previous = octet
	}
	if previous == '\r' {
		return false, fmt.Errorf("%w: a bare CR", ErrSmtpAssemble)
	}
	return bareLf, nil
}

// body to out with every bare LF made CRLF, as smtpNormalizeLines makes it; the byte before it an LF.
func smtpWriteNormalized(out io.Writer, body BlobSource) error {
	source := NewBlobReader(body)
	defer source.Close()
	reader := bufio.NewReaderSize(source, 32*1024)
	writer := bufio.NewWriterSize(out, 32*1024)
	previous := byte('\n')
	for {
		octet, err := reader.ReadByte()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if octet == '\n' && previous != '\r' {
			writer.WriteByte('\r')
		}
		writer.WriteByte(octet)
		previous = octet
	}
	return writer.Flush()
}

// smtpBodySafe of a body read forward once: no NUL and nothing past 7F, no bare CR or LF, and no line past 998 octets
// (RFC 5321 §4.5.3.1.6, RFC 2045 §2.7).
func smtpSourceBodySafe(body BlobSource) (bool, error) {
	source := NewBlobReader(body)
	defer source.Close()
	reader := bufio.NewReaderSize(source, 32*1024)
	lineByteCount := 0
	previous, havePrevious := byte(0), false
	for {
		octet, err := reader.ReadByte()
		if err == io.EOF {
			break
		}
		if err != nil {
			return false, err
		}
		switch {
		case octet == 0 || 0x7f < octet:
			return false, nil
		case havePrevious && previous == '\r' && octet != '\n':
			return false, nil
		case octet == '\r':
		case octet == '\n':
			if !havePrevious || previous != '\r' {
				return false, nil
			}
			lineByteCount = 0
		default:
			// a line's octets, its CRLF not among them, whether or not one ends it
			lineByteCount += 1
			if smtpLineMaxByteCount < lineByteCount {
				return false, nil
			}
		}
		previous, havePrevious = octet, true
	}
	// a body that ends in a CR ends in a bare one
	return !(havePrevious && previous == '\r'), nil
}

// Whether a body may go as it is (smtpSourceBodySafe), for a body whole.
func smtpBodySafe(body []byte) bool {
	safe, _ := smtpSourceBodySafe(bytes.NewReader(body))
	return safe
}

// Whether source's last two octets are CRLF.
func smtpSourceEndsCrlf(source BlobSource) (bool, error) {
	if source.Size() < 2 {
		return false, nil
	}
	last := [2]byte{}
	if read, err := source.ReadAt(last[:], source.Size()-2); read != len(last) {
		if err == nil || errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return false, err
	}
	return last == [2]byte{'\r', '\n'}, nil
}

// source less one trailing CRLF, as bytes.TrimSuffix leaves it: a view.
func smtpSourceTrimCrlf(source BlobSource) (BlobSource, error) {
	endsCrlf, err := smtpSourceEndsCrlf(source)
	if err != nil || !endsCrlf {
		return source, err
	}
	return BlobSection(source, 0, source.Size()-2), nil
}

// Copies source to out, read forward a chunk at a time.
func smtpCopySource(out io.Writer, source BlobSource) error {
	reader := NewBlobReader(source)
	defer reader.Close()
	_, err := io.Copy(out, reader)
	return err
}

// One MIME entity's fields and body made 7-bit (the file header's 7-bit row): body as it is where it may go so, else
// a blob of the re-encoding, nested multiparts done part by part. topLevel is the message itself, whose defaults
// differ from a part's: a message re-encoded gains MIME-Version, and a Content-Type naming UTF-8 where it had none.
func (self *smtpWireBlobs) entity(fields []*smtpWireField, body BlobSource, topLevel bool, depth int) ([]*smtpWireField, BlobSource, error) {
	safe, err := smtpSourceBodySafe(body)
	if err != nil {
		return nil, nil, err
	}
	if safe {
		return fields, body, nil
	}
	if smtpMimeMaxDepth < depth {
		return nil, nil, fmt.Errorf("%w: MIME nests too deep", ErrSmtpAssemble)
	}
	contentType := smtpFieldValue(fields, "Content-Type")
	mediaType, params := "text/plain", map[string]string{}
	if contentType != "" {
		if parsed, parsedParams, err := mime.ParseMediaType(contentType); err == nil {
			mediaType, params = parsed, parsedParams
		}
	}
	if strings.HasPrefix(mediaType, "multipart/") {
		reencoded, err := self.multipart(body, params["boundary"], depth)
		return fields, reencoded, err
	}
	encoding := strings.ToLower(strings.Trim(smtpFieldValue(fields, "Content-Transfer-Encoding"), " \t"))
	if mediaType == "message/rfc822" && (encoding == "" || encoding == "7bit" || encoding == "8bit" || encoding == "binary") {
		reencoded, err := self.enclosed(body, depth)
		if err != nil {
			return nil, nil, err
		}
		return smtpSetField(fields, "Content-Transfer-Encoding", "7bit"), reencoded, nil
	}
	if strings.HasPrefix(mediaType, "message/") {
		return nil, nil, fmt.Errorf("%w: an enclosed message is not 7-bit", ErrSmtpAssemble)
	}
	switch encoding {
	case "", "7bit", "8bit", "binary", "quoted-printable", "base64":
	default:
		return nil, nil, fmt.Errorf("%w: an unknown transfer encoding", ErrSmtpAssemble)
	}
	newEncoding := "base64"
	if strings.HasPrefix(mediaType, "text/") {
		newEncoding = "quoted-printable"
	}
	encoded, err := self.write(func(out io.Writer) error {
		return smtpTranscode(out, encoding, newEncoding, body)
	})
	if err != nil {
		return nil, nil, err
	}
	fields = smtpSetField(fields, "Content-Transfer-Encoding", newEncoding)
	if topLevel {
		if smtpFieldValue(fields, "MIME-Version") == "" {
			fields = smtpSetField(fields, "MIME-Version", "1.0")
		}
		if contentType == "" {
			fields = smtpSetField(fields, "Content-Type", "text/plain; charset=utf-8")
		}
	}
	return fields, encoded, nil
}

// A reader that keeps the first error but its end that reader gave: whose failure a re-encoding met, its source's, its
// decoder's or its writer's.
type smtpErrReader struct {
	reader io.Reader
	err    error
}

// Reads on, keeping the first error that is not the reader's end.
func (self *smtpErrReader) Read(p []byte) (int, error) {
	n, err := self.reader.Read(p)
	if err != nil && err != io.EOF && self.err == nil {
		self.err = err
	}
	return n, err
}

// A reader of a base64 body without its CR, LF, space and tab octets, as the body's decoding always stripped it,
// keeping its source's error for the next read.
type smtpBase64StripReader struct {
	reader *bufio.Reader
	err    error
}

// Reads the body's octets but its CR, LF, space and tab; an error the source gives past some octets is the next read's.
func (self *smtpBase64StripReader) Read(p []byte) (int, error) {
	if self.err != nil {
		return 0, self.err
	}
	n := 0
	for n < len(p) {
		octet, err := self.reader.ReadByte()
		if err != nil {
			self.err = err
			if n == 0 {
				return 0, err
			}
			return n, nil
		}
		if octet == '\r' || octet == '\n' || octet == ' ' || octet == '\t' {
			continue
		}
		p[n] = octet
		n += 1
	}
	return n, nil
}

// body decoded from encoding and written to out encoded as newEncoding: quoted-printable through its writer, base64
// wrapped at smtpEncodedLineMaxLength with CRLF after each line. A body that does not decode is ErrSmtpAssemble; its
// source's or out's failure is their own.
func smtpTranscode(out io.Writer, encoding string, newEncoding string, body BlobSource) error {
	blob := NewBlobReader(body)
	defer blob.Close()
	source := &smtpErrReader{reader: blob}
	var raw io.Reader = source
	switch encoding {
	case "quoted-printable":
		raw = quotedprintable.NewReader(source)
	case "base64":
		raw = base64.NewDecoder(base64.StdEncoding, &smtpBase64StripReader{reader: bufio.NewReaderSize(source, 32*1024)})
	}
	decoded := &smtpErrReader{reader: raw}
	failed := func(err error) error {
		switch {
		case source.err != nil:
			return source.err
		case decoded.err != nil:
			return fmt.Errorf("%w: a %s body does not decode", ErrSmtpAssemble, encoding)
		}
		return err
	}
	if newEncoding == "quoted-printable" {
		writer := quotedprintable.NewWriter(out)
		if _, err := io.Copy(writer, decoded); err != nil {
			return failed(err)
		}
		return writer.Close()
	}
	lines := &smtpLineWrapWriter{out: out, lineLength: smtpEncodedLineMaxLength}
	encoder := base64.NewEncoder(base64.StdEncoding, lines)
	if _, err := io.Copy(encoder, decoded); err != nil {
		return failed(err)
	}
	if err := encoder.Close(); err != nil {
		return err
	}
	return lines.close()
}

// A writer that cuts what it is given into lines of lineLength octets, each ending CRLF, the last as well where it
// holds any.
type smtpLineWrapWriter struct {
	out        io.Writer
	lineLength int
	// octets of the line being written
	column int
}

// Writes p on, a CRLF after each lineLength octets.
func (self *smtpLineWrapWriter) Write(p []byte) (int, error) {
	written := len(p)
	for 0 < len(p) {
		take := min(len(p), self.lineLength-self.column)
		if _, err := self.out.Write(p[:take]); err != nil {
			return 0, err
		}
		self.column += take
		p = p[take:]
		if self.column == self.lineLength {
			if _, err := self.out.Write([]byte("\r\n")); err != nil {
				return 0, err
			}
			self.column = 0
		}
	}
	return written, nil
}

// Ends the last line where it holds any.
func (self *smtpLineWrapWriter) close() error {
	if self.column == 0 {
		return nil
	}
	self.column = 0
	_, err := self.out.Write([]byte("\r\n"))
	return err
}

// One CRLF line of a multipart body as smtpLineScanner reads it: where it starts and ends, its CRLF not among it,
// whether a CRLF ends it, and whether its content, trailing spaces and tabs trimmed, is the delimiter or its close.
type smtpBodyLine struct {
	start     int64
	end       int64
	crlf      bool
	delimiter bool
	close     bool
}

// Reads a CRLF body's lines forward, a line never held whole: of each only what tells a delimiter line.
type smtpLineScanner struct {
	reader    *bufio.Reader
	closer    io.Closer
	delimiter []byte
	close     []byte
	offset    int64
}

// A scanner of body's lines against delimiter.
func newSmtpLineScanner(body BlobSource, delimiter string) *smtpLineScanner {
	reader := NewBlobReader(body)
	return &smtpLineScanner{
		reader:    bufio.NewReaderSize(reader, 32*1024),
		closer:    reader,
		delimiter: []byte(delimiter),
		close:     []byte(delimiter + "--"),
	}
}

// The next line, false at the body's end.
func (self *smtpLineScanner) next() (*smtpBodyLine, bool, error) {
	line := &smtpBodyLine{start: self.offset}
	head := make([]byte, 0, len(self.close)+1)
	// the line's content length less its trailing spaces and tabs
	trimmed := int64(0)
	length := int64(0)
	seen := false
	for {
		chunk, err := self.reader.ReadSlice('\n')
		if 0 < len(chunk) {
			seen = true
		}
		self.offset += int64(len(chunk))
		ended := 0 < len(chunk) && chunk[len(chunk)-1] == '\n'
		content := chunk
		if ended {
			// a CRLF body: its LF follows a CR
			content = chunk[:len(chunk)-1]
			if 0 < len(content) && content[len(content)-1] == '\r' {
				content = content[:len(content)-1]
			}
		}
		if room := cap(head) - len(head); 0 < room {
			head = append(head, content[:min(room, len(content))]...)
		}
		for i := len(content) - 1; 0 <= i; i -= 1 {
			if content[i] != ' ' && content[i] != '\t' {
				trimmed = length + int64(i) + 1
				break
			}
		}
		length += int64(len(content))
		if ended {
			line.end, line.crlf = self.offset-2, true
			break
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == io.EOF {
			if !seen {
				return nil, false, nil
			}
			line.end = self.offset
			break
		}
		if err != nil {
			return nil, false, err
		}
	}
	matches := func(want []byte) bool {
		return trimmed == int64(len(want)) && bytes.HasPrefix(head, want) && !bytes.HasSuffix(want, []byte(" ")) && !bytes.HasSuffix(want, []byte("\t"))
	}
	line.delimiter, line.close = matches(self.delimiter), matches(self.close)
	return line, true, nil
}

// A writer that counts what it writes and keeps its last two octets: whether what a multipart wrote ends CRLF.
type smtpTrackedWriter struct {
	out   io.Writer
	count int64
	last  [2]byte
}

// Writes p on, counting it and keeping its last two octets.
func (self *smtpTrackedWriter) Write(p []byte) (int, error) {
	n, err := self.out.Write(p)
	if 0 < n {
		if 2 <= n {
			self.last = [2]byte{p[n-2], p[n-1]}
		} else {
			self.last = [2]byte{self.last[1], p[0]}
		}
		self.count += int64(n)
	}
	return n, err
}

// A part's header block, at most mailHeaderMaxByteCount, and its body, a view: smtpSplitMessage of the part.
func smtpSplitSource(part BlobSource) ([]byte, BlobSource, error) {
	prefix, err := mailSourcePrefix(part, mailHeaderMaxByteCount+4)
	if err != nil {
		return nil, nil, err
	}
	if bytes.HasPrefix(prefix, []byte("\r\n")) {
		return nil, mailSourceFrom(part, 2), nil
	}
	if index := bytes.Index(prefix, []byte("\r\n\r\n")); 0 <= index {
		return prefix[:index+2], mailSourceFrom(part, int64(index)+4), nil
	}
	if int64(len(prefix)) < part.Size() {
		return nil, nil, fmt.Errorf("%w: a part's header past %d octets", ErrSmtpAssemble, mailHeaderMaxByteCount)
	}
	return prefix, bytes.NewReader(nil), nil
}

// An enclosed message made 7-bit, in a blob, since a message/rfc822 body itself may take no encoding (RFC 2046 §5.2.1):
// its header's text encoded as the message's own is, and its body made 7-bit in its turn (RFC 6152 §3). One already
// 7-bit never comes here and goes byte for byte, its signatures whole.
func (self *smtpWireBlobs) enclosed(message BlobSource, depth int) (BlobSource, error) {
	header, body, err := smtpSplitSource(message)
	if err != nil {
		return nil, err
	}
	fields, err := smtpParseFields(header)
	if err != nil {
		return nil, err
	}
	for index, field := range fields {
		value, err := smtpEncodeFieldValue(field)
		if err != nil {
			return nil, err
		}
		fields[index] = &smtpWireField{name: field.name, value: value}
	}
	fields, body, err = self.entity(fields, body, true, depth+1)
	if err != nil {
		return nil, err
	}
	return self.write(func(out io.Writer) error {
		for _, field := range fields {
			folded, err := smtpFoldLine(field.line())
			if err != nil {
				return err
			}
			if _, err := out.Write(folded); err != nil {
				return err
			}
		}
		if _, err := out.Write([]byte("\r\n")); err != nil {
			return err
		}
		return smtpCopySource(out, body)
	})
}

// A multipart body with each part made 7-bit, in a blob: the boundary, the delimiters and a 7-bit preamble and
// epilogue as they were (RFC 2046 §5.1.1), each part's header written again and its body made 7-bit in its turn.
func (self *smtpWireBlobs) multipart(body BlobSource, boundary string, depth int) (BlobSource, error) {
	if boundary == "" {
		return nil, fmt.Errorf("%w: a multipart body has no boundary", ErrSmtpAssemble)
	}
	return self.write(func(destination io.Writer) error {
		out := &smtpTrackedWriter{out: destination}
		scanner := newSmtpLineScanner(body, "--"+boundary)
		defer scanner.closer.Close()
		partStart := int64(0)
		inPart, closed := false, false
		// the bytes since the last delimiter line, the CRLF before the delimiter that ends them not among them
		flush := func(end int64) error {
			part := BlobSection(body, partStart, max(end-partStart, 0))
			if !inPart {
				safe, err := smtpSourceBodySafe(part)
				if err != nil {
					return err
				}
				if !safe {
					return fmt.Errorf("%w: a multipart preamble is not 7-bit", ErrSmtpAssemble)
				}
				return smtpCopySource(out, part)
			}
			header, partBody, err := smtpSplitSource(part)
			if err != nil {
				return err
			}
			partFields, err := smtpParseFields(header)
			if err != nil {
				return err
			}
			for _, field := range partFields {
				if smtpHeaderValueNeedsEncoding(field.value) {
					return fmt.Errorf("%w: a part's header is not 7-bit", ErrSmtpAssemble)
				}
			}
			partFields, partBody, err = self.entity(partFields, partBody, false, depth+1)
			if err != nil {
				return err
			}
			for _, field := range partFields {
				folded, err := smtpFoldLine(field.line())
				if err != nil {
					return err
				}
				if _, err := out.Write(folded); err != nil {
					return err
				}
			}
			if _, err := out.Write([]byte("\r\n")); err != nil {
				return err
			}
			trimmed, err := smtpSourceTrimCrlf(partBody)
			if err != nil {
				return err
			}
			return smtpCopySource(out, trimmed)
		}
		for !closed {
			line, ok, err := scanner.next()
			if err != nil {
				return err
			}
			if !ok {
				break
			}
			if !line.delimiter && !line.close {
				continue
			}
			end := partStart
			if partStart < line.start {
				end = line.start - 2
			}
			if err := flush(end); err != nil {
				return err
			}
			if out.count != 0 || inPart {
				if _, err := out.Write([]byte("\r\n")); err != nil {
					return err
				}
			}
			delimiter := "--" + boundary
			if line.close {
				delimiter += "--"
			}
			if _, err := out.Write([]byte(delimiter)); err != nil {
				return err
			}
			if line.close {
				closed = true
				if line.crlf {
					// the epilogue, kept as written
					epilogue := mailSourceFrom(body, line.end+2)
					safe, err := smtpSourceBodySafe(epilogue)
					if err != nil {
						return err
					}
					if !safe {
						return fmt.Errorf("%w: a multipart epilogue is not 7-bit", ErrSmtpAssemble)
					}
					if _, err := out.Write([]byte("\r\n")); err != nil {
						return err
					}
					if err := smtpCopySource(out, epilogue); err != nil {
						return err
					}
				}
			} else if _, err := out.Write([]byte("\r\n")); err != nil {
				return err
			}
			inPart = true
			partStart = line.end
			if line.crlf {
				partStart += 2
			}
		}
		if !closed {
			return fmt.Errorf("%w: a multipart body never closes", ErrSmtpAssemble)
		}
		if out.count < 2 || out.last != [2]byte{'\r', '\n'} {
			if _, err := out.Write([]byte("\r\n")); err != nil {
				return err
			}
		}
		return nil
	})
}

// RFC 6376 §3.4.4's relaxed body as a stream: each run of WSP one space, none at a line's end, no empty line at the
// end, and a non-empty body ending in one CRLF. Lines split at CRLF, as the body's are. It also counts the body's
// lines that start with a dot, which DATA's stuffing adds one octet to each of.
type smtpRelaxedBodyWriter struct {
	out io.Writer
	// empty lines waiting on a line with content, written only before one
	pendingEmpty int
	// in the line being read: WSP since the last content, whether any content came, a CR that may start CRLF
	space   bool
	content bool
	cr      bool
	// at a line's start, which the body's first octet is
	lineStart bool
	dotLines  int64
}

// A relaxed body's writer over out, its first octet at a line's start.
func newSmtpRelaxedBodyWriter(out io.Writer) *smtpRelaxedBodyWriter {
	return &smtpRelaxedBodyWriter{out: out, lineStart: true}
}

// Writes p on to out.
func (self *smtpRelaxedBodyWriter) emit(p []byte) error {
	_, err := self.out.Write(p)
	return err
}

// A content octet of the line: what is pending of the line before it, then it.
func (self *smtpRelaxedBodyWriter) contentOctet(octet byte) error {
	if !self.content {
		for ; 0 < self.pendingEmpty; self.pendingEmpty -= 1 {
			if err := self.emit([]byte("\r\n")); err != nil {
				return err
			}
		}
	}
	if self.space {
		if err := self.emit([]byte(" ")); err != nil {
			return err
		}
		self.space = false
	}
	self.content = true
	return self.emit([]byte{octet})
}

// A line's end: its CRLF where it held content, else one more empty line pending.
func (self *smtpRelaxedBodyWriter) endLine() error {
	if self.content {
		if err := self.emit([]byte("\r\n")); err != nil {
			return err
		}
	} else {
		self.pendingEmpty += 1
	}
	self.space, self.content = false, false
	return nil
}

// Takes the body an octet at a time, a CR held until the octet after it says whether it starts CRLF.
func (self *smtpRelaxedBodyWriter) Write(p []byte) (int, error) {
	for _, octet := range p {
		if self.lineStart {
			self.lineStart = false
			if octet == '.' {
				self.dotLines += 1
			}
		}
		if self.cr {
			self.cr = false
			if octet == '\n' {
				if err := self.endLine(); err != nil {
					return 0, err
				}
				self.lineStart = true
				continue
			}
			// a CR that starts no CRLF is the line's own
			if err := self.contentOctet('\r'); err != nil {
				return 0, err
			}
		}
		switch octet {
		case '\r':
			self.cr = true
		case ' ', '\t':
			self.space = true
		default:
			if err := self.contentOctet(octet); err != nil {
				return 0, err
			}
		}
	}
	return len(p), nil
}

// The body's end: a last line that no CRLF ends is a line as any other, and empty lines after the last content go.
func (self *smtpRelaxedBodyWriter) close() error {
	if self.cr {
		self.cr = false
		if err := self.contentOctet('\r'); err != nil {
			return err
		}
	}
	if self.content {
		return self.endLine()
	}
	return nil
}

// RFC 6376 §3.4.4 over a CRLF body whole, through the stream's writer.
func smtpDkimRelaxedBody(body []byte) []byte {
	out := &bytes.Buffer{}
	relaxed := newSmtpRelaxedBodyWriter(out)
	relaxed.Write(body)
	relaxed.close()
	return out.Bytes()
}

// The relaxed body's SHA-256, base64, and the count of body lines a DATA transaction stuffs, in one pass over body.
func smtpBodyDigest(body BlobSource) (string, int64, error) {
	hash := sha256.New()
	relaxed := newSmtpRelaxedBodyWriter(hash)
	if err := smtpCopySource(relaxed, body); err != nil {
		return "", 0, err
	}
	if err := relaxed.close(); err != nil {
		return "", 0, err
	}
	return base64.StdEncoding.EncodeToString(hash.Sum(nil)), relaxed.dotLines, nil
}
