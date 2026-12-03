//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// FETCH's answers from a message in a blob (R-EVS-14, owner decision 815): what go-imap's imapserver.ExtractEnvelope,
// ExtractBodyStructure and ExtractBodySection make of a message's bytes, made from a blob read at offsets, so a FETCH
// of a 50 MiB message never holds it whole. go-imap's own helpers take a message whole: ExtractBodySection builds
// each section in a buffer, and ExtractBodyStructure reads each leaf part whole to count it.
//
//	envelope   the header alone, at most mailHeaderMaxByteCount, parsed as imapserver's caller parses it
//	structure  imapserver's walk, each leaf counted, its bytes and its lines, as it passes, never read into memory,
//	           and an enclosed message's own structure read from it as it passes
//	section    BODY[] and RFC822, the message's header as go-message writes it again ahead of its body in place, its
//	           size known before a byte is written; any other section made twice, once to count it and once to write
//	           it, as ExtractBodySection makes it, part by part, its partial window held to as it passes
//
// A message whose header runs past mailHeaderMaxByteCount answers no envelope and an empty section or structure, where
// go-imap would hold its header whole. On the session's legs.

package sidecar

import (
	"bufio"
	"bytes"
	"io"
	"strings"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	gomessage "github.com/emersion/go-message"
	gomessagetextproto "github.com/emersion/go-message/textproto"
)

// A reader that counts what passes through it: its bytes and its LFs.
type mailImapCounter struct {
	reader io.Reader
	bytes  int64
	lines  int64
}

// Reads on, counting.
func (self *mailImapCounter) Read(p []byte) (int, error) {
	n, err := self.reader.Read(p)
	self.bytes += int64(n)
	self.lines += int64(bytes.Count(p[:n], []byte("\n")))
	return n, err
}

// message's header as go-message reads it, through a reader of message's own that the caller closes: the header,
// the reader its body follows in, the offset that body starts at, and ReadHeader's error, which go-imap's helpers
// each judge their own way. A nil reader where the header runs past mailHeaderMaxByteCount, which is never read.
func mailImapReadHeader(message BlobSource) (gomessagetextproto.Header, *bufio.Reader, *BlobReader, int64, error) {
	if _, _, _, err := mailSourceHeader(message); err != nil {
		return gomessagetextproto.Header{}, nil, nil, 0, err
	}
	reader := NewBlobReader(message)
	counter := &mailImapCounter{reader: reader}
	buffered := bufio.NewReader(counter)
	header, err := gomessagetextproto.ReadHeader(buffered)
	return header, buffered, reader, counter.bytes - int64(buffered.Buffered()), err
}

// The envelope of message's header, false where its header cannot be read within its bound.
func mailImapEnvelope(message BlobSource) (*imap.Envelope, bool) {
	header := mailHeaderReader(message)
	defer header.Close()
	parsed, err := gomessagetextproto.ReadHeader(bufio.NewReader(header))
	if err != nil {
		return nil, false
	}
	return imapserver.ExtractEnvelope(parsed), true
}

// imapserver.ExtractBodyStructure of message, read forward once: a header that does not parse taken as far as it
// parsed, as go-imap's takes it.
func mailImapBodyStructure(message BlobSource) imap.BodyStructure {
	header, body, reader, _, _ := mailImapReadHeader(message)
	if reader == nil {
		return mailImapEntityStructure(gomessagetextproto.Header{}, bytes.NewReader(nil))
	}
	defer reader.Close()
	return mailImapEntityStructure(header, body)
}

// imapserver's extractBodyStructure of the entity whose header is rawHeader and whose body body reads, each leaf
// counted as it passes rather than read whole.
func mailImapEntityStructure(rawHeader gomessagetextproto.Header, body io.Reader) imap.BodyStructure {
	header := gomessage.Header{Header: rawHeader}
	mediaType, typeParams, _ := header.ContentType()
	primaryType, subType, _ := strings.Cut(mediaType, "/")
	if primaryType == "multipart" {
		structure := &imap.BodyStructureMultiPart{Subtype: subType}
		parts := gomessagetextproto.NewMultipartReader(body, typeParams["boundary"])
		for {
			part, _ := parts.NextPart()
			if part == nil {
				break
			}
			structure.Children = append(structure.Children, mailImapEntityStructure(part.Header, part))
		}
		structure.Extended = &imap.BodyStructureMultiPartExt{
			Params:      typeParams,
			Disposition: mailImapContentDisposition(header),
			Language:    mailImapContentLanguage(header),
			Location:    header.Get("Content-Location"),
		}
		return structure
	}
	counter := &mailImapCounter{reader: body}
	structure := &imap.BodyStructureSinglePart{
		Type:        primaryType,
		Subtype:     subType,
		Params:      typeParams,
		ID:          header.Get("Content-Id"),
		Description: header.Get("Content-Description"),
		Encoding:    header.Get("Content-Transfer-Encoding"),
	}
	var enclosed *imap.BodyStructureMessageRFC822
	if mediaType == "message/rfc822" || mediaType == "message/global" {
		buffered := bufio.NewReader(counter)
		childHeader, _ := gomessagetextproto.ReadHeader(buffered)
		enclosed = &imap.BodyStructureMessageRFC822{
			Envelope:      imapserver.ExtractEnvelope(childHeader),
			BodyStructure: mailImapEntityStructure(childHeader, buffered),
		}
		io.Copy(io.Discard, buffered)
	} else {
		io.Copy(io.Discard, counter)
	}
	structure.Size = uint32(counter.bytes)
	if enclosed != nil {
		enclosed.NumLines = counter.lines
		structure.MessageRFC822 = enclosed
	}
	if primaryType == "text" {
		structure.Text = &imap.BodyStructureText{NumLines: counter.lines}
	}
	structure.Extended = &imap.BodyStructureSinglePartExt{
		Disposition: mailImapContentDisposition(header),
		Language:    mailImapContentLanguage(header),
		Location:    header.Get("Content-Location"),
	}
	return structure
}

// imapserver's getContentDisposition.
func mailImapContentDisposition(header gomessage.Header) *imap.BodyStructureDisposition {
	disposition, params, _ := header.ContentDisposition()
	if disposition == "" {
		return nil
	}
	return &imap.BodyStructureDisposition{Value: disposition, Params: params}
}

// imapserver's getContentLanguage.
func mailImapContentLanguage(header gomessage.Header) []string {
	value := header.Get("Content-Language")
	if value == "" {
		return nil
	}
	languages := strings.Split(value, ",")
	for i, language := range languages {
		languages[i] = strings.TrimSpace(language)
	}
	return languages
}

// imapserver's findMessagePart over a stream: the part partPath names, its header and a reader of its body, nil
// where there is none.
func mailImapFindPart(header gomessagetextproto.Header, body io.Reader, partPath []int) (string, gomessagetextproto.Header, io.Reader) {
	// the first part of a message that is no multipart is the message itself
	message := gomessage.Header{Header: header}
	mediaType, _, _ := message.ContentType()
	if !strings.HasPrefix(mediaType, "multipart/") && 0 < len(partPath) && partPath[0] == 1 {
		partPath = partPath[1:]
	}
	parentMediaType := ""
	for _, partNumber := range partPath {
		header, body = mailImapOpenPart(header, body, parentMediaType)
		entity := gomessage.Header{Header: header}
		mediaType, typeParams, _ := entity.ContentType()
		if !strings.HasPrefix(mediaType, "multipart/") {
			if partNumber != 1 {
				return "", gomessagetextproto.Header{}, nil
			}
			continue
		}
		parts := gomessagetextproto.NewMultipartReader(body, typeParams["boundary"])
		found := false
		for number := 1; number <= partNumber; number += 1 {
			part, err := parts.NextPart()
			if err != nil {
				return "", gomessagetextproto.Header{}, nil
			}
			if number == partNumber {
				parentMediaType, header, body, found = mediaType, part.Header, part, true
			}
		}
		if !found {
			return "", gomessagetextproto.Header{}, nil
		}
	}
	return parentMediaType, header, body
}

// imapserver's openMessagePart: an enclosed message's own header and body, or the entity as it is.
func mailImapOpenPart(header gomessagetextproto.Header, body io.Reader, parentMediaType string) (gomessagetextproto.Header, io.Reader) {
	message := gomessage.Header{Header: header}
	mediaType, _, _ := message.ContentType()
	if !message.Has("Content-Type") && parentMediaType == "multipart/digest" {
		mediaType = "message/rfc822"
	}
	if mediaType == "message/rfc822" || mediaType == "message/global" {
		buffered := bufio.NewReader(body)
		header, _ = gomessagetextproto.ReadHeader(buffered)
		return header, buffered
	}
	return header, body
}

// Whether item asks for the message whole, its header and body as they stand: BODY[] or RFC822, partial or not.
func mailImapWholeSection(item *imap.FetchItemBodySection) bool {
	return len(item.Part) == 0 && item.Specifier == imap.PartSpecifierNone && len(item.HeaderFields) == 0 && len(item.HeaderFieldsNot) == 0
}

// imapserver.ExtractBodySection of message, unwindowed, written to out as it is made: nothing where go-imap's makes
// nothing. A failed write ends it; the section's own faults, as go-imap's, end it quietly.
func mailImapWriteSection(out io.Writer, message BlobSource, item *imap.FetchItemBodySection) error {
	header, buffered, reader, _, err := mailImapReadHeader(message)
	if reader != nil {
		defer reader.Close()
	}
	if err != nil {
		return nil
	}
	var body io.Reader = buffered
	parentMediaType, header, body := mailImapFindPart(header, body, item.Part)
	if body == nil {
		return nil
	}
	if 0 < len(item.Part) {
		switch item.Specifier {
		case imap.PartSpecifierHeader, imap.PartSpecifierText:
			header, body = mailImapOpenPart(header, body, parentMediaType)
		}
	}
	if 0 < len(item.HeaderFields) {
		keep := map[string]struct{}{}
		for _, name := range item.HeaderFields {
			keep[strings.ToLower(name)] = struct{}{}
		}
		for field := header.Fields(); field.Next(); {
			if _, ok := keep[strings.ToLower(field.Key())]; !ok {
				field.Del()
			}
		}
	}
	for _, name := range item.HeaderFieldsNot {
		header.Del(name)
	}
	writeHeader := true
	switch item.Specifier {
	case imap.PartSpecifierNone:
		writeHeader = len(item.Part) == 0
	case imap.PartSpecifierText:
		writeHeader = false
	}
	sink := &mailImapSectionSink{out: out}
	if writeHeader {
		if gomessagetextproto.WriteHeader(sink, header) != nil {
			return sink.err
		}
	}
	switch item.Specifier {
	case imap.PartSpecifierNone, imap.PartSpecifierText:
		io.Copy(sink, body)
	}
	return sink.err
}

// A section's writer that keeps the first error of out apart from the section's own, which go-imap's ends quietly.
type mailImapSectionSink struct {
	out io.Writer
	err error
}

// Writes p on to out, keeping out's first error.
func (self *mailImapSectionSink) Write(p []byte) (int, error) {
	if self.err != nil {
		return 0, self.err
	}
	n, err := self.out.Write(p)
	if err != nil {
		self.err = err
	}
	return n, err
}

// A writer of the window [offset, offset+size) of what it is given, size negative for the rest: a partial FETCH's.
type mailImapWindowWriter struct {
	out    io.Writer
	offset int64
	size   int64
	// how far into what it was given it is
	at int64
}

// Writes on the part of p within the window.
func (self *mailImapWindowWriter) Write(p []byte) (int, error) {
	start, end := self.at, self.at+int64(len(p))
	self.at = end
	from := max(start, self.offset)
	to := end
	if 0 <= self.size {
		to = min(to, self.offset+self.size)
	}
	if to <= from {
		return len(p), nil
	}
	if _, err := self.out.Write(p[from-start : to-start]); err != nil {
		return 0, err
	}
	return len(p), nil
}

// The window a partial FETCH takes of a section of byteCount bytes, as go-imap's extractPartial cuts it: its offset
// and length, nothing past the end.
func mailImapPartialWindow(byteCount int64, partial *imap.SectionPartial) (int64, int64) {
	if partial == nil {
		return 0, byteCount
	}
	if byteCount < partial.Offset {
		return 0, 0
	}
	length := byteCount - partial.Offset
	if 0 <= partial.Size && partial.Size < length {
		length = partial.Size
	}
	return partial.Offset, length
}

// Writes item's section of message to response as BODY[...] answers it, its size known before a byte goes: the whole
// message from its header written again and its body in place, any other section counted first and then written.
func mailImapFetchSection(response *imapserver.FetchResponseWriter, message BlobSource, item *imap.FetchItemBodySection) error {
	var section BlobSource
	if mailImapWholeSection(item) {
		header, _, reader, bodyAt, err := mailImapReadHeader(message)
		if reader != nil {
			reader.Close()
		}
		written := &bytes.Buffer{}
		if err == nil && gomessagetextproto.WriteHeader(written, header) == nil {
			section = BlobConcat(bytes.NewReader(written.Bytes()), mailSourceFrom(message, bodyAt))
		} else {
			section = bytes.NewReader(nil)
		}
	}
	if section != nil {
		offset, length := mailImapPartialWindow(section.Size(), item.Partial)
		writer := response.WriteBodySection(item, length)
		reader := NewBlobReader(BlobSection(section, offset, length))
		_, err := io.Copy(writer, reader)
		reader.Close()
		if closeErr := writer.Close(); err == nil {
			err = closeErr
		}
		return err
	}
	counter := &mailImapWindowWriter{out: io.Discard, size: -1}
	if err := mailImapWriteSection(counter, message, item); err != nil {
		return err
	}
	offset, length := mailImapPartialWindow(counter.at, item.Partial)
	writer := response.WriteBodySection(item, length)
	err := mailImapWriteSection(&mailImapWindowWriter{out: writer, offset: offset, size: length}, message, item)
	if closeErr := writer.Close(); err == nil {
		err = closeErr
	}
	return err
}
