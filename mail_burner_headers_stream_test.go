//go:build !ios_extension

// BURNER's rules as a stream (MailBurnerHeaders.ApplyTo; R-EVS-14, owner decision 815) against the rules as they were
// applied to a message whole before they streamed, kept here as the reference: messages made at random from what a
// burner's reply or forward carries (multiparts nested, line ends CRLF, bare LF and mixed, delimiters with trailing
// spaces and tabs or near misses, parts with no header end or a header line with no name, preambles and epilogues,
// a close delimiter missing), each made by both and compared byte for byte, a refusal by both or by neither. A body
// written to the stream in pieces of every size says what it says written whole. Pure, on every leg the vectors run.

package sidecar

import (
	"bytes"
	"fmt"
	mathrand "math/rand/v2"
	"mime"
	"strings"
	"testing"
	"time"
)

// An entity's header taken apart at its end: its fields, the line end it uses, and its body.
func testBurnerWholeSplit(entity []byte, maxByteCount int) ([]*mailBurnerField, []byte, []byte, error) {
	// the line end the entity's first line uses, CRLF as RFC 5322 has it or a client's bare LF
	lineEnd := []byte("\r\n")
	if first := bytes.IndexByte(entity, '\n'); 0 <= first && (first == 0 || entity[first-1] != '\r') {
		lineEnd = []byte("\n")
	}
	if bytes.HasPrefix(entity, lineEnd) {
		// an entity with an empty header
		return []*mailBurnerField{}, lineEnd, entity[len(lineEnd):], nil
	}
	headerEnd := bytes.Index(entity, append(bytes.Clone(lineEnd), lineEnd...))
	if headerEnd < 0 {
		return nil, nil, nil, fmt.Errorf("%w: no header end", ErrMailBurnerHeaders)
	}
	if maxByteCount < headerEnd {
		return nil, nil, nil, fmt.Errorf("%w: a header past its bound", ErrMailBurnerHeaders)
	}
	header := entity[:headerEnd+len(lineEnd)]
	body := entity[headerEnd+2*len(lineEnd):]
	fields := []*mailBurnerField{}
	for 0 < len(header) {
		line := header
		if index := bytes.Index(header, lineEnd); 0 <= index {
			line = header[:index+len(lineEnd)]
		}
		header = header[len(line):]
		if 0 < len(fields) && (line[0] == ' ' || line[0] == '\t') {
			fields[len(fields)-1].raw = append(fields[len(fields)-1].raw, line...)
			continue
		}
		name, _, found := bytes.Cut(line, []byte(":"))
		if !found {
			return nil, nil, nil, fmt.Errorf("%w: a header line with no name", ErrMailBurnerHeaders)
		}
		fields = append(fields, &mailBurnerField{name: strings.ToLower(strings.TrimSpace(string(name))), raw: bytes.Clone(line)})
	}
	return fields, lineEnd, body, nil
}

// The state of one application: the boundaries drawn so far and the parts met.
type testBurnerWholeApply struct {
	settings  *MailBurnerHeadersSettings
	args      *MailBurnerHeadersArgs
	drawn     int
	partCount int
}

// The next boundary.
func (self *testBurnerWholeApply) boundary() string {
	index := self.drawn
	self.drawn += 1
	if self.args.Boundary != nil {
		return self.args.Boundary(index)
	}
	random := NewEvsRandomToken()
	return "b" + mailBinaryName(random[:])
}

// Applies the rules to message (see the file header), answering the message as it is to leave.
func testBurnerWholeApplyOf(self *MailBurnerHeaders, message []byte, args *MailBurnerHeadersArgs) ([]byte, error) {
	if args == nil || args.MessageId == "" || strings.ContainsAny(args.MessageId, "<>\r\n \t") {
		return nil, fmt.Errorf("%w: no message id", ErrMailBurnerHeaders)
	}
	apply := &testBurnerWholeApply{settings: self.settings, args: args}
	fields, lineEnd, body, err := testBurnerWholeSplit(message, self.settings.HeaderMaxByteCount)
	if err != nil {
		return nil, err
	}
	// the header's lines in order, the Content-Type's slot filled once its body is done
	lines := [][]byte{}
	contentTypeSlot := -1
	sawDate, sawMessageId := false, false
	var contentType *mailBurnerField
	for _, field := range fields {
		switch {
		case mailBurnerStripped(field.name):
			continue
		case field.name == "date":
			if sawDate {
				continue
			}
			sawDate = true
			lines = append(lines, append([]byte("Date: "+mailBurnerDate(field.value(), args.Now)), lineEnd...))
		case field.name == "message-id":
			if sawMessageId {
				continue
			}
			sawMessageId = true
			lines = append(lines, append([]byte("Message-ID: <"+args.MessageId+">"), lineEnd...))
		case field.name == "content-type" && contentType == nil:
			contentType = field
			contentTypeSlot = len(lines)
			lines = append(lines, nil)
		default:
			lines = append(lines, field.raw)
		}
	}
	if !sawDate {
		lines = append(lines, append([]byte("Date: "+mailBurnerDate("", args.Now)), lineEnd...))
	}
	if !sawMessageId {
		lines = append(lines, append([]byte("Message-ID: <"+args.MessageId+">"), lineEnd...))
	}
	contentTypeLine, newBody, err := apply.entityWhole(contentType, lineEnd, body, 0)
	if err != nil {
		return nil, err
	}
	if 0 <= contentTypeSlot {
		lines[contentTypeSlot] = contentTypeLine
	}
	result := bytes.Join(lines, nil)
	result = append(result, lineEnd...)
	return append(result, newBody...), nil
}

// An entity's Content-Type field and body with its boundaries regenerated: a multipart's boundary drawn anew, each
// delimiter line rewritten and each part done the same, depth deep. A field that is no multipart is kept as written.
func (self *testBurnerWholeApply) entityWhole(contentType *mailBurnerField, lineEnd []byte, body []byte, depth int) ([]byte, []byte, error) {
	if contentType == nil {
		return nil, body, nil
	}
	mediaType, params, err := mime.ParseMediaType(contentType.value())
	if err != nil || !strings.HasPrefix(mediaType, "multipart/") || params["boundary"] == "" {
		return contentType.raw, body, nil
	}
	if self.settings.PartMaxDepth <= depth {
		return nil, nil, fmt.Errorf("%w: parts nested past their bound", ErrMailBurnerHeaders)
	}
	oldBoundary := params["boundary"]
	newBoundary := self.boundary()
	params["boundary"] = newBoundary
	formatted := mime.FormatMediaType(mediaType, params)
	if formatted == "" {
		return nil, nil, fmt.Errorf("%w: a content type that does not format", ErrMailBurnerHeaders)
	}
	field := append([]byte("Content-Type: "+formatted), lineEnd...)

	// the body: preamble, then each part between delimiter lines, then the close and the epilogue
	delimiter := []byte("--" + oldBoundary)
	out := &bytes.Buffer{}
	rest := body
	var part []byte
	inPart := false
	closed := false
	flush := func() error {
		if !inPart {
			return nil
		}
		self.partCount += 1
		if self.settings.PartMaxCount < self.partCount {
			return fmt.Errorf("%w: parts past their bound", ErrMailBurnerHeaders)
		}
		done, err := self.partWhole(part, lineEnd, depth)
		if err != nil {
			return err
		}
		out.Write(done)
		return nil
	}
	for 0 < len(rest) && !closed {
		line := rest
		if index := bytes.Index(rest, lineEnd); 0 <= index {
			line = rest[:index+len(lineEnd)]
		}
		rest = rest[len(line):]
		content := bytes.TrimRight(line, "\r\n")
		trimmed := bytes.TrimRight(content, " \t")
		switch {
		case bytes.Equal(trimmed, delimiter):
			if err := flush(); err != nil {
				return nil, nil, err
			}
			out.WriteString("--" + newBoundary)
			out.Write(line[len(content):])
			inPart, part = true, nil
		case bytes.Equal(trimmed, append(bytes.Clone(delimiter), '-', '-')):
			if err := flush(); err != nil {
				return nil, nil, err
			}
			out.WriteString("--" + newBoundary + "--")
			out.Write(line[len(content):])
			inPart, closed = false, true
		case inPart:
			part = append(part, line...)
		default:
			// the preamble, kept
			out.Write(line)
		}
	}
	if !closed {
		return nil, nil, fmt.Errorf("%w: a multipart with no closing delimiter", ErrMailBurnerHeaders)
	}
	// the epilogue, kept
	out.Write(rest)
	return field, out.Bytes(), nil
}

// One part of a multipart, its header kept and its own Content-Type's boundaries regenerated. The line end before the
// next delimiter belongs to the delimiter (RFC 2046 §5.1.1), and stays where it was.
func (self *testBurnerWholeApply) partWhole(part []byte, lineEnd []byte, depth int) ([]byte, error) {
	fields, partLineEnd, body, err := testBurnerWholeSplit(part, self.settings.HeaderMaxByteCount)
	if err != nil {
		// a part with no header end is body alone
		return part, nil
	}
	lines := [][]byte{}
	contentTypeSlot := -1
	var contentType *mailBurnerField
	for _, field := range fields {
		if field.name == "content-type" && contentType == nil {
			contentType = field
			contentTypeSlot = len(lines)
			lines = append(lines, nil)
			continue
		}
		lines = append(lines, field.raw)
	}
	contentTypeLine, newBody, err := self.entityWhole(contentType, partLineEnd, body, depth+1)
	if err != nil {
		return nil, err
	}
	if 0 <= contentTypeSlot {
		lines[contentTypeSlot] = contentTypeLine
	}
	result := bytes.Join(lines, nil)
	result = append(result, partLineEnd...)
	return append(result, newBody...), nil
}

// A message's text at random: words, spaces and tabs, dashes and dots, and now and then a lone CR.
func testBurnerRandomText(random *mathrand.Rand) string {
	words := []string{"order", "Thanks", "-", "--", ".", "x", "\t", " ", "  ", "a\rb", "=", "--XYZ", "--XY", "--XYZ-"}
	text := strings.Builder{}
	for range random.IntN(6) {
		text.WriteString(words[random.IntN(len(words))])
		if random.IntN(3) == 0 {
			text.WriteString(" ")
		}
	}
	return text.String()
}

// A line end: lineEnd mostly, and now and then another a client might write.
func testBurnerRandomLineEnd(random *mathrand.Rand, lineEnd string) string {
	if random.IntN(12) != 0 {
		return lineEnd
	}
	return []string{"\r\n", "\n", "\r\r\n", " \r\n", "\t\n"}[random.IntN(5)]
}

// A multipart body at random under boundary, its parts nested up to depth, each nested boundary taken from next.
func testBurnerRandomMultipart(random *mathrand.Rand, boundary string, lineEnd string, depth int, next *int) string {
	body := strings.Builder{}
	end := func() string { return testBurnerRandomLineEnd(random, lineEnd) }
	for range random.IntN(3) {
		body.WriteString(testBurnerRandomText(random) + end())
	}
	for range 1 + random.IntN(4) {
		body.WriteString("--" + boundary + []string{"", " ", "\t", " \t "}[random.IntN(4)] + end())
		switch random.IntN(6) {
		case 0:
			// a part with no header end
			body.WriteString(testBurnerRandomText(random) + end())
			continue
		case 1:
			// a header line with no name
			body.WriteString("no name here" + end() + end())
		case 2:
			if depth < 3 {
				*next += 1
				nested := fmt.Sprintf("N%d", *next)
				body.WriteString("Content-Type: multipart/alternative; boundary=\"" + nested + "\"" + lineEnd + lineEnd)
				body.WriteString(testBurnerRandomMultipart(random, nested, lineEnd, depth+1, next))
				continue
			}
			fallthrough
		default:
			body.WriteString("Content-Type: text/plain; charset=utf-8" + lineEnd)
			if random.IntN(2) == 0 {
				body.WriteString("Content-Disposition: inline" + lineEnd + " continued" + lineEnd)
			}
			body.WriteString(lineEnd)
		}
		for range random.IntN(4) {
			body.WriteString(testBurnerRandomText(random) + end())
		}
	}
	if random.IntN(10) != 0 {
		body.WriteString("--" + boundary + "--" + []string{"", " ", "\t"}[random.IntN(3)])
		if random.IntN(5) != 0 {
			body.WriteString(end())
			for range random.IntN(3) {
				body.WriteString(testBurnerRandomText(random) + end())
			}
		}
	}
	return body.String()
}

// A message at random, as a burner's client might write one.
func testBurnerRandomMessage(random *mathrand.Rand) []byte {
	lineEnd := []string{"\r\n", "\n"}[random.IntN(2)]
	message := strings.Builder{}
	message.WriteString("Received: from laptop" + lineEnd + "\tby mx" + lineEnd)
	message.WriteString("From: shop@otter.acme.root.example" + lineEnd)
	if random.IntN(2) == 0 {
		message.WriteString("Date: Wed, 02 Dec 2026 09:30:12 +0100" + lineEnd)
	}
	if random.IntN(2) == 0 {
		message.WriteString("Message-ID: <x@laptop.example>" + lineEnd)
	}
	message.WriteString("X-Mailer: Example" + lineEnd)
	next := 0
	switch random.IntN(4) {
	case 0:
		message.WriteString("Content-Type: text/plain" + lineEnd + lineEnd + testBurnerRandomText(random) + lineEnd)
	default:
		message.WriteString("Content-Type: multipart/mixed; boundary=\"XYZ\"" + lineEnd + lineEnd)
		message.WriteString(testBurnerRandomMultipart(random, "XYZ", lineEnd, 0, &next))
	}
	return []byte(message.String())
}

// What a send's rules name: a fixed id, time and boundaries, so two applications draw the same.
func testBurnerStreamArgs() *MailBurnerHeadersArgs {
	return &MailBurnerHeadersArgs{
		MessageId: "m1@otter.acme.root.example",
		Now:       time.UnixMilli(1796169600000),
		Boundary:  func(index int) string { return fmt.Sprintf("b%d", index) },
	}
}

// The stream makes what the rules applied whole made of thousands of messages at random, refusing what they refused,
// under the default bounds and under bounds small enough to bite.
func TestMailBurnerHeadersStreamMatchesTheWholeRules(t *testing.T) {
	random := mathrand.New(mathrand.NewPCG(815, 3))
	narrow := &MailBurnerHeadersSettings{HeaderMaxByteCount: 96, PartMaxDepth: 2, PartMaxCount: 5}
	for index := range 4000 {
		message := testBurnerRandomMessage(random)
		for _, rules := range []*MailBurnerHeaders{NewMailBurnerHeaders(nil), NewMailBurnerHeaders(narrow)} {
			want, wantErr := testBurnerWholeApplyOf(rules, message, testBurnerStreamArgs())
			got, gotErr := rules.Apply(message, testBurnerStreamArgs())
			if (wantErr == nil) != (gotErr == nil) || !bytes.Equal(want, got) {
				t.Fatalf("message %d under %+v: whole %v, stream %v\n%q\nwhole  %q\nstream %q", index, rules.settings, wantErr, gotErr, message, want, got)
			}
		}
	}
}

// A multipart body written in pieces of every size, cut at every offset, says what it says written whole.
func TestMailBurnerHeadersStreamCutsAnywhere(t *testing.T) {
	random := mathrand.New(mathrand.NewPCG(815, 4))
	run := func(body []byte, lineEnd string, cuts []int) ([]byte, error) {
		apply := &mailBurnerApply{settings: DefaultMailBurnerHeadersSettings(), args: testBurnerStreamArgs()}
		out := &bytes.Buffer{}
		contentType := &mailBurnerField{name: "content-type", raw: []byte("Content-Type: multipart/mixed; boundary=\"XYZ\"" + lineEnd)}
		_, writer, err := apply.entity(contentType, []byte(lineEnd), out, 0)
		if err != nil {
			return nil, err
		}
		at := 0
		for _, cut := range append(cuts, len(body)) {
			if _, err := writer.Write(body[at:cut]); err != nil {
				return out.Bytes(), err
			}
			at = cut
		}
		return out.Bytes(), writer.end()
	}
	for index := range 300 {
		lineEnd := []string{"\r\n", "\n"}[random.IntN(2)]
		next := 0
		body := []byte(testBurnerRandomMultipart(random, "XYZ", lineEnd, 0, &next))
		want, wantErr := run(body, lineEnd, nil)
		for cut := range len(body) {
			got, gotErr := run(body, lineEnd, []int{cut})
			if (wantErr == nil) != (gotErr == nil) || (wantErr == nil && !bytes.Equal(want, got)) {
				t.Fatalf("body %d cut at %d: whole %v, cut %v\n%q\nwhole %q\ncut   %q", index, cut, wantErr, gotErr, body, want, got)
			}
		}
		cuts := []int{}
		for at := 0; at < len(body); at += 1 + random.IntN(5) {
			cuts = append(cuts, at)
		}
		got, gotErr := run(body, lineEnd, cuts)
		if (wantErr == nil) != (gotErr == nil) || (wantErr == nil && !bytes.Equal(want, got)) {
			t.Fatalf("body %d in small pieces: whole %v, pieces %v\n%q", index, wantErr, gotErr, body)
		}
	}
}
