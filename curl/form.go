package curl

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
)

// One field of a form, or several that belong together.
type formPart struct {
	name        string
	hasName     bool
	fileName    string
	hasFileName bool
	contentType string
	encoder     string
	headers     []string
	// What it holds: data, the file of a name, or parts of its own.
	data     []byte
	file     string
	isFile   bool
	parts    []*formPart
	hasParts bool
	parent   *formPart
	boundary string
}

const boundaryLetters = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// A line that no field can hold, but by a guess of 22 letters.
func newBoundary() string {
	drawn := make([]byte, 22)
	_, _ = rand.Read(drawn)
	for i, b := range drawn {
		drawn[i] = boundaryLetters[int(b)%len(boundaryLetters)]
	}
	return strings.Repeat("-", 24) + string(drawn)
}

func newFormGroup(parent *formPart) *formPart {
	return &formPart{hasParts: true, parent: parent, boundary: newBoundary()}
}

func (self *formPart) add(part *formPart) *formPart {
	part.parent = self
	self.parts = append(self.parts, part)
	return part
}

// What stands after a field's value, each at its ;name=.
type formWords struct {
	value       string
	contentType string
	fileName    string
	hasFileName bool
	encoder     string
	headers     []string
	// What ended it: 0 for the text's end, or the letter that parts files.
	end byte
}

// -F's name=value, with name=@file, name=<file, several files with commas, name=( and =) around a group.
func (self *run) addForm(ctx context.Context, operation *operation, text string, isPlain bool) error {
	if operation.form == nil {
		operation.form = newFormGroup(nil)
		operation.formPlace = operation.form
	}
	place := operation.formPlace
	name, value, ok := strings.Cut(text, "=")
	if !ok {
		self.warn("Illegally formatted input field")
		return errBadUse
	}
	setName := func(part *formPart) { part.name, part.hasName = name, name != "" }
	if isPlain {
		setName(place.add(&formPart{data: []byte(value)}))
		return nil
	}
	reader := &formReader{run: self, ctx: ctx, text: value}
	switch {
	case strings.HasPrefix(value, "("):
		words, err := reader.read(0, "type headers")
		if err != nil {
			return err
		}
		group := newFormGroup(place)
		group.contentType, group.headers = words.contentType, words.headers
		setName(place.add(group))
		operation.formPlace = group
	case value == ")" && name == "":
		if place.parent == nil {
			self.warn("no multipart to terminate")
			return errBadUse
		}
		operation.formPlace = place.parent
	case strings.HasPrefix(value, "@"):
		files := []*formPart{}
		for {
			reader.at++
			words, err := reader.read(',', "type filename encoder headers")
			if err != nil {
				return err
			}
			part, err := self.formFile(ctx, words, true)
			if err != nil {
				return err
			}
			files = append(files, part)
			if words.end == 0 {
				break
			}
		}
		if len(files) == 1 {
			setName(place.add(files[0]))
			break
		}
		group := place.add(newFormGroup(place))
		for _, part := range files {
			group.add(part)
		}
		setName(group)
	case strings.HasPrefix(value, "<"):
		reader.at++
		words, err := reader.read(0, "type encoder headers")
		if err != nil {
			return err
		}
		part, err := self.formFile(ctx, words, false)
		if err != nil {
			return err
		}
		setName(place.add(part))
	default:
		words, err := reader.read(0, "type filename encoder headers")
		if err != nil {
			return err
		}
		part := &formPart{data: []byte(words.value)}
		part.take(words)
		setName(place.add(part))
	}
	return nil
}

func (self *formPart) take(words *formWords) {
	self.contentType, self.encoder, self.headers = words.contentType, words.encoder, words.headers
	if words.hasFileName {
		self.fileName, self.hasFileName = words.fileName, true
	}
}

// A field that holds a file. isNamed says that the server is told its name.
func (self *run) formFile(ctx context.Context, words *formWords, isNamed bool) (*formPart, error) {
	part := &formPart{}
	if words.value == "-" {
		data, err := self.readNamed(ctx, "-")
		if err != nil {
			return nil, err
		}
		part.data = data
	} else {
		part.file, part.isFile = words.value, true
	}
	if isNamed {
		part.fileName, part.hasFileName = words.value[strings.LastIndexByte(words.value, '/')+1:], true
	}
	part.take(words)
	return part, nil
}

// Reads what stands after a field's =.
type formReader struct {
	run  *run
	ctx  context.Context
	text string
	at   int
}

func (self *formReader) skipBlanks() {
	for self.at < len(self.text) && (self.text[self.at] == ' ' || self.text[self.at] == '\t') {
		self.at++
	}
}

// One word, in double quotes or up to ; and the letter that parts files.
func (self *formReader) word(end byte) string {
	isEnd := func(b byte) bool { return b == ';' || end != 0 && b == end }
	if self.at < len(self.text) && self.text[self.at] == '"' {
		word := strings.Builder{}
		for i := self.at + 1; i < len(self.text); i++ {
			b := self.text[i]
			if b == '\\' && i+1 < len(self.text) && (self.text[i+1] == '\\' || self.text[i+1] == '"') {
				i++
				word.WriteByte(self.text[i])
				continue
			}
			if b != '"' {
				word.WriteByte(b)
				continue
			}
			hasMore := false
			for i++; i < len(self.text) && !isEnd(self.text[i]); i++ {
				hasMore = hasMore || self.text[i] != ' ' && self.text[i] != '\t'
			}
			if hasMore {
				self.run.warn("Trailing data after quoted form parameter")
			}
			self.at = i
			return word.String()
		}
	}
	start := self.at
	for self.at < len(self.text) && !isEnd(self.text[self.at]) {
		self.at++
	}
	return strings.TrimRight(self.text[start:self.at], " \t")
}

// Reads a value and the ;words after it. taken are those that the field may have.
func (self *formReader) read(end byte, taken string) (*formWords, error) {
	self.skipBlanks()
	words := &formWords{value: self.word(end)}
	isType := false
	for self.at < len(self.text) && self.text[self.at] == ';' {
		self.at++
		self.skipBlanks()
		name, _, ok := strings.Cut(self.text[self.at:], "=")
		name = strings.ToLower(name)
		if ok && (name == "type" && !isType || name == "filename" || name == "headers" || name == "encoder") {
			self.at += len(name) + 1
			self.skipBlanks()
		} else {
			name = ""
		}
		isKnown := strings.Contains(" "+taken+" ", " "+name+" ")
		switch name {
		case "type":
			isType = true
			words.contentType = self.word(end)
			if !isKnown {
				self.run.warn("Field content type not allowed here: %s", words.contentType)
			}
			continue
		case "filename":
			if words.fileName, words.hasFileName = self.word(end), true; !isKnown {
				self.run.warn("Field filename not allowed here: %s", words.fileName)
				words.hasFileName = false
			}
		case "encoder":
			words.encoder = self.word(end)
			if !isKnown {
				self.run.warn("Field encoder not allowed here: %s", words.encoder)
			} else if strings.Trim(words.encoder, " ") != "" && !strings.Contains(" binary 8bit 7bit base64 ", " "+words.encoder+" ") {
				self.run.fail("the encoders here are binary, 8bit, 7bit and base64")
				return nil, errBadUse
			}
		case "headers":
			if file := self.text[self.at:]; strings.HasPrefix(file, "@") || strings.HasPrefix(file, "<") {
				self.at++
				self.skipBlanks()
				name := self.word(end)
				data, err := self.run.readFile(self.ctx, name)
				if err != nil {
					self.run.warn("Cannot read from %s: %s", name, reasonText(err))
				}
				words.headers = append(words.headers, foldedHeaders(string(data))...)
				break
			}
			words.headers = append(words.headers, self.word(end))
		default:
			if isType {
				// a part of the type, as in type=text/plain;charset=utf-8
				words.contentType += ";" + self.word(end)
				continue
			}
			if unknown := self.word(end); unknown != "" {
				self.run.warn("skip unknown form field: %s", unknown)
			}
		}
		isType = false
	}
	if self.at < len(self.text) {
		words.end = self.text[self.at]
	}
	return words, nil
}

// A file of headers: one on a line, longer ones on lines that begin with a space, # for remarks.
func foldedHeaders(text string) []string {
	headers := []string{}
	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, "\r\n")
		switch {
		case strings.HasPrefix(line, "#"):
		case (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")) && len(headers) != 0:
			headers[len(headers)-1] += line
		case strings.TrimSpace(line) != "":
			headers = append(headers, line)
		}
	}
	for i, header := range headers {
		headers[i] = strings.TrimSpace(header)
	}
	return headers
}

var fileTypes = [][2]string{
	{".gif", "image/gif"}, {".jpg", "image/jpeg"}, {".jpeg", "image/jpeg"}, {".png", "image/png"}, {".svg", "image/svg+xml"},
	{".txt", "text/plain"}, {".htm", "text/html"}, {".html", "text/html"}, {".pdf", "application/pdf"}, {".xml", "application/xml"},
}

func typeOfName(name string) string {
	for _, known := range fileTypes {
		if strings.HasSuffix(strings.ToLower(name), known[0]) {
			return known[1]
		}
	}
	return ""
}

func hasHeader(headers []string, name string) bool {
	_, ok := findHeader(headers, name)
	return ok
}

// The value of the first header of a name.
func findHeader(headers []string, name string) (string, bool) {
	for _, header := range headers {
		if len(name) < len(header) && strings.EqualFold(header[:len(name)], name) && (header[len(name)] == ':' || header[len(name)] == ';') {
			return strings.TrimSpace(header[len(name)+1:]), true
		}
	}
	return "", false
}

// The lines before a field's content. disposition is the usual one of the group that it is in.
func (self *formPart) head(disposition string, escapes bool) []string {
	contentType := self.contentType
	if contentType == "" {
		contentType, _ = findHeader(self.headers, "Content-Type")
	}
	isAsked := contentType != ""
	if !isAsked {
		switch {
		case self.hasParts:
			contentType = "multipart/mixed"
		case self.isFile:
			if contentType = typeOfName(self.fileName); contentType == "" {
				contentType = typeOfName(self.file)
			}
			if contentType == "" && self.hasFileName {
				contentType = "application/octet-stream"
			}
		default:
			contentType = typeOfName(self.fileName)
		}
		if contentType == "text/plain" && !self.hasFileName {
			contentType = ""
		}
	}
	lines := []string{}
	if !hasHeader(self.headers, "Content-Disposition") {
		if disposition == "" && (self.hasFileName || self.hasName || contentType != "" && !strings.HasPrefix(contentType, "multipart/")) {
			disposition = "attachment"
		}
		if disposition == "attachment" && !self.hasName && !self.hasFileName {
			disposition = ""
		}
		if disposition != "" {
			line := "Content-Disposition: " + disposition
			if self.hasName {
				line += "; name=\"" + escapeFormName(self.name, escapes) + "\""
			}
			if self.hasFileName {
				line += "; filename=\"" + escapeFormName(self.fileName, escapes) + "\""
			}
			lines = append(lines, line)
		}
	}
	if contentType != "" {
		line := "Content-Type: " + contentType
		if self.hasParts {
			line += "; boundary=" + self.boundary
		}
		lines = append(lines, line)
	}
	if self.encoder != "" && !hasHeader(self.headers, "Content-Transfer-Encoding") {
		lines = append(lines, "Content-Transfer-Encoding: "+self.encoder)
	}
	for _, header := range self.headers {
		if self.contentType == "" && isAsked && hasHeader([]string{header}, "Content-Type") {
			continue
		}
		lines = append(lines, header)
	}
	return lines
}

func escapeFormName(name string, escapes bool) string {
	if escapes {
		return strings.NewReplacer("\\", "\\\\", "\"", "\\\"").Replace(name)
	}
	return strings.NewReplacer("\"", "%22", "\r", "%0D", "\n", "%0A").Replace(name)
}

// A form as it is sent: its texts, and the files between them, which are read as they go.
func (self *run) formBody(ctx context.Context, operation *operation) (*body, error) {
	made, disposition := &body{}, "form-data"
	if given, ok := findHeader(operation.headers, "Content-Type"); ok && !strings.HasPrefix(strings.ToLower(given), "multipart/form-data") {
		disposition = "attachment"
	}
	if err := self.writeGroup(ctx, made, operation.form, disposition, operation.escapesForm); err != nil {
		return nil, err
	}
	return made, nil
}

func (self *run) writeGroup(ctx context.Context, made *body, group *formPart, disposition string, escapes bool) error {
	for _, part := range group.parts {
		made.addText("--" + group.boundary + "\r\n")
		for _, line := range part.head(disposition, escapes) {
			made.addText(line + "\r\n")
		}
		made.addText("\r\n")
		switch {
		case part.hasParts:
			inner := ""
			if strings.HasPrefix(part.contentType, "multipart/form-data") {
				inner = "form-data"
			}
			if err := self.writeGroup(ctx, made, part, inner, escapes); err != nil {
				return err
			}
		case part.isFile && part.encoder != "base64":
			info, err := self.args.Files.Stat(ctx, part.file)
			if err == nil && info.IsDir() {
				err = fmt.Errorf("Is a directory")
			}
			if err != nil {
				return failed(StatusRead, "%s: %s: %s", statusTexts[StatusRead], part.file, reasonText(err))
			}
			made.addFile(part.file, info.Size())
		default:
			data := part.data
			if part.isFile {
				read, err := self.readFile(ctx, part.file)
				if err != nil {
					return failed(StatusRead, "%s: %s: %s", statusTexts[StatusRead], part.file, reasonText(err))
				}
				data = read
			}
			if part.encoder == "base64" {
				encoded := base64.StdEncoding.EncodeToString(data)
				for ; 76 < len(encoded); encoded = encoded[76:] {
					made.addText(encoded[:76] + "\r\n")
				}
				data = []byte(encoded)
			}
			made.addText(string(data))
		}
		made.addText("\r\n")
	}
	made.addText("--" + group.boundary + "--\r\n")
	return nil
}

// What a request sends: texts and files after each other. It can be read again for a redirect that asks for it once more,
// but what came from the standard input can't.
type body struct {
	pieces []bodyPiece
	// How many bytes, -1 where only the end tells.
	byteCount int64
	isInput   bool
}

type bodyPiece struct {
	data      []byte
	file      string
	byteCount int64
}

func (self *body) addText(text string) {
	self.byteCount += int64(len(text))
	if count := len(self.pieces); 0 < count && self.pieces[count-1].file == "" {
		self.pieces[count-1].data = append(self.pieces[count-1].data, text...)
		return
	}
	self.pieces = append(self.pieces, bodyPiece{data: []byte(text)})
}

func (self *body) addFile(name string, byteCount int64) {
	self.byteCount += byteCount
	self.pieces = append(self.pieces, bodyPiece{file: name, byteCount: byteCount})
}

// Reads the body from its start on.
func (self *run) openBody(ctx context.Context, sent *body) *bodyReader {
	return &bodyReader{run: self, ctx: ctx, pieces: sent.pieces, isInput: sent.isInput}
}

// What a request brings, read piece by piece. A site may answer before it has all of it, so Close ends a reading that is
// under way elsewhere, but for one of the standard input, which nobody waits for.
type bodyReader struct {
	run     *run
	ctx     context.Context
	isInput bool
	// How much was read, which -w's size_upload has.
	byteCount atomic.Int64

	stateLock sync.Mutex
	pieces    []bodyPiece
	// Where in the first piece's text it is.
	at       int
	file     File
	left     int64
	isClosed bool
}

func (self *bodyReader) Read(buffer []byte) (int, error) {
	if self.isInput {
		count, err := self.run.args.Stdin.Read(buffer)
		self.byteCount.Add(int64(count))
		return count, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for {
		if self.isClosed {
			return 0, os.ErrClosed
		}
		if self.file != nil {
			if self.left == 0 {
				self.closeFileWithLock()
				continue
			}
			count, err := self.file.Read(buffer[:min(int64(len(buffer)), self.left)])
			self.left -= int64(count)
			self.byteCount.Add(int64(count))
			if err == io.EOF {
				if err = nil; 0 < self.left && count == 0 {
					return 0, failed(StatusRead, "a file became shorter while it was sent")
				}
			}
			return count, err
		}
		if len(self.pieces) == 0 {
			return 0, io.EOF
		}
		piece := self.pieces[0]
		if piece.file != "" {
			file, err := self.run.args.Files.Open(self.ctx, piece.file, os.O_RDONLY)
			if err != nil {
				return 0, failed(StatusRead, "%s: %s: %s", statusTexts[StatusRead], piece.file, reasonText(err))
			}
			self.file, self.left, self.pieces = file, piece.byteCount, self.pieces[1:]
			continue
		}
		if self.at == len(piece.data) {
			self.at, self.pieces = 0, self.pieces[1:]
			continue
		}
		count := copy(buffer, piece.data[self.at:])
		self.at += count
		self.byteCount.Add(int64(count))
		return count, nil
	}
}

func (self *bodyReader) closeFileWithLock() {
	if self.file != nil {
		self.file.Close()
		self.file = nil
	}
}

func (self *bodyReader) Close() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.isClosed = true
	self.closeFileWithLock()
}
