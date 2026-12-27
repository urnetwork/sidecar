package filedoc

// office_package.go -- the zip file that a workbook and a document are. A part that isn't changed goes back as the packed
// bytes it came in, so its content, name, time and packing stay what they were.

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"path"
	"slices"
	"strings"
)

// A part that goes back changed, or that is new.
type officePackage struct {
	limits *Limits
	reader *zip.Reader
	// by the part's name in lower case, which is how the format compares names
	files map[string]*zip.File
	// what was read or changed, by the same key. A changed one is never written to in place: undo holds the one before
	parts   map[string][]byte
	changed map[string]bool
	removed map[string]bool
	// new parts in their order, by their whole name
	added     []string
	byteCount int64
}

func partKey(name string) string { return strings.ToLower(strings.TrimPrefix(name, "/")) }

func openOffice(content []byte, limits *Limits) (*officePackage, error) {
	reader, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) || reader == nil {
		return nil, openError(ReadOnlyDamaged)
	}
	if len(reader.File) > limits.EntryCount {
		return nil, openError(ReadOnlyTooLarge)
	}
	opened := &officePackage{limits: limits, reader: reader, files: map[string]*zip.File{}, parts: map[string][]byte{}, changed: map[string]bool{}, removed: map[string]bool{}}
	for _, file := range reader.File {
		key := partKey(file.Name)
		if strings.HasSuffix(file.Name, "/") {
			continue
		}
		if opened.files[key] != nil {
			// two parts of one name: which one counts differs from program to program
			return nil, openError(ReadOnlyDamaged)
		}
		if file.Flags&1 != 0 {
			return nil, openError(ReadOnlyPassword)
		}
		opened.files[key] = file
		if strings.HasPrefix(key, "_xmlsignatures/") {
			return nil, openError(ReadOnlySigned)
		}
	}
	return opened, nil
}

func (self *officePackage) has(name string) bool {
	key := partKey(name)
	if self.removed[key] {
		return false
	}
	return self.files[key] != nil || self.parts[key] != nil
}

// A part's bytes, which nobody writes to. nil for a part that isn't there.
func (self *officePackage) part(name string) ([]byte, error) {
	key := partKey(name)
	if self.removed[key] {
		return nil, nil
	}
	if held, ok := self.parts[key]; ok {
		return held, nil
	}
	file := self.files[key]
	if file == nil {
		return nil, nil
	}
	data, err := self.unpack(file, self.limits.PartByteCount)
	if err != nil {
		return nil, err
	}
	self.byteCount += int64(len(data))
	if self.byteCount > self.limits.TotalByteCount {
		return nil, openError(ReadOnlyTooLarge)
	}
	if bytes.HasPrefix(data, []byte{0xfe, 0xff}) || bytes.HasPrefix(data, []byte{0xff, 0xfe}) {
		// XML in UTF-16 is allowed, and no program writes it
		return nil, openError(ReadOnlyDamaged)
	}
	self.parts[key] = data
	return data, nil
}

// The sizes a zip file states are its writer's word: what is unpacked is counted.
func (self *officePackage) unpack(file *zip.File, limit int64) ([]byte, error) {
	if file.UncompressedSize64 > uint64(limit) {
		return nil, openError(ReadOnlyTooLarge)
	}
	if packed := int64(file.CompressedSize64); 1024*1024 < int64(file.UncompressedSize64) && packed*self.limits.PackRatio < int64(file.UncompressedSize64) {
		return nil, openError(ReadOnlyTooLarge)
	}
	reader, err := file.Open()
	if err != nil {
		return nil, openError(ReadOnlyDamaged)
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, openError(ReadOnlyDamaged)
	}
	if int64(len(data)) > limit {
		return nil, openError(ReadOnlyTooLarge)
	}
	return data, nil
}

// A picture of the file, which isn't kept.
func (self *officePackage) media(name string, limit int64) ([]byte, error) {
	file := self.files[partKey(name)]
	if file == nil {
		return nil, openError(ReadOnlyDamaged)
	}
	return self.unpack(file, limit)
}

// Puts data in the place of a part, or makes the part, and gives the way back.
func (self *officePackage) set(name string, data []byte) func() {
	key := partKey(name)
	before, held := self.parts[key]
	wasChanged, wasRemoved := self.changed[key], self.removed[key]
	isNew := self.files[key] == nil && !slices.ContainsFunc(self.added, func(one string) bool { return partKey(one) == key })
	if isNew {
		self.added = append(self.added, strings.TrimPrefix(name, "/"))
	}
	self.parts[key], self.changed[key] = data, true
	delete(self.removed, key)
	return func() {
		if held {
			self.parts[key] = before
		} else {
			delete(self.parts, key)
		}
		self.changed[key], self.removed[key] = wasChanged, wasRemoved
		if isNew {
			self.added = slices.DeleteFunc(self.added, func(one string) bool { return partKey(one) == key })
		}
	}
}

// Takes a part out, and gives the way back.
func (self *officePackage) remove(name string) func() {
	key := partKey(name)
	was := self.removed[key]
	self.removed[key] = true
	return func() { self.removed[key] = was }
}

// The file. A part that wasn't changed is copied packed. One that was and isn't whole any more would be a file that no
// program opens: then there is no file.
func (self *officePackage) content() ([]byte, error) {
	for key, isChanged := range self.changed {
		isXml := strings.HasSuffix(key, ".xml") || strings.HasSuffix(key, ".rels") || strings.HasSuffix(key, ".vml")
		if isChanged && isXml && !self.removed[key] && !xmlIsWhole(self.parts[key], self.limits.XmlDepth) {
			return nil, errXml
		}
	}
	out := bytes.Buffer{}
	writer := zip.NewWriter(&out)
	if self.reader.Comment != "" {
		if err := writer.SetComment(self.reader.Comment); err != nil {
			return nil, err
		}
	}
	for _, file := range self.reader.File {
		key := partKey(file.Name)
		if self.removed[key] {
			continue
		}
		if self.changed[key] {
			header := &zip.FileHeader{Name: file.Name, Method: zip.Deflate, Modified: file.Modified}
			if err := writePart(writer, header, self.parts[key]); err != nil {
				return nil, err
			}
			continue
		}
		if err := writer.Copy(file); err != nil {
			return nil, err
		}
	}
	for _, name := range self.added {
		if key := partKey(name); !self.removed[key] {
			if err := writePart(writer, &zip.FileHeader{Name: name, Method: zip.Deflate}, self.parts[key]); err != nil {
				return nil, err
			}
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func writePart(writer *zip.Writer, header *zip.FileHeader, data []byte) error {
	part, err := writer.CreateHeader(header)
	if err != nil {
		return err
	}
	_, err = part.Write(data)
	return err
}

// One line of a part's relations: what else it uses.
type officeRelation struct {
	id string
	// the last word of the kind's address: worksheet, styles, image, hyperlink
	kind   string
	target string
	// an address outside the file, which is never opened from here
	isExternal bool
}

func relationsName(part string) string {
	part = strings.TrimPrefix(part, "/")
	return path.Join(path.Dir(part), "_rels", path.Base(part)+".rels")
}

// The relations of a part, "" for the file's own. A target inside the file is its whole name.
func (self *officePackage) relations(part string) (map[string]*officeRelation, error) {
	name := "_rels/.rels"
	if part != "" {
		name = relationsName(part)
	}
	data, err := self.part(name)
	if err != nil {
		return nil, err
	}
	relations := map[string]*officeRelation{}
	if data == nil {
		return relations, nil
	}
	scanner := newXmlScanner(data, self.limits.XmlDepth)
	for {
		token, ok := scanner.next()
		if !ok {
			break
		}
		if string(token.name) != "Relationship" || token.kind == xmlClose {
			continue
		}
		tag := data[token.start:token.end]
		one := &officeRelation{id: xmlAttribute(tag, "Id"), kind: path.Base(xmlAttribute(tag, "Type")), target: xmlAttribute(tag, "Target"), isExternal: strings.EqualFold(xmlAttribute(tag, "TargetMode"), "External")}
		if !one.isExternal {
			if strings.HasPrefix(one.target, "/") {
				one.target = strings.TrimPrefix(path.Clean(one.target), "/")
			} else {
				one.target = strings.TrimPrefix(path.Join("/", path.Dir(strings.TrimPrefix(part, "/")), one.target), "/")
			}
		}
		if one.id != "" {
			relations[one.id] = one
		}
	}
	return relations, scanner.err
}

const (
	relationKinds   = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
	relationsHead   = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\r\n"
	relationsAround = `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`
)

// Adds a relation to part, and gives its id and the way back. target is as it is written there.
func (self *officePackage) addRelation(part string, kind string, target string, isExternal bool) (string, func(), error) {
	relations, err := self.relations(part)
	if err != nil {
		return "", nil, err
	}
	id := ""
	for i := len(relations) + 1; ; i += 1 {
		if id = "rIdUr" + formatInt(i); relations[id] == nil {
			break
		}
	}
	mode := ""
	if isExternal {
		mode = ` TargetMode="External"`
	}
	line := `<Relationship Id="` + id + `" Type="` + relationKinds + kind + `" Target="` + xmlEscape(target) + `"` + mode + `/>`
	name := relationsName(part)
	data, err := self.part(name)
	if err != nil {
		return "", nil, err
	}
	if data == nil {
		return id, self.set(name, []byte(relationsHead+relationsAround+line+`</Relationships>`)), nil
	}
	changed, ok := insertBeforeEnd(data, line)
	if !ok {
		return "", nil, errXml
	}
	return id, self.set(name, changed), nil
}

// Takes the relations out that drop says, and gives the way back.
func (self *officePackage) removeRelations(part string, drop func(kind string) bool) (func(), error) {
	name := relationsName(part)
	data, err := self.part(name)
	if err != nil || data == nil {
		return func() {}, err
	}
	splices := []splice{}
	scanner := newXmlScanner(data, self.limits.XmlDepth)
	for {
		token, ok := scanner.next()
		if !ok {
			break
		}
		if string(token.name) == "Relationship" && token.kind == xmlEmpty && drop(path.Base(xmlAttribute(data[token.start:token.end], "Type"))) {
			splices = append(splices, splice{start: token.start, end: token.end})
		}
	}
	if scanner.err != nil {
		return nil, scanner.err
	}
	if len(splices) == 0 {
		return func() {}, nil
	}
	return self.set(name, applySplices(data, splices)), nil
}

// data with text put before the tag that closes its outermost element, false for none.
func insertBeforeEnd(data []byte, text string) ([]byte, bool) {
	end := bytes.LastIndex(data, []byte("</"))
	if end >= 0 {
		return applySplices(data, []splice{{start: end, end: end, text: text}}), true
	}
	// <Relationships/>, with nothing in it
	end = bytes.LastIndex(data, []byte("/>"))
	start := bytes.LastIndexByte(data, '<')
	if end < 0 || start < 0 || start > end {
		return nil, false
	}
	nameEnd := start + 1
	for nameEnd < end && !xmlSpace(data[nameEnd]) {
		nameEnd += 1
	}
	return applySplices(data, []splice{{start: end, end: end + 2, text: ">" + text + "</" + string(data[start+1:nameEnd]) + ">"}}), true
}

const contentTypesName = "[Content_Types].xml"

// Says what kind a new part is, and gives the way back.
func (self *officePackage) addContentType(part string, contentType string) (func(), error) {
	data, err := self.part(contentTypesName)
	if err != nil {
		return nil, err
	}
	changed, ok := insertBeforeEnd(data, `<Override PartName="/`+xmlEscape(strings.TrimPrefix(part, "/"))+`" ContentType="`+contentType+`"/>`)
	if !ok {
		return nil, errXml
	}
	return self.set(contentTypesName, changed), nil
}

// Forgets the kind of a part that was taken out, and gives the way back.
func (self *officePackage) removeContentType(part string) (func(), error) {
	data, err := self.part(contentTypesName)
	if err != nil {
		return nil, err
	}
	scanner := newXmlScanner(data, self.limits.XmlDepth)
	for {
		token, ok := scanner.next()
		if !ok {
			return func() {}, scanner.err
		}
		if string(token.name) == "Override" && token.kind == xmlEmpty && partKey(xmlAttribute(data[token.start:token.end], "PartName")) == partKey(part) {
			return self.set(contentTypesName, applySplices(data, []splice{{start: token.start, end: token.end}})), nil
		}
	}
}

// The part that the file is about: the workbook or the document.
func (self *officePackage) mainPart() (string, error) {
	relations, err := self.relations("")
	if err != nil {
		return "", openErrorOf(err)
	}
	for _, one := range relations {
		if one.kind == "officeDocument" && !one.isExternal && self.has(one.target) {
			return one.target, nil
		}
	}
	return "", openError(ReadOnlyDamaged)
}

// err as the reason that a file can't be opened.
func openErrorOf(err error) error {
	var open *OpenError
	if errors.As(err, &open) {
		return open
	}
	return openError(ReadOnlyDamaged)
}

// What the parts' names say is in the file.
func (self *officePackage) keptIds() []string {
	kept := map[string]bool{}
	for key := range self.files {
		switch {
		case strings.HasSuffix(key, "vbaproject.bin"):
			kept[KeptMacros] = true
		case strings.Contains(key, "/charts/"):
			kept[KeptCharts] = true
		case strings.Contains(key, "/pivottables/"):
			kept[KeptPivots] = true
		case strings.Contains(key, "comments"):
			kept[KeptComments] = true
		case strings.HasPrefix(key, "xl/drawings/drawing"):
			kept[KeptDrawings] = true
		case strings.HasPrefix(key, "word/header"), strings.HasPrefix(key, "word/footer"):
			kept[KeptHeaders] = true
		}
	}
	ids := []string{}
	for id := range kept {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// Runs the ways back from the last.
func undoAll(undos []func()) {
	for _, undo := range slices.Backward(undos) {
		undo()
	}
}
