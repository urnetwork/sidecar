package filedoc

// pdf.go -- a PDF file that is open to be filled in: its form's fields, notes on its pages, and strokes drawn on them.
// The text of its pages isn't changed. A change is written behind the file's end, as the format has it for changes, so
// everything before stays as it is. The apps draw the pages from the file that Content gives.
//
// Nothing in the file is run. A field whose program would format or add up a value gets the value that was typed.

import (
	"bytes"
	"fmt"
	"image/png"
	"slices"
	"strings"
	"unicode/utf8"
)

// What a field of a form is.
const (
	PdfFieldText   = "text"
	PdfFieldCheck  = "check"
	PdfFieldRadio  = "radio"
	PdfFieldChoice = "choice"
)

// Where a file says which kind of thing a field is, and how it behaves.
const (
	pdfFlagReadOnly  = 1 << 0
	pdfFlagRequired  = 1 << 1
	pdfFlagLong      = 1 << 12
	pdfFlagSecret    = 1 << 13
	pdfFlagNoOff     = 1 << 14
	pdfFlagRadio     = 1 << 15
	pdfFlagButton    = 1 << 16
	pdfFlagCombo     = 1 << 17
	pdfFlagEdit      = 1 << 18
	pdfFlagFile      = 1 << 20
	pdfFlagManyPicks = 1 << 21
	pdfFlagComb      = 1 << 24
)

// The pixels in a point of a picture that is painted for letters that the form's font doesn't have.
const drawnScale = 4

type PdfPage struct {
	// in points, as the page is shown
	Width, Height float64
}

// One place in a form. Several have one Name where the form shows one value in several places, or is a choice of buttons.
type PdfField struct {
	Name  string
	Label string
	Kind  string
	Page  int
	// in points from the page's top left, as it is shown
	Left, Top, Right, Bottom float64
	Value                    string
	OnValue                  string
	Options                  []string
	IsLong                   bool
	IsSecret                 bool
	IsRequired               bool
	MaxLength                int
	CanEdit                  bool
	CanTypeAny               bool
}

// What was put on a page and isn't saved.
type PdfAdded struct {
	Id     int64
	IsNote bool
	Text   string
	Page   int
	Left   float64
	Top    float64
	Right  float64
	Bottom float64
}

// What the app paints for a field: black letters on nothing, from the top left.
type PdfWords struct {
	Text          string
	IsLong        bool
	Width, Height int
	// how high the letters are, in pixels
	Size int
}

type pdfPage struct {
	ref  pdfRef
	dict pdfDict
	// what is shown of it, in the page's own measure, from the bottom left
	left, bottom, right, top float64
	turn                     int
	annotations              pdfArray
}

type pdfField struct {
	name, label, kind string
	// where the value is kept
	ref   pdfRef
	dict  pdfDict
	flags int
	// the way the letters are to look
	look       string
	align      int
	maxLength  int
	value      string
	choices    []pdfChoice
	places     []*pdfWidget
	canEdit    bool
	hasProgram bool
}

type pdfChoice struct{ value, shown string }

type pdfWidget struct {
	ref  pdfRef
	dict pdfDict
	page int
	// in the page's own measure
	left, bottom, right, top float64
	turn                     int
	onValue                  string
}

type pdfFilled struct {
	text  string
	drawn []byte
}

type pdfPut struct {
	id   int64
	step *Step
}

// Never changed: a step makes another.
type pdfState struct {
	filled map[string]pdfFilled
	added  []pdfPut
	nextId int64
}

type PdfDocument struct {
	stepLog
	objects *pdfObjects
	pages   []*pdfPage
	fields  []*pdfField
	names   map[string]*pdfField
	// what the fields' texts and the lists of fields and pages take, each as often as a field or a page has it
	fieldByteCount int64
	kept           []string
	state          *pdfState
	// the file for the revision that it was asked for
	written         []byte
	writtenRevision int64
}

func OpenPdf(content []byte, limits *Limits) (File, error) {
	if start := pdfHeader(content); start != 0 {
		// everything before the head moves what the file's table says
		return nil, errPdf
	}
	objects, err := openPdfObjects(content, limits)
	if err != nil {
		return nil, err
	}
	document := &PdfDocument{stepLog: stepLog{limits: limits}, objects: objects, names: map[string]*pdfField{}, state: &pdfState{}}
	if err := document.read(); err != nil {
		return nil, err
	}
	return document, nil
}

func (self *PdfDocument) read() error {
	objects := self.objects
	root := objects.dict(objects.trailer.get("Root"))
	if root == nil {
		return errPdf
	}
	if perms := objects.dict(root.get("Perms")); len(perms) > 0 {
		return openError(ReadOnlySigned)
	}
	if objects.dict(objects.dict(root.get("Names")).get("JavaScript")) != nil || objects.dict(root.get("AA")) != nil || objects.dict(root.get("OpenAction")).get("S") == pdfName("JavaScript") {
		self.keep(KeptScripts)
	}
	top := pdfPage{right: 612, top: 792}
	if err := self.readPages(root.get("Pages"), top, map[int]bool{}, 0); err != nil {
		return err
	}
	if len(self.pages) == 0 {
		return errPdf
	}
	form := objects.dict(root.get("AcroForm"))
	if form == nil {
		return nil
	}
	if form.get("XFA") != nil {
		return openError(ReadOnlyForm)
	}
	pages := map[int]int{}
	for i, page := range self.pages {
		for _, one := range page.annotations {
			if ref, isRef := one.(pdfRef); isRef {
				pages[ref.number] = i
			}
		}
	}
	top_ := &pdfField{look: readPdfText(objects.resolve(form.get("DA")))}
	top_.align, _ = pdfInt(objects.resolve(form.get("Q")))
	seen := map[int]bool{}
	for _, one := range objects.array(form.get("Fields")) {
		if err := self.readField(one, top_, "", pages, seen, 0); err != nil {
			return err
		}
	}
	return nil
}

func (self *PdfDocument) keep(id string) {
	if !slices.Contains(self.kept, id) {
		self.kept = append(self.kept, id)
	}
}

func (self *PdfDocument) box(value any) (left float64, bottom float64, right float64, top float64, ok bool) {
	array := self.objects.array(value)
	if len(array) != 4 {
		return 0, 0, 0, 0, false
	}
	held := [4]float64{}
	for i, one := range array {
		if held[i], ok = pdfFloat(self.objects.resolve(one)); !ok {
			return 0, 0, 0, 0, false
		}
	}
	return min(held[0], held[2]), min(held[1], held[3]), max(held[0], held[2]), max(held[1], held[3]), true
}

func (self *PdfDocument) readPages(value any, from pdfPage, seen map[int]bool, depth int) error {
	ref, isRef := value.(pdfRef)
	if !isRef || seen[ref.number] || depth > 60 {
		return errPdf
	}
	seen[ref.number] = true
	dict := self.objects.dict(ref)
	if dict == nil {
		return errPdf
	}
	// what a page doesn't say it has from the ones above it
	if left, bottom, right, top, ok := self.box(dict.get("MediaBox")); ok && right > left && top > bottom {
		from.left, from.bottom, from.right, from.top = left, bottom, right, top
	}
	if left, bottom, right, top, ok := self.box(dict.get("CropBox")); ok {
		left, bottom, right, top = max(left, from.left), max(bottom, from.bottom), min(right, from.right), min(top, from.top)
		if right > left && top > bottom {
			from.left, from.bottom, from.right, from.top = left, bottom, right, top
		}
	}
	if turn, ok := pdfInt(self.objects.resolve(dict.get("Rotate"))); ok && turn%90 == 0 {
		from.turn = (turn%360 + 360) % 360
	}
	if kids := self.objects.array(dict.get("Kids")); kids != nil && dict.get("Type") != pdfName("Page") {
		for _, one := range kids {
			if err := self.readPages(one, from, seen, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	page := from
	page.ref, page.dict, page.annotations = ref, dict, self.objects.array(dict.get("Annots"))
	self.fieldByteCount += int64(len(page.annotations)) * pdfPieceByteCount
	if len(self.pages) >= self.limits.PageCount || self.fieldByteCount > self.limits.TotalByteCount {
		return openError(ReadOnlyTooLarge)
	}
	self.pages = append(self.pages, &page)
	return nil
}

// About what a choice or a place of a field takes beside its text.
const pdfPieceByteCount = 64

// A text of a field. What all fields hold is counted, since many can name one text of the file.
func (self *PdfDocument) fieldText(value any) string {
	if self.fieldByteCount > self.limits.TotalByteCount {
		return ""
	}
	text := readPdfText(self.objects.resolve(value))
	self.fieldByteCount += int64(len(text)) + pdfPieceByteCount
	return text
}

func (self *PdfDocument) readField(value any, from *pdfField, name string, pages map[int]int, seen map[int]bool, depth int) error {
	ref, isRef := value.(pdfRef)
	if !isRef || seen[ref.number] || depth > 60 {
		return nil
	}
	seen[ref.number] = true
	if len(seen) > self.limits.CellCount || self.fieldByteCount > self.limits.TotalByteCount {
		return openError(ReadOnlyTooLarge)
	}
	objects := self.objects
	dict := objects.dict(ref)
	if dict == nil {
		return nil
	}
	field := *from
	field.ref, field.dict, field.places, field.name, field.label = ref, dict, nil, name, ""
	if dict.get("T") != nil {
		part := strings.ToValidUTF8(self.fieldText(dict.get("T")), "")
		if field.name != "" {
			field.name += "."
		}
		field.name += part
		self.fieldByteCount += int64(len(field.name))
	}
	if kind, isName := objects.resolve(dict.get("FT")).(pdfName); isName {
		field.kind = string(kind)
	}
	if flags, ok := pdfInt(objects.resolve(dict.get("Ff"))); ok {
		field.flags = flags
	}
	if look := self.fieldText(dict.get("DA")); look != "" {
		field.look = look
	}
	if align, ok := pdfInt(objects.resolve(dict.get("Q"))); ok {
		field.align = align
	}
	if most, ok := pdfInt(objects.resolve(dict.get("MaxLen"))); ok && most > 0 {
		field.maxLength = most
	}
	if held := objects.resolve(dict.get("V")); held != nil {
		if stream, isStream := held.(*pdfStream); isStream {
			data, _ := objects.unpack(stream)
			field.value = self.fieldText(pdfString(data))
		} else if many, isMany := held.(pdfArray); isMany {
			field.value = ""
			if len(many) == 1 {
				field.value = self.fieldText(many[0])
			}
			field.canEdit = false
		} else {
			field.value = self.fieldText(held)
		}
	}
	if held := objects.array(dict.get("Opt")); held != nil {
		field.choices = nil
		for _, one := range held {
			if self.fieldByteCount > self.limits.TotalByteCount {
				return openError(ReadOnlyTooLarge)
			}
			if pair := objects.array(one); len(pair) == 2 {
				field.choices = append(field.choices, pdfChoice{value: self.fieldText(pair[0]), shown: self.fieldText(pair[1])})
			} else {
				text := self.fieldText(one)
				field.choices = append(field.choices, pdfChoice{value: text, shown: text})
			}
		}
	}
	if dict.get("AA") != nil {
		field.hasProgram = true
		self.keep(KeptScripts)
	}
	field.label = self.fieldText(dict.get("TU"))
	kids := objects.array(dict.get("Kids"))
	self.fieldByteCount += int64(len(kids)) * pdfPieceByteCount
	isGroup := false
	for _, one := range kids {
		if objects.dict(one).get("T") != nil {
			isGroup = true
		}
	}
	if isGroup {
		for _, one := range kids {
			if err := self.readField(one, &field, field.name, pages, seen, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if field.kind == "Sig" {
		if field.value != "" || objects.dict(dict.get("V")) != nil {
			// a change would make the signature worthless
			return openError(ReadOnlySigned)
		}
		return nil
	}
	if len(kids) == 0 {
		kids = pdfArray{ref}
	}
	for _, one := range kids {
		held, isRef := one.(pdfRef)
		if !isRef {
			continue
		}
		widget := &pdfWidget{ref: held, dict: objects.dict(held)}
		var ok bool
		if widget.left, widget.bottom, widget.right, widget.top, ok = self.box(widget.dict.get("Rect")); !ok {
			continue
		}
		if widget.page, ok = pages[held.number]; !ok {
			continue
		}
		if turn, ok := pdfInt(objects.resolve(objects.dict(widget.dict.get("MK")).get("R"))); ok && turn%90 == 0 {
			widget.turn = (turn%360 + 360) % 360
		}
		for _, one := range objects.dict(objects.dict(widget.dict.get("AP")).get("N")) {
			if one.name != "Off" && field.kind == "Btn" {
				widget.onValue = string(one.name)
			}
		}
		field.places = append(field.places, widget)
	}
	switch {
	case field.kind == "Tx" && field.flags&pdfFlagFile == 0:
		field.kind = PdfFieldText
	case field.kind == "Ch":
		field.kind = PdfFieldChoice
	case field.kind == "Btn" && field.flags&pdfFlagButton == 0:
		if field.kind = PdfFieldCheck; field.flags&pdfFlagRadio != 0 {
			field.kind = PdfFieldRadio
		}
		field.places = slices.DeleteFunc(field.places, func(one *pdfWidget) bool { return one.onValue == "" })
	default:
		return nil
	}
	if len(field.places) == 0 || field.name == "" || self.names[field.name] != nil {
		return nil
	}
	field.canEdit = field.flags&pdfFlagReadOnly == 0 && !(field.kind == PdfFieldChoice && field.flags&pdfFlagManyPicks != 0)
	if field.kind == PdfFieldRadio && len(field.choices) > 0 {
		// buttons with values of their own behind them
		field.choices = nil
	}
	self.names[field.name] = &field
	self.fields = append(self.fields, &field)
	return nil
}

func (self *PdfDocument) Kind() Kind        { return KindPdf }
func (self *PdfDocument) KeptIds() []string { return self.kept }
func (self *PdfDocument) Redo() bool        { return self.redo(self.Do) }

func (self *PdfDocument) Pages() []PdfPage {
	pages := make([]PdfPage, 0, len(self.pages))
	for _, one := range self.pages {
		width, height := one.size()
		pages = append(pages, PdfPage{Width: width, Height: height})
	}
	return pages
}

func (self *pdfPage) size() (width float64, height float64) {
	if self.turn%180 == 90 {
		return self.top - self.bottom, self.right - self.left
	}
	return self.right - self.left, self.top - self.bottom
}

// The page's own measure from how it is shown: across' = a*x + c*y + e, down' = b*x + d*y + f.
func (self *pdfPage) matrix() [6]float64 {
	switch self.turn {
	case 90:
		return [6]float64{0, 1, 1, 0, self.left, self.bottom}
	case 180:
		return [6]float64{-1, 0, 0, 1, self.right, self.bottom}
	case 270:
		return [6]float64{0, -1, -1, 0, self.right, self.top}
	}
	return [6]float64{1, 0, 0, -1, self.left, self.top}
}

// A place of the page's own measure as it is shown.
func (self *pdfPage) shown(across float64, up float64) (x float64, y float64) {
	switch self.turn {
	case 90:
		return up - self.bottom, across - self.left
	case 180:
		return self.right - across, up - self.bottom
	case 270:
		return self.top - up, self.right - across
	}
	return across - self.left, self.top - up
}

// The form's places in the form's order.
func (self *PdfDocument) Fields() []*PdfField {
	fields := []*PdfField{}
	for _, one := range self.fields {
		value := one.value
		if held, ok := self.state.filled[one.name]; ok {
			value = held.text
		}
		options := []string{}
		for _, choice := range one.choices {
			options = append(options, choice.shown)
			if choice.value == value {
				value = choice.shown
			}
		}
		for _, place := range one.places {
			page := self.pages[place.page]
			left, top := page.shown(place.left, place.top)
			right, bottom := page.shown(place.right, place.bottom)
			field := &PdfField{Name: one.name, Label: one.label, Kind: one.kind, Page: place.page, Left: min(left, right), Top: min(top, bottom), Right: max(left, right), Bottom: max(top, bottom), Value: value, Options: options,
				IsLong: one.kind == PdfFieldText && one.flags&pdfFlagLong != 0, IsSecret: one.kind == PdfFieldText && one.flags&pdfFlagSecret != 0, IsRequired: one.flags&pdfFlagRequired != 0,
				MaxLength: one.maxLength, CanEdit: one.canEdit, CanTypeAny: one.kind == PdfFieldChoice && one.flags&pdfFlagCombo != 0 && one.flags&pdfFlagEdit != 0}
			if one.kind == PdfFieldCheck || one.kind == PdfFieldRadio {
				field.OnValue = place.onValue
				if field.Value != place.onValue {
					field.Value = ""
				}
			}
			fields = append(fields, field)
		}
	}
	return fields
}

func (self *PdfDocument) Added() []*PdfAdded {
	added := []*PdfAdded{}
	for _, one := range self.state.added {
		step := one.step
		held := &PdfAdded{Id: one.id, IsNote: step.Op == OpNote, Text: step.Text, Page: step.Page}
		if held.IsNote {
			held.Left, held.Top = float64(step.Points[0])/100, float64(step.Points[1])/100
			held.Right, held.Bottom = held.Left+noteSize, held.Top+noteSize
		} else {
			isFirst := true
			half := float64(step.Width) / 200
			for i := 0; i+1 < len(step.Points); i += 2 {
				x, y := float64(step.Points[i])/100, float64(step.Points[i+1])/100
				if step.Points[i] == -1 && step.Points[i+1] == -1 {
					continue
				}
				if isFirst {
					held.Left, held.Top, held.Right, held.Bottom = x-half, y-half, x+half, y+half
					isFirst = false
				}
				held.Left, held.Top, held.Right, held.Bottom = min(held.Left, x-half), min(held.Top, y-half), max(held.Right, x+half), max(held.Bottom, y+half)
			}
		}
		added = append(added, held)
	}
	return added
}

// How wide and high a note's sign is, in points.
const noteSize = 20

func (self *PdfDocument) Do(step *Step) (err error) {
	defer mend(&err)
	if !utf8.ValidString(step.Text) || strings.ContainsFunc(step.Text, func(one rune) bool { return one < ' ' && one != '\n' && one != '\t' }) || len(step.Text) > 1<<20 {
		return refused(RefusedValue)
	}
	if err := self.fits(step); err != nil {
		return err
	}
	before := self.state
	state := *before
	switch step.Op {
	case OpField:
		field := self.names[step.Name]
		if field == nil {
			return refused(RefusedGone)
		}
		held, err := field.fill(step)
		if err != nil {
			return err
		}
		state.filled = map[string]pdfFilled{step.Name: held}
		for name, one := range before.filled {
			if name != step.Name {
				state.filled[name] = one
			}
		}
	case OpNote, OpDraw:
		if step.Page < 0 || step.Page >= len(self.pages) || len(step.Points) < 2 || len(step.Points)%2 > 0 || len(step.Points) > 100000 || len(state.added) >= 5000 {
			return refused(RefusedValue)
		}
		width, height := self.pages[step.Page].size()
		for i, one := range step.Points {
			most := width
			if i%2 == 1 {
				most = height
			}
			if one < -10000 || float64(one) > most*100+10000 {
				return refused(RefusedValue)
			}
		}
		if step.Op == OpNote && strings.TrimSpace(step.Text) == "" {
			return refused(RefusedValue)
		}
		if step.Op == OpDraw {
			if _, ok := readColor(step.Color); !ok || step.Width < 1 || step.Width > 10000 {
				return refused(RefusedValue)
			}
		}
		held := *step
		held.Points = slices.Clone(step.Points)
		state.nextId += 1
		state.added = append(slices.Clip(state.added), pdfPut{id: state.nextId, step: &held})
	case OpRemove:
		place := slices.IndexFunc(state.added, func(one pdfPut) bool { return one.id == step.Id })
		if place < 0 {
			return refused(RefusedGone)
		}
		state.added = slices.Delete(slices.Clone(state.added), place, place+1)
	default:
		return refused(RefusedKept)
	}
	self.state = &state
	self.push(step, func() { self.state = before }, step.byteCount())
	return nil
}

func (self *pdfField) fill(step *Step) (pdfFilled, error) {
	held := pdfFilled{text: step.Text}
	if !self.canEdit {
		return held, refused(RefusedKept)
	}
	switch self.kind {
	case PdfFieldCheck, PdfFieldRadio:
		if held.text == "" && self.kind == PdfFieldRadio && self.flags&pdfFlagNoOff != 0 && self.value != "" && self.value != "Off" {
			return held, refused(RefusedValue)
		}
		if held.text != "" && !slices.ContainsFunc(self.places, func(one *pdfWidget) bool { return one.onValue == held.text }) {
			return held, refused(RefusedValue)
		}
		return held, nil
	case PdfFieldChoice:
		place := slices.IndexFunc(self.choices, func(one pdfChoice) bool { return one.shown == held.text })
		if place < 0 && held.text != "" && (self.flags&pdfFlagCombo == 0 || self.flags&pdfFlagEdit == 0) {
			return held, refused(RefusedValue)
		}
	}
	if self.maxLength > 0 && utf8.RuneCountInString(held.text) > self.maxLength || strings.Contains(held.text, "\n") && (self.kind != PdfFieldText || self.flags&pdfFlagLong == 0) {
		return held, refused(RefusedValue)
	}
	if self.flags&pdfFlagSecret != 0 && self.kind == PdfFieldText {
		return held, nil
	}
	if _, ok := winAnsi(held.text); !ok {
		if len(step.Drawn) == 0 {
			return held, refused(RefusedLetters)
		}
		config, err := png.DecodeConfig(bytes.NewReader(step.Drawn))
		if err != nil || config.Width*config.Height > 4000*4000 || config.Width < 1 || config.Height < 1 || config.Width > 20000 || config.Height > 20000 {
			return held, refused(RefusedValue)
		}
		held.drawn = slices.Clone(step.Drawn)
	}
	return held, nil
}

// What the app paints so that a field can get text with letters that no font of the form has, nil for nothing.
func (self *PdfDocument) WordsFor(name string, text string) *PdfWords {
	field := self.names[name]
	if field == nil {
		return nil
	}
	if _, err := field.fill(&Step{Text: text}); RefusedId(err) != RefusedLetters {
		return nil
	}
	width, height := field.places[0].size()
	isLong := field.kind == PdfFieldText && field.flags&pdfFlagLong != 0
	_, size := readPdfLook(field.look)
	if size == 0 {
		if size = min(max(height*0.7, 4), 12); isLong {
			size = min(size, 12)
		}
	}
	return &PdfWords{Text: text, IsLong: isLong, Width: min(max(int(width*drawnScale), 1), 4000), Height: min(max(int(height*drawnScale), 1), 4000), Size: max(int(size*drawnScale), 4)}
}

// A place's size as its letters stand in it.
func (self *pdfWidget) size() (width float64, height float64) {
	if self.turn%180 == 90 {
		return self.top - self.bottom, self.right - self.left
	}
	return self.right - self.left, self.top - self.bottom
}

func (self *PdfDocument) Content() (content []byte, err error) {
	defer mend(&err)
	if len(self.state.filled) == 0 && len(self.state.added) == 0 {
		return self.objects.data, nil
	}
	if self.written != nil && self.writtenRevision == self.revision {
		return self.written, nil
	}
	writer := &pdfWriter{document: self, changed: map[int]any{}, next: self.objects.nextNumber()}
	if err := writer.write(); err != nil {
		return nil, err
	}
	content = self.objects.written(writer.changed)
	// what was written has to open again, and say what was filled in
	again, err := OpenPdf(content, self.limits)
	if err != nil {
		return nil, fmt.Errorf("the changed file doesn't open: %w", err)
	}
	for name, held := range self.state.filled {
		field := again.(*PdfDocument).names[name]
		wanted := held.text
		if self.names[name].kind == PdfFieldChoice {
			wanted = self.names[name].valueOf(held.text)
		} else if wanted == "" && self.names[name].kind != PdfFieldText {
			wanted = "Off"
		}
		if field == nil || field.value != strings.ReplaceAll(wanted, "\t", "\t") {
			return nil, errPdf
		}
	}
	self.written, self.writtenRevision = content, self.revision
	return content, nil
}

func (self *pdfField) valueOf(shown string) string {
	for _, one := range self.choices {
		if one.shown == shown {
			return one.value
		}
	}
	return shown
}
