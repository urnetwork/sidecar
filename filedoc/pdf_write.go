package filedoc

// pdf_write.go -- how a filled field, a note and a drawing are written: the objects of a PDF file that change, and what
// every reader draws for them.

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"image"
	"image/png"
	"slices"
	"strings"
)

type pdfWriter struct {
	document *PdfDocument
	// by number, as they are in the changed file
	changed map[int]any
	next    int
}

func (self *pdfWriter) add(value any) pdfRef {
	ref := pdfRef{number: self.next}
	self.next += 1
	self.changed[ref.number] = value
	return ref
}

func packedStream(dict pdfDict, data []byte) *pdfStream {
	out := bytes.Buffer{}
	writer := zlib.NewWriter(&out)
	writer.Write(data)
	writer.Close()
	return &pdfStream{dict: dict.with("Filter", pdfName("FlateDecode")), data: out.Bytes()}
}

func (self *pdfWriter) write() error {
	document := self.document
	for _, field := range document.fields {
		if held, ok := document.state.filled[field.name]; ok {
			if err := self.writeField(field, held); err != nil {
				return err
			}
		}
	}
	for i, page := range document.pages {
		notes := pdfArray{}
		drawing := []byte{}
		for _, one := range document.state.added {
			if one.step.Page != i {
				continue
			}
			if one.step.Op == OpNote {
				notes = append(notes, self.writeNote(page, one.step))
			} else {
				drawing = append(drawing, strokes(one.step)...)
			}
		}
		if len(notes) == 0 && len(drawing) == 0 {
			continue
		}
		dict := page.dict
		if len(notes) > 0 {
			dict = dict.with("Annots", slices.Concat(page.annotations, notes))
		}
		if len(drawing) > 0 {
			contents := document.objects.array(dict.get("Contents"))
			if _, isStream := document.objects.resolve(dict.get("Contents")).(*pdfStream); isStream {
				contents = pdfArray{dict.get("Contents")}
			}
			// what the page does to its measure is undone before the drawing begins
			head := self.add(&pdfStream{data: []byte("q\n")})
			m := page.matrix()
			tail := []byte("\n" + strings.Repeat("Q ", 1+document.openStates(contents)) + "q ")
			for _, one := range m {
				tail = append(appendPdf(tail, one), ' ')
			}
			tail = append(append(append(tail, "cm 1 J 1 j\n"...), drawing...), "Q\n"...)
			dict = dict.with("Contents", slices.Concat(pdfArray{head}, contents, pdfArray{self.add(packedStream(nil, tail))}))
		}
		self.changed[page.ref.number] = dict
	}
	return nil
}

// How many drawing states a page's streams leave open. A stream that can't be read here counts as none.
func (self *PdfDocument) openStates(contents pdfArray) int {
	data := []byte{}
	for _, one := range contents {
		stream, isStream := self.objects.resolve(one).(*pdfStream)
		if !isStream {
			continue
		}
		held, err := self.objects.unpack(stream)
		if err != nil {
			return 0
		}
		data = append(append(data, held...), '\n')
	}
	scanner := &pdfScanner{data: data}
	open := 0
	for {
		scanner.space()
		if scanner.at >= len(data) {
			return min(open, 256)
		}
		value, err := scanner.value(0)
		if err != nil {
			// a sign that doesn't belong there
			scanner.at += 1
			continue
		}
		switch value {
		case pdfWord("q"):
			open += 1
		case pdfWord("Q"):
			open = max(open-1, 0)
		case pdfWord("ID"):
			// a picture's bytes, up to the word that ends them
			for {
				end := bytes.Index(data[scanner.at:], []byte("EI"))
				if end < 0 {
					return min(open, 256)
				}
				scanner.at += end + 2
				isAlone := scanner.at >= 3 && isPdfSpace(data[scanner.at-3])
				if isAlone && (scanner.at >= len(data) || isPdfSpace(data[scanner.at])) {
					break
				}
			}
		}
	}
}

func colorOf(text string) string {
	held, _ := readColor(text)
	out := []byte{}
	for _, one := range []uint8{held.R, held.G, held.B} {
		out = append(appendPdf(out, float64(one)/255), ' ')
	}
	return string(out)
}

// A drawing in the measure of the page as it is shown.
func strokes(step *Step) []byte {
	out := fmt.Appendf(nil, "%sRG ", colorOf(step.Color))
	out = append(appendPdf(out, float64(step.Width)/100), " w\n"...)
	place := func(i int) {
		out = append(appendPdf(out, float64(step.Points[i])/100), ' ')
		out = append(appendPdf(out, float64(step.Points[i+1])/100), ' ')
	}
	count := 0
	for i := 0; i <= len(step.Points); i += 2 {
		if i == len(step.Points) || step.Points[i] == -1 && step.Points[i+1] == -1 {
			if count == 1 {
				// a dot is a line to where it begins
				place(i - 2)
				out = append(out, "l "...)
			}
			if count > 0 {
				out = append(out, "S\n"...)
			}
			count = 0
			continue
		}
		place(i)
		if count == 0 {
			out = append(out, "m "...)
		} else {
			out = append(out, "l "...)
		}
		count += 1
	}
	return out
}

func (self *pdfWriter) writeNote(page *pdfPage, step *Step) pdfRef {
	m := page.matrix()
	corner := func(x float64, y float64) (float64, float64) { return m[0]*x + m[2]*y + m[4], m[1]*x + m[3]*y + m[5] }
	width, height := page.size()
	// the whole sign stays on the page
	left := max(min(float64(step.Points[0])/100, width-noteSize), 0)
	top := max(min(float64(step.Points[1])/100, height-noteSize), 0)
	x0, y0 := corner(left, top)
	x1, y1 := corner(left+noteSize, top+noteSize)
	look := self.add(&pdfStream{dict: pdfDict{{name: "Type", value: pdfName("XObject")}, {name: "Subtype", value: pdfName("Form")}, {name: "BBox", value: pdfArray{0, 0, noteSize, noteSize}}, {name: "Resources", value: pdfDict{}}},
		data: []byte("1 0.85 0.3 rg 0.35 0.3 0.1 RG 1 w 1.5 3.5 17 13 re B 5 13 m 15 13 l 5 10 m 15 10 l 5 7 m 11 7 l S")})
	return self.add(pdfDict{{name: "Type", value: pdfName("Annot")}, {name: "Subtype", value: pdfName("Text")}, {name: "Rect", value: pdfArray{min(x0, x1), min(y0, y1), max(x0, x1), max(y0, y1)}},
		{name: "Contents", value: writePdfText(step.Text)}, {name: "Name", value: pdfName("Note")}, {name: "F", value: 4}, {name: "C", value: pdfArray{1, 0.85, 0.3}}, {name: "P", value: page.ref}, {name: "AP", value: pdfDict{{name: "N", value: look}}}})
}

func (self *pdfWriter) dictOf(ref pdfRef, held pdfDict) pdfDict {
	if changed, isDict := self.changed[ref.number].(pdfDict); isDict {
		return changed
	}
	return held
}

func (self *pdfWriter) writeField(field *pdfField, held pdfFilled) error {
	dict := self.dictOf(field.ref, field.dict)
	switch field.kind {
	case PdfFieldCheck, PdfFieldRadio:
		value := pdfName("Off")
		if held.text != "" {
			value = pdfName(held.text)
		}
		self.changed[field.ref.number] = dict.with("V", value)
		for _, place := range field.places {
			state := pdfName("Off")
			if place.onValue == held.text {
				state = value
			}
			self.changed[place.ref.number] = self.dictOf(place.ref, place.dict).with("AS", state)
		}
		return nil
	}
	// the choice's place in its list, and a text with styles, would say something else
	self.changed[field.ref.number] = dict.with("V", writePdfText(field.valueOf(held.text))).without("I", "RV")
	words := pdfRef{}
	if held.drawn != nil {
		var err error
		if words, err = self.writeWords(held.drawn); err != nil {
			return err
		}
	}
	for _, place := range field.places {
		look := self.add(self.lookOf(field, place, held.text, words))
		self.changed[place.ref.number] = self.dictOf(place.ref, place.dict).with("AP", pdfDict{{name: "N", value: look}})
	}
	return nil
}

// The painted letters: one black pixel, seen only where the letters are.
func (self *pdfWriter) writeWords(drawn []byte) (pdfRef, error) {
	painted, err := png.Decode(bytes.NewReader(drawn))
	if err != nil {
		return pdfRef{}, errPdf
	}
	bounds := painted.Bounds()
	mask := make([]byte, 0, bounds.Dx()*bounds.Dy())
	for y := bounds.Min.Y; y < bounds.Max.Y; y += 1 {
		for x := bounds.Min.X; x < bounds.Max.X; x += 1 {
			if held, isPlain := painted.(*image.NRGBA); isPlain {
				mask = append(mask, held.NRGBAAt(x, y).A)
				continue
			}
			_, _, _, alpha := painted.At(x, y).RGBA()
			mask = append(mask, byte(alpha>>8))
		}
	}
	picture := func(width int, height int) pdfDict {
		return pdfDict{{name: "Type", value: pdfName("XObject")}, {name: "Subtype", value: pdfName("Image")}, {name: "Width", value: width}, {name: "Height", value: height}, {name: "ColorSpace", value: pdfName("DeviceGray")}, {name: "BitsPerComponent", value: 8}}
	}
	alpha := self.add(packedStream(picture(bounds.Dx(), bounds.Dy()), mask))
	return self.add(&pdfStream{dict: picture(1, 1).with("SMask", alpha), data: []byte{0}}), nil
}

// The color and the size of the letters that a form asks for, 0 for a size that fits.
func readPdfLook(look string) (color string, size float64) {
	color = "0 g"
	scanner := &pdfScanner{data: []byte(look)}
	numbers := []string{}
	for {
		scanner.space()
		if scanner.at >= len(scanner.data) {
			return color, size
		}
		value, err := scanner.value(0)
		if err != nil {
			return color, size
		}
		switch value := value.(type) {
		case pdfNumber:
			if _, ok := pdfFloat(value); ok {
				numbers = append(numbers, string(value))
			}
		case pdfWord:
			count := map[pdfWord]int{"g": 1, "rg": 3, "k": 4}[value]
			switch {
			case count > 0 && len(numbers) >= count:
				color = strings.Join(numbers[len(numbers)-count:], " ") + " " + string(value)
			case value == "Tf" && len(numbers) > 0:
				size, _ = pdfFloat(pdfNumber(numbers[len(numbers)-1]))
				size = min(max(size, 0), 200)
			}
			numbers = nil
		}
	}
}

func (self *pdfWriter) lookOf(field *pdfField, place *pdfWidget, text string, words pdfRef) *pdfStream {
	width, height := place.size()
	dict := pdfDict{{name: "Type", value: pdfName("XObject")}, {name: "Subtype", value: pdfName("Form")}, {name: "BBox", value: pdfArray{0, 0, width, height}}}
	switch place.turn {
	case 90:
		dict = append(dict, pdfEntry{name: "Matrix", value: pdfArray{0, 1, -1, 0, height, 0}})
	case 180:
		dict = append(dict, pdfEntry{name: "Matrix", value: pdfArray{-1, 0, 0, -1, width, height}})
	case 270:
		dict = append(dict, pdfEntry{name: "Matrix", value: pdfArray{0, -1, 1, 0, 0, width}})
	}
	out := []byte{}
	number := func(value float64) { out = append(appendPdf(out, value), ' ') }
	// the ground and the frame that the form gives its fields
	objects := self.document.objects
	form := objects.dict(place.dict.get("MK"))
	paint := func(name pdfName, words map[int]string) bool {
		array := objects.array(form.get(name))
		word := words[len(array)]
		if word == "" {
			return false
		}
		for _, one := range array {
			held, _ := pdfFloat(objects.resolve(one))
			number(held)
		}
		out = append(out, word...)
		return true
	}
	if paint("BG", map[int]string{1: "g ", 3: "rg ", 4: "k "}) {
		out = append(out, "0 0 "...)
		number(width)
		number(height)
		out = append(out, "re f\n"...)
	}
	line := 1.0
	if held, ok := pdfFloat(objects.resolve(objects.dict(place.dict.get("BS")).get("W"))); ok {
		line = max(held, 0)
	}
	if line > 0 && paint("BC", map[int]string{1: "G ", 3: "RG ", 4: "K "}) {
		number(line)
		out = append(out, "w "...)
		number(line / 2)
		number(line / 2)
		number(width - line)
		number(height - line)
		out = append(out, "re S\n"...)
	}
	resources := pdfDict{}
	out = append(out, "/Tx BMC q\n"...)
	number(line)
	number(line)
	number(max(width-2*line, 0))
	number(max(height-2*line, 0))
	out = append(out, "re W n\n"...)
	switch {
	case words.number > 0:
		number(width)
		out = append(out, "0 0 "...)
		number(height)
		out = append(out, "0 0 cm /Words Do\n"...)
		resources = pdfDict{{name: "XObject", value: pdfDict{{name: "Words", value: words}}}}
	case field.flags&pdfFlagSecret != 0 && field.kind == PdfFieldText:
		text = strings.Repeat("*", len([]rune(text)))
		fallthrough
	default:
		letters, _ := winAnsi(text)
		out = append(out, textOf(field, letters, width, height, line)...)
		resources = pdfDict{{name: "Font", value: pdfDict{{name: "Helv", value: pdfDict{{name: "Type", value: pdfName("Font")}, {name: "Subtype", value: pdfName("Type1")}, {name: "BaseFont", value: pdfName("Helvetica")}, {name: "Encoding", value: pdfName("WinAnsiEncoding")}}}}}}
	}
	out = append(out, "Q EMC"...)
	return packedStream(append(dict, pdfEntry{name: "Resources", value: resources}), out)
}

// The letters of a field, each line where it stands.
func textOf(field *pdfField, letters []byte, width float64, height float64, line float64) []byte {
	color, size := readPdfLook(field.look)
	pad := 2 * max(line, 1)
	room := max(width-2*pad, 1)
	isLong := field.kind == PdfFieldText && field.flags&pdfFlagLong != 0
	const lead = 1.15
	lines := [][]byte{letters}
	switch {
	case isLong:
		isAuto := size == 0
		if isAuto {
			size = 12
		}
		for {
			lines = wrapped(letters, room/size)
			if !isAuto || size <= 4 || float64(len(lines))*size*lead <= height-2*pad {
				break
			}
			size -= 0.5
		}
	case size == 0:
		size = min(max((height-2*max(line, 1))*0.75, 4), 12)
		if held := helveticaWidth(letters); held*size > room {
			size = max(room/held, 4)
		}
	}
	out := fmt.Appendf(nil, "BT %s /Helv ", color)
	out = append(appendPdf(out, size), " Tf\n"...)
	place := func(x float64, y float64, part []byte) {
		out = append(out, "1 0 0 1 "...)
		out = append(appendPdf(out, x), ' ')
		out = append(appendPdf(out, y), " Tm "...)
		out = append(appendPdf(out, pdfString(part)), " Tj\n"...)
	}
	// Helvetica's capitals are 0.718 high, and its deepest letters go 0.207 under the line
	y := (height-0.718*size)/2 + 0.02*size
	if isLong {
		y = height - pad - 0.9*size
	}
	for _, one := range lines {
		if field.flags&pdfFlagComb != 0 && field.maxLength > 0 && !isLong {
			// one letter in each box
			for i := range one {
				box := width / float64(field.maxLength)
				place(float64(i)*box+(box-helveticaWidth(one[i:i+1])*size)/2, y, one[i:i+1])
			}
			continue
		}
		x := pad
		if left := room - helveticaWidth(one)*size; field.align == 1 {
			x += max(left/2, 0)
		} else if field.align == 2 {
			x += max(left, 0)
		}
		place(x, y, one)
		if y -= size * lead; y < -size {
			break
		}
	}
	return append(out, "ET\n"...)
}

// The lines of a text no wider than most, letters of size 1. A word that is wider stays whole on a line of its own.
func wrapped(letters []byte, most float64) [][]byte {
	lines := [][]byte{}
	for _, one := range bytes.Split(letters, []byte("\n")) {
		line := []byte{}
		width := 0.0
		for i, word := range bytes.Split(one, []byte(" ")) {
			held := helveticaWidth(word)
			if i > 0 {
				if width+held+0.278 > most && len(line) > 0 {
					lines = append(lines, line)
					line, width = []byte{}, 0
				} else {
					line = append(line, ' ')
					width += 0.278
				}
			}
			line = append(line, word...)
			width += held
		}
		lines = append(lines, line)
	}
	return lines
}
