package filedoc

// picture_files.go -- what stands around the pixels in a picture's file: how they are turned, what their colors mean,
// and where the picture was taken. Everything is read from files of strangers: a length is never believed.

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"iter"
	"slices"
	"strings"
)

type pictureChunk struct {
	name string
	// the whole chunk in the file, and what it holds
	start, end         int
	dataStart, dataEnd int
}

func pngChunks(content []byte) iter.Seq[pictureChunk] {
	return func(yield func(pictureChunk) bool) {
		for at := 8; at+12 <= len(content); {
			size := int64(binary.BigEndian.Uint32(content[at:]))
			if size > int64(len(content)-at-12) {
				return
			}
			chunk := pictureChunk{name: string(content[at+4 : at+8]), start: at, end: at + 12 + int(size), dataStart: at + 8, dataEnd: at + 8 + int(size)}
			if !yield(chunk) || chunk.name == "IEND" {
				return
			}
			at = chunk.end
		}
	}
}

func webpChunks(content []byte) iter.Seq[pictureChunk] {
	return func(yield func(pictureChunk) bool) {
		for at := 12; at+8 <= len(content); {
			size := int64(binary.LittleEndian.Uint32(content[at+4:]))
			if size > int64(len(content)-at-8) {
				return
			}
			chunk := pictureChunk{name: string(content[at : at+4]), start: at, dataStart: at + 8, dataEnd: at + 8 + int(size)}
			chunk.end = min(chunk.dataEnd+int(size%2), len(content))
			if !yield(chunk) {
				return
			}
			at = chunk.end
		}
	}
}

// The parts of a JPEG before its pixels. name is the marker's byte.
func jpegParts(content []byte) iter.Seq[pictureChunk] {
	return func(yield func(pictureChunk) bool) {
		for at := 2; at+4 <= len(content); {
			if content[at] != 0xff {
				return
			}
			marker := content[at+1]
			if marker == 0xff {
				// filling
				at += 1
				continue
			}
			if marker == 0x01 || marker >= 0xd0 && marker <= 0xd9 {
				if marker == 0xd9 {
					return
				}
				at += 2
				continue
			}
			size := int(binary.BigEndian.Uint16(content[at+2:]))
			if size < 2 || size > len(content)-at-2 {
				return
			}
			chunk := pictureChunk{name: string([]byte{marker}), start: at, end: at + 2 + size, dataStart: at + 4, dataEnd: at + 2 + size}
			if !yield(chunk) || marker == 0xda {
				return
			}
			at = chunk.end
		}
	}
}

type jpegShape struct {
	width, height int
	// how many values a pixel has, with the colors' smaller number counted
	samples       float64
	isProgressive bool
	// about how well it was written, 1 to 100
	quality int
}

func jpegFrame(content []byte) jpegShape {
	shape := jpegShape{quality: 92}
	for part := range jpegParts(content) {
		data := content[part.dataStart:part.dataEnd]
		switch marker := part.name[0]; {
		case marker == 0xdb && len(data) >= 65 && data[0] == 0:
			// the light's table: the usual one says 16 for its first value at a quality of 50
			sum := 0
			for _, one := range data[1:65] {
				sum += int(one)
			}
			// the usual table's sum is 3692
			scale := float64(sum) * 100 / 3692
			if scale <= 100 {
				shape.quality = int((200 - scale) / 2)
			} else {
				shape.quality = int(5000 / scale)
			}
		case marker >= 0xc0 && marker <= 0xcf && marker != 0xc4 && marker != 0xc8 && marker != 0xcc:
			if len(data) < 6 || len(data) < 6+3*int(data[5]) || data[5] == 0 {
				return jpegShape{}
			}
			shape.isProgressive = marker == 0xc2
			shape.height, shape.width = int(binary.BigEndian.Uint16(data[1:])), int(binary.BigEndian.Uint16(data[3:]))
			most, all := 1, 0
			for i := range int(data[5]) {
				one := data[7+3*i]
				all += int(one>>4) * int(one&15)
				most = max(most, int(one>>4)*int(one&15))
			}
			shape.samples = float64(all) / float64(most)
			return shape
		}
	}
	return jpegShape{}
}

const exifHead = "Exif\x00\x00"

// One value of a table in EXIF's data.
type exifEntry struct {
	at    int
	tag   uint16
	kind  uint16
	count uint32
}

func exifOrder(data []byte) binary.ByteOrder {
	switch {
	case len(data) >= 8 && string(data[:4]) == "II*\x00":
		return binary.LittleEndian
	case len(data) >= 8 && string(data[:4]) == "MM\x00*":
		return binary.BigEndian
	}
	return nil
}

func exifEntries(data []byte, order binary.ByteOrder, at uint32) []exifEntry {
	if int64(at)+2 > int64(len(data)) {
		return nil
	}
	count := int(order.Uint16(data[at:]))
	entries := []exifEntry{}
	for i := range count {
		place := int(at) + 2 + 12*i
		if place+12 > len(data) {
			break
		}
		entries = append(entries, exifEntry{at: place, tag: order.Uint16(data[place:]), kind: order.Uint16(data[place+2:]), count: order.Uint32(data[place+4:])})
	}
	return entries
}

// Where EXIF's data says how the picture is turned, -1 if it doesn't.
func orientationPlace(data []byte) (int, binary.ByteOrder) {
	order := exifOrder(data)
	if order == nil {
		return -1, nil
	}
	for _, one := range exifEntries(data, order, order.Uint32(data[4:])) {
		if one.tag == 0x0112 && one.kind == 3 && one.count == 1 {
			return one.at + 8, order
		}
	}
	return -1, order
}

func exifOrientation(content []byte) int {
	for part := range jpegParts(content) {
		data := content[part.dataStart:part.dataEnd]
		if part.name[0] == 0xe1 && bytes.HasPrefix(data, []byte(exifHead)) {
			data = data[len(exifHead):]
			if place, order := orientationPlace(data); place >= 0 {
				if held := int(order.Uint16(data[place:])); held >= 1 && held <= 8 {
					return held
				}
			}
			return 1
		}
	}
	return 1
}

// The same JPEG that says it is turned another way. The small picture some cameras put in goes: it would be turned wrong.
func withOrientation(content []byte, orientation int) []byte {
	for part := range jpegParts(content) {
		data := content[part.dataStart:part.dataEnd]
		if part.name[0] != 0xe1 || !bytes.HasPrefix(data, []byte(exifHead)) {
			continue
		}
		changed := slices.Clone(content)
		inside := changed[part.dataStart+len(exifHead) : part.dataEnd]
		place, order := orientationPlace(inside)
		if place < 0 {
			break
		}
		order.PutUint16(inside[place:], uint16(orientation))
		withoutThumbnail(inside, order)
		return changed
	}
	// a new part right behind the beginning, and what the file had of the kind goes
	data := []byte(exifHead + "MM\x00*\x00\x00\x00\x08\x00\x01\x01\x12\x00\x03\x00\x00\x00\x01\x00")
	data = append(data, byte(orientation), 0, 0, 0, 0, 0, 0)
	kept := []splice{{start: 2, end: 2, text: string(jpegPart(0xe1, data))}}
	for part := range jpegParts(content) {
		if part.name[0] == 0xe1 && bytes.HasPrefix(content[part.dataStart:part.dataEnd], []byte(exifHead)) {
			kept = append(kept, splice{start: part.start, end: part.end})
		}
	}
	return applySplices(content, kept)
}

// Cuts the way to EXIF's second table, which holds the small picture, and empties the picture.
func withoutThumbnail(data []byte, order binary.ByteOrder) {
	first := order.Uint32(data[4:])
	if int64(first)+2 > int64(len(data)) {
		return
	}
	next := int(first) + 2 + 12*int(order.Uint16(data[first:]))
	if next+4 > len(data) {
		return
	}
	start, size := uint32(0), uint32(0)
	for _, one := range exifEntries(data, order, order.Uint32(data[next:])) {
		switch one.tag {
		case 0x0201:
			start = order.Uint32(data[one.at+8:])
		case 0x0202:
			size = order.Uint32(data[one.at+8:])
		}
	}
	if int64(start)+int64(size) <= int64(len(data)) {
		clear(data[start : start+size])
	}
	clear(data[next : next+4])
}

func jpegPart(marker byte, data []byte) []byte {
	out := []byte{0xff, marker}
	return append(binary.BigEndian.AppendUint16(out, uint16(len(data)+2)), data...)
}

// written with what original says its colors mean.
func withJpegColors(written []byte, original []byte) []byte {
	parts := []byte{}
	for part := range jpegParts(original) {
		if part.name[0] == 0xe2 && bytes.HasPrefix(original[part.dataStart:part.dataEnd], []byte("ICC_PROFILE\x00")) {
			parts = append(parts, original[part.start:part.end]...)
		}
	}
	if len(parts) == 0 {
		return written
	}
	return slices.Concat(written[:2], parts, written[2:])
}

func withPngColors(written []byte, original []byte) []byte {
	parts := []byte{}
	for chunk := range pngChunks(original) {
		switch chunk.name {
		case "iCCP", "sRGB", "gAMA", "cHRM", "cICP", "pHYs":
			parts = append(parts, original[chunk.start:chunk.end]...)
		}
	}
	const head = 8 + 12 + 13
	if len(parts) == 0 || len(written) < head {
		return written
	}
	return slices.Concat(written[:head], parts, written[head:])
}

func pngChunk(name string, data []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
	out = append(append(out, name...), data...)
	return binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(out[4:]))
}

// Whether a picture says where it was taken.
func HasLocation(content []byte) bool {
	_, isFound := WithoutLocation(content)
	return isFound
}

// Words that notes about a picture use for a place. Notes of this kind go whole: they are text for programs, and a part
// that isn't known could name the place too.
func namesPlace(notes []byte) bool {
	held := strings.ToLower(string(bytes.ReplaceAll(notes, []byte{0}, nil)))
	for _, word := range []string{"gps", "location", "latitude", "longitude", "photoshop:city", "photoshop:state", "photoshop:country", "geotag"} {
		if strings.Contains(held, word) {
			return true
		}
	}
	return false
}

// Empties the table of the place in EXIF's data, in place. The notes a camera's maker adds in a form of its own go with
// it, because some have the place too.
func clearPlace(data []byte) bool {
	order := exifOrder(data)
	if order == nil {
		return false
	}
	isFound := false
	sizes := [13]int{1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8}
	wipe := func(one exifEntry) {
		if int(one.kind) < len(sizes) {
			if size := int64(sizes[one.kind]) * int64(one.count); size > 4 {
				if start := int64(order.Uint32(data[one.at+8:])); start+size <= int64(len(data)) {
					clear(data[start : start+size])
				}
			}
		}
		clear(data[one.at+8 : one.at+12])
	}
	makers := []exifEntry{}
	first := order.Uint32(data[4:])
	tables := []uint32{first}
	if int64(first)+2 <= int64(len(data)) {
		if next := int(first) + 2 + 12*int(order.Uint16(data[first:])); next+4 <= len(data) {
			tables = append(tables, order.Uint32(data[next:]))
		}
	}
	for _, table := range tables {
		for _, one := range exifEntries(data, order, table) {
			switch one.tag {
			case 0x8825:
				held := exifEntries(data, order, order.Uint32(data[one.at+8:]))
				for _, value := range held {
					wipe(value)
					clear(data[value.at : value.at+8])
				}
				if at := int(order.Uint32(data[one.at+8:])); len(held) > 0 {
					isFound = true
					clear(data[at : at+2])
				}
			case 0x8769:
				for _, value := range exifEntries(data, order, order.Uint32(data[one.at+8:])) {
					if value.tag == 0x927c {
						makers = append(makers, value)
					}
				}
			}
		}
	}
	if isFound {
		for _, one := range makers {
			wipe(one)
		}
	}
	return isFound
}

// content without the place where the picture was taken, and whether it had one. The pixels are the same bytes. A file
// that has none comes back as it is.
func WithoutLocation(content []byte) ([]byte, bool) {
	isFound := false
	switch PictureFormat(content) {
	case PictureJpeg:
		changed := slices.Clone(content)
		gone := []splice{}
		for part := range jpegParts(content) {
			data := changed[part.dataStart:part.dataEnd]
			switch marker := part.name[0]; {
			case marker == 0xe1 && bytes.HasPrefix(data, []byte(exifHead)):
				isFound = clearPlace(data[len(exifHead):]) || isFound
			case marker == 0xe1 && bytes.HasPrefix(data, []byte("http://ns.adobe.com/")) && namesPlace(data),
				marker == 0xed && hasPlaceRecord(data):
				isFound = true
				gone = append(gone, splice{start: part.start, end: part.end})
			}
		}
		if isFound {
			// XMP can go on in more parts, which don't say again what they are about
			for part := range jpegParts(content) {
				data := content[part.dataStart:part.dataEnd]
				if part.name[0] == 0xe1 && bytes.HasPrefix(data, []byte("http://ns.adobe.com/xmp/extension/")) && !slices.ContainsFunc(gone, func(one splice) bool { return one.start == part.start }) {
					gone = append(gone, splice{start: part.start, end: part.end})
				}
			}
			slices.SortFunc(gone, func(a splice, b splice) int { return a.start - b.start })
			return applySplices(changed, gone), true
		}
	case PicturePng:
		splices := []splice{}
		for chunk := range pngChunks(content) {
			data := content[chunk.dataStart:chunk.dataEnd]
			switch chunk.name {
			case "eXIf":
				held := slices.Clone(data)
				if clearPlace(held) {
					splices = append(splices, splice{start: chunk.start, end: chunk.end, text: string(pngChunk("eXIf", held))})
				}
			case "tEXt", "iTXt", "zTXt":
				// what is packed can't be looked through cheaply, so it goes
				isPacked := chunk.name == "zTXt" || bytes.HasPrefix(data, []byte("XML:com.adobe.xmp\x00\x01")) || bytes.HasPrefix(data, []byte("Raw profile"))
				if isPacked || namesPlace(data) {
					splices = append(splices, splice{start: chunk.start, end: chunk.end})
				}
			}
		}
		if len(splices) > 0 {
			return applySplices(content, splices), true
		}
	case PictureWebp:
		changed := slices.Clone(content)
		for chunk := range webpChunks(content) {
			data := changed[chunk.dataStart:chunk.dataEnd]
			switch chunk.name {
			case "EXIF":
				isFound = clearPlace(bytes.TrimPrefix(data, []byte(exifHead))) || isFound
			case "XMP ":
				if namesPlace(data) {
					// spaces: the file's other parts stay where they are
					isFound = true
					copy(data, bytes.Repeat([]byte(" "), len(data)))
				}
			}
		}
		if isFound {
			return changed, true
		}
	case PictureHeic:
		return withoutHeicPlace(content)
	}
	return content, false
}

// Whether a part of Photoshop's names a place: its IPTC records 2:26, 2:27, 2:90 to 2:101.
func hasPlaceRecord(data []byte) bool {
	for i := 0; i+5 <= len(data); i += 1 {
		if data[i] == 0x1c && data[i+1] == 2 && (data[i+2] == 26 || data[i+2] == 27 || data[i+2] >= 90 && data[i+2] <= 101) {
			return true
		}
	}
	return false
}

// HEIC keeps its notes in items somewhere in the file. Their bytes are found by how they begin, and changed in place.
func withoutHeicPlace(content []byte) ([]byte, bool) {
	changed := slices.Clone(content)
	isFound := false
	for _, head := range []string{"II*\x00", "MM\x00*"} {
		for at := 0; ; {
			next := bytes.Index(changed[at:], []byte(head))
			if next < 0 {
				break
			}
			at += next
			isFound = clearPlace(changed[at:]) || isFound
			at += len(head)
		}
	}
	for at := 0; ; {
		start := bytes.Index(changed[at:], []byte("<x:xmpmeta"))
		if start < 0 {
			break
		}
		start += at
		const closing = "</x:xmpmeta>"
		size := bytes.Index(changed[start:], []byte(closing))
		if size < 0 {
			break
		}
		at = start + size + len(closing)
		if namesPlace(changed[start:at]) {
			isFound = true
			copy(changed[start:at], bytes.Repeat([]byte(" "), at-start))
		}
	}
	if !isFound {
		return content, false
	}
	return changed, true
}
