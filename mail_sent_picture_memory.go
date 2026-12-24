//go:build !ios_extension && !sidecar_http

// The memory a stranger's picture takes to decode (mail_sent_picture.go, and the gateway's gateway_images.go), counted
// from its bytes before a decoder allocates for it: the most image/png, image/jpeg, image/gif and x/image/webp hold,
// each as its own source allocates. Whoever sent the file wrote its headers too, so what does not plainly take less
// counts as the most its format can take, and nothing is counted from a header that the decoder may not be the one to
// read:
//
//	PNG    a byte a pixel for gray and for a palette, 4 for color, twice that at 16 bits. Where the file names a clear
//	       color (tRNS), gray is decoded as color, whatever its header says. An interlaced one holds its passes beside it
//	JPEG   its parts, in whole units of up to 32 pixels a side, a byte a sample; 4 more for each of one stored in passes;
//	       whole planes where its parts are sampled as few are; and 4 bytes a pixel more where it is written a second
//	       time: one of four parts, and one of red, green and blue. Its own frame header alone says it takes less,
//	       reached over plain segments: at a stray byte the decoder looks on for the next marker, and nothing here
//	       guesses which it finds
//	GIF    a byte a pixel, and as much again to put an interlaced one's rows in order
//	WebP   a photo's three planes; for a lossless one, and for the clear part of a photo stored as one, each step's 4
//	       bytes a pixel and its code tables, which a small file can make vast. Its chunks say which it is, not the
//	       header over them
//
// The tests hold each count against what the decoder allocates, so a decoder that changes shows there.
// Package-level functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"encoding/binary"
	"image/color"
	"io"

	"golang.org/x/image/riff"
)

// The most bytes image/png holds for data, a picture of model, width by height.
func mailSentPngByteCount(data []byte, model color.Model, width int64, height int64) int64 {
	perPixel := int64(4)
	switch model {
	case color.GrayModel, color.Gray16Model:
		perPixel = 1
		if model == color.Gray16Model {
			perPixel = 2
		}
		if bytes.Contains(data, []byte("tRNS")) {
			perPixel *= 4
		}
	case color.RGBA64Model, color.NRGBA64Model:
		perPixel = 8
	default:
		if _, ok := model.(color.Palette); ok {
			perPixel = 1
		}
	}
	// with the row it reads and the one above
	byteCount := perPixel * width * (height + 2)
	if len(data) < 29 || data[28] != 0 {
		byteCount *= 2
	}
	return byteCount
}

// The most bytes image/gif holds for a picture whose screen is width by height.
func mailSentGifByteCount(width int64, height int64) int64 {
	return 2 * width * height
}

// One part of a JPEG: its samples in one unit, across and down.
type mailSentJpegPart struct {
	horizontal int64
	vertical   int64
}

// What a JPEG's own segments say before its pixels: how it is stored, and how a camera held it.
type mailSentJpegNote struct {
	// stored in passes
	progressive bool
	parts       []mailSentJpegPart
	// decoded, it is written a second time: its black is laid over it, or its parts are red, green and blue
	rewritten   bool
	orientation int
}

// The most bytes image/jpeg holds for the picture, width by height.
func (self *mailSentJpegNote) decodeByteCount(width int64, height int64) int64 {
	horizontal, vertical, sampleCount := int64(1), int64(1), int64(0)
	for _, part := range self.parts {
		horizontal, vertical = max(horizontal, part.horizontal), max(vertical, part.vertical)
		sampleCount += part.horizontal * part.vertical
	}
	// one unit holds a block of 8 by 8 for each sample
	unitCount := ((width + 8*horizontal - 1) / (8 * horizontal)) * ((height + 8*vertical - 1) / (8 * vertical))
	planeCount := sampleCount
	if 3 <= len(self.parts) && !self.usual(horizontal, vertical) {
		planeCount = max(sampleCount, 4*horizontal*vertical)
	}
	byteCount := 64 * unitCount * planeCount
	if self.progressive {
		byteCount += 4 * 64 * unitCount * sampleCount
	}
	if self.rewritten {
		byteCount += 4 * width * height
	}
	return byteCount
}

// Whether three or four parts are sampled in one of the ways Go holds as they are, given the most samples of one across
// and down. In any other way it holds whole planes.
func (self *mailSentJpegNote) usual(horizontal int64, vertical int64) bool {
	first, second, third := self.parts[0], self.parts[1], self.parts[2]
	if first.horizontal != horizontal || first.vertical != vertical || second != third {
		return false
	}
	across, down := horizontal/second.horizontal, vertical/second.vertical
	return (across == 1 || across == 2 || across == 4) && (down == 1 || down == 2)
}

// Reads the segments of data up to its frame's header. Until that is read it is the most a JPEG takes.
func mailSentJpegNoteOf(data []byte) *mailSentJpegNote {
	whole := mailSentJpegPart{horizontal: 4, vertical: 4}
	note := &mailSentJpegNote{progressive: true, parts: []mailSentJpegPart{whole, whole, whole, whole}, rewritten: true, orientation: 1}
	for index := 2; index+4 <= len(data) && data[index] == 0xff; {
		marker := data[index+1]
		if marker == 0xff {
			// a filling byte before a marker
			index += 1
			continue
		}
		end := index + 2 + int(binary.BigEndian.Uint16(data[index+2:]))
		if end < index+4 || len(data) < end {
			return note
		}
		segment := data[index+4 : end]
		switch {
		case marker == 0xe1 && bytes.HasPrefix(segment, []byte("Exif\x00\x00")):
			note.orientation = mailSentExifOrientation(segment[6:])
		case 0xe0 <= marker && marker <= 0xef, marker == 0xfe, marker == 0xc4, marker == 0xdb, marker == 0xdd:
			// notes and tables
		case 0xc0 <= marker && marker <= 0xc2:
			if parts := mailSentJpegParts(segment); parts != nil {
				note.progressive, note.parts = marker == 0xc2, parts
				note.rewritten = len(parts) == 4 || len(parts) == 3 && (mailSentJpegNamesColors(segment) || mailSentJpegAdobeColors(data))
			}
			return note
		default:
			// the pixels, or a marker with no length of its own, which the decoder passes over
			return note
		}
		index = end
	}
	return note
}

// The parts a frame's header names, nil for one Go does not decode.
func mailSentJpegParts(segment []byte) []mailSentJpegPart {
	// precision, two sizes, the count, then each part's id, sampling and table
	if len(segment) < 6 || len(segment) != 6+3*int(segment[5]) {
		return nil
	}
	parts := []mailSentJpegPart{}
	for part := range int(segment[5]) {
		sampling := segment[6+3*part+1]
		horizontal, vertical := int64(sampling>>4), int64(sampling&15)
		if horizontal < 1 || 4 < horizontal || vertical < 1 || 4 < vertical {
			return nil
		}
		parts = append(parts, mailSentJpegPart{horizontal: horizontal, vertical: vertical})
	}
	switch len(parts) {
	case 1:
		// alone, a part's sampling says nothing
		return []mailSentJpegPart{{horizontal: 1, vertical: 1}}
	case 3, 4:
		return parts
	}
	return nil
}

// Whether a frame's three parts are named R, G and B.
func mailSentJpegNamesColors(segment []byte) bool {
	return segment[6] == 'R' && segment[9] == 'G' && segment[12] == 'B'
}

// Whether data has Adobe's note that its parts are colors as they are, anywhere: the decoder asks once it is done.
func mailSentJpegAdobeColors(data []byte) bool {
	name := []byte("Adobe")
	for start := 0; ; {
		found := bytes.Index(data[start:], name)
		if found < 0 {
			return false
		}
		at := start + found
		// the marker and its length before the name; after it two versions and two flags, then what the parts are
		if 4 <= at && data[at-4] == 0xff && data[at-3] == 0xee && at+11 < len(data) && data[at+11] == 0 {
			return true
		}
		start = at + len(name)
	}
}

// The orientation a camera's note gives, 1 for none (EXIF's tag 0x0112 in its first directory).
func mailSentExifOrientation(note []byte) int {
	if len(note) < 8 {
		return 1
	}
	var order binary.ByteOrder
	switch string(note[:4]) {
	case "II*\x00":
		order = binary.LittleEndian
	case "MM\x00*":
		order = binary.BigEndian
	default:
		return 1
	}
	offset := int64(order.Uint32(note[4:]))
	if int64(len(note)) < offset+2 {
		return 1
	}
	entries := note[offset+2:]
	for range int(order.Uint16(note[offset:])) {
		if len(entries) < 12 {
			return 1
		}
		if order.Uint16(entries) == 0x0112 {
			if orientation := int(order.Uint16(entries[8:])); 1 <= orientation && orientation <= 8 {
				return orientation
			}
			return 1
		}
		entries = entries[12:]
	}
	return 1
}

// What x/image/vp8l holds for the codes of a lossless picture: groups of five tables, at most one for 4 by 4 pixels and
// 2,600 in all, with one each for the small pictures its steps are stored as; a table's own 536 bytes, and 16 for each
// symbol it has. A group has at most 3,136 symbols, and a byte of the file names at most 24.
const (
	mailSentWebpGroupMaxCount       = 2600
	mailSentWebpStepMaxCount        = 5
	mailSentWebpGroupByteCount      = 5 * 536
	mailSentWebpGroupSymbolMaxCount = 3136
	mailSentWebpByteSymbolMaxCount  = 24
	mailSentWebpSymbolByteCount     = 16
)

// The most bytes of a lossless picture's pixels, and of each step's beside them, for one pixel.
const mailSentWebpLosslessPixelByteCount = 12

// The most bytes x/image/vp8l holds for a lossless picture stored in byteCount bytes, width by height.
func mailSentWebpLosslessByteCount(byteCount int64, width int64, height int64) int64 {
	groupCount := min(mailSentWebpGroupMaxCount, ((width+3)/4)*((height+3)/4)) + mailSentWebpStepMaxCount
	symbolCount := min(groupCount*mailSentWebpGroupSymbolMaxCount, mailSentWebpByteSymbolMaxCount*byteCount)
	return mailSentWebpLosslessPixelByteCount*width*height + groupCount*mailSentWebpGroupByteCount + symbolCount*mailSentWebpSymbolByteCount
}

// The most bytes x/image/webp holds for data, a picture of width by height, and whether it is a photo with no clear
// part. Its chunks are read as the decoder reads them.
func mailSentWebpByteCount(data []byte, width int64, height int64) (int64, bool) {
	// where its chunks end before a picture, the whole file as one
	most := mailSentWebpLosslessByteCount(int64(len(data)), width, height)
	_, chunks, err := riff.NewReader(bytes.NewReader(data))
	if err != nil {
		return most, false
	}
	clearByteCount := int64(0)
	for {
		id, byteCount, chunk, err := chunks.Next()
		if err != nil {
			return most, false
		}
		switch string(id[:]) {
		case "VP8L":
			return mailSentWebpLosslessByteCount(int64(byteCount), width, height), false
		case "VP8 ":
			// three planes, two of them a quarter, in units of 16 pixels a side
			return ((width+15)/16)*((height+15)/16)*16*16*3/2 + clearByteCount, clearByteCount == 0
		case "ALPH":
			header := [1]byte{}
			if _, err := io.ReadFull(chunk, header[:]); err != nil {
				return most, false
			}
			clearByteCount += width * height
			if header[0]&3 != 0 {
				clearByteCount += mailSentWebpLosslessByteCount(int64(byteCount), width, height)
			}
		}
	}
}
