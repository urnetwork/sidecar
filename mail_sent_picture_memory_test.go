//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"runtime"
	"slices"
	"testing"

	"golang.org/x/image/webp"
)

// A JPEG's segment.
func testMailSentSegment(marker byte, body ...byte) []byte {
	return append([]byte{0xff, marker, byte((len(body) + 2) >> 8), byte(len(body) + 2)}, body...)
}

// A frame's header, its parts by id and sampling.
func testMailSentFrame(marker byte, width int, height int, ids string, samplings ...byte) []byte {
	body := []byte{8, byte(height >> 8), byte(height), byte(width >> 8), byte(width), byte(len(samplings))}
	for index, sampling := range samplings {
		body = append(body, ids[index], sampling, 0)
	}
	return testMailSentSegment(marker, body...)
}

// Adobe's note of what the parts are: 0 colors as they are, 1 and 2 not.
func testMailSentAdobe(parts byte) []byte {
	return testMailSentSegment(0xee, append([]byte("Adobe\x00\x64\x00\x00\x00\x00"), parts)...)
}

// The tables and pixels of a gray field, one scan for each part of ids, and the end. Every code is one bit and nothing.
func testMailSentScans(progressive bool, width int, height int, ids string) []byte {
	table := append([]byte{1}, make([]byte, 16)...)
	data := testMailSentSegment(0xc4, append(append([]byte{0x00}, table...), append([]byte{0x10}, table...)...)...)
	for index := range len(ids) {
		last := byte(63)
		if progressive {
			last = 0
		}
		data = append(data, testMailSentSegment(0xda, 1, ids[index], 0, 0, last, 0)...)
		// two bits a block of 64 pixels at most, for a part as large as the picture in whole units
		data = append(data, make([]byte, (width+64)*(height+64)/256+64)...)
	}
	return append(data, 0xff, 0xd9)
}

// The bytes decode allocates, the least of a few times, so what runs beside it does not count.
func testMailSentAllocated(decode func()) int64 {
	least := uint64(1) << 62
	for range 3 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		decode()
		runtime.ReadMemStats(&after)
		least = min(least, after.TotalAlloc-before.TotalAlloc)
	}
	return int64(least)
}

// What a decoder takes beside its pixels: its tables, its reader and what it undoes the packing with.
const testMailSentDecoderByteCount = 512 * 1024

// The count of a photo is never less than its decoder allocates, however its parts are sampled and named and wherever
// its header stands, and it is no more for one stored plainly.
func TestMailSentPictureCountsAtLeastWhatAJpegTakes(t *testing.T) {
	const width, height = 1100, 900
	join := func(parts ...[]byte) []byte { return slices.Concat(append([][]byte{{0xff, 0xd8}}, parts...)...) }
	plain := func(marker byte, ids string, samplings ...byte) []byte {
		return join(testMailSentFrame(marker, width, height, ids, samplings...), testMailSentScans(marker == 0xc2, width, height, ids))
	}
	inPasses := testMailSentFrame(0xc2, width, height, "\x01\x02\x03", 0x11, 0x11, 0x11)
	passes := testMailSentScans(true, width, height, "\x01\x02\x03")
	harmless := testMailSentFrame(0xc0, width, height, "\x01", 0x11)
	// what follows a marker with no length, read as one, leads past the frame's header to the harmless one in a comment
	hidden := func(marker byte) []byte {
		length := 2 + len(inPasses) + 4
		return join([]byte{0xff, marker, byte(length >> 8), byte(length)}, inPasses, testMailSentSegment(0xfe, harmless...), passes)
	}
	for _, c := range []struct {
		name  string
		data  []byte
		exact bool
	}{
		{name: "usual photo", data: plain(0xc0, "\x01\x02\x03", 0x22, 0x11, 0x11), exact: true},
		{name: "half across", data: plain(0xc1, "\x01\x02\x03", 0x21, 0x11, 0x11), exact: true},
		{name: "a quarter across", data: plain(0xc0, "\x01\x02\x03", 0x42, 0x11, 0x11), exact: true},
		{name: "full color", data: plain(0xc0, "\x01\x02\x03", 0x11, 0x11, 0x11), exact: true},
		{name: "gray", data: plain(0xc0, "\x01", 0x11), exact: true},
		{name: "gray that says more", data: plain(0xc0, "\x01", 0x44), exact: true},
		{name: "in passes", data: plain(0xc2, "\x01\x02\x03", 0x11, 0x11, 0x11), exact: true},
		{name: "a photo in passes", data: plain(0xc2, "\x01\x02\x03", 0x22, 0x11, 0x11), exact: true},
		{name: "gray in passes", data: plain(0xc2, "\x01", 0x11), exact: true},
		{name: "more color than light", data: plain(0xc0, "\x01\x02\x03", 0x11, 0x22, 0x11), exact: false},
		{name: "a quarter down", data: plain(0xc2, "\x01\x02\x03", 0x14, 0x11, 0x11), exact: false},
		{name: "red, green and blue", data: plain(0xc0, "RGB", 0x11, 0x11, 0x11), exact: true},
		{name: "red, green and blue by a note", data: join(testMailSentAdobe(0), testMailSentFrame(0xc0, width, height, "\x01\x02\x03", 0x11, 0x11, 0x11),
			testMailSentScans(false, width, height, "\x01\x02\x03")), exact: true},
		{name: "by a note after the header", data: join(testMailSentFrame(0xc0, width, height, "\x01\x02\x03", 0x11, 0x11, 0x11), testMailSentAdobe(0),
			testMailSentScans(false, width, height, "\x01\x02\x03")), exact: true},
		{name: "a note of no colors", data: join(testMailSentAdobe(1), testMailSentFrame(0xc0, width, height, "\x01\x02\x03", 0x22, 0x11, 0x11),
			testMailSentScans(false, width, height, "\x01\x02\x03")), exact: true},
		{name: "for a press", data: join(testMailSentAdobe(0), testMailSentFrame(0xc0, width, height, "\x01\x02\x03\x04", 0x11, 0x11, 0x11, 0x11),
			testMailSentScans(false, width, height, "\x01\x02\x03\x04")), exact: true},
		{name: "for a press in passes", data: join(testMailSentAdobe(2), testMailSentFrame(0xc2, width, height, "\x01\x02\x03\x04", 0x22, 0x11, 0x11, 0x22),
			testMailSentScans(true, width, height, "\x01\x02\x03\x04")), exact: true},
		{name: "narrow and tall", data: join(testMailSentFrame(0xc2, 33, 20000, "\x01\x02\x03", 0x42, 0x42, 0x42), testMailSentScans(true, 33, 20000, "\x01\x02\x03")), exact: true},
		{name: "after a stray byte", data: join([]byte{0}, inPasses, passes), exact: false},
		{name: "after a filling byte", data: join([]byte{0xff}, inPasses, passes), exact: true},
		{name: "behind a marker of nothing", data: hidden(0x00), exact: false},
		{name: "behind a restart", data: hidden(0xd3), exact: false},
	} {
		var err error
		allocated := testMailSentAllocated(func() { _, err = jpeg.Decode(bytes.NewReader(c.data)) })
		if err != nil {
			t.Errorf("%s is no picture to its decoder: %v", c.name, err)
			continue
		}
		config, err := jpeg.DecodeConfig(bytes.NewReader(c.data))
		if err != nil {
			t.Fatal(err)
		}
		count := mailSentJpegNoteOf(c.data).decodeByteCount(int64(config.Width), int64(config.Height))
		if count+testMailSentDecoderByteCount < allocated {
			t.Errorf("%s takes %d bytes and is counted as %d", c.name, allocated, count)
		}
		if c.exact && allocated < count {
			t.Errorf("%s takes %d bytes and is counted as %d, though it is stored plainly", c.name, allocated, count)
		}
	}
}

// A gray PNG whose file names a clear color.
func testMailSentClearGray(t *testing.T, picture image.Image) []byte {
	t.Helper()
	data := testMailSentPng(t, picture)
	chunk := []byte("\x00\x00\x00\x02tRNS\x00\x01")
	chunk = binary.BigEndian.AppendUint32(chunk, crc32.ChecksumIEEE(chunk[4:]))
	// after the header's chunk
	return slices.Insert(data, 33, chunk...)
}

// The same of the other formats: what a header says of a picture's color is not what its decoder holds.
func TestMailSentPictureCountsAtLeastWhatItsDecoderTakes(t *testing.T) {
	bounds := image.Rect(0, 0, 900, 700)
	interlaced := testMailSentPng(t, image.NewNRGBA(bounds))
	interlaced[28] = 1
	binary.BigEndian.PutUint32(interlaced[29:], crc32.ChecksumIEEE(interlaced[12:29]))
	for name, data := range map[string][]byte{
		"gray":                        testMailSentPng(t, image.NewGray(bounds)),
		"gray with a clear color":     testMailSentClearGray(t, image.NewGray(bounds)),
		"fine gray":                   testMailSentPng(t, image.NewGray16(bounds)),
		"fine gray, a clear color":    testMailSentClearGray(t, image.NewGray16(bounds)),
		"a palette":                   testMailSentPng(t, image.NewPaletted(bounds, color.Palette{color.Black, color.White})),
		"color":                       testMailSentPng(t, image.NewNRGBA(bounds)),
		"fine color":                  testMailSentPng(t, image.NewNRGBA64(bounds)),
		"its rows out of their order": interlaced,
		"one row":                     testMailSentPng(t, image.NewNRGBA(image.Rect(0, 0, 300000, 1))),
	} {
		config, err := png.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		allocated := testMailSentAllocated(func() { png.Decode(bytes.NewReader(data)) })
		if count := mailSentPngByteCount(data, config.ColorModel, int64(config.Width), int64(config.Height)); count+testMailSentDecoderByteCount < allocated {
			t.Errorf("%s takes %d bytes and is counted as %d", name, allocated, count)
		}
	}

	moving := &bytes.Buffer{}
	if err := gif.Encode(moving, image.NewPaletted(bounds, color.Palette{color.Black, color.White}), nil); err != nil {
		t.Fatal(err)
	}
	allocated := testMailSentAllocated(func() { gif.Decode(bytes.NewReader(moving.Bytes())) })
	if count := mailSentGifByteCount(int64(bounds.Dx()), int64(bounds.Dy())); count+testMailSentDecoderByteCount < allocated {
		t.Errorf("a gif takes %d bytes and is counted as %d", allocated, count)
	}
}

// Writes a lossless WebP's bits, the lowest first.
type testMailSentBits struct {
	data  []byte
	count int
}

func (self *testMailSentBits) write(value uint32, bitCount int) {
	for index := range bitCount {
		if self.count%8 == 0 {
			self.data = append(self.data, 0)
		}
		self.data[self.count/8] |= byte(value>>index&1) << (self.count % 8)
		self.count += 1
	}
}

// A table of one symbol, which then takes no bits.
func (self *testMailSentBits) single(symbol uint32) {
	self.write(1, 1)
	self.write(0, 1)
	self.write(1, 1)
	self.write(symbol, 8)
}

// A table of 256 symbols in as few bits as there are: every length is the one before it again, six at a time.
func (self *testMailSentBits) full(bounded bool) {
	self.write(0, 1)
	// nine lengths are named, and only the ninth, which says so, has a code
	self.write(9-4, 4)
	self.write(0, 8*3)
	self.write(1, 3)
	if bounded {
		// the lengths end before the alphabet does
		self.write(1, 1)
		self.write(2, 3)
		self.write(43-2, 6)
	} else {
		self.write(0, 1)
	}
	for range 42 {
		self.write(6-3, 2)
	}
	self.write(4-3, 2)
}

// The start of a lossless WebP of width by height.
func newTestMailSentBits(width int, height int) *testMailSentBits {
	bits := &testMailSentBits{}
	bits.write(0x2f, 8)
	bits.write(uint32(width-1), 14)
	bits.write(uint32(height-1), 14)
	// a clear part, the version, and no step
	bits.write(1, 1)
	bits.write(0, 3)
	bits.write(0, 1)
	return bits
}

// One color in a lossless WebP.
func testMailSentLossless(width int, height int) []byte {
	bits := newTestMailSentBits(width, height)
	// no color cache, one group of tables
	bits.write(0, 1)
	bits.write(0, 1)
	for _, symbol := range []uint32{0x20, 0x40, 0x60, 0xff, 0} {
		bits.single(symbol)
	}
	return append(bits.data, make([]byte, 16)...)
}

// A small lossless WebP that is all tables: a thousand groups of them for 128 by 128 pixels, and no pixel after them.
func testMailSentTables() []byte {
	bits := newTestMailSentBits(128, 128)
	bits.write(0, 1)
	// a group for each 4 by 4 pixels, named by a picture of one color: the 1,000th
	bits.write(1, 1)
	bits.write(0, 3)
	bits.write(0, 1)
	for _, symbol := range []uint32{999 & 0xff, 999 >> 8, 0, 0, 0} {
		bits.single(symbol)
	}
	for range 1000 {
		bits.full(true)
		for range 3 {
			bits.full(false)
		}
		bits.single(0)
	}
	return bits.data
}

// A WebP of chunks: each its name and its bytes.
func testMailSentWebp(chunks ...[]byte) []byte {
	data := []byte("RIFF\x00\x00\x00\x00WEBP")
	for _, chunk := range chunks {
		data = append(data, chunk[:4]...)
		data = binary.LittleEndian.AppendUint32(data, uint32(len(chunk)-4))
		data = append(data, chunk[4:]...)
		if len(chunk)%2 == 1 {
			data = append(data, 0)
		}
	}
	binary.LittleEndian.PutUint32(data[4:], uint32(len(data)-8))
	return data
}

// The header over a WebP's chunks, saying width by height and whether it has a clear part.
func testMailSentWebpHeader(width int, height int, clear bool) []byte {
	header := append([]byte("VP8X"), 0, 0, 0, 0, byte(width-1), byte((width-1)>>8), 0, byte(height-1), byte((height-1)>>8), 0)
	if clear {
		header[4] = 1 << 4
	}
	return header
}

// A lossless picture under a header that says it is a photo counts as what it is, and the tables of a small one with
// its pixels.
func TestMailSentPictureCountsAtLeastWhatAWebpTakes(t *testing.T) {
	whole := append([]byte("VP8L"), testMailSentLossless(900, 700)...)
	for name, c := range map[string]struct {
		data   []byte
		whole  bool
		pixels bool
	}{
		"lossless":                 {data: testMailSentWebp(whole), whole: true, pixels: true},
		"lossless, said a photo":   {data: testMailSentWebp(testMailSentWebpHeader(900, 700, false), whole), whole: true, pixels: true},
		"all tables":               {data: testMailSentWebp(append([]byte("VP8L"), testMailSentTables()...)), whole: false, pixels: false},
		"all tables, said a photo": {data: testMailSentWebp(testMailSentWebpHeader(128, 128, false), append([]byte("VP8L"), testMailSentTables()...)), whole: false, pixels: false},
	} {
		config, err := webp.DecodeConfig(bytes.NewReader(c.data))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		allocated := testMailSentAllocated(func() { _, err = webp.Decode(bytes.NewReader(c.data)) })
		if (err == nil) != c.whole {
			t.Errorf("%s: %v", name, err)
		}
		if !c.pixels && allocated < 16*1024*1024 {
			t.Errorf("%s took its decoder only %d bytes: it is not the picture this test means", name, allocated)
		}
		count, photo := mailSentWebpByteCount(c.data, int64(config.Width), int64(config.Height))
		// each table is made with lists that are dropped at once
		if photo || count*3/2+testMailSentDecoderByteCount < allocated {
			t.Errorf("%s takes %d bytes and is counted as %d, a photo %t", name, allocated, count, photo)
		}
	}

	const width, height = 1000, 800
	planes := int64(1008 * 800 * 3 / 2)
	photo := append([]byte("VP8 "), make([]byte, 100)...)
	for name, c := range map[string]struct {
		data  []byte
		least int64
		most  int64
		photo bool
	}{
		"a photo":                   {data: testMailSentWebp(photo), least: planes, most: planes, photo: true},
		"a photo under a header":    {data: testMailSentWebp(testMailSentWebpHeader(width, height, false), []byte("EXIFnote"), photo), least: planes, most: planes, photo: true},
		"a photo with a clear part": {data: testMailSentWebp(testMailSentWebpHeader(width, height, true), []byte("ALPH\x00clear"), photo), least: planes + width*height, most: planes + width*height, photo: false},
		"its clear part lossless":   {data: testMailSentWebp(testMailSentWebpHeader(width, height, true), []byte("ALPH\x01clear"), photo), least: planes + 13*width*height, most: 1 << 62, photo: false},
		"no picture":                {data: testMailSentWebp(testMailSentWebpHeader(width, height, false)), least: 12 * width * height, most: 1 << 62, photo: false},
		"cut off":                   {data: testMailSentWebp(photo)[:16], least: 12 * width * height, most: 1 << 62, photo: false},
		"nothing":                   {data: nil, least: 12 * width * height, most: 1 << 62, photo: false},
	} {
		if count, isPhoto := mailSentWebpByteCount(c.data, width, height); count < c.least || c.most < count || isPhoto != c.photo {
			t.Errorf("%s is counted as %d, a photo %t", name, count, isPhoto)
		}
	}
}

// Pictures whose headers make less of them than they take are refused before anything is decoded.
func TestMailSentPictureRefusesWhatHidesItsMemory(t *testing.T) {
	settings := DefaultMailSentPictureSettings()
	jpegOf := func(before []byte, frame []byte, ids string) []byte {
		return slices.Concat([]byte{0xff, 0xd8}, before, frame, testMailSentSegment(0xda, 1, ids[0], 0, 0, 63, 0), make([]byte, 64))
	}
	gray := testMailSentClearGray(t, image.NewGray(image.Rect(0, 0, 1, 1)))
	binary.BigEndian.PutUint32(gray[16:], 4000)
	binary.BigEndian.PutUint32(gray[20:], 3000)
	binary.BigEndian.PutUint32(gray[29:], crc32.ChecksumIEEE(gray[12:29]))
	for name, data := range map[string][]byte{
		"a stray byte before its header": jpegOf([]byte{0}, testMailSentFrame(0xc2, 3464, 2309, "\x01\x02\x03", 0x11, 0x11, 0x11), "\x01"),
		"four parts":                     jpegOf(testMailSentAdobe(0), testMailSentFrame(0xc0, 3000, 2000, "\x01\x02\x03\x04", 0x11, 0x11, 0x11, 0x11), "\x01"),
		"red, green and blue":            jpegOf(nil, testMailSentFrame(0xc0, 2600, 2000, "RGB", 0x11, 0x11, 0x11), "R"),
		"a clear color":                  gray,
		"lossless, said a photo":         testMailSentWebp(testMailSentWebpHeader(2000, 1500, false), append([]byte("VP8L"), testMailSentLossless(2000, 1500)...)),
		"room for many tables":           testMailSentWebp(append(append([]byte("VP8L"), testMailSentLossless(200, 200)...), make([]byte, 100*1024)...)),
	} {
		var copied *MailSentImage
		var err error
		allocated := testMailSentAllocated(func() { copied, err = mailSentImageOf(context.Background(), data, settings) })
		if err != ErrMailSentPicture || copied != nil {
			t.Errorf("%s: %v", name, err)
		}
		if testMailSentDecoderByteCount < allocated {
			t.Errorf("%s was refused after %d bytes", name, allocated)
		}
	}
	// and the same kinds within the bound show
	for name, data := range map[string][]byte{
		"four parts":          slices.Concat([]byte{0xff, 0xd8}, testMailSentAdobe(0), testMailSentFrame(0xc0, 300, 200, "\x01\x02\x03\x04", 0x11, 0x11, 0x11, 0x11), testMailSentScans(false, 300, 200, "\x01\x02\x03\x04")),
		"red, green and blue": slices.Concat([]byte{0xff, 0xd8}, testMailSentFrame(0xc0, 300, 200, "RGB", 0x11, 0x11, 0x11), testMailSentScans(false, 300, 200, "RGB")),
		"after a stray byte":  slices.Concat([]byte{0xff, 0xd8, 0}, testMailSentFrame(0xc2, 300, 200, "\x01\x02\x03", 0x11, 0x11, 0x11), testMailSentScans(true, 300, 200, "\x01\x02\x03")),
		"lossless":            testMailSentWebp(testMailSentWebpHeader(300, 200, false), append([]byte("VP8L"), testMailSentLossless(300, 200)...)),
	} {
		copied, err := mailSentImageOf(context.Background(), data, settings)
		if err != nil || copied.Width != 300 || copied.Height != 200 {
			t.Errorf("%s: %+v, %v", name, copied, err)
		}
	}
}
