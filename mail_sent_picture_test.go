//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"testing"
	"time"
)

// A picture of width by height: red on its left half, blue on its right.
func testMailSentHalves(width int, height int) *image.RGBA {
	picture := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := range height {
		for x := range width {
			pixel := color.RGBA{R: 255, A: 255}
			if width/2 <= x {
				pixel = color.RGBA{B: 255, A: 255}
			}
			picture.SetRGBA(x, y, pixel)
		}
	}
	return picture
}

func testMailSentPng(t *testing.T, picture image.Image) []byte {
	t.Helper()
	written := &bytes.Buffer{}
	if err := png.Encode(written, picture); err != nil {
		t.Fatal(err)
	}
	return written.Bytes()
}

// A PNG's header saying width by height, of a file with no pixels in it.
func testMailSentVastPng(t *testing.T, width uint32, height uint32) []byte {
	data := testMailSentPng(t, testMailSentHalves(1, 1))
	binary.BigEndian.PutUint32(data[16:], width)
	binary.BigEndian.PutUint32(data[20:], height)
	binary.BigEndian.PutUint32(data[29:], crc32.ChecksumIEEE(data[12:29]))
	return data
}

// Each format becomes a copy this device wrote: a photo a JPEG, anything else a PNG, no larger than the bounds, with
// the proportions and colors of the picture; its clear parts stay clear.
func TestMailSentPictureIsWrittenAnew(t *testing.T) {
	settings := DefaultMailSentPictureSettings()
	settings.PixelMaxCount, settings.SidePixelMaxCount = 200*100, 150
	large := testMailSentHalves(400, 200)
	photo := &bytes.Buffer{}
	if err := jpeg.Encode(photo, large, nil); err != nil {
		t.Fatal(err)
	}
	moving := &bytes.Buffer{}
	frame := image.NewPaletted(image.Rect(0, 0, 60, 30), color.Palette{color.RGBA{R: 255, A: 255}, color.RGBA{B: 255, A: 255}})
	for y := range 30 {
		for x := 30; x < 60; x += 1 {
			frame.SetColorIndex(x, y, 1)
		}
	}
	other := image.NewPaletted(frame.Rect, frame.Palette)
	if err := gif.EncodeAll(moving, &gif.GIF{Image: []*image.Paletted{frame, other}, Delay: []int{1, 1}}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		data   []byte
		format string
		width  int
		height int
	}{
		{"a large drawing", testMailSentPng(t, large), mailSentImagePng, 150, 75},
		{"a small drawing", testMailSentPng(t, testMailSentHalves(40, 20)), mailSentImagePng, 40, 20},
		{"a large photo", photo.Bytes(), mailSentImageJpeg, 150, 75},
		{"a moving picture", moving.Bytes(), mailSentImagePng, 60, 30},
	} {
		copied, err := mailSentImageOf(context.Background(), c.data, settings)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		picture, _, err := image.Decode(bytes.NewReader(copied.Data))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if copied.Type != c.format || copied.Width != c.width || copied.Height != c.height || picture.Bounds().Dx() != c.width || picture.Bounds().Dy() != c.height {
			t.Errorf("%s: %s %dx%d", c.name, copied.Type, copied.Width, copied.Height)
		}
		left, _, _, _ := picture.At(2, 2).RGBA()
		_, _, right, _ := picture.At(c.width-3, 2).RGBA()
		if left < 0xe000 || right < 0xe000 {
			t.Errorf("%s lost its colors: %x, %x", c.name, left, right)
		}
		if bytes.Equal(copied.Data, c.data) {
			t.Errorf("%s is its sender's bytes", c.name)
		}
	}
	// what a picture lets through is white, at its own size and smaller
	for _, side := range []int{20, 300} {
		clear := image.NewNRGBA(image.Rect(0, 0, side, side))
		for y := range side {
			for x := range side / 2 {
				clear.SetNRGBA(x, y, color.NRGBA{A: 0x80})
			}
		}
		copied, err := mailSentImageOf(context.Background(), testMailSentPng(t, clear), settings)
		if err != nil {
			t.Fatal(err)
		}
		picture, err := png.Decode(bytes.NewReader(copied.Data))
		if err != nil {
			t.Fatal(err)
		}
		half, through := picture.At(2, 5), picture.At(copied.Width-3, 5)
		if gray, _, _, alpha := half.RGBA(); alpha != 0xffff || gray < 0x7a00 || 0x8600 < gray {
			t.Errorf("%d: half black on white is %v", side, half)
		}
		if red, green, blue, alpha := through.RGBA(); red != 0xffff || green != 0xffff || blue != 0xffff || alpha != 0xffff {
			t.Errorf("%d: a clear part is %v", side, through)
		}
	}
}

// A camera held on its side: the copy stands upright, and carries no note.
func TestMailSentPictureTurnsAsItsCameraSays(t *testing.T) {
	photo := &bytes.Buffer{}
	if err := jpeg.Encode(photo, testMailSentHalves(80, 40), nil); err != nil {
		t.Fatal(err)
	}
	note := []byte("Exif\x00\x00MM\x00*\x00\x00\x00\x08\x00\x01\x01\x12\x00\x03\x00\x00\x00\x01\x00\x06\x00\x00\x00\x00\x00\x00")
	segment := append([]byte{0xff, 0xe1, 0, byte(len(note) + 2)}, note...)
	data := append(append([]byte{0xff, 0xd8}, segment...), photo.Bytes()[2:]...)
	copied, err := mailSentImageOf(context.Background(), data, DefaultMailSentPictureSettings())
	if err != nil {
		t.Fatal(err)
	}
	picture, err := jpeg.Decode(bytes.NewReader(copied.Data))
	if err != nil {
		t.Fatal(err)
	}
	top, _, _, _ := picture.At(20, 5).RGBA()
	_, _, bottom, _ := picture.At(20, 75).RGBA()
	if copied.Width != 40 || copied.Height != 80 || top < 0xe000 || bottom < 0xe000 || bytes.Contains(copied.Data, []byte("Exif")) {
		t.Errorf("the copy is %dx%d, its top %x, its bottom %x", copied.Width, copied.Height, top, bottom)
	}
}

// What this device does not show: no picture, a broken one, one that says it is vast, which takes no memory, one past
// its bytes or its time. The answer says nothing of the bytes.
func TestMailSentPictureRefusals(t *testing.T) {
	small := testMailSentPng(t, testMailSentHalves(40, 20))
	settings := DefaultMailSentPictureSettings()
	short := *settings
	short.MaxByteCount = len(small) - 1
	slow := *settings
	slow.Duration = time.Nanosecond
	for name, c := range map[string]struct {
		data     []byte
		settings *MailSentPictureSettings
	}{
		"nothing":          {nil, settings},
		"a page":           {[]byte("<html><script>"), settings},
		"a drawing":        {[]byte("<svg xmlns='http://www.w3.org/2000/svg'/>"), settings},
		"half a picture":   {small[:len(small)/2], settings},
		"a vast one":       {testMailSentVastPng(t, 1<<20, 1<<20), settings},
		"a vaster one":     {testMailSentVastPng(t, 1<<31-1, 1<<31-1), settings},
		"past its bytes":   {small, &short},
		"past its time":    {small, &slow},
		"a webp's header":  {[]byte("RIFF\x10\x00\x00\x00WEBPVP8L\x00\x00\x00\x00"), settings},
		"a jpeg's header":  {[]byte("\xff\xd8\xff\xe1\x00\x08Exif\x00\x00"), settings},
		"a gif's no frame": {[]byte("GIF89a\x01\x00\x01\x00\x00\x00\x00;"), settings},
	} {
		if copied, err := mailSentImageOf(context.Background(), c.data, c.settings); err != ErrMailSentPicture || copied != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	allocated := testing.AllocsPerRun(1, func() {
		mailSentImageOf(context.Background(), testMailSentVastPng(t, 1<<20, 1<<20), settings)
	})
	if 1000 < allocated {
		t.Errorf("a vast picture took %f allocations", allocated)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := mailSentImageOf(ctx, small, settings); !errors.Is(err, context.Canceled) {
		t.Errorf("a page closed: %v", err)
	}
}

// The memory a photo's decoder holds is counted from its own segments: how its parts are sampled, and whether it is
// stored in passes.
func TestMailSentPictureCountsAJpegsMemory(t *testing.T) {
	frame := func(marker byte, samplings ...byte) []byte {
		data := []byte{0xff, 0xd8, 0xff, 0xe0, 0, 4, 0, 0, 0xff, marker, 0, byte(8 + 3*len(samplings)), 8, 0, 16, 0, 16, byte(len(samplings))}
		for index, sampling := range samplings {
			data = append(data, byte(index+1), sampling, 0)
		}
		return data
	}
	for name, c := range map[string]struct {
		data []byte
		want int64
	}{
		"usual photo": {frame(0xc0, 0x22, 0x11, 0x11), 1500},
		"full color":  {frame(0xc0, 0x11, 0x11, 0x11), 3000},
		"gray":        {frame(0xc0, 0x11), 1000},
		"in passes":   {frame(0xc2, 0x22, 0x11, 0x11), 7500},
		"unsaid":      {[]byte{0xff, 0xd8, 0xff, 0xda}, 4000},
	} {
		if count := mailSentJpegNoteOf(c.data).decodeByteCount(1000); count != c.want {
			t.Errorf("%s: %d bytes, want %d", name, count, c.want)
		}
	}
}

// A picture written into an address: base64 alone, however a sender breaks it.
func TestMailSentDataPicture(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("a picture's"))
	for address, want := range map[string]string{
		"data:image/png;base64," + encoded:                           "a picture's",
		"DATA:image/png;charset=x;BASE64, " + encoded:                "a picture's",
		"data:image/png;base64," + encoded[:8] + "%20" + encoded[8:]: "a picture's",
		"data:image/svg+xml,<svg/>":                                  "",
		"data:image/png;base64,*":                                    "",
		"data:":                                                      "",
	} {
		if data := mailSentDataPicture(address, 100); string(data) != want {
			t.Errorf("%s gave %q", address, data)
		}
	}
	if data := mailSentDataPicture("data:image/png;base64,"+encoded, 5); data != nil {
		t.Errorf("a picture past its bytes gave %q", data)
	}
}

// Any bytes at all: a copy within its bounds, or the one refusal.
func FuzzMailSentPicture(f *testing.F) {
	written := &bytes.Buffer{}
	png.Encode(written, testMailSentHalves(4, 4))
	f.Add(written.Bytes())
	photo := &bytes.Buffer{}
	jpeg.Encode(photo, testMailSentHalves(9, 9), nil)
	f.Add(photo.Bytes())
	f.Add([]byte("RIFF\x10\x00\x00\x00WEBPVP8L\x00\x00\x00\x00"))
	f.Add([]byte("GIF89a\x01\x00\x01\x00\x00\x00\x00;"))
	settings := DefaultMailSentPictureSettings()
	settings.DecodeMaxByteCount, settings.PixelMaxCount, settings.SidePixelMaxCount = 1<<20, 32*32, 64
	f.Fuzz(func(t *testing.T, data []byte) {
		copied, err := mailSentImageOf(context.Background(), data, settings)
		if err != nil {
			if err != ErrMailSentPicture {
				t.Fatal(err)
			}
			return
		}
		config, _, err := image.DecodeConfig(bytes.NewReader(copied.Data))
		if err != nil || config.Width != copied.Width || config.Height != copied.Height || settings.PixelMaxCount < config.Width*config.Height ||
			settings.SidePixelMaxCount < max(config.Width, config.Height) {
			t.Fatalf("a copy of %dx%d: %v", copied.Width, copied.Height, err)
		}
	})
}
