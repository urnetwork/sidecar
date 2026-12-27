package filedoc

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	mathrand "math/rand/v2"
	"testing"
)

// A picture whose pixels all differ a little, so that a wrong turn shows.
func testPixels(width int, height int) *image.NRGBA {
	pixels := image.NewNRGBA(image.Rect(0, 0, width, height))
	for y := range height {
		for x := range width {
			pixels.SetNRGBA(x, y, color.NRGBA{R: uint8(x * 255 / width), G: uint8(y * 255 / height), B: uint8((x ^ y) & 1 * 90), A: 255})
		}
	}
	return pixels
}

func pngOf(t testing.TB, pixels image.Image) []byte {
	t.Helper()
	out := bytes.Buffer{}
	if err := png.Encode(&out, pixels); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func decoded(t testing.TB, content []byte) image.Image {
	t.Helper()
	pixels, _, err := image.Decode(bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	return pixels
}

// EXIF's data with a turn, a camera, and a place in a table of its own.
func testExif(orientation int) []byte {
	order := binary.BigEndian
	data := []byte("MM\x00*\x00\x00\x00\x08")
	entry := func(tag uint16, kind uint16, count uint32, value uint32) {
		data = order.AppendUint16(data, tag)
		data = order.AppendUint16(data, kind)
		data = order.AppendUint32(data, count)
		data = order.AppendUint32(data, value)
	}
	data = order.AppendUint16(data, 3)
	entry(0x010f, 2, 8, 100)
	entry(0x0112, 3, 1, uint32(orientation)<<16)
	entry(0x8825, 4, 1, 50)
	data = order.AppendUint32(data, 0)
	// at 50: the place
	data = order.AppendUint16(data, 2)
	entry(1, 2, 2, uint32('N')<<24)
	entry(2, 5, 3, 110)
	data = order.AppendUint32(data, 0)
	for len(data) < 100 {
		data = append(data, 0)
	}
	data = append(data, "Camera1\x00\x00\x00"...)
	return append(data, "LATITUDELATITUDELATITUDE"...)
}

func jpegWith(t testing.TB, pixels image.Image, parts ...[]byte) []byte {
	t.Helper()
	out := bytes.Buffer{}
	if err := jpeg.Encode(&out, pixels, &jpeg.Options{Quality: 95}); err != nil {
		t.Fatal(err)
	}
	held := out.Bytes()
	return bytes.Join([][]byte{held[:2], bytes.Join(parts, nil), held[2:]}, nil)
}

func openTestPicture(t testing.TB, name string, content []byte) *Picture {
	t.Helper()
	file, err := Open(name, content, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return file.(*Picture)
}

func TestPictureTurnAndCrop(t *testing.T) {
	pixels := testPixels(40, 24)
	picture := openTestPicture(t, "a.png", pngOf(t, pixels))
	must(t, picture, &Step{Op: OpCrop, Points: []int{4, 2, 34, 22}})
	must(t, picture, &Step{Op: OpTurn, On: true})
	must(t, picture, &Step{Op: OpCrop, Points: []int{3, 5, 13, 25}})
	view := picture.View()
	if view.Width != 10 || view.Height != 20 {
		t.Fatalf("%+v", view)
	}
	changed := decoded(t, contentOf(t, picture))
	for y := range 20 {
		for x := range 10 {
			// turned right: across is what was up from the bottom
			across, down := 4+(y+5), 2+(20-1-(x+3))
			if got, wanted := changed.At(x, y), pixels.At(across, down); color.NRGBAModel.Convert(got) != wanted {
				t.Fatalf("at %d,%d %v should be %v", x, y, got, wanted)
			}
		}
	}
	for range 4 {
		must(t, picture, &Step{Op: OpTurn})
	}
	if held := picture.View(); held.Left != view.Left || held.Top != view.Top || held.TurnCount != view.TurnCount {
		t.Errorf("four turns gave %+v from %+v", held, view)
	}
	for picture.Undo() {
	}
	if !bytes.Equal(contentOf(t, picture), picture.original) {
		t.Errorf("taken back isn't the file")
	}
	for _, step := range []*Step{{Op: OpCrop, Points: []int{50, 0, 60, 10}}, {Op: OpCrop, Points: []int{5, 5, 5, 9}}, {Op: OpMark, Kind: PictureMarkPen, Color: "red", Width: 2, Points: []int{1, 1}}, {Op: OpMark, Kind: "star", Color: "#ff0000", Width: 2, Points: []int{1, 1, 2, 2}}, {Op: OpMark, Kind: PictureMarkPen, Color: "#ff0000", Points: []int{1, 1, 2, 2}}, {Op: OpText, Text: "a"}} {
		if RefusedId(picture.Do(step)) == "" {
			t.Errorf("%+v was made", step)
		}
	}
}

func TestPictureJpegTurnKeepsPixels(t *testing.T) {
	for orientation := 1; orientation <= 8; orientation += 1 {
		content := jpegWith(t, testPixels(48, 32), jpegPart(0xe1, append([]byte(exifHead), testExif(orientation)...)))
		picture := openTestPicture(t, "a.jpg", content)
		width, height := picture.FullSize()
		if isTurned := orientation > 4; isTurned != (width == 32) {
			t.Errorf("%d is %dx%d", orientation, width, height)
		}
		must(t, picture, &Step{Op: OpTurn, On: true})
		changed := contentOf(t, picture)
		if len(changed) != len(content) || !bytes.Equal(changed[200:], content[200:]) {
			t.Errorf("the pixels of %d were written anew", orientation)
		}
		again := openTestPicture(t, "a.jpg", changed)
		if one, two := again.FullSize(); one != height || two != width {
			t.Errorf("%d turned is %dx%d", orientation, one, two)
		}
		// what is written anew looks as what only says that it is turned
		must(t, picture, &Step{Op: OpCrop, Points: []int{0, 0, height - 1, width}})
		must(t, again, &Step{Op: OpCrop, Points: []int{0, 0, height - 1, width}})
		one, two := contentOf(t, picture), contentOf(t, again)
		if !bytes.Equal(one, two) {
			t.Errorf("%d turned and cut differs", orientation)
		}
		if exifOrientation(one) != 1 || bytes.Contains(one, []byte("LATITUDE")) || bytes.Contains(one, []byte("Camera1")) {
			t.Errorf("a changed picture has the old file's notes")
		}
	}
	plain := jpegWith(t, testPixels(48, 32))
	if got := exifOrientation(withOrientation(plain, 6)); got != 6 {
		t.Errorf("a file without notes says %d", got)
	}
}

func TestPictureBlurRemoves(t *testing.T) {
	// a bright secret on a dark ground: nothing bright may be left, and it may not matter what was there
	paint := func(secret color.NRGBA) []byte {
		pixels := image.NewNRGBA(image.Rect(0, 0, 60, 60))
		for y := range 60 {
			for x := range 60 {
				pixels.SetNRGBA(x, y, color.NRGBA{R: 30, G: 30, B: 30, A: 255})
				if x >= 20 && x < 40 && y >= 20 && y < 40 {
					pixels.SetNRGBA(x, y, secret)
				}
			}
		}
		return pngOf(t, pixels)
	}
	picture := openTestPicture(t, "a.png", paint(color.NRGBA{R: 255, G: 255, B: 255, A: 255}))
	must(t, picture, &Step{Op: OpBlur, Points: []int{40, 40, 20, 20}})
	must(t, picture, &Step{Op: OpTurn, On: true})
	changed := decoded(t, contentOf(t, picture))
	for y := range 60 {
		for x := range 60 {
			red, _, _, _ := changed.At(x, y).RGBA()
			if red>>8 > 70 {
				t.Fatalf("at %d,%d something bright is left", x, y)
			}
		}
	}
	// a mark under a blurred part goes with it, one over it stays
	picture = openTestPicture(t, "a.png", paint(color.NRGBA{A: 255}))
	mark := &Step{Op: OpMark, Kind: PictureMarkPen, Color: "#ffffff", Width: 6, Points: []int{22, 30, 38, 30}}
	must(t, picture, mark)
	must(t, picture, &Step{Op: OpBlur, Points: []int{15, 15, 45, 45}})
	if red, _, _, _ := decoded(t, contentOf(t, picture)).At(30, 30).RGBA(); red>>8 > 70 {
		t.Errorf("a blurred mark shows")
	}
	must(t, picture, mark)
	if red, _, _, _ := decoded(t, contentOf(t, picture)).At(30, 30).RGBA(); red>>8 != 255 {
		t.Errorf("a mark over a blurred part doesn't show")
	}
}

func TestPictureMarks(t *testing.T) {
	white := image.NewNRGBA(image.Rect(0, 0, 100, 100))
	for i := range white.Pix {
		white.Pix[i] = 255
	}
	for _, one := range []struct {
		step   Step
		in     [2]int
		wanted color.NRGBA
		out    [2]int
	}{
		{Step{Kind: PictureMarkPen, Color: "#e00000", Width: 8, Points: []int{10, 10, 90, 10, 90, 90}}, [2]int{90, 50}, color.NRGBA{R: 0xe0, A: 255}, [2]int{50, 50}},
		{Step{Kind: PictureMarkPen, Color: "#e00000", Width: 8, Points: []int{50, 50}}, [2]int{50, 50}, color.NRGBA{R: 0xe0, A: 255}, [2]int{60, 50}},
		{Step{Kind: PictureMarkHighlight, Color: "#ffff00", Width: 20, Points: []int{10, 50, 90, 50}}, [2]int{50, 50}, color.NRGBA{R: 255, G: 255, B: 153, A: 255}, [2]int{50, 70}},
		{Step{Kind: PictureMarkBox, Color: "#0000ff", Width: 4, Points: []int{80, 80, 20, 20}}, [2]int{20, 50}, color.NRGBA{B: 255, A: 255}, [2]int{50, 50}},
		{Step{Kind: PictureMarkArrow, Color: "#0000ff", Width: 4, Points: []int{10, 50, 90, 50}}, [2]int{50, 50}, color.NRGBA{B: 255, A: 255}, [2]int{20, 58}},
	} {
		picture := openTestPicture(t, "a.png", pngOf(t, white))
		one.step.Op = OpMark
		must(t, picture, &one.step)
		changed := decoded(t, contentOf(t, picture))
		if got := color.NRGBAModel.Convert(changed.At(one.in[0], one.in[1])); got != one.wanted {
			t.Errorf("%s: %v should be %v", one.step.Kind, got, one.wanted)
		}
		if got := color.NRGBAModel.Convert(changed.At(one.out[0], one.out[1])); got != (color.NRGBA{R: 255, G: 255, B: 255, A: 255}) {
			t.Errorf("%s: %v beside the mark", one.step.Kind, got)
		}
	}
}

func TestPictureOpenedBySystem(t *testing.T) {
	content := append([]byte("\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1heic"), testExif(1)...)
	picture := openTestPicture(t, "IMG 1.heic", content)
	if !picture.NeedsOpening() || RefusedId(picture.Do(&Step{Op: OpTurn})) == "" {
		t.Errorf("a picture was changed before it was opened")
	}
	if err := picture.SetOpened(pngOf(t, testPixels(20, 10))); err != nil {
		t.Fatal(err)
	}
	must(t, picture, &Step{Op: OpTurn, On: true})
	if got := picture.SavesAs("IMG 1.heic"); got != "IMG 1 (edited).jpg" {
		t.Errorf("saves as %s", got)
	}
	changed := contentOf(t, picture)
	if PictureFormat(changed) != PictureJpeg || decoded(t, changed).Bounds().Dx() != 10 {
		t.Errorf("not a turned JPEG")
	}
	without, isFound := WithoutLocation(content)
	if !isFound || bytes.Contains(without, []byte("LATITUDE")) || !bytes.Contains(without, []byte("Camera1")) || len(without) != len(content) {
		t.Errorf("a HEIC keeps its place")
	}
}

func TestWithoutLocation(t *testing.T) {
	pixels := testPixels(16, 16)
	exif := testExif(6)
	xmp := []byte("http://ns.adobe.com/xap/1.0/\x00<x:xmpmeta><rdf exif:GPSLatitude=\"LATITUDE\"/></x:xmpmeta>")
	plainPng := pngOf(t, pixels)
	webp := func(chunks ...[]byte) []byte {
		body := append([]byte("WEBP"), bytes.Join(chunks, nil)...)
		return append(binary.LittleEndian.AppendUint32([]byte("RIFF"), uint32(len(body))), body...)
	}
	webpChunk := func(name string, data []byte) []byte {
		if len(data)%2 == 1 {
			data = append(data, 0)
		}
		return append(binary.LittleEndian.AppendUint32([]byte(name), uint32(len(data))), data...)
	}
	for name, content := range map[string][]byte{
		"exif":     jpegWith(t, pixels, jpegPart(0xe1, append([]byte(exifHead), exif...))),
		"xmp":      jpegWith(t, pixels, jpegPart(0xe1, xmp)),
		"iptc":     jpegWith(t, pixels, jpegPart(0xed, []byte("Photoshop 3.0\x008BIM\x04\x04\x00\x00\x00\x00\x00\x0d\x1c\x02\x5a\x00\x08LATITUDE"))),
		"png":      bytes.Join([][]byte{plainPng[:33], pngChunk("eXIf", exif), plainPng[33:]}, nil),
		"png text": bytes.Join([][]byte{plainPng[:33], pngChunk("tEXt", []byte("GPS\x00LATITUDE")), plainPng[33:]}, nil),
		"webp":     webp(webpChunk("VP8 ", []byte("pixels")), webpChunk("EXIF", exif), webpChunk("XMP ", xmp)),
	} {
		if !HasLocation(content) {
			t.Errorf("%s: the place isn't found", name)
		}
		without, isFound := WithoutLocation(content)
		if !isFound || bytes.Contains(without, []byte("LATITUDE")) || HasLocation(without) {
			t.Errorf("%s: the place is left", name)
		}
		if name == "exif" && (exifOrientation(without) != 6 || !bytes.Contains(without, []byte("Camera1"))) {
			t.Errorf("more than the place is gone")
		}
		if name == "exif" || name == "png" {
			decoded(t, without)
		}
	}
	for _, content := range [][]byte{plainPng, jpegWith(t, pixels), []byte("text"), nil} {
		if same, isFound := WithoutLocation(content); isFound || !bytes.Equal(same, content) {
			t.Errorf("a file without a place was changed")
		}
	}
}

func TestPictureTooLarge(t *testing.T) {
	// a head that says 60000 by 60000
	content := pngOf(t, testPixels(2, 2))
	head := append([]byte{}, content[16:29]...)
	binary.BigEndian.PutUint32(head, 60000)
	binary.BigEndian.PutUint32(head[4:], 60000)
	content = bytes.Join([][]byte{content[:8], pngChunk("IHDR", head), content[33:]}, nil)
	if _, err := Open("a.png", content, DefaultLimits()); err == nil {
		t.Errorf("a huge picture was opened")
	}
}

func FuzzPicture(f *testing.F) {
	f.Add(pngOf(f, testPixels(9, 7)), uint64(1))
	f.Add(jpegWith(f, testPixels(9, 7), jpegPart(0xe1, append([]byte(exifHead), testExif(6)...))), uint64(2))
	f.Add(append([]byte("\x00\x00\x00\x18ftypheic"), testExif(3)...), uint64(3))
	f.Fuzz(func(t *testing.T, content []byte, seed uint64) {
		if without, isFound := WithoutLocation(content); isFound && HasLocation(without) && PictureFormat(content) != PictureHeic {
			t.Errorf("the place is left")
		}
		limits := DefaultLimits()
		limits.PixelCount = 200 * 200
		file, err := OpenPicture(content, limits)
		if err != nil {
			return
		}
		picture := file.(*Picture)
		random := mathrand.New(mathrand.NewPCG(seed, 5))
		for range 6 {
			points := []int{random.IntN(60) - 5, random.IntN(60) - 5, random.IntN(60), random.IntN(60)}
			step := &Step{Op: []string{OpTurn, OpCrop, OpBlur, OpMark}[random.IntN(4)], On: random.IntN(2) == 0, Kind: []string{PictureMarkPen, PictureMarkHighlight, PictureMarkArrow, PictureMarkBox}[random.IntN(4)], Color: "#12ab00", Width: 1 + random.IntN(30), Points: points}
			if picture.Do(step) != nil {
				continue
			}
			changed, err := picture.Content()
			if err != nil {
				// the pixels are broken, which only shows when they are read
				return
			}
			again, err := OpenPicture(changed, limits)
			if err != nil {
				t.Fatalf("the changed picture doesn't open: %v", err)
			}
			width, height := again.(*Picture).FullSize()
			if view := picture.View(); view.Width != width || view.Height != height {
				t.Fatalf("%+v was written as %dx%d", view, width, height)
			}
		}
	})
}
