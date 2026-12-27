package filedoc

// picture.go -- a picture that is open for changes: turned, cut, drawn on, a part of it blurred. The pixels are read and
// written only when the file is asked for, in bands of a few lines, so that a phone's photo is never held twice.
//
// A blurred part is not blurred: its pixels are replaced by others that are made of what stands around it and of chance.
// Nothing in the file says what was there. A picture that is written anew has none of the old file's notes: no place, no
// camera, no small copy of the picture before. Only what its colors mean goes along.

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"math"
	mathrand "math/rand/v2"
	"path"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/image/vector"
	"golang.org/x/image/webp"
)

// What a mark on a picture is.
const (
	PictureMarkPen       = "pen"
	PictureMarkHighlight = "highlight"
	PictureMarkArrow     = "arrow"
	PictureMarkBox       = "box"
	PictureMarkBlur      = "blur"
)

const (
	PicturePng  = "png"
	PictureJpeg = "jpeg"
	PictureWebp = "webp"
	PictureHeic = "heic"
)

// How much of the picture shows through a highlight.
const highlightAlpha = 0.4

// What content is as a picture, "" for one that isn't known here.
func PictureFormat(content []byte) string {
	switch {
	case bytes.HasPrefix(content, []byte("\x89PNG\r\n\x1a\n")):
		return PicturePng
	case bytes.HasPrefix(content, []byte{0xff, 0xd8, 0xff}):
		return PictureJpeg
	case len(content) > 16 && string(content[:4]) == "RIFF" && string(content[8:12]) == "WEBP":
		return PictureWebp
	case len(content) > 12 && string(content[4:8]) == "ftyp" && slices.Contains([]string{"heic", "heix", "heim", "heis", "hevc", "hevx", "mif1", "msf1"}, string(content[8:12])):
		return PictureHeic
	}
	return ""
}

// One mark, in the pixels of the picture as it is shown.
type PictureMark struct {
	Kind  string
	Color string
	Width int
	// across and down, one after the other; of a box and a blurred part its two corners
	Points []int
}

// How the picture is shown now. Never changed: a step makes another.
type PictureView struct {
	// the upright picture turned to the right so often, then moved left and up, and cut
	TurnCount     int
	Left, Top     int
	Width, Height int
	Marks         []PictureMark
}

type Picture struct {
	stepLog
	original []byte
	format   string
	// the upright picture, and how its pixels are turned in the file (EXIF, 1 to 8)
	fullWidth, fullHeight int
	orientation           int
	hasAlpha              bool
	view                  *PictureView
	// what the app opened of a kind that isn't read here
	opened []byte
	// the file for the revision that it was asked for
	written         []byte
	writtenRevision int64
}

func OpenPicture(content []byte, limits *Limits) (File, error) {
	picture := &Picture{stepLog: stepLog{limits: limits}, original: content, format: PictureFormat(content), orientation: 1}
	if picture.format == PictureHeic {
		// the app opens it: SetOpened
		picture.view = &PictureView{}
		return picture, nil
	}
	if err := picture.measure(content, picture.format); err != nil {
		return nil, err
	}
	return picture, nil
}

// Reads a picture's size without its pixels, and refuses one that would take too much.
func (self *Picture) measure(content []byte, format string) error {
	width, height := 0, 0
	// how many bytes a pixel takes while the picture is open
	depth := 4.0
	switch format {
	case PicturePng:
		config, err := png.DecodeConfig(bytes.NewReader(content))
		if err != nil {
			return openError(ReadOnlyDamaged)
		}
		isMoving := false
		for chunk := range pngChunks(content) {
			isMoving = isMoving || chunk.name == "acTL"
			self.hasAlpha = self.hasAlpha || chunk.name == "tRNS" || chunk.name == "IHDR" && (content[25] == 4 || content[25] == 6)
		}
		if isMoving {
			return openError(ReadOnlyPicture)
		}
		width, height = config.Width, config.Height
		if config.ColorModel == color.NRGBA64Model || config.ColorModel == color.RGBA64Model {
			depth = 8
		}
	case PictureJpeg:
		frame := jpegFrame(content)
		if frame.width == 0 {
			return openError(ReadOnlyDamaged)
		}
		width, height, depth = frame.width, frame.height, frame.samples
		if frame.isProgressive {
			depth *= 5
		}
		self.orientation = exifOrientation(content)
	case PictureWebp:
		config, err := webp.DecodeConfig(bytes.NewReader(content))
		if err != nil {
			return openError(ReadOnlyPicture)
		}
		for chunk := range webpChunks(content) {
			if chunk.name == "ANIM" {
				return openError(ReadOnlyPicture)
			}
			if chunk.name == "VP8L" || chunk.name == "ALPH" {
				self.hasAlpha = true
			}
		}
		width, height = config.Width, config.Height
	}
	if width < 1 || height < 1 {
		return openError(ReadOnlyDamaged)
	}
	if float64(width)*float64(height)*depth > 2*float64(self.limits.PixelCount) || width > 65000 || height > 65000 {
		return openError(ReadOnlyTooLarge)
	}
	if self.orientation > 4 {
		width, height = height, width
	}
	self.fullWidth, self.fullHeight = width, height
	self.view = &PictureView{Width: width, Height: height}
	return nil
}

func (self *Picture) Kind() Kind           { return KindPicture }
func (self *Picture) Format() string       { return self.format }
func (self *Picture) KeptIds() []string    { return nil }
func (self *Picture) Redo() bool           { return self.redo(self.Do) }
func (self *Picture) View() *PictureView   { return self.view }
func (self *Picture) FullSize() (int, int) { return self.fullWidth, self.fullHeight }
func (self *Picture) NeedsOpening() bool   { return self.format == PictureHeic && self.opened == nil }
func (self *Picture) HasLocation() bool    { return HasLocation(self.original) }
func (self *Picture) savesAsPng() bool {
	return self.format == PicturePng || self.format == PictureWebp && self.hasAlpha
}

// Takes a PNG file of a picture that isn't read here, upright, as the system opened it.
func (self *Picture) SetOpened(content []byte) error {
	if self.format != PictureHeic || self.opened != nil || PictureFormat(content) != PicturePng {
		return refused(RefusedKept)
	}
	if err := self.measure(content, PicturePng); err != nil {
		return err
	}
	self.hasAlpha = false
	self.opened = content
	self.revision += 1
	return nil
}

// What the app draws: the file, or what the system made of it.
func (self *Picture) Shown() []byte {
	if self.opened != nil {
		return self.opened
	}
	return self.original
}

// The name that a changed picture is saved under: name, or a new one beside it where this kind can't be written.
func (self *Picture) SavesAs(name string) string {
	if self.format == PicturePng || self.format == PictureJpeg {
		return name
	}
	ending := ".jpg"
	if self.savesAsPng() {
		ending = ".png"
	}
	return strings.TrimSuffix(name, path.Ext(name)) + " (edited)" + ending
}

func (self *Picture) Do(step *Step) (err error) {
	defer mend(&err)
	if self.NeedsOpening() {
		return refused(RefusedKept)
	}
	if err := self.fits(step); err != nil {
		return err
	}
	before := self.view
	view, err := before.with(step, self.fullWidth, self.fullHeight)
	if err != nil {
		return err
	}
	if step.Op == OpTurn && (view.Width > 65000 || view.Height > 65000) || len(view.Marks) > 1000 {
		return refused(RefusedTooLarge)
	}
	self.view = view
	self.push(step, func() { self.view = before }, 64+8*len(step.Points))
	return nil
}

func (self *PictureView) with(step *Step, fullWidth int, fullHeight int) (*PictureView, error) {
	view := *self
	corners := func() (left int, top int, right int, bottom int, ok bool) {
		if len(step.Points) != 4 {
			return 0, 0, 0, 0, false
		}
		left, right = min(step.Points[0], step.Points[2]), max(step.Points[0], step.Points[2])
		top, bottom = min(step.Points[1], step.Points[3]), max(step.Points[1], step.Points[3])
		left, top, right, bottom = max(left, 0), max(top, 0), min(right, view.Width), min(bottom, view.Height)
		return left, top, right, bottom, left < right && top < bottom
	}
	switch step.Op {
	case OpTurn:
		count := 1
		if !step.On {
			count = 3
		}
		for range count {
			height := fullHeight
			if view.TurnCount%2 == 1 {
				height = fullWidth
			}
			view = *view.turned(height)
		}
	case OpCrop:
		left, top, right, bottom, ok := corners()
		if !ok {
			return nil, refused(RefusedValue)
		}
		view.Left, view.Top, view.Width, view.Height = view.Left+left, view.Top+top, right-left, bottom-top
		view.Marks = movedMarks(view.Marks, func(across int, down int) (int, int) { return across - left, down - top })
	case OpBlur:
		left, top, right, bottom, ok := corners()
		if !ok {
			return nil, refused(RefusedValue)
		}
		view.Marks = append(slices.Clip(view.Marks), PictureMark{Kind: PictureMarkBlur, Points: []int{left, top, right, bottom}})
	case OpMark:
		if _, ok := readColor(step.Color); !ok || step.Width < 1 || step.Width > 4000 || len(step.Points) < 2 || len(step.Points)%2 > 0 || len(step.Points) > 20000 ||
			slices.ContainsFunc(step.Points, func(at int) bool { return at < -100000 || at > 200000 }) {
			return nil, refused(RefusedValue)
		}
		switch step.Kind {
		case PictureMarkPen, PictureMarkHighlight:
		case PictureMarkArrow, PictureMarkBox:
			if len(step.Points) < 4 {
				return nil, refused(RefusedValue)
			}
		default:
			return nil, refused(RefusedValue)
		}
		view.Marks = append(slices.Clip(view.Marks), PictureMark{Kind: step.Kind, Color: step.Color, Width: step.Width, Points: slices.Clone(step.Points)})
	default:
		return nil, refused(RefusedKept)
	}
	return &view, nil
}

// The view a quarter further to the right. fullHeight is how high the whole picture is before.
func (self *PictureView) turned(fullHeight int) *PictureView {
	view := *self
	view.TurnCount = (self.TurnCount + 1) % 4
	view.Width, view.Height = self.Height, self.Width
	view.Left, view.Top = fullHeight-self.Top-self.Height, self.Left
	height := self.Height
	view.Marks = movedMarks(self.Marks, func(across int, down int) (int, int) { return height - down, across })
	return &view
}

func movedMarks(marks []PictureMark, move func(across int, down int) (int, int)) []PictureMark {
	moved := make([]PictureMark, 0, len(marks))
	for _, one := range marks {
		points := slices.Clone(one.Points)
		for i := 0; i+1 < len(points); i += 2 {
			points[i], points[i+1] = move(points[i], points[i+1])
		}
		if one.Kind == PictureMarkBlur {
			points[0], points[2] = min(points[0], points[2]), max(points[0], points[2])
			points[1], points[3] = min(points[1], points[3]), max(points[1], points[3])
		}
		one.Points = points
		moved = append(moved, one)
	}
	return moved
}

func readColor(text string) (color.NRGBA, bool) {
	value, err := strconv.ParseUint(strings.TrimPrefix(text, "#"), 16, 32)
	if err != nil || len(text) != 7 || text[0] != '#' {
		return color.NRGBA{}, false
	}
	return color.NRGBA{R: uint8(value >> 16), G: uint8(value >> 8), B: uint8(value), A: 255}, true
}

func (self *Picture) Content() (content []byte, err error) {
	defer mend(&err)
	if !self.IsChanged() {
		return self.original, nil
	}
	if self.written != nil && self.writtenRevision == self.revision {
		return self.written, nil
	}
	view := self.view
	isWhole := view.Left == 0 && view.Top == 0 && len(view.Marks) == 0 && view.Width*view.Height == self.fullWidth*self.fullHeight
	written := self.original
	switch {
	case isWhole && view.TurnCount == 0 && self.format != PictureHeic && self.format != PictureWebp:
	case isWhole && self.format == PictureJpeg:
		// the same pixels, which say how they are turned
		written = withOrientation(self.original, turnedOrientation(self.orientation, view.TurnCount))
	default:
		var err error
		if written, err = self.write(); err != nil {
			return nil, err
		}
	}
	self.written, self.writtenRevision = written, self.revision
	return written, nil
}

func (self *Picture) write() ([]byte, error) {
	var base image.Image
	var err error
	source := bytes.NewReader(self.Shown())
	switch PictureFormat(self.Shown()) {
	case PicturePng:
		base, err = png.Decode(source)
	case PictureJpeg:
		base, err = jpeg.Decode(source)
	default:
		base, err = webp.Decode(source)
	}
	if err != nil {
		return nil, openError(ReadOnlyDamaged)
	}
	bands := newPictureBands(base, self.orientation, self.view, self.fullWidth, self.fullHeight)
	bands.isOpaque = !self.savesAsPng()
	out := bytes.Buffer{}
	if self.savesAsPng() {
		encoder := &png.Encoder{CompressionLevel: png.DefaultCompression}
		bands.isOpaque = !self.hasAlpha
		if err := encoder.Encode(&out, bands); err != nil {
			return nil, err
		}
		if self.format != PicturePng {
			return out.Bytes(), nil
		}
		return withPngColors(out.Bytes(), self.original), nil
	}
	quality := 92
	if self.format == PictureJpeg {
		quality = min(max(jpegFrame(self.original).quality, 90), 97)
	}
	if err := jpeg.Encode(&out, bands, &jpeg.Options{Quality: quality}); err != nil {
		return nil, err
	}
	if _, isInk := base.(*image.CMYK); self.format != PictureJpeg || isInk {
		return out.Bytes(), nil
	}
	return withJpegColors(out.Bytes(), self.original), nil
}

// The changed picture as an image that is made while it is read, a band of lines at a time.
type pictureBands struct {
	base          image.Image
	width, height int
	// where a pixel of the picture is in the base: across = a*x + b*y + c, down = d*x + e*y + f
	a, b, c, d, e, f int
	marks            []*pictureDrawing
	isOpaque         bool
	top              int
	pixels           []color.NRGBA
	bandHeight       int
}

type pictureDrawing struct {
	kind  string
	color color.NRGBA
	alpha float64
	// where it is
	left, top, right, bottom int
	// outlines that are filled, all going round the same way
	shapes [][][2]float32
	// of a blurred part: squares of one color
	cell    int
	columns int
	colors  []color.NRGBA
}

// How the pixels of a file go to an upright picture, for each value that EXIF has: across' and down' by across and down.
var orientations = [9][4]int{1: {1, 0, 0, 1}, 2: {-1, 0, 0, 1}, 3: {-1, 0, 0, -1}, 4: {1, 0, 0, -1}, 5: {0, 1, 1, 0}, 6: {0, -1, 1, 0}, 7: {0, -1, -1, 0}, 8: {0, 1, -1, 0}}

func turnedOrientation(orientation int, count int) int {
	held := orientations[orientation]
	for range count {
		held = [4]int{-held[2], -held[3], held[0], held[1]}
	}
	return slices.Index(orientations[:], held)
}

func newPictureBands(base image.Image, orientation int, view *PictureView, fullWidth int, fullHeight int) *pictureBands {
	bands := &pictureBands{base: base, width: view.Width, height: view.Height, bandHeight: 16, top: -1}
	turn := orientations[turnedOrientation(orientation, view.TurnCount)]
	bounds := base.Bounds()
	// the way back is the turned matrix; what falls left of or above the picture comes back in by its size
	left, top := view.Left, view.Top
	width, height := fullWidth, fullHeight
	if view.TurnCount%2 == 1 {
		width, height = height, width
	}
	shiftAcross, shiftDown := 0, 0
	if turn[0]+turn[1] < 0 {
		shiftAcross = width - 1
	}
	if turn[2]+turn[3] < 0 {
		shiftDown = height - 1
	}
	bands.a, bands.b = turn[0], turn[2]
	bands.c = turn[0]*(left-shiftAcross) + turn[2]*(top-shiftDown) + bounds.Min.X
	bands.d, bands.e = turn[1], turn[3]
	bands.f = turn[1]*(left-shiftAcross) + turn[3]*(top-shiftDown) + bounds.Min.Y
	for _, mark := range view.Marks {
		if mark.Kind == PictureMarkBlur {
			if held := bands.blurred(mark, view.Marks); held != nil {
				bands.marks = append(bands.marks, held)
			}
			continue
		}
		bands.marks = append(bands.marks, drawnMark(mark))
	}
	return bands
}

func (self *pictureBands) ColorModel() color.Model { return color.NRGBAModel }
func (self *pictureBands) Bounds() image.Rectangle { return image.Rect(0, 0, self.width, self.height) }
func (self *pictureBands) Opaque() bool            { return self.isOpaque }

func (self *pictureBands) At(x int, y int) color.Color {
	if self.top < 0 || y < self.top || y >= self.top+self.bandHeight {
		self.draw(y - y%self.bandHeight)
	}
	return self.pixels[(y-self.top)*self.width+x]
}

// A pixel of the picture under the marks.
func (self *pictureBands) under(x int, y int) color.NRGBA {
	across, down := self.a*x+self.b*y+self.c, self.d*x+self.e*y+self.f
	switch base := self.base.(type) {
	case *image.YCbCr:
		light, blue, red := base.YOffset(across, down), base.COffset(across, down), base.COffset(across, down)
		r, g, b := color.YCbCrToRGB(base.Y[light], base.Cb[blue], base.Cr[red])
		return color.NRGBA{R: r, G: g, B: b, A: 255}
	case *image.NRGBA:
		return base.NRGBAAt(across, down)
	}
	return color.NRGBAModel.Convert(self.base.At(across, down)).(color.NRGBA)
}

func (self *pictureBands) draw(top int) {
	self.top = top
	if self.pixels == nil {
		self.pixels = make([]color.NRGBA, self.width*self.bandHeight)
	}
	bottom := min(top+self.bandHeight, self.height)
	for y := top; y < bottom; y += 1 {
		line := self.pixels[(y-top)*self.width:]
		for x := range self.width {
			line[x] = self.under(x, y)
			if self.isOpaque && line[x].A < 255 {
				// a kind without transparency: white under it
				line[x] = over(color.NRGBA{R: 255, G: 255, B: 255, A: 255}, color.NRGBA{R: line[x].R, G: line[x].G, B: line[x].B, A: 255}, float64(line[x].A)/255)
			}
		}
	}
	for _, mark := range self.marks {
		self.drawMark(mark, top, bottom)
	}
}

// one with other over it, which covers that much.
func over(one color.NRGBA, other color.NRGBA, cover float64) color.NRGBA {
	if cover <= 0 {
		return one
	}
	below := float64(one.A) / 255
	alpha := cover + below*(1-cover)
	mix := func(a uint8, b uint8) uint8 {
		return uint8(math.Round(min(255, (float64(b)*cover+float64(a)*below*(1-cover))/alpha)))
	}
	return color.NRGBA{R: mix(one.R, other.R), G: mix(one.G, other.G), B: mix(one.B, other.B), A: uint8(math.Round(alpha * 255))}
}

func (self *pictureBands) drawMark(mark *pictureDrawing, top int, bottom int) {
	from, to := max(mark.top, top), min(mark.bottom, bottom)
	left, right := max(mark.left, 0), min(mark.right, self.width)
	if from >= to || left >= right {
		return
	}
	if mark.kind == PictureMarkBlur {
		for y := from; y < to; y += 1 {
			for x := left; x < right; x += 1 {
				self.pixels[(y-top)*self.width+x] = mark.colors[(y-mark.top)/mark.cell*mark.columns+(x-mark.left)/mark.cell]
			}
		}
		return
	}
	raster := vector.NewRasterizer(right-left, to-from)
	isEmpty := true
	for _, shape := range mark.shapes {
		low, high := float32(math.Inf(1)), float32(math.Inf(-1))
		for _, point := range shape {
			low, high = min(low, point[1]), max(high, point[1])
		}
		if high < float32(from) || low > float32(to) {
			continue
		}
		isEmpty = false
		for i, point := range shape {
			if i == 0 {
				raster.MoveTo(point[0]-float32(left), point[1]-float32(from))
			} else {
				raster.LineTo(point[0]-float32(left), point[1]-float32(from))
			}
		}
		raster.ClosePath()
	}
	if isEmpty {
		return
	}
	mask := image.NewAlpha(image.Rect(0, 0, right-left, to-from))
	raster.Draw(mask, mask.Bounds(), image.Opaque, image.Point{})
	for y := from; y < to; y += 1 {
		for x := left; x < right; x += 1 {
			if cover := mask.AlphaAt(x-left, y-from).A; cover > 0 {
				pixel := &self.pixels[(y-top)*self.width+x]
				*pixel = over(*pixel, mark.color, mark.alpha*float64(cover)/255)
			}
		}
	}
}

func drawnMark(mark PictureMark) *pictureDrawing {
	held, _ := readColor(mark.Color)
	drawn := &pictureDrawing{kind: mark.Kind, color: held, alpha: 1}
	if mark.Kind == PictureMarkHighlight {
		drawn.alpha = highlightAlpha
	}
	points := [][2]float64{}
	for i := 0; i+1 < len(mark.Points); i += 2 {
		points = append(points, [2]float64{float64(mark.Points[i]), float64(mark.Points[i+1])})
	}
	half := float64(mark.Width) / 2
	switch mark.Kind {
	case PictureMarkBox:
		one, two := points[0], points[len(points)-1]
		points = [][2]float64{one, {two[0], one[1]}, two, {one[0], two[1]}, one}
	case PictureMarkArrow:
		one, two := points[0], points[len(points)-1]
		points = [][2]float64{one, two}
		across, down := two[0]-one[0], two[1]-one[1]
		if length := math.Hypot(across, down); length > 0 {
			size := min(max(4*float64(mark.Width), 12), length)
			across, down = across/length*size, down/length*size
			for _, side := range []float64{1, -1} {
				// 30 degrees to each side, back from the point
				points = append(points, two, [2]float64{two[0] - across*0.866 + side*down*0.5, two[1] - down*0.866 - side*across*0.5})
			}
		}
	}
	left, top, right, bottom := math.Inf(1), math.Inf(1), math.Inf(-1), math.Inf(-1)
	for _, point := range points {
		left, right = min(left, point[0]-half), max(right, point[0]+half)
		top, bottom = min(top, point[1]-half), max(bottom, point[1]+half)
	}
	drawn.left, drawn.top, drawn.right, drawn.bottom = int(math.Floor(left))-1, int(math.Floor(top))-1, int(math.Ceil(right))+1, int(math.Ceil(bottom))+1
	corners := min(max(int(half), 8), 48)
	for i, point := range points {
		// a round end, and a round corner between two lines
		round := make([][2]float32, corners)
		for j := range round {
			turn := 2 * math.Pi * float64(j) / float64(corners)
			round[j] = [2]float32{float32(point[0] + half*math.Cos(turn)), float32(point[1] + half*math.Sin(turn))}
		}
		drawn.shapes = append(drawn.shapes, round)
		if i == 0 {
			continue
		}
		before := points[i-1]
		length := math.Hypot(point[0]-before[0], point[1]-before[1])
		if length == 0 {
			continue
		}
		across, down := (point[0]-before[0])/length*half, (point[1]-before[1])/length*half
		drawn.shapes = append(drawn.shapes, [][2]float32{
			{float32(before[0] + down), float32(before[1] - across)}, {float32(point[0] + down), float32(point[1] - across)},
			{float32(point[0] - down), float32(point[1] + across)}, {float32(before[0] - down), float32(before[1] + across)},
		})
	}
	return drawn
}

// The squares that take the place of a part. Their colors come from the lines around the part, by how near they are, and
// from chance; no pixel of this part or of another that is blurred is read.
func (self *pictureBands) blurred(mark PictureMark, marks []PictureMark) *pictureDrawing {
	left, top, right, bottom := max(mark.Points[0], 0), max(mark.Points[1], 0), min(mark.Points[2], self.width), min(mark.Points[3], self.height)
	if left >= right || top >= bottom {
		return nil
	}
	drawn := &pictureDrawing{kind: PictureMarkBlur, left: left, top: top, right: right, bottom: bottom}
	drawn.cell = max(max(right-left, bottom-top)/12, 6)
	drawn.columns = (right - left + drawn.cell - 1) / drawn.cell
	rows := (bottom - top + drawn.cell - 1) / drawn.cell
	isCovered := func(x int, y int) bool {
		return slices.ContainsFunc(marks, func(one PictureMark) bool {
			return one.Kind == PictureMarkBlur && one.Points[0] <= x && x < one.Points[2] && one.Points[1] <= y && y < one.Points[3]
		})
	}
	type average struct {
		red, green, blue, count float64
	}
	// the mean of a strip beside the part
	strip := func(x0 int, y0 int, x1 int, y1 int) average {
		held := average{}
		stepAcross, stepDown := max((x1-x0)/16, 1), max((y1-y0)/16, 1)
		for y := max(y0, 0); y < min(y1, self.height); y += stepDown {
			for x := max(x0, 0); x < min(x1, self.width); x += stepAcross {
				if !isCovered(x, y) {
					pixel := self.under(x, y)
					held.red += float64(pixel.R)
					held.green += float64(pixel.G)
					held.blue += float64(pixel.B)
					held.count += 1
				}
			}
		}
		return held
	}
	const beside = 4
	above, below := make([]average, drawn.columns), make([]average, drawn.columns)
	for i := range drawn.columns {
		from, to := left+i*drawn.cell, min(left+(i+1)*drawn.cell, right)
		above[i], below[i] = strip(from, top-beside, to, top), strip(from, bottom, to, bottom+beside)
	}
	for j := range rows {
		from, to := top+j*drawn.cell, min(top+(j+1)*drawn.cell, bottom)
		before, after := strip(left-beside, from, left, to), strip(right, from, right+beside, to)
		for i := range drawn.columns {
			red, green, blue, weights := 0.0, 0.0, 0.0, 0.0
			for _, one := range []struct {
				held   average
				weight float64
			}{{before, 1 / float64(i+1)}, {after, 1 / float64(drawn.columns-i)}, {above[i], 1 / float64(j+1)}, {below[i], 1 / float64(rows-j)}} {
				if one.held.count > 0 {
					red += one.weight * one.held.red / one.held.count
					green += one.weight * one.held.green / one.held.count
					blue += one.weight * one.held.blue / one.held.count
					weights += one.weight
				}
			}
			if weights == 0 {
				red, green, blue, weights = 128, 128, 128, 1
			}
			chance := float64(mathrand.IntN(49) - 24)
			shade := func(sum float64) uint8 {
				return uint8(min(max(sum/weights+chance+float64(mathrand.IntN(9)-4), 0), 255))
			}
			drawn.colors = append(drawn.colors, color.NRGBA{R: shade(red), G: shade(green), B: shade(blue), A: 255})
		}
	}
	return drawn
}
