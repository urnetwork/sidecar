//go:build !ios_extension && !sidecar_http

// The pictures of a message, which are a stranger's bytes (mail_sent.go; DESIGN-UI.md B12, Q-UI-21): each is decoded here,
// in memory safe code, and written anew, so an app's own decoder reads this device's bytes alone. The copy has the
// picture's pixels and nothing else that came with them: no place, name or note of whoever took it.
//
//	read      PNG, JPEG, GIF and WebP, by the picture's own first bytes, whatever its sender calls it. Of a moving one the
//	          first frame
//	memory    the most its decoder can hold is counted first (mail_sent_picture_memory.go), and a picture past
//	          MailSentPictureSettings.DecodeMaxByteCount is refused undecoded, so a small file that says it is vast
//	          takes nothing. One at a time on the device (MailClient.takeSentTurn)
//	shrink    to PixelMaxCount and SidePixelMaxCount, keeping its proportions, each pixel the average of those it stands
//	          for; then turned as a camera's note says (EXIF's orientation), since the copy has no note
//	paper     what a picture lets through is white, as in the mail its sender drew it for: a dark logo on nothing would be
//	          lost on a dark page
//	write     a photo as a JPEG, anything else as a PNG
//
// Package-level functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"math"
	"net/url"
	"strings"

	"golang.org/x/image/webp"
)

// One picture as this device wrote it.
type MailSentImage struct {
	// image/png or image/jpeg.
	Type   string `json:"type"`
	Width  int    `json:"width"`
	Height int    `json:"height"`
	// The message's (MailSentMessage.Trust): what the picture shows is its sender's.
	Trust MailTrust `json:"trust"`
	Data  []byte    `json:"-"`
}

// The media types of the copies. Format values.
const (
	mailSentImagePng  = "image/png"
	mailSentImageJpeg = "image/jpeg"
)

// Reads bytes until the context ends, so a decoder stops with it.
type mailSentImageReader struct {
	ctx    context.Context
	reader *bytes.Reader
}

// See io.Reader.
func (self *mailSentImageReader) Read(data []byte) (int, error) {
	if err := self.ctx.Err(); err != nil {
		return 0, err
	}
	// a piece at a time, so the time is looked at again
	return self.reader.Read(data[:min(len(data), 4096)])
}

// data's bytes of a data: address, none for one that is no picture's or past maxByteCount.
func mailSentDataPicture(address string, maxByteCount int) []byte {
	_, rest, _ := strings.Cut(address, ":")
	header, encoded, found := strings.Cut(rest, ",")
	if !found || !strings.HasSuffix(strings.ToLower(strings.TrimSpace(header)), ";base64") {
		// a picture written as text is a drawing, which is not shown
		return nil
	}
	if strings.Contains(encoded, "%") {
		unescaped, err := url.PathUnescape(encoded)
		if err != nil {
			return nil
		}
		encoded = unescaped
	}
	decoder := base64.NewDecoder(base64.RawStdEncoding, strings.NewReader(strings.TrimRight(strings.ReplaceAll(encoded, " ", ""), "=")))
	data, err := io.ReadAll(io.LimitReader(decoder, int64(maxByteCount)+1))
	if err != nil || maxByteCount < len(data) {
		return nil
	}
	return data
}

// The copy of the picture data is, within settings; ErrMailSentPicture for one this device does not show.
func mailSentImageOf(ctx context.Context, data []byte, settings *MailSentPictureSettings) (*MailSentImage, error) {
	if len(data) == 0 || settings.MaxByteCount < len(data) {
		return nil, ErrMailSentPicture
	}
	imageCtx, cancel := context.WithTimeout(ctx, settings.Duration)
	defer cancel()
	copied, err := mailSentImageCopy(imageCtx, data, settings)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if err != nil {
		// whatever a decoder says of a stranger's bytes stays here
		return nil, ErrMailSentPicture
	}
	return copied, nil
}

// Decodes a picture within the settings' limits and makes the copy that is shown.
func mailSentImageCopy(ctx context.Context, data []byte, settings *MailSentPictureSettings) (*MailSentImage, error) {
	reader := func() io.Reader { return &mailSentImageReader{ctx: ctx, reader: bytes.NewReader(data)} }
	var config image.Config
	var err error
	var decode func(io.Reader) (image.Image, error)
	decodeByteCount := int64(math.MaxInt64)
	orientation := 1
	photo := false
	// each side bounds a product of them, which then fits
	const sideMaxCount = 1 << 20
	sized := func() bool {
		return 0 < config.Width && 0 < config.Height && config.Width <= sideMaxCount && config.Height <= sideMaxCount
	}
	switch {
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")):
		if config, err = png.DecodeConfig(reader()); err != nil {
			return nil, err
		}
		decode = png.Decode
		if sized() {
			decodeByteCount = mailSentPngByteCount(data, config.ColorModel, int64(config.Width), int64(config.Height))
		}
	case bytes.HasPrefix(data, []byte("\xff\xd8")):
		// what the decoder itself goes by: it looks past stray bytes for the next marker (mail_sent_picture_memory.go)
		if config, err = jpeg.DecodeConfig(reader()); err != nil {
			return nil, err
		}
		decode, photo = jpeg.Decode, true
		note := mailSentJpegNoteOf(data)
		orientation = note.orientation
		if sized() {
			decodeByteCount = note.decodeByteCount(int64(config.Width), int64(config.Height))
		}
	case bytes.HasPrefix(data, []byte("GIF87a")), bytes.HasPrefix(data, []byte("GIF89a")):
		if config, err = gif.DecodeConfig(reader()); err != nil {
			return nil, err
		}
		decode = gif.Decode
		if sized() {
			decodeByteCount = mailSentGifByteCount(int64(config.Width), int64(config.Height))
		}
	case 12 <= len(data) && string(data[0:4]) == "RIFF" && string(data[8:12]) == "WEBP":
		if config, err = webp.DecodeConfig(reader()); err != nil {
			return nil, err
		}
		decode = webp.Decode
		if sized() {
			decodeByteCount, photo = mailSentWebpByteCount(data, int64(config.Width), int64(config.Height))
		}
	default:
		return nil, ErrMailSentPicture
	}
	if settings.DecodeMaxByteCount < decodeByteCount {
		return nil, ErrMailSentPicture
	}
	source, err := decode(reader())
	if err != nil {
		return nil, err
	}
	bounds := source.Bounds()
	if bounds.Empty() || int64(config.Width)*int64(config.Height) < int64(bounds.Dx())*int64(bounds.Dy()) {
		return nil, ErrMailSentPicture
	}
	width, height := mailSentImageSize(bounds.Dx(), bounds.Dy(), settings)
	if width != bounds.Dx() || height != bounds.Dy() || orientation != 1 || !mailSentImageOpaque(source) {
		if source, err = mailSentImageDrawn(ctx, source, width, height, orientation); err != nil {
			return nil, err
		}
	}
	bounds = source.Bounds()
	written := &bytes.Buffer{}
	copied := &MailSentImage{Type: mailSentImagePng, Width: bounds.Dx(), Height: bounds.Dy()}
	if photo {
		copied.Type = mailSentImageJpeg
		err = jpeg.Encode(written, source, &jpeg.Options{Quality: settings.JpegQuality})
	} else {
		err = (&png.Encoder{CompressionLevel: png.BestSpeed}).Encode(written, source)
	}
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	copied.Data = written.Bytes()
	return copied, nil
}

// The size a picture is written in, its proportions kept.
func mailSentImageSize(width int, height int, settings *MailSentPictureSettings) (int, int) {
	scale := min(1, float64(settings.SidePixelMaxCount)/float64(max(width, height)), math.Sqrt(float64(settings.PixelMaxCount)/(float64(width)*float64(height))))
	if scale == 1 {
		return width, height
	}
	return max(1, int(float64(width)*scale)), max(1, int(float64(height)*scale))
}

// Whether the image says it has no transparent pixel.
func mailSentImageOpaque(source image.Image) bool {
	known, ok := source.(interface{ Opaque() bool })
	return ok && known.Opaque()
}

// source on white in width by height, each pixel the average of those it stands for, turned as orientation says.
func mailSentImageDrawn(ctx context.Context, source image.Image, width int, height int, orientation int) (image.Image, error) {
	bounds := source.Bounds()
	at := func(x int, y int) color.RGBA64 { return color.RGBA64Model.Convert(source.At(x, y)).(color.RGBA64) }
	if direct, ok := source.(image.RGBA64Image); ok {
		at = direct.RGBA64At
	}
	drawnWidth, drawnHeight := width, height
	if 5 <= orientation {
		// on its side
		drawnWidth, drawnHeight = height, width
	}
	drawn := image.NewRGBA(image.Rect(0, 0, drawnWidth, drawnHeight))
	for y := range height {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		y0 := bounds.Min.Y + int(int64(y)*int64(bounds.Dy())/int64(height))
		y1 := max(y0+1, bounds.Min.Y+int(int64(y+1)*int64(bounds.Dy())/int64(height)))
		for x := range width {
			x0 := bounds.Min.X + int(int64(x)*int64(bounds.Dx())/int64(width))
			x1 := max(x0+1, bounds.Min.X+int(int64(x+1)*int64(bounds.Dx())/int64(width)))
			red, green, blue, paper := uint64(0), uint64(0), uint64(0), uint64(0)
			for sourceY := y0; sourceY < y1; sourceY += 1 {
				for sourceX := x0; sourceX < x1; sourceX += 1 {
					pixel := at(sourceX, sourceY)
					red += uint64(pixel.R)
					green += uint64(pixel.G)
					blue += uint64(pixel.B)
					paper += 0xffff - uint64(pixel.A)
				}
			}
			count := uint64(x1-x0) * uint64(y1-y0)
			drawnX, drawnY := mailSentImageTurned(x, y, width, height, orientation)
			drawn.SetRGBA(drawnX, drawnY, color.RGBA{
				R: uint8(min(0xffff, (red+paper)/count) >> 8), G: uint8(min(0xffff, (green+paper)/count) >> 8),
				B: uint8(min(0xffff, (blue+paper)/count) >> 8), A: 0xff,
			})
		}
	}
	return drawn, nil
}

// Where the pixel at x, y of a picture stored width by height is shown, by EXIF's orientation.
func mailSentImageTurned(x int, y int, width int, height int, orientation int) (int, int) {
	switch orientation {
	case 2:
		return width - 1 - x, y
	case 3:
		return width - 1 - x, height - 1 - y
	case 4:
		return x, height - 1 - y
	case 5:
		return y, x
	case 6:
		return height - 1 - y, x
	case 7:
		return height - 1 - y, width - 1 - x
	case 8:
		return y, width - 1 - x
	}
	return x, y
}
