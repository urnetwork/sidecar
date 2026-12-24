//go:build !ios_extension

// The bounds of a message as it was sent (mail_sent.go) and of its pictures (mail_sent_picture.go, mail_sent_web.go),
// here since MailSettings names them on every leg.

package sidecar

import (
	"errors"
	"time"
)

// A picture this device does not show: no format it reads, broken, or past MailSentPictureSettings. Never names it.
var ErrMailSentPicture = errors.New("mail: this device does not show that picture")

// This device has no way out through the network to load pictures by, or its network's policy lets nothing be fetched.
// Nothing falls back to a direct connection.
var ErrMailSentPicturesOff = errors.New("mail: this device loads no pictures from the web")

// A load of a message's pictures from the web, as the client keeps it (mail_sent_web.go).
type mailSentLoading interface {
	// Stops what it still asks for, and gives its way out back. Returns at once.
	end()
}

// What a message as it was sent is held to. Every value must be positive.
type MailSentSettings struct {
	// The most bytes of HTML and text read of a message's body parts: 1 MiB. Newsletters run to about 100 KiB, and what
	// passes it is left out.
	HtmlMaxByteCount int
	// The deepest nesting of elements: 512, what browsers draw. Deeper HTML is broken.
	DepthMaxCount int
	// The longest one message's HTML is worked on: 2 s. Longer is broken.
	Duration time.Duration
	// The most blocks, pieces of text and links one message gives, past which the rest is left out: 2,000, 16,000 and
	// 1,000.
	BlockMaxCount int
	SpanMaxCount  int
	LinkMaxCount  int
	// The most bytes of text one message gives, 256 KiB, and one block, 8 KiB: a longer one goes on in the next, so an
	// app draws a long message as it is scrolled to.
	TextMaxByteCount  int
	BlockMaxByteCount int
	// The most places of pictures one message has: 64.
	PictureMaxCount int
	// The most bytes of a link: 4 KiB, since links that count their readers run past browsers' old 2 KiB.
	LinkMaxByteCount int
	// The most bytes of the text a mailto link gives a new message: 8 KiB.
	MailToTextMaxByteCount int
	// The most files one message lists: 1,000. The rest are counted.
	FileMaxCount int
	// What one picture is held to.
	Picture *MailSentPictureSettings
	// What one load of a message's pictures from the web is held to.
	Web *MailSentWebSettings
}

// See each value.
func DefaultMailSentSettings() *MailSentSettings {
	return &MailSentSettings{
		HtmlMaxByteCount:       1024 * 1024,
		DepthMaxCount:          512,
		Duration:               2 * time.Second,
		BlockMaxCount:          2000,
		SpanMaxCount:           16000,
		LinkMaxCount:           1000,
		TextMaxByteCount:       256 * 1024,
		BlockMaxByteCount:      8 * 1024,
		PictureMaxCount:        64,
		LinkMaxByteCount:       4 * 1024,
		MailToTextMaxByteCount: 8 * 1024,
		FileMaxCount:           1000,
		Picture:                DefaultMailSentPictureSettings(),
		Web:                    DefaultMailSentWebSettings(),
	}
}

// Whether every value is in range.
func (self *MailSentSettings) valid() bool {
	return 0 < self.HtmlMaxByteCount && 0 < self.DepthMaxCount && 0 < self.Duration && 0 < self.BlockMaxCount && 0 < self.SpanMaxCount &&
		0 < self.LinkMaxCount && 0 < self.TextMaxByteCount && 0 < self.BlockMaxByteCount && 0 < self.PictureMaxCount &&
		0 < self.LinkMaxByteCount && 0 < self.MailToTextMaxByteCount && 0 < self.FileMaxCount && self.Picture != nil && self.Picture.valid() &&
		self.Web != nil && self.Web.valid()
}

// What one picture of a message is held to, so reading it holds at most about 55 MiB: its bytes, its decoded pixels,
// and the copy this device writes. Every value must be positive.
type MailSentPictureSettings struct {
	// The most bytes of the picture as sent: 5 MiB.
	MaxByteCount int
	// The most memory its decoder may take, counted from its header before any of it is decoded: 32 MiB, a photo of 22
	// megapixels, or a screen of 8.
	DecodeMaxByteCount int64
	// The longest it is decoded and written: 5 s.
	Duration time.Duration
	// The most pixels the copy has, and the most on one side: 1600 by 1600, and 4,096, what every phone draws. A larger
	// picture is made smaller, keeping its proportions.
	PixelMaxCount     int
	SidePixelMaxCount int
	// The quality of a photo's copy, 85 of 100.
	JpegQuality int
}

// See each value.
func DefaultMailSentPictureSettings() *MailSentPictureSettings {
	return &MailSentPictureSettings{
		MaxByteCount:       5 * 1024 * 1024,
		DecodeMaxByteCount: 32 * 1024 * 1024,
		Duration:           5 * time.Second,
		PixelMaxCount:      1600 * 1600,
		SidePixelMaxCount:  4096,
		JpegQuality:        85,
	}
}

// Whether every value is in range.
func (self *MailSentPictureSettings) valid() bool {
	return 0 < self.MaxByteCount && 0 < self.DecodeMaxByteCount && 0 < self.Duration && 0 < self.PixelMaxCount && 0 < self.SidePixelMaxCount &&
		0 < self.JpegQuality && self.JpegQuality <= 100
}

// What one load of a message's pictures from the web is held to (mail_sent_web.go). Every value must be positive.
type MailSentWebSettings struct {
	// The longest one picture is waited for, its redirects included: 15 s.
	Timeout time.Duration
	// The longest a load lasts, after which what has not come is not waited for: 60 s.
	Duration time.Duration
	// The longest a load waits for the next picture to be asked for: 10 s. A page asks for one as the one before comes, so
	// past it nobody looks at the message any more, and the exit is let go.
	IdleTimeout time.Duration
	// The most pictures asked for at once: 4, so what is held of them stays under 20 MiB beside the one being written
	// anew.
	AtOnceMaxCount int
	// The most redirects one picture follows: 3. Senders count a reader by one or two.
	RedirectMaxCount int
	// The bytes a load may take in all, past which each picture is refused: 20 MiB.
	MaxByteCount int64
	// The most loads at once, past which the oldest ends: 4.
	LoadMaxCount int
}

// See each value.
func DefaultMailSentWebSettings() *MailSentWebSettings {
	return &MailSentWebSettings{
		Timeout:          15 * time.Second,
		Duration:         60 * time.Second,
		IdleTimeout:      10 * time.Second,
		AtOnceMaxCount:   4,
		RedirectMaxCount: 3,
		MaxByteCount:     20 * 1024 * 1024,
		LoadMaxCount:     4,
	}
}

// Whether every value is in range.
func (self *MailSentWebSettings) valid() bool {
	return 0 < self.Timeout && 0 < self.Duration && 0 < self.IdleTimeout && 0 < self.AtOnceMaxCount && 0 < self.RedirectMaxCount && 0 < self.MaxByteCount && 0 < self.LoadMaxCount
}
