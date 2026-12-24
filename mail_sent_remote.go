//go:build !ios_extension && !sidecar_http

// A message as it was sent on a device whose mail is on the receiver it is paired with (mail_sent.go; mail_remote.go):
// the receiver makes the blocks and the pictures' copies, and this device keeps them sealed as it keeps the message's
// text (mail_remote_cache.go). What arrives is checked as a stranger's is, by the functions that make it: a text, a
// host, an address or a link that this device would not have made is refused, and so is a place that names nothing, so an
// app draws every number and word it is given. A copy is read for its size before an app draws it.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image/jpeg"
	"image/png"
	"io"
	"slices"
)

// The bytes of a reply's body, ErrMailStoreTooLarge past maxByteCount.
func mailSentRemoteBody(reply *MailRemoteReply, maxByteCount int64) ([]byte, error) {
	if reply.Body == nil {
		return nil, fmt.Errorf("%w: a reply without its body", ErrMailRemoteRefused)
	}
	data, err := io.ReadAll(io.LimitReader(reply.Body, maxByteCount+1))
	if err != nil {
		return nil, err
	}
	if maxByteCount < int64(len(data)) {
		return nil, ErrMailStoreTooLarge
	}
	return data, nil
}

// One message as it was sent (MailClient.ReadSent), through the receiver.
func (self *mailRemoteCall) readSent(ctx context.Context, ref MailMessageRef) (*MailSentMessage, error) {
	reply, err := self.read(ctx, MailRemoteCallReadSent, &mailRemoteMessageRequest{Month: ref.Month, Id: ref.Id}, ref.String())
	if err != nil {
		return nil, err
	}
	defer reply.Close()
	settings := self.client.sentSettings()
	// the text, its escapes, each block's, span's and link's own words, and its files
	data, err := mailSentRemoteBody(reply, int64(8*settings.TextMaxByteCount+4*settings.HtmlMaxByteCount+2*1024*settings.FileMaxCount))
	if err != nil {
		return nil, err
	}
	message := &MailSentMessage{}
	if err := json.Unmarshal(data, message); err != nil || !message.valid(settings) {
		return nil, fmt.Errorf("%w: a message out of shape", ErrMailRemoteRefused)
	}
	message.Trust = message.Trust.received()
	return message, nil
}

// Whether a message from the receiver names only what it has, within settings, shows only text this device would, and
// opens only what a link may.
func (self *MailSentMessage) valid(settings *MailSentSettings) bool {
	if self.LeftOut == nil {
		self.LeftOut = &MailSentLeftOut{}
	}
	if !mailFilesValid(self.Files, settings.FileMaxCount) || self.FileCount < len(self.Files) {
		return false
	}
	if settings.BlockMaxCount < len(self.Blocks) || settings.LinkMaxCount < len(self.Links) || settings.PictureMaxCount < len(self.Pictures) {
		return false
	}
	for _, link := range self.Links {
		if link == nil || !link.valid(settings) {
			return false
		}
	}
	within := func(number int, most int) bool { return 0 <= number && number <= most }
	for _, picture := range self.Pictures {
		if picture == nil || picture.Text != mailSentLine(picture.Text, mailSentPictureTextMaxByteCount) ||
			!within(picture.Width, mailSentPictureSideMaxCount) || !within(picture.Height, mailSentPictureSideMaxCount) ||
			!within(picture.Attachment, len(self.Files)) || picture.Inside != (picture.Host == "") || picture.Host != mailSentHost(picture.Host) {
			return false
		}
	}
	spanCount, textByteCount := 0, 0
	for _, block := range self.Blocks {
		if block == nil || !within(block.Link, len(self.Links)) || !within(block.Picture, len(self.Pictures)) ||
			(block.Kind == MailSentBlockPicture) != (block.Picture != 0) || !within(block.Level, 6) || !within(block.Quote, mailSentQuoteMaxCount) ||
			!within(block.List, mailSentListMaxCount) || !within(block.Number, mailSentNumberMaxCount) {
			return false
		}
		spanCount += len(block.Spans)
		for _, span := range block.Spans {
			if span == nil || !within(span.Link, len(self.Links)) || span.Text != mailCleanText([]byte(span.Text), len(span.Text)) {
				return false
			}
			textByteCount += len(span.Text)
		}
	}
	leftOut := self.LeftOut
	return spanCount <= settings.SpanMaxCount && textByteCount <= settings.TextMaxByteCount &&
		0 <= min(leftOut.Forms, leftOut.Hidden, leftOut.Embeds, leftOut.Trackers, leftOut.Pictures, leftOut.Links)
}

// Whether a link from the receiver is one that this device would make: its address, the host it opens and the one its
// words name, or what it asks to be written.
func (self *MailSentLink) valid(settings *MailSentSettings) bool {
	if mailTo := self.MailTo; mailTo != nil {
		if self.Url != "" || self.Host != "" || self.OtherHost != "" || len(mailTo.To) == 0 || mailSentMailToMaxCount < len(mailTo.To)+len(mailTo.Cc) {
			return false
		}
		for _, address := range slices.Concat(mailTo.To, mailTo.Cc) {
			if address == "" || address != mailSentPerson(address) {
				return false
			}
		}
		return mailTo.Subject == mailSentLine(mailTo.Subject, mailIndexSubjectMaxByteCount) &&
			mailTo.Text == mailCleanText([]byte(mailTo.Text), settings.MailToTextMaxByteCount)
	}
	opened, host, ok := mailSentWebAddress(self.Url, settings.LinkMaxByteCount)
	if !ok || opened != self.Url || host != self.Host {
		return false
	}
	return self.OtherHost == "" || self.OtherHost == mailSentHost(self.OtherHost) && !mailSentSameHost(self.OtherHost, self.Host)
}

// One picture that came inside the message (MailClient.ReadSentPicture), through the receiver.
func (self *mailRemoteCall) readSentPicture(ctx context.Context, ref MailMessageRef, number int) (*MailSentImage, error) {
	reply, err := self.read(ctx, MailRemoteCallReadSentPicture, &mailRemoteSentPictureRequest{
		mailRemoteMessageRequest: mailRemoteMessageRequest{Month: ref.Month, Id: ref.Id}, Picture: number,
	}, ref.String())
	if err != nil {
		return nil, err
	}
	return mailSentRemoteImage(reply, self.client.sentSettings().Picture)
}

// The picture a reply carries, held to what this device itself writes. It closes the reply.
func mailSentRemoteImage(reply *MailRemoteReply, settings *MailSentPictureSettings) (*MailSentImage, error) {
	defer reply.Close()
	image := &MailSentImage{}
	if err := mailRemoteUnjsonReply(reply.Json, image); err != nil {
		return nil, err
	}
	// no copy passes its pixels' own four bytes and a header
	data, err := mailSentRemoteBody(reply, 4*int64(settings.PixelMaxCount)+64*1024)
	if err != nil {
		return nil, err
	}
	decodeConfig := png.DecodeConfig
	if image.Type == mailSentImageJpeg {
		decodeConfig = jpeg.DecodeConfig
	}
	config, err := decodeConfig(bytes.NewReader(data))
	if err != nil || (image.Type != mailSentImagePng && image.Type != mailSentImageJpeg) || config.Width != image.Width || config.Height != image.Height ||
		settings.SidePixelMaxCount < config.Width || settings.SidePixelMaxCount < config.Height || settings.PixelMaxCount < config.Width*config.Height {
		return nil, fmt.Errorf("%w: a picture out of shape", ErrMailRemoteRefused)
	}
	image.Data, image.Trust = data, image.Trust.received()
	return image, nil
}
