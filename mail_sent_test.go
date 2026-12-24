//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image/png"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// A message with a text and an HTML part, a picture inside it and one on the web.
func testMailSentRich(t *testing.T) []byte {
	picture := base64.StdEncoding.EncodeToString(testMailSentPng(t, testMailSentHalves(20, 10)))
	return []byte(strings.ReplaceAll(`From: Ada <ada@sender.example>
To: `+testMailIngestRecipient+`
Subject: The lease
Message-ID: <lease@sender.example>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary=alt

--alt
Content-Type: text/plain; charset=utf-8

The lease as text.
--alt
Content-Type: multipart/related; boundary=rel

--rel
Content-Type: text/html; charset=utf-8
Content-Transfer-Encoding: quoted-printable

<p>The <b>lease</b> as sent.</p><img src=3Dcid:plan alt=3DPlan><img src=3Dhttps://cdn.example/x.png>
--rel
Content-Type: image/png; name=plan.png
Content-ID: <plan>
Content-Disposition: inline; filename=plan.png
Content-Transfer-Encoding: base64

`+picture+`
--rel--
--alt--
`, "\n", "\r\n"))
}

var testMailSentRichLines = []string{
	"The b{lease} as sent.", "[1 Plan inside=true file=1 host= 0x0]", "[2  inside=false file=0 host=cdn.example 0x0]",
}

// A mailbox holding the rich message, its store's reads counted.
func newTestMailSentWorld(t *testing.T) (*mailReadTestWorld, MailMessageRef) {
	t.Helper()
	world := newMailReadTestWorldOf(t, testMailSentRich(t))
	return world, MailMessageRef{Month: world.month, Id: world.id}
}

// The page's message is the HTML part's blocks, the picture inside it is this device's own copy, and one from the web is
// a place alone. Its reads change no flag, and each looks at the mailbox's erasures afresh, so nothing answers once the
// message is erased.
func TestMailReadSentIsTheMessageAsItWasSent(t *testing.T) {
	world, ref := newTestMailSentWorld(t)
	ctx := t.Context()
	message, err := world.client.ReadSent(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	if lines := testMailSentLines(message); !message.Html || !slices.Equal(lines, testMailSentRichLines) || message.Trust != MailTrustUntrusted {
		t.Fatalf("the message %q, trust %s", lines, message.Trust)
	}
	image, err := world.client.ReadSentPicture(ctx, ref, 1)
	if err != nil {
		t.Fatal(err)
	}
	picture, err := png.Decode(bytes.NewReader(image.Data))
	if err != nil || picture.Bounds().Dx() != 20 || image.Width != 20 || image.Height != 10 || image.Type != mailSentImagePng || image.Trust != MailTrustUntrusted {
		t.Fatalf("the picture %+v: %v", image, err)
	}
	for _, number := range []int{-1, 0, 2, 3} {
		if _, err := world.client.ReadSentPicture(ctx, ref, number); !errors.Is(err, ErrMailClientInvalid) {
			t.Errorf("picture %d: %v", number, err)
		}
	}
	read, err := world.client.ReadMessage(ctx, ref)
	if err != nil || read.Seen || read.Text != "The lease as text." {
		t.Errorf("the message after it was shown %+v: %v", read, err)
	}

	world.store.erase(ref.Month, ref.Id)
	bodyReads := world.store.readCount()
	if _, err := world.client.ReadSent(ctx, ref); !errors.Is(err, ErrMailViewEntryAbsent) {
		t.Errorf("an erased message: %v", err)
	}
	if _, err := world.client.ReadSentPicture(ctx, ref, 1); !errors.Is(err, ErrMailViewEntryAbsent) {
		t.Errorf("an erased message's picture: %v", err)
	}
	if world.store.readCount() != bodyReads {
		t.Error("an erased message was read from the store")
	}
}

// An agent reads the text it always has: no block, link or picture's place is in its read, and nothing it reads makes
// one or asks for a picture.
func TestMailReadSentIsNotWhatAnAgentReads(t *testing.T) {
	world, ref := newTestMailSentWorld(t)
	// a turn taken for the whole test: a read that made blocks or a copy would wait for it and never end
	if err := world.client.takeSentTurn(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer world.client.endSentTurn()
	read, err := world.read(t.Context(), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if read.Body != "The lease as text." || read.Text != "The lease as text." || read.FromHtml || len(read.Attachments) != 1 {
		t.Errorf("an agent read %q, html %t, %d files", read.Body, read.FromHtml, len(read.Attachments))
	}
	encoded, err := json.Marshal(read)
	if err != nil {
		t.Fatal(err)
	}
	for _, word := range []string{"cdn.example", "as sent", "blocks"} {
		if strings.Contains(string(encoded), word) {
			t.Errorf("an agent's read holds %q", word)
		}
	}
	if world.store.readCount() != 1 {
		t.Errorf("an agent's read took %d reads of the message", world.store.readCount())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := world.client.ReadSent(ctx, ref); !errors.Is(err, context.Canceled) {
		t.Errorf("a page closed while it waits its turn: %v", err)
	}
}

// A paired device shows the receiver's blocks and copy, keeps both for when the receiver is away until the receiver has
// the message no more, and refuses a reply that names what it has not or opens what no link may.
func TestMailReadSentThroughThePairing(t *testing.T) {
	pair := newMailRemoteTestPairOf(t, testMailSentRich(t))
	device := pair.paired.client
	ref := MailMessageRef{Month: pair.message.Month, Id: pair.message.Id}
	ctx := t.Context()
	for _, online := range []bool{true, false} {
		pair.link.set(online, true)
		message, err := device.ReadSent(ctx, ref)
		if err != nil {
			t.Fatalf("online %t: %v", online, err)
		}
		if lines := testMailSentLines(message); !message.Html || !slices.Equal(lines, testMailSentRichLines) || message.Trust != MailTrustUntrusted {
			t.Fatalf("online %t: the message %q", online, lines)
		}
		image, err := device.ReadSentPicture(ctx, ref, 1)
		if err != nil || image.Width != 20 || image.Trust != MailTrustUntrusted {
			t.Fatalf("online %t: the picture %+v: %v", online, image, err)
		}
		if _, err := png.Decode(bytes.NewReader(image.Data)); err != nil {
			t.Fatal(err)
		}
	}
	pair.link.set(true, true)
	if _, err := device.ReadSentPicture(ctx, ref, 2); !errors.Is(err, ErrMailClientInvalid) {
		t.Errorf("a picture from the web: %v", err)
	}

	// erased on the receiver: what this device kept of the message goes with the answer, so a receiver away again finds
	// no text, no blocks and no picture here
	if _, err := device.Read(ctx, pair.message); err != nil {
		t.Fatal(err)
	}
	binding, _, err := device.bound()
	if err != nil {
		t.Fatal(err)
	}
	binding.Remote.(*mailRemoteTestBinding).caller.handler = http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		status, code := mailRemoteServerErrorCode(ErrMailViewEntryAbsent)
		writeMailRemoteError(w, status, code)
	})
	if _, err := device.ReadSent(ctx, ref); !errors.Is(err, ErrMailViewEntryAbsent) {
		t.Errorf("an erased message: %v", err)
	}
	if count, byteCount := device.remoteCache().Usage(); count != 0 || byteCount != 0 {
		t.Errorf("%d replies of %d bytes are kept of an erased message", count, byteCount)
	}
	pair.link.set(false, true)
	if _, err := device.ReadSentPicture(ctx, ref, 1); err == nil {
		t.Error("an erased message's picture is still kept here")
	}
	if _, err := device.Read(ctx, pair.message); err == nil {
		t.Error("an erased message's text is still kept here")
	}

	settings := DefaultMailSentSettings()
	for name, change := range map[string]func(message *MailSentMessage){
		"a link it has not":    func(message *MailSentMessage) { message.Blocks[0].Spans[0].Link = 1 },
		"a picture it has not": func(message *MailSentMessage) { message.Blocks[1].Picture = 3 },
		"a number below none":  func(message *MailSentMessage) { message.Blocks[0].Link = -1 },
		"a program for a link": func(message *MailSentMessage) {
			message.Links = append(message.Links, &MailSentLink{Url: "javascript:alert(1)"})
		},
		"another host's name": func(message *MailSentMessage) {
			message.Links = append(message.Links, &MailSentLink{Url: "https://a.example/", Host: "b.example"})
		},
		"an address that turns around": func(message *MailSentMessage) {
			message.Links = append(message.Links, &MailSentLink{Url: "https://a.example/?q=\u05d0", Host: "a.example"})
		},
		"words that name no host": func(message *MailSentMessage) {
			message.Links = append(message.Links, &MailSentLink{Url: "https://a.example/", Host: "a.example", OtherHost: "a site"})
		},
		"a person of a look-alike": func(message *MailSentMessage) {
			message.Links = append(message.Links, &MailSentLink{MailTo: &MailSentMailTo{To: []string{"lee@b\u0430nk.example"}}})
		},
		"nobody to write to": func(message *MailSentMessage) {
			message.Links = append(message.Links, &MailSentLink{MailTo: &MailSentMailTo{To: []string{}, Cc: []string{"lee@post.example"}}})
		},
		"a subject of two lines": func(message *MailSentMessage) {
			message.Links = append(message.Links, &MailSentLink{MailTo: &MailSentMailTo{To: []string{"lee@post.example"}, Subject: "a\nBcc: b"}})
		},
		"a letter that turns around": func(message *MailSentMessage) {
			message.Links = append(message.Links, &MailSentLink{MailTo: &MailSentMailTo{To: []string{"lee@post.example"}, Text: "a\u202eb"}})
		},
		"words that turn around":         func(message *MailSentMessage) { message.Blocks[0].Spans[0].Text = "a\u202eb" },
		"a picture's words in two lines": func(message *MailSentMessage) { message.Pictures[0].Text = "a\nb" },
		"a picture from no host":         func(message *MailSentMessage) { message.Pictures[1].Host = "" },
		"a picture from a look-alike":    func(message *MailSentMessage) { message.Pictures[1].Host = "cdn.ex\u00e4mple" },
		"a picture of a file it has not": func(message *MailSentMessage) { message.Pictures[0].Attachment = 2 },
		"a picture as wide as a wall":    func(message *MailSentMessage) { message.Pictures[0].Width = 1 << 20 },
		"a heading below the last":       func(message *MailSentMessage) { message.Blocks[0].Level = 7 },
		"less than nothing left out":     func(message *MailSentMessage) { message.LeftOut.Forms = -1 },
		"no block":                       func(message *MailSentMessage) { message.Blocks[0] = nil },
		"more blocks than fit":           func(message *MailSentMessage) { message.Blocks = make([]*MailSentBlock, settings.BlockMaxCount+1) },
	} {
		message, err := pair.receiver.client.ReadSent(ctx, ref)
		if err != nil {
			t.Fatal(err)
		}
		if !message.valid(settings) {
			t.Fatal("the receiver's own message is out of shape")
		}
		change(message)
		if message.valid(settings) {
			t.Errorf("%s was taken", name)
		}
	}
}
