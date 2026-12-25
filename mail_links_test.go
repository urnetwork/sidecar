//go:build !ios_extension

package sidecar

// The addresses of a message a tap may open (mail_links.go).

import (
	"strings"
	"testing"
	"unicode/utf16"
)

// Each address a tap may open, with the host its question shows, and each that stays plain text (QD-1745).
func TestMailWebLinksShowsWhoseAddressItIs(t *testing.T) {
	long := "https://tickets.example/" + strings.Repeat("a", DefaultMailWebLinkSettings().UrlMaxByteCount)
	for _, each := range []struct {
		text string
		// the address and its host, none for text that holds nothing to tap
		url, host string
	}{
		{text: "Read http://tickets.example/hall today", url: "http://tickets.example/hall", host: "tickets.example"},
		{text: "Read HTTPS://Tickets.Example:8443/hall?row=4#seat.", url: "HTTPS://Tickets.Example:8443/hall?row=4#seat", host: "tickets.example"},
		{text: "At https://b\u00fccher.example/abend, on Friday", url: "https://b\u00fccher.example/abend", host: "xn--bcher-kva.example"},
		// a Cyrillic letter that looks like the Latin one reads as the code it stands for
		{text: "https://tick\u0435ts.example/", url: "https://tick\u0435ts.example/", host: "xn--tickts-6of.example"},
		{text: "(see https://tickets.example/hall_(old))", url: "https://tickets.example/hall_(old)", host: "tickets.example"},
		{text: "<https://tickets.example>", url: "https://tickets.example", host: "tickets.example"},
		{text: "https://192.0.2.7/hall", url: "https://192.0.2.7/hall", host: "192.0.2.7"},
		{text: "https://[2001:db8::7]:8443/hall", url: "https://[2001:db8::7]:8443/hall", host: "[2001:db8::7]"},
		// a user name after the host's end hides nothing
		{text: "https://tickets.example/@dana", url: "https://tickets.example/@dana", host: "tickets.example"},
		{text: "https://bank.example@tickets.example/"},
		{text: "https://bank.example:secret@tickets.example/"},
		{text: `https://bank.example\@tickets.example/`},
		{text: "https://bank.example%2f.tickets.example/"},
		{text: "https://tickets.example:port/"},
		{text: "https://[tickets.example]/"},
		{text: "https://tickets..example/"},
		{text: "https:///hall"},
		{text: "ftp://tickets.example/hall mailto:dana@tickets.example javascript:alert(1) xhttps://tickets.example"},
		{text: long},
	} {
		links := MailWebLinks(each.text, nil)
		if each.url == "" {
			if len(links) != 0 {
				t.Errorf("%.80q: a tap opens %+v", each.text, links[0])
			}
			continue
		}
		if len(links) != 1 || links[0].Url != each.url || links[0].Host != each.host {
			t.Errorf("%.80q: %+v, want %q of %q", each.text, links, each.url, each.host)
			continue
		}
		units := utf16.Encode([]rune(each.text))
		if shown := string(utf16.Decode(units[links[0].Start:links[0].End])); shown != each.url {
			t.Errorf("%.80q: the address stands at %q", each.text, shown)
		}
	}
}

// Several addresses keep their order and their places past a character of two code units, up to the most one text gives.
func TestMailWebLinksStandWhereTheTextHasThem(t *testing.T) {
	text := "\U0001f3b5 https://one.example then \U0001f3b5 https://bank.example@two.example then https://three.example."
	settings := DefaultMailWebLinkSettings()
	links := MailWebLinks(text, settings)
	units := utf16.Encode([]rune(text))
	if len(links) != 2 || links[0].Host != "one.example" || links[1].Host != "three.example" {
		t.Fatalf("the addresses %+v", links)
	}
	for _, link := range links {
		if shown := string(utf16.Decode(units[link.Start:link.End])); shown != link.Url {
			t.Errorf("%s stands at %q", link.Url, shown)
		}
	}
	settings.MaxCount = 1
	if links := MailWebLinks(text, settings); len(links) != 1 || links[0].Host != "one.example" {
		t.Errorf("past the most one text gives: %+v", links)
	}
	if links := MailWebLinks("", nil); links == nil || len(links) != 0 {
		t.Errorf("no text: %+v", links)
	}
}
