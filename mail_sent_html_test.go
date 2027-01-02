//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// The message html gives, its body one HTML part.
func testMailSentHtml(html string, settings *MailSentSettings, parts ...string) *MailSentMessage {
	walk := newMailSentWalk(settings)
	for index, part := range parts {
		walk.parts[part] = &mailSentPart{leafNumber: index + 2, attachment: index + 1}
	}
	walk.add([]mailSentSection{{html: true, data: []byte(html)}})
	message := mailSentMessageOf(context.Background(), walk, settings)
	for index := range parts {
		message.Files = append(message.Files, &MailSentFile{Number: index + 1, Name: "file"})
	}
	message.FileCount = len(message.Files)
	return message
}

// A message's blocks, one line each: what a page draws, in letters.
func testMailSentLines(message *MailSentMessage) []string {
	lines := []string{}
	for _, block := range message.Blocks {
		line := strings.Repeat(">", block.Quote) + strings.Repeat("  ", max(block.List-1, 0))
		switch block.Kind {
		case MailSentBlockHeading:
			line += strings.Repeat("#", block.Level) + " "
		case MailSentBlockItem:
			if block.Number != 0 {
				line += fmt.Sprintf("%d. ", block.Number)
			} else {
				line += "* "
			}
		case MailSentBlockPre:
			line += "| "
		case MailSentBlockRule:
			line += "---"
		case MailSentBlockPicture:
			picture := message.Pictures[block.Picture-1]
			line += fmt.Sprintf("[%d %s inside=%t file=%d host=%s %dx%d]", block.Picture, picture.Text, picture.Inside, picture.Attachment, picture.Host, picture.Width, picture.Height)
			if block.Link != 0 {
				line += "->" + message.Links[block.Link-1].Host
			}
		case MailSentBlockParagraph:
			if block.List != 0 {
				line += "  "
			}
		}
		for _, span := range block.Spans {
			marks := ""
			for _, mark := range []struct {
				set  bool
				mark string
			}{{set: span.Bold, mark: "b"}, {set: span.Italic, mark: "i"}, {set: span.Strike, mark: "s"}, {set: span.Code, mark: "c"}} {
				if mark.set {
					marks += mark.mark
				}
			}
			text := strings.ReplaceAll(span.Text, "\n", "\\n")
			if marks != "" {
				text = marks + "{" + text + "}"
			}
			if span.Link != 0 {
				link := message.Links[span.Link-1]
				switch {
				case link.MailTo != nil:
					text += "(mail)"
				case link.OtherHost != "":
					text += "(" + link.Host + " not " + link.OtherHost + ")"
				default:
					text += "(" + link.Host + ")"
				}
			}
			line += text
		}
		lines = append(lines, line)
	}
	return lines
}

// HTML as a person reads it: each case one thing a sender writes, and the blocks it gives.
func TestMailSentHtmlGivesPlainBlocks(t *testing.T) {
	for _, c := range []struct {
		name string
		html string
		want []string
		left MailSentLeftOut
	}{
		{name: "paragraphs and white space", html: "<html><head><title>no</title></head><body>\n <p>Hi  Sam,\n <b>the</b>  lease</p>\n<p>Lee</p></body></html>",
			want: []string{"Hi Sam, b{the} lease", "Lee"}},
		{name: "unclosed paragraphs", html: "<p>one<p>two <i>three<p>four", want: []string{"one", "two i{three}", "four"}},
		{name: "breaks", html: "one<br>  two<br><br>three<br>\n<br>four<br>", want: []string{"one\\ntwo", "three", "four"}},
		{name: "headings and a rule", html: "<hr><h1>Big</h1><h3>Small</h3>a<hr><hr>b<hr>", want: []string{"# Big", "### Small", "a", "---", "b"}},
		{name: "lists", html: "<ul><li>a<li>b<ol start=3><li>c</li><li value=9>d</li><li>e</li></ol>f</li></ul><ol><li><p>g</p><p>h</p></li></ol>",
			want: []string{"* a", "* b", "  3. c", "  9. d", "  10. e", "  f", "1. g", "  h"}},
		{name: "quotes", html: "a<blockquote>b<blockquote><p>c</p></blockquote>d</blockquote>e", want: []string{"a", ">b", ">>c", ">d", "e"}},
		{name: "preformatted", html: "<pre>\n a\n\n  b </pre><div style='white-space:pre-wrap'>c\n  d</div>", want: []string{"|  a\\n\\n  b", "c\\n  d"}},
		{name: "a plain table", html: "<table><tr><th>Item<th>Price<tr><td>Tea</td><td>$2</td></tr></table>",
			want: []string{"b{Item\u2003Price}", "Tea\u2003$2"}},
		{name: "a table for its looks", html: "<table><tr><td><table><tr><td><h2>News</h2></td></tr></table></td><td><p>one</p><p>two</p></td></tr></table>",
			want: []string{"## News", "one", "two"}},
		{name: "spaces between marks", html: "<p><b>a</b> <i>b</i> <b>c </b>d <a href=https://a.example>e <b>f</b></a> <a href=https://b.example> g</a></p>",
			want: []string{"b{a} i{b} b{c} d e (a.example)b{f}(a.example) g(b.example)"}},
		{name: "styles", html: "<s>a</s><em>b</em><code>c</code><strong><i>d</i></strong>", want: []string{"s{a}i{b}c{c}bi{d}"}},
		{name: "characters", html: "&lt;b&gt; &amp;nbsp;&#8238;evil&#x202c; \u202eback\u2028\x00\x07ok\xff", want: []string{"<b> &nbsp;evil back ok\ufffd"}},
		{name: "scripts, styles and fields", html: "<style>p{}</style><script>alert('<p>x</p>')</script><form action=https://evil.example>Name <input name=a><select><option>no</select><textarea>no</textarea><button>Go</button></form><noscript><p>shown</p></noscript>",
			want: []string{"Name Go", "shown"}, left: MailSentLeftOut{Forms: 4}},
		{name: "drawings and frames", html: "a<svg><text>no</text></svg><iframe src=https://evil.example><p>no</p></iframe><object data=x>no</object><video>no</video><embed src=x>b",
			want: []string{"ab"}, left: MailSentLeftOut{Embeds: 5}},
		{name: "hidden", html: "<div style='display:none;max-height:0'>preview<b>text</b></div><p hidden>x</p><span style='VISIBILITY: hidden'>y</span>" +
			"<div style='max-height:0px;overflow:hidden'>z</div><div style='opacity:0'>q</div><p style='mso-hide:all'>shown</p>",
			want: []string{"shown"}, left: MailSentLeftOut{Hidden: 5}},
		{name: "a size of nothing that ends inside", html: "<td style='font-size:0px'>gap<div style='font-size:13px'>text</div></td>",
			want: []string{"text"}, left: MailSentLeftOut{Hidden: 1}},
		{name: "blank blocks", html: "<p>&nbsp;</p><div>&#847;&zwnj;&nbsp;&#8203;</div><p>a</p><ul><li> </li></ul>", want: []string{"a"}},
		{name: "a word processor's names", html: strings.Repeat("<p>a<o:p></o:p></p><v:shape><w:x>", 1) + "b</v:shape>c", want: []string{"a", "bc"}},
		{name: "conditions", html: "<!--[if mso]><p>no</p><![endif]-->a<![if !mso]>b<![endif]>", want: []string{"ab"}},
		{name: "links", html: "<a href=' https://Homes.example/a?b=c d '>the lease</a> <a href='javascript:alert(1)'>x</a> <a href='https://homes.example@evil.example/'>y</a>" +
			" <a href=#top>z</a> <a href='mailto:lee@post.example?subject=Hi'>write</a>",
			want: []string{"the lease(homes.example) x y z write(mail)"}, left: MailSentLeftOut{Links: 2}},
		{name: "a link that names another place", html: "<a href=https://evil.example/x>https://bank.example/login</a> <a href=https://www.bank.example/>bank.example</a> <a href=https://ex\u0430mple.com>pay.com</a>",
			want: []string{"https://bank.example/login(evil.example not bank.example) bank.example(www.bank.example) pay.com(xn--exmple-4nf.com not pay.com)"}},
		{name: "pictures", html: "<a href=https://shop.example><img src=cid:logo%40x alt=Logo width=100 height='40px'></a><img src='https://cdn.example/a.png?u=1' style='width:300px'>" +
			"<img src=https://cdn.example/open.gif width=1 height=1><img src=cid:gone alt=Gone><img src=/local.png><img style='display:none' src=https://cdn.example/b.png>",
			want: []string{"[1 Logo inside=true file=1 host= 100x40]->shop.example", "[2  inside=false file=0 host=cdn.example 300x0]", "Gone"},
			left: MailSentLeftOut{Trackers: 1, Pictures: 2}},
	} {
		message := testMailSentHtml(c.html, DefaultMailSentSettings(), "logo@x")
		if got := testMailSentLines(message); !slices.Equal(got, c.want) {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
		if *message.LeftOut != c.left {
			t.Errorf("%s left out %+v, want %+v", c.name, *message.LeftOut, c.left)
		}
		if message.Broken || !message.Html {
			t.Errorf("%s: html %t, broken %t", c.name, message.Html, message.Broken)
		}
	}
}

// Past each bound the rest is left out and the page can say so; too deep or too slow, or with nothing to show, the
// message is broken and the text stands for it, whatever was read before.
func TestMailSentHtmlBounds(t *testing.T) {
	bound := func(change func(settings *MailSentSettings)) *MailSentSettings {
		settings := DefaultMailSentSettings()
		change(settings)
		return settings
	}
	many := strings.Repeat("<p>word <b>bold</b> <a href=https://a.example>a</a></p><img src=https://a.example/p.png>", 50)
	for name, c := range map[string]struct {
		settings *MailSentSettings
		check    func(message *MailSentMessage) bool
	}{
		"blocks":   {settings: bound(func(s *MailSentSettings) { s.BlockMaxCount = 7 }), check: func(m *MailSentMessage) bool { return len(m.Blocks) <= 7 }},
		"spans":    {settings: bound(func(s *MailSentSettings) { s.SpanMaxCount = 7 }), check: func(m *MailSentMessage) bool { return len(m.Blocks) <= 6 }},
		"text":     {settings: bound(func(s *MailSentSettings) { s.TextMaxByteCount = 40 }), check: func(m *MailSentMessage) bool { return len(m.Blocks) <= 9 }},
		"pictures": {settings: bound(func(s *MailSentSettings) { s.PictureMaxCount = 7 }), check: func(m *MailSentMessage) bool { return len(m.Pictures) == 7 && len(m.Blocks) == 57 }},
	} {
		message := testMailSentHtml(many, c.settings)
		if !message.LeftOut.End || message.Broken || len(message.Blocks) == 0 || !c.check(message) {
			t.Errorf("%s: %d blocks, %d pictures, left out %+v, broken %t", name, len(message.Blocks), len(message.Pictures), *message.LeftOut, message.Broken)
		}
	}
	// "slow" is past its time before it begins: a clock may stand for milliseconds
	for name, message := range map[string]*MailSentMessage{
		"deep":    testMailSentHtml("<p>first</p>"+strings.Repeat("<div>", 600)+"x", DefaultMailSentSettings()),
		"slow":    testMailSentHtml(many, bound(func(s *MailSentSettings) { s.Duration = -time.Nanosecond })),
		"nothing": testMailSentHtml("<style>a</style><div style=display:none>x</div><hr>", DefaultMailSentSettings()),
	} {
		if !message.Broken || !message.Html || len(message.Blocks) != 0 || len(message.Links) != 0 || len(message.Pictures) != 0 {
			t.Errorf("%s: broken %t, %d blocks", name, message.Broken, len(message.Blocks))
		}
	}

	// a long paragraph goes on in the next block, between two words, and none of it is lost
	long := strings.TrimSpace(strings.Repeat("word ", 5000))
	message := testMailSentHtml("<p>"+long, DefaultMailSentSettings())
	pieces := []string{}
	for _, block := range message.Blocks {
		text := ""
		for _, span := range block.Spans {
			text += span.Text
		}
		if DefaultMailSentSettings().BlockMaxByteCount < len(text) {
			t.Errorf("a block of %d bytes", len(text))
		}
		pieces = append(pieces, text)
	}
	if strings.Join(pieces, " ") != long || message.LeftOut.End {
		t.Errorf("a long paragraph in %d blocks lost some of its words", len(pieces))
	}
}

// Of an alternative the last part with HTML is taken, a text part beside it stands in its place, and a message without
// HTML has none.
func TestMailSentWalkChoosesTheParts(t *testing.T) {
	part := func(contentType string, body string) string {
		return "Content-Type: " + contentType + "\r\n\r\n" + body + "\r\n"
	}
	multipart := func(kind string, boundary string, parts ...string) string {
		text := "Content-Type: multipart/" + kind + "; boundary=" + boundary + "\r\n\r\n"
		for _, one := range parts {
			text += "--" + boundary + "\r\n" + one
		}
		return text + "--" + boundary + "--\r\n"
	}
	for _, c := range []struct {
		name string
		mime string
		html bool
		want []string
	}{
		{name: "text alone", mime: part("text/plain", "hi"), html: false, want: []string{}},
		{name: "html alone", mime: part("text/html", "<p>hi</p>"), html: true, want: []string{"hi"}},
		{name: "an alternative", mime: multipart("alternative", "a", part("text/plain", "plain"), part("text/html", "<p>rich</p>")), html: true, want: []string{"rich"}},
		{name: "an alternative the other way round", mime: multipart("alternative", "a", part("text/html", "<p>rich</p>"), part("text/calendar", "BEGIN:VCALENDAR")), html: true, want: []string{"rich"}},
		{name: "with pictures inside", mime: multipart("alternative", "a", part("text/plain", "plain"),
			multipart("related", "r", part("text/html", "<img src=cid:x>"), "Content-ID: <x>\r\n"+part("image/png; name=a.png", "not read"))), html: true,
			want: []string{"[1  inside=true file=1 host= 0x0]"}},
		{name: "a list's footer", mime: multipart("mixed", "m", multipart("alternative", "a", part("text/plain", "plain"), part("text/html", "<p>rich</p>")), part("text/plain", "--\r\nthe list")), html: true,
			want: []string{"rich", "--\\nthe list"}},
		{name: "html in a file", mime: multipart("mixed", "m", part("text/plain", "plain"), part("text/html; name=page.html", "<p>no</p>")), html: false, want: []string{}},
	} {
		walk := newMailSentWalk(DefaultMailSentSettings())
		if _, err := mailParseVisit(strings.NewReader("Subject: x\r\n"+c.mime), nil, walk); err != nil {
			t.Fatal(err)
		}
		message := mailSentMessageOf(context.Background(), walk, DefaultMailSentSettings())
		if got := testMailSentLines(message); message.Html != c.html || !slices.Equal(got, c.want) {
			t.Errorf("%s: html %t, %q, want %q", c.name, message.Html, got, c.want)
		}
	}
	settings := DefaultMailSentSettings()
	settings.HtmlMaxByteCount = 20
	walk := newMailSentWalk(settings)
	if _, err := mailParseVisit(strings.NewReader(part("text/html", "<p>one two three</p><p>four</p>")), nil, walk); err != nil {
		t.Fatal(err)
	}
	if message := mailSentMessageOf(context.Background(), walk, DefaultMailSentSettings()); !message.LeftOut.End || message.Broken {
		t.Errorf("a part past its bytes: %+v, broken %t", *message.LeftOut, message.Broken)
	}
}

// A drawing or a formula that closes itself hides nothing after it, and neither does one whose own elements close
// themselves, however many: only these do, as HTML has it.
func TestMailSentHtmlDrawingsThatCloseThemselves(t *testing.T) {
	for html, c := range map[string]struct {
		lines  []string
		embeds int
	}{
		"<p>a<svg viewBox='0 0 1 1'/>b</p>": {lines: []string{"ab"}, embeds: 1},
		"<math/><p>after</p>":               {lines: []string{"after"}, embeds: 1},
		"<p>a</p><svg>" + strings.Repeat("<path d='M0 0'/>", 600) + "</svg><p>b</p>": {[]string{"a", "b"}, 1},
		"<svg><title/><style/><path d='M0 0'></path></svg><p>b</p>":                  {lines: []string{"b"}, embeds: 1},
		"<svg><title>Logo</title><g/><svg/></svg><svg/><p>b</p>":                     {lines: []string{"b"}, embeds: 2},
		"<p><b/>bold</p>": {lines: []string{"b{bold}"}, embeds: 0},
	} {
		message := testMailSentHtml(html, DefaultMailSentSettings())
		if lines := testMailSentLines(message); message.Broken || !slices.Equal(lines, c.lines) || message.LeftOut.Embeds != c.embeds {
			t.Errorf("%.40s: %q, broken %t, %d drawings", html, lines, message.Broken, message.LeftOut.Embeds)
		}
	}
}

// The address of a link is ASCII to its last letter, so nothing in it turns around where a page shows it, and reading
// it again changes nothing.
func TestMailSentLinkIsAscii(t *testing.T) {
	settings := DefaultMailSentSettings()
	for href, want := range map[string]string{
		"https://a.example/p\u00e4th?q=\u05d0\u05d1&b=%D7%90#\u0436": "https://a.example/p%C3%A4th?q=%D7%90%D7%91&b=%D7%90#%D0%B6",
		"HTTPS://b\u0430nk.example/?\xff":                            "https://xn--bnk-6cd.example/?%FF",
		"http://a.example/?" + strings.Repeat("\u044f", 1500):        "",
	} {
		link := mailSentLinkOf(href, settings)
		if want == "" {
			if link != nil {
				t.Errorf("an address of %d bytes was taken", len(link.Url))
			}
			continue
		}
		if link == nil || link.Url != want {
			t.Errorf("%q gave %+v", href, link)
			continue
		}
		if !link.valid(settings) {
			t.Errorf("%q is not taken again", link.Url)
		}
	}
}

// A file past the ones a message lists is no picture's own.
func TestMailSentPictureOfAnUnlistedFile(t *testing.T) {
	settings := DefaultMailSentSettings()
	settings.FileMaxCount = 1
	walk := newMailSentWalk(settings)
	message := "Subject: x\r\nContent-Type: multipart/related; boundary=r\r\n\r\n"
	for _, part := range []string{
		"Content-Type: text/html\r\n\r\n<img src=cid:a><img src=cid:b>", "Content-ID: <a>\r\nContent-Type: image/png; name=a.png\r\n\r\nx",
		"Content-ID: <b>\r\nContent-Type: image/png; name=b.png\r\n\r\nx",
	} {
		message += "--r\r\n" + part + "\r\n"
	}
	if _, err := mailParseVisit(strings.NewReader(message+"--r--\r\n"), nil, walk); err != nil {
		t.Fatal(err)
	}
	sent := mailSentMessageOf(context.Background(), walk, settings)
	if len(walk.files) != 1 || walk.fileCount != 2 || len(sent.Pictures) != 2 || sent.Pictures[0].Attachment != 1 || sent.Pictures[1].Attachment != 0 || !sent.Pictures[1].Inside {
		t.Errorf("%d of %d files listed, the pictures %q", len(walk.files), walk.fileCount, testMailSentLines(sent))
	}
}

// A mailto link gives what it asks to be written, and never a hidden copy or a file.
func TestMailSentMailToDropsWhatThePersonWouldNotSee(t *testing.T) {
	settings := DefaultMailSentSettings()
	link := mailSentLinkOf("MAILTO:lee@post.example,%20kim@post.example?cc=sam@net.example&bcc=spy@evil.example&attach=/etc/passwd"+
		"&subject=Hello%0d%0aBcc:%20spy@evil.example&body=One%0D%0Atwo%20%E2%80%AEthree+four", settings)
	if link == nil || link.MailTo == nil || link.Url != "" {
		t.Fatalf("the link %+v", link)
	}
	mailTo := link.MailTo
	if !slices.Equal(mailTo.To, []string{"lee@post.example", "kim@post.example"}) || !slices.Equal(mailTo.Cc, []string{"sam@net.example"}) ||
		mailTo.Subject != "Hello Bcc: spy@evil.example" || mailTo.Text != "One\ntwo three+four" {
		t.Errorf("the message %+v", mailTo)
	}
	encoded, err := json.Marshal(link)
	if err != nil || strings.Contains(string(encoded), "passwd") || strings.Contains(string(encoded), "bcc") {
		t.Errorf("the link carries %s: %v", encoded, err)
	}
	// an address's domain is shown as a link's host is
	link = mailSentLinkOf("mailto:Lee@Post.Example,lee@b\u0430nk.example,lee@[192.0.2.1],lee@-a.example?cc=%22a%20b%22@post.example", settings)
	if link == nil || !slices.Equal(link.MailTo.To, []string{"Lee@post.example", "lee@xn--bnk-6cd.example"}) || len(link.MailTo.Cc) != 0 || !link.valid(settings) {
		t.Errorf("the addresses %+v", link)
	}
	for _, href := range []string{"mailto:", "mailto:?bcc=spy@evil.example", "mailto:not an address", "mailto:lee@[192.0.2.1]"} {
		if link := mailSentLinkOf(href, settings); link != nil {
			t.Errorf("%q opened %+v", href, link)
		}
	}
	people := strings.Repeat("a@b.example,", 100)
	if link := mailSentLinkOf("mailto:"+people, settings); len(link.MailTo.To) != mailSentMailToMaxCount {
		t.Errorf("%d people", len(link.MailTo.To))
	}
}

// Whatever a stranger writes: the reading ends in its time, keeps its bounds, names only what the message has, gives no
// character that turns or hides text, and answers the same twice.
func FuzzMailSentHtml(f *testing.F) {
	for _, seed := range []string{
		"<p>a<b>b</p><table><tr><td>c<td><a href=https://a.example>d</table>", "<ol><li><ul><li>x</ol></ul>", "<svg><p>a</svg></p>",
		"<a href='mailto:a@b.example?body=%'>x</a>", "<img src=data:image/png;base64,AAAA><img src=cid:x>", "<pre>\n\n</pre><br><br>",
		"<div style='display:none'><img src=https://a.example></div><plaintext><b>", "\xff\xfe<\x00p>&#x202e;&#xd800;", "<li value=99999999999><hr></li>",
		"<select><p>a</select><noscript><p>b", strings.Repeat("<font>", 600), "<td><td></tr></table>",
	} {
		f.Add([]byte(seed))
	}
	settings := DefaultMailSentSettings()
	settings.BlockMaxCount, settings.SpanMaxCount, settings.LinkMaxCount, settings.PictureMaxCount = 40, 80, 10, 5
	settings.TextMaxByteCount, settings.BlockMaxByteCount = 4096, 256
	f.Fuzz(func(t *testing.T, data []byte) {
		message := testMailSentHtml(string(data), settings, "x")
		if !message.valid(settings) {
			t.Fatalf("a message names what it has not: %+v", message)
		}
		if message.Broken != (len(message.Blocks) == 0) {
			t.Fatalf("broken %t with %d blocks", message.Broken, len(message.Blocks))
		}
		total := 0
		for _, block := range message.Blocks {
			count := 0
			for _, span := range block.Spans {
				if span.Text == "" || !utf8.ValidString(span.Text) {
					t.Fatalf("a span of %q", span.Text)
				}
				if strings.ContainsFunc(span.Text, func(character rune) bool { return character != '\n' && character != '\t' && isMailControl(character) }) {
					t.Fatalf("a control in %q", span.Text)
				}
				count += len(span.Text)
			}
			if settings.BlockMaxByteCount+utf8.UTFMax < count {
				t.Fatalf("a block of %d bytes", count)
			}
			total += count
		}
		if settings.TextMaxByteCount < total {
			t.Fatalf("%d bytes of text", total)
		}
		first, err := json.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		second, _ := json.Marshal(testMailSentHtml(string(data), settings, "x"))
		if string(first) != string(second) {
			t.Fatal("two readings differ")
		}
	})
}
