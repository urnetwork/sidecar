//go:build !js && !ios && !android && !ios_extension && !sidecar_http

package sidecar

import (
	"strings"
	"testing"
)

// Anybody's text stays text on a page, in an element's content and in a quoted attribute, and an empty one leaves
// nothing behind.
func TestHtmlPageHoldsTextAsText(t *testing.T) {
	page := &htmlPage{}
	page.markup(`<p title="`)
	page.text(`" onclick='x' <b>&amp;`)
	page.markup(`">`)
	page.text("a\x00b </p><script>")
	page.textIn("<bdi>", "", "</bdi>")
	page.textIn("<bdi>", "<i>", "</bdi>")
	page.markup("</p>")
	want := `<p title="&#34; onclick=&#39;x&#39; &lt;b&gt;&amp;amp;">` + "a\uFFFDb &lt;/p&gt;&lt;script&gt;<bdi>&lt;i&gt;</bdi></p>"
	if page.String() != want {
		t.Errorf("%s\nwant\n%s", page.String(), want)
	}
}

// An assistant chooses its own name and address, so neither may write into the page that asks the person about it, nor
// into the one that waits for the answer.
func TestAssistantPagesHoldTheAssistantsNameAsText(t *testing.T) {
	const hostile = `</strong><button name="act" value="yes">`
	for _, name := range []string{assistantPageAsk, assistantPageWait} {
		page := assistantPageOf(&assistantPageData{
			Page: name, Name: hostile + "name", Site: hostile + "site", Form: hostile + "form", Code: hostile + "code",
			Days: []int{1, 7, 30}, DefaultDay: 7,
		})
		if strings.Contains(page, hostile) {
			t.Errorf("the page %s holds the assistant's markup: %s", name, page)
		}
		for _, want := range []string{"&gt;name</strong>", "&gt;site</strong>"} {
			if !strings.Contains(page, want) {
				t.Errorf("the page %s lacks %q: %s", name, want, page)
			}
		}
		if name != assistantPageAsk {
			continue
		}
		for _, want := range []string{
			`value="files" checked>`, `name="change" value="yes">`, `value="1">1 day from now<`, `value="7" checked>7 days from now<`,
			`value="30">30 days from now<`,
		} {
			if !strings.Contains(page, want) {
				t.Errorf("the page that asks lacks %q: %s", want, page)
			}
		}
	}
	if page := assistantPageOf(&assistantPageData{Page: "nonsense"}); page != assistantPageOf(&assistantPageData{Page: assistantPageUnknown}) {
		t.Errorf("a page that isn't there: %s", page)
	}
}
