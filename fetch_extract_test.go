//go:build !ios_extension && !sidecar_http

// The extractor (fetch_extract.go; DESIGN-COMPUTE §22.3, §22.6; R-FETCH-2, R-FETCH-7, D-FETCH-1): goldens over the
// project's own saved pages, the metadata's order, links, tables and their caps, a page built by script, a refused PDF,
// and the bounds a hostile document meets.

package sidecar_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A page of testdata/fetch/pages/pages.txt.
type testFetchPage struct {
	file        string
	contentType string
	finalUrl    string
}

// pages.txt's pages, in order.
func testFetchPages(t testing.TB) []*testFetchPage {
	t.Helper()
	file, err := os.Open(filepath.Join("testdata", "fetch", "pages", "pages.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	pages := []*testFetchPage{}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			t.Fatalf("a pages.txt line that does not read: %q", line)
		}
		page := &testFetchPage{file: fields[0], contentType: fields[1], finalUrl: fields[2]}
		if page.contentType == "-" {
			page.contentType = ""
		}
		pages = append(pages, page)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return pages
}

// A page's golden form: its FetchedPage as indented JSON, or its refusal.
func testFetchGolden(t testing.TB, body []byte, page *testFetchPage) ([]byte, string) {
	t.Helper()
	extracted, err := sidecar.FetchExtract(body, page.contentType, page.finalUrl, nil)
	if err != nil {
		refused := &sidecar.FetchExtractError{}
		if !errors.As(err, &refused) {
			t.Fatalf("%s: %v", page.file, err)
		}
		return []byte(refused.Code + " " + refused.ContentType + "\n"), ".refused"
	}
	encoded, err := json.MarshalIndent(extracted, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(encoded, '\n'), ".golden.json"
}

// Each saved page extracts to its golden, byte for byte, twice over.
func TestFetchExtractGoldens(t *testing.T) {
	regenerate := os.Getenv("SIDECAR_REGENERATE_FETCH_GOLDENS") != ""
	pages := testFetchPages(t)
	if len(pages) < 12 {
		t.Fatalf("pages.txt lists %d pages", len(pages))
	}
	for _, page := range pages {
		body, err := os.ReadFile(filepath.Join("testdata", "fetch", "pages", page.file))
		if err != nil {
			t.Fatal(err)
		}
		got, suffix := testFetchGolden(t, body, page)
		again, _ := testFetchGolden(t, body, page)
		if !bytes.Equal(got, again) {
			t.Errorf("%s: two extractions differ", page.file)
		}
		path := filepath.Join("testdata", "fetch", "pages", page.file+suffix)
		if regenerate {
			if err := os.WriteFile(path, got, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: no golden: %v", page.file, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: the extraction differs from %s:\n%s", page.file, path, got)
		}
	}
}

// What the article's golden holds, read as a person would check it: its metadata from the right sources, its main text
// without the page's chrome, scripts or hidden text, its outline's offsets in the text, and its parts.
func TestFetchExtractArticle(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("testdata", "fetch", "pages", "article.html"))
	if err != nil {
		t.Fatal(err)
	}
	page, err := sidecar.FetchExtract(body, "text/html; charset=utf-8", "https://notes.example/garden/winter?utm=1#top", nil)
	if err != nil {
		t.Fatal(err)
	}
	if page.Title != "Tending a Winter Garden | Field Notes" || page.Description != "How to keep a small garden productive through the cold months." ||
		page.Byline != "Ada Gardener" || page.SiteName != "Field Notes" || page.Published != "2026-01-15T09:00:00Z" ||
		page.Modified != "2026-01-20T10:30:00Z" || page.Language != "en-GB" || page.Canonical != "https://notes.example/garden/winter-garden" {
		t.Errorf("the metadata: %+v", page)
	}
	for _, absent := range []string{"window.tracker", "cookies", "Accept all", "Buy seeds", "Hidden instructions", "attacker.example",
		"Copyright", "Related posts", "Kitchen", "font-family"} {
		if strings.Contains(page.Text, absent) {
			t.Errorf("the text holds %q", absent)
		}
	}
	for _, present := range []string{"# Tending a Winter Garden", "## Preparing the beds", "### What to plant",
		"[cloche](https://tools.example/cloche)", "**cold frame**", "*October*", "- Garlic and broad beans",
		"> The best time to plant", "```\nsoil: compost 5cm", "[image: A cold frame covered in frost]",
		"[spring guide](https://notes.example/garden/spring)"} {
		if !strings.Contains(page.Text, present) {
			t.Errorf("the text lacks %q:\n%s", present, page.Text)
		}
	}
	runes := []rune(page.Text)
	if page.TotalChars != len(runes) || len(page.Outline) != 4 {
		t.Fatalf("total %d of %d characters, %d headings", page.TotalChars, len(runes), len(page.Outline))
	}
	for _, heading := range page.Outline {
		marker := strings.Repeat("#", heading.Level) + " " + heading.Text
		if heading.Offset+len([]rune(marker)) > len(runes) || string(runes[heading.Offset:heading.Offset+len([]rune(marker))]) != marker {
			t.Errorf("heading %q is not at its offset %d", heading.Text, heading.Offset)
		}
	}
	if page.Data == nil || page.Data.OpenGraph["og:site_name"] != "Field Notes" || page.Data.Twitter["twitter:creator"] != "@ada_example" || len(page.Data.JsonLd) != 1 {
		t.Errorf("the data: %+v", page.Data)
	}
	if len(page.Media) != 1 || page.Media[0].Url != "https://notes.example/images/frame.jpg" || page.Media[0].Alt != "A cold frame covered in frost" {
		t.Errorf("the media: %+v", page.Media)
	}
	if page.Render != sidecar.FetchRenderStatic || page.ScriptBuilt || page.Truncated {
		t.Errorf("render %q, script built %t, truncated %t", page.Render, page.ScriptBuilt, page.Truncated)
	}
}

// Each metadata field comes from the first source that gives it: <title>, then <meta>, then OpenGraph, then Twitter
// cards, then JSON-LD.
func TestFetchExtractMetadataOrder(t *testing.T) {
	head := func(parts ...string) []byte {
		return []byte("<html><head>" + strings.Join(parts, "\n") + "</head><body><p>body</p></body></html>")
	}
	title := "<title>From the title tag</title>"
	meta := `<meta name="title" content="From meta"><meta name="description" content="Meta description"><meta name="author" content="Meta author">`
	graph := `<meta property="og:title" content="From OpenGraph"><meta property="og:description" content="OpenGraph description"><meta property="article:author" content="OpenGraph author"><meta property="og:site_name" content="OpenGraph site">`
	twitter := `<meta name="twitter:title" content="From Twitter"><meta name="twitter:description" content="Twitter description"><meta name="twitter:creator" content="Twitter author"><meta name="twitter:site" content="Twitter site">`
	jsonLd := `<script type="application/ld+json">{"@type":"Article","headline":"From JSON-LD","description":"JSON-LD description","author":{"name":"JSON-LD author"},"publisher":{"name":"JSON-LD site"},"datePublished":"2026-03-01","inLanguage":"de"}</script>`
	cases := []struct {
		parts                                  []string
		title, description, byline, site, lang string
	}{
		{parts: []string{jsonLd, twitter, graph, meta, title}, title: "From the title tag", description: "Meta description", byline: "Meta author", site: "OpenGraph site", lang: "de"},
		{parts: []string{jsonLd, twitter, graph, meta}, title: "From meta", description: "Meta description", byline: "Meta author", site: "OpenGraph site", lang: "de"},
		{parts: []string{jsonLd, twitter, graph}, title: "From OpenGraph", description: "OpenGraph description", byline: "OpenGraph author", site: "OpenGraph site", lang: "de"},
		{parts: []string{jsonLd, twitter}, title: "From Twitter", description: "Twitter description", byline: "Twitter author", site: "Twitter site", lang: "de"},
		{parts: []string{jsonLd}, title: "From JSON-LD", description: "JSON-LD description", byline: "JSON-LD author", site: "JSON-LD site", lang: "de"},
	}
	for index, c := range cases {
		page, err := sidecar.FetchExtract(head(c.parts...), "text/html", "https://order.example/", nil)
		if err != nil {
			t.Fatal(err)
		}
		if page.Title != c.title || page.Description != c.description || page.Byline != c.byline || page.SiteName != c.site || page.Language != c.lang {
			t.Errorf("case %d: %q %q %q %q %q", index, page.Title, page.Description, page.Byline, page.SiteName, page.Language)
		}
	}
	// the document's lang outranks JSON-LD's
	page, err := sidecar.FetchExtract([]byte(`<html lang="pt"><head>`+jsonLd+`</head></html>`), "text/html", "https://order.example/", nil)
	if err != nil || page.Language != "pt" || page.Published != "2026-03-01" {
		t.Errorf("the document's lang: %q %q %v", page.Language, page.Published, err)
	}
}

// Links are absolute, against the final URL or the page's <base>, http and https alone, each once, in page order, at
// most 200, the cap setting truncated.
func TestFetchExtractLinksAbsoluteDedup(t *testing.T) {
	body := []byte(`<html><head><base href="https://cdn.links.example/base/"></head><body>
<a href="one">One</a> <a href="/two">Two</a> <a href="https://other.example/three#frag">Three</a>
<a href="one">One again</a> <a href="javascript:alert(1)">Script</a> <a href="mailto:a@links.example">Mail</a>
<a href="data:text/html,x">Data</a> <a href="//proto.example/four">Four</a> <a href="HTTPS://UPPER.EXAMPLE/Five">Five</a>
<template><a href="/templated">Templated</a></template><a hidden href="/hidden">Hidden</a>
</body></html>`)
	page, err := sidecar.FetchExtract(body, "text/html", "https://page.links.example/dir/page", nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"https://cdn.links.example/base/one", "https://cdn.links.example/two", "https://other.example/three#frag",
		"https://proto.example/four", "https://upper.example/Five",
	}
	got := []string{}
	for _, link := range page.Links {
		got = append(got, link.Url)
	}
	if strings.Join(got, " ") != strings.Join(want, " ") || page.Links[0].Text != "One" {
		t.Fatalf("the links %v", got)
	}
	// with no base, against the final URL
	page, err = sidecar.FetchExtract([]byte(`<a href="sub/x">x</a><a href="../y">y</a>`), "text/html", "https://page.links.example/dir/page", nil)
	if err != nil || len(page.Links) != 2 || page.Links[0].Url != "https://page.links.example/dir/sub/x" || page.Links[1].Url != "https://page.links.example/y" {
		t.Fatalf("against the final URL: %+v %v", page.Links, err)
	}
	// the cap
	var many strings.Builder
	for index := 0; index < 250; index += 1 {
		fmt.Fprintf(&many, `<a href="/p/%d">page %d</a> `, index, index)
	}
	page, err = sidecar.FetchExtract([]byte(many.String()), "text/html", "https://many.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Links) != 200 || page.Links[199].Url != "https://many.example/p/199" || !page.Truncated {
		t.Fatalf("the cap: %d links, truncated %t", len(page.Links), page.Truncated)
	}
}

// At most 20 tables of 200 rows: the rest are cut and truncated set; a header row is the head's, or a first row of
// header cells; a nested table is its own.
func TestFetchExtractTablesCap(t *testing.T) {
	var body strings.Builder
	for table := 0; table < 25; table += 1 {
		body.WriteString("<table><tr><th>n</th><th>square</th></tr>")
		for row := 0; row < 250; row += 1 {
			fmt.Fprintf(&body, "<tr><td>%d</td><td>%d</td></tr>", row, row*row)
		}
		body.WriteString("</table>")
	}
	page, err := sidecar.FetchExtract([]byte(body.String()), "text/html", "https://tables.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Tables) != 20 || len(page.Tables[0].Rows) != 200 || !page.Truncated {
		t.Fatalf("%d tables, %d rows, truncated %t", len(page.Tables), len(page.Tables[0].Rows), page.Truncated)
	}
	if strings.Join(page.Tables[0].Header, ",") != "n,square" || strings.Join(page.Tables[0].Rows[199], ",") != "199,39601" {
		t.Errorf("the first table: %v, %v", page.Tables[0].Header, page.Tables[0].Rows[199])
	}
	tablesBody, err := os.ReadFile(filepath.Join("testdata", "fetch", "pages", "tables.html"))
	if err != nil {
		t.Fatal(err)
	}
	page, err = sidecar.FetchExtract(tablesBody, "text/html", "https://rain.example/tables", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Tables) != 4 || page.Tables[0].Caption != "Station A" || strings.Join(page.Tables[1].Header, ",") != "Month,Rain (mm)" ||
		strings.Contains(strings.Join(page.Tables[2].Rows[0], " "), "nested value") || page.Tables[3].Rows[0][0] != "nested value" {
		t.Errorf("the saved tables: %+v", page.Tables)
	}
}

// A page that builds its content with script comes back nearly empty and says so (§22.6): render static, the notice
// naming web_search and the site; no script's or template's text is read, and a noscript's is, as a browser without
// script shows it.
func TestFetchExtractScriptBuiltPageSaysStatic(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("testdata", "fetch", "pages", "script.html"))
	if err != nil {
		t.Fatal(err)
	}
	page, err := sidecar.FetchExtract(body, "text/html", "https://dashboard.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if page.Render != sidecar.FetchRenderStatic || !page.ScriptBuilt || !strings.Contains(page.Notice, "web_search") ||
		!strings.Contains(page.Notice, "Dashboard App") || !strings.Contains(page.Notice, "static") {
		t.Fatalf("render %q, script built %t, notice %q", page.Render, page.ScriptBuilt, page.Notice)
	}
	if strings.Contains(page.Text, "__INITIAL_STATE__") || strings.Contains(page.Text, "template") {
		t.Errorf("the text holds script or template text: %q", page.Text)
	}
	if !strings.Contains(page.Text, "enable JavaScript") {
		t.Errorf("the noscript text is not read: %q", page.Text)
	}
	// a page with text and as many scripts is no script-built page
	article, err := os.ReadFile(filepath.Join("testdata", "fetch", "pages", "article.html"))
	if err != nil {
		t.Fatal(err)
	}
	withScripts := bytes.Replace(article, []byte("</body>"), []byte("<script>1</script><script>2</script><script>3</script></body>"), 1)
	if page, err := sidecar.FetchExtract(withScripts, "text/html", "https://notes.example/", nil); err != nil || page.ScriptBuilt {
		t.Errorf("an article with scripts: %t %v", page.ScriptBuilt, err)
	}
}

// A PDF is refused unsupported_content naming its type (Q-FETCH-6), declared or sniffed; so is any type the extractor
// does not read, and XML that is no feed.
func TestFetchExtractUnsupportedPdf(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("testdata", "fetch", "pages", "paper.pdf"))
	if err != nil {
		t.Fatal(err)
	}
	for _, contentType := range []string{"application/pdf", "", "application/octet-stream"} {
		_, err := sidecar.FetchExtract(body, contentType, "https://papers.example/paper.pdf", nil)
		refused := &sidecar.FetchExtractError{}
		if !errors.As(err, &refused) || refused.Code != sidecar.FetchExtractCodeUnsupportedContent || refused.ContentType != "application/pdf" {
			t.Errorf("%q: %v", contentType, err)
		}
	}
	for _, c := range []struct {
		body        string
		contentType string
	}{
		{body: "GIF89a", contentType: "image/gif"},
		{body: "<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\"></svg>", contentType: "image/svg+xml"},
		{body: "<?xml version=\"1.0\"?><config><a>1</a></config>", contentType: "application/xml"},
	} {
		_, err := sidecar.FetchExtract([]byte(c.body), c.contentType, "https://types.example/", nil)
		refused := &sidecar.FetchExtractError{}
		if !errors.As(err, &refused) || refused.Code != sidecar.FetchExtractCodeUnsupportedContent {
			t.Errorf("%s: %v", c.contentType, err)
		}
	}
}

// The other media types: plain text and markdown are text; JSON is data with a pretty-printed text, and text that is no
// JSON its raw text; feeds are links with dates in the feed's order.
func TestFetchExtractOtherTypes(t *testing.T) {
	page, err := sidecar.FetchExtract([]byte("one\r\ntwo\rthree"), "text/plain", "https://text.example/", nil)
	if err != nil || page.Text != "one\ntwo\nthree" || page.TotalChars != 13 {
		t.Errorf("plain text: %q %v", page.Text, err)
	}
	page, err = sidecar.FetchExtract([]byte(`{"b": 1.50, "a": [true, null]}`), "application/json", "https://json.example/", nil)
	if err != nil || page.Text != "{\n  \"a\": [\n    true,\n    null\n  ],\n  \"b\": 1.50\n}" || page.Data == nil || page.Data.Json == nil {
		t.Errorf("json: %q %v", page.Text, err)
	}
	page, err = sidecar.FetchExtract([]byte(`{"unterminated": `), "application/json", "https://json.example/", nil)
	if err != nil || page.Text != `{"unterminated": ` || page.Data != nil {
		t.Errorf("text that is no json: %q %v", page.Text, err)
	}
	body, err := os.ReadFile(filepath.Join("testdata", "fetch", "pages", "feed.rss"))
	if err != nil {
		t.Fatal(err)
	}
	page, err = sidecar.FetchExtract(body, "application/rss+xml", "https://notes.example/feed.rss", nil)
	if err != nil || len(page.Links) != 3 || page.Links[0].Date != "2026-01-15T09:00:00Z" || page.Links[1].Url != "https://notes.example/garden/seeds" ||
		page.Links[2].Url != "https://notes.example/notes/undated" || page.Title != "Field Notes & Letters" || page.Canonical != "https://notes.example/" {
		t.Errorf("rss: %+v %v", page, err)
	}
}

// Each charset a page declares, or its meta tag alone, decodes to the same text a browser shows.
func TestFetchExtractCharsets(t *testing.T) {
	for _, c := range []struct {
		file, contentType, title, text string
	}{
		{file: "shift_jis.html", contentType: "text/html", title: "庭の手入れ", text: "冬の庭は忍耐を求めます"},
		{file: "windows-1252.html", contentType: "", title: "Café ’s menu", text: "l’addition, s’il vous plaît — avec"},
	} {
		body, err := os.ReadFile(filepath.Join("testdata", "fetch", "pages", c.file))
		if err != nil {
			t.Fatal(err)
		}
		page, err := sidecar.FetchExtract(body, c.contentType, "https://charset.example/", nil)
		if err != nil || page.Title != c.title || !strings.Contains(page.Text, c.text) {
			t.Errorf("%s: %q, %q, %v", c.file, page.Title, page.Text, err)
		}
	}
}

// A hostile document meets the bounds: a depth past the cap is cut and truncated set, a huge attribute reads as absent,
// and the extraction stays deterministic.
func TestFetchExtractHostileBounds(t *testing.T) {
	deep := strings.Repeat("<div>", 50000) + "deep text" + strings.Repeat("</div>", 50000)
	page, err := sidecar.FetchExtract([]byte(deep), "text/html", "https://deep.example/", nil)
	if err != nil || !page.Truncated || strings.Contains(page.Text, "deep text") {
		t.Errorf("a deep tree: truncated %t, %v", page.Truncated, err)
	}
	huge := `<a href="https://huge.example/` + strings.Repeat("a", 64*1024) + `">huge</a><a href="/ok">ok</a>`
	page, err = sidecar.FetchExtract([]byte(huge), "text/html", "https://huge.example/", nil)
	if err != nil || len(page.Links) != 1 || page.Links[0].Url != "https://huge.example/ok" {
		t.Errorf("a huge attribute: %+v %v", page.Links, err)
	}
	settings := sidecar.DefaultFetchExtractSettings()
	settings.InputMaxByteCount = 64
	page, err = sidecar.FetchExtract([]byte(strings.Repeat("words and more words ", 100)), "text/plain", "https://cut.example/", settings)
	if err != nil || !page.Truncated || 64 < len(page.Text) {
		t.Errorf("an input past its cap: %d bytes, truncated %t, %v", len(page.Text), page.Truncated, err)
	}
	settings = sidecar.DefaultFetchExtractSettings()
	settings.LinkMaxCount = 0
	settings.InputMaxByteCount = 0
	if _, err := sidecar.FetchExtract([]byte("x"), "text/plain", "https://cut.example/", settings); err == nil {
		t.Errorf("settings with a cap unset were taken")
	}
}
