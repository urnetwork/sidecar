//go:build !ios_extension && !sidecar_http

// FuzzFetchExtract (FETCH-M13-02's Tests line; DESIGN-COMPUTE §22.12's hostile HTML): the extractor is total, bounded and
// deterministic on any body under any declared type. Its seeds are the saved pages of testdata/fetch/pages and a few
// hostile shapes.

package sidecar_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func FuzzFetchExtract(f *testing.F) {
	for _, page := range testFetchPages(f) {
		body, err := os.ReadFile(filepath.Join("testdata", "fetch", "pages", page.file))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(body, page.contentType)
	}
	f.Add([]byte(strings.Repeat("<table><tr><td>", 300)), "text/html")
	f.Add([]byte(`<div itemscope itemtype="x">`+strings.Repeat(`<div itemprop="p" itemscope>`, 100)), "text/html")
	f.Add([]byte(`<script type="application/ld+json">`+strings.Repeat("[", 200)+`</script>`), "text/html")
	f.Add([]byte(`<?xml version="1.0"?><rss><channel><item><title>&amp;&lt;`), "application/rss+xml")
	settings := sidecar.DefaultFetchExtractSettings()
	f.Fuzz(func(t *testing.T, body []byte, contentType string) {
		page, err := sidecar.FetchExtract(body, contentType, "https://fuzz.example/page", settings)
		if err != nil {
			refused := &sidecar.FetchExtractError{}
			if !errors.As(err, &refused) || refused.Code != sidecar.FetchExtractCodeUnsupportedContent {
				t.Fatalf("an error that is no refusal: %v", err)
			}
			return
		}
		if settings.TextMaxChars < page.TotalChars || len([]rune(page.Text)) != page.TotalChars ||
			settings.LinkMaxCount < len(page.Links) || settings.TableMaxCount < len(page.Tables) ||
			settings.MediaMaxCount < len(page.Media) || settings.OutlineMaxCount < len(page.Outline) {
			t.Fatalf("past a cap: %d chars, %d links, %d tables, %d media, %d headings", page.TotalChars, len(page.Links), len(page.Tables), len(page.Media), len(page.Outline))
		}
		for _, table := range page.Tables {
			if settings.TableRowMaxCount < len(table.Rows) {
				t.Fatalf("a table of %d rows", len(table.Rows))
			}
			for _, row := range table.Rows {
				if settings.TableColumnMaxCount < len(row) {
					t.Fatalf("a row of %d cells", len(row))
				}
			}
		}
		for _, link := range page.Links {
			if !strings.HasPrefix(link.Url, "http://") && !strings.HasPrefix(link.Url, "https://") {
				t.Fatalf("a link that is no http or https URL: %q", link.Url)
			}
		}
		if page.Render != sidecar.FetchRenderStatic {
			t.Fatalf("render %q", page.Render)
		}
		first, err := json.Marshal(page)
		if err != nil {
			t.Fatal(err)
		}
		again, err := sidecar.FetchExtract(body, contentType, "https://fuzz.example/page", settings)
		if err != nil {
			t.Fatal(err)
		}
		second, err := json.Marshal(again)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first, second) {
			t.Fatalf("two extractions differ")
		}
	})
}
