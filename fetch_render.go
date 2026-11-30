//go:build !ios_extension && !sidecar_http

// A fetched page as text (DESIGN-COMPUTE §22.3's To the model and To the UI, §7.11; FETCH-M13-03, FETCH-M13-04): the
// header every rendering opens with (title, final URL, site, byline, dates, language, then the status, the media
// type, whether it came over plain http or was cut, and the extractor's notice), and the terminal's rendering, the
// header and the text, which `ur fetch` prints. Every line the terminal gets is held to printable characters
// (HarnessSanitizeLine), since the page is untrusted: none of it can move the cursor, write the clipboard or plant a
// link (§7.11).
//
// Package functions are safe for concurrent use.

package sidecar

import (
	"fmt"
	"strings"
)

// The header's lines for page, as the page wrote them: each "name: value", a field the page left empty left out.
func FetchRenderHeader(page *FetchedPage) []string {
	lines := []string{}
	add := func(name string, value string) {
		if value = strings.TrimSpace(value); value != "" {
			lines = append(lines, name+": "+value)
		}
	}
	add("title", page.Title)
	add("url", page.FinalUrl)
	add("site", page.SiteName)
	add("byline", page.Byline)
	add("published", page.Published)
	add("modified", page.Modified)
	add("language", page.Language)
	status := ""
	if page.Status != 0 {
		status = fmt.Sprintf("%d", page.Status)
	}
	if page.ContentType != "" {
		status = strings.TrimSpace(status + " " + page.ContentType)
	}
	add("status", status)
	if page.Insecure {
		add("insecure", "fetched over plain http, which the exit and anyone on its path could read and change")
	}
	if page.Truncated {
		add("truncated", "a cap cut the page; what is here is what came before it")
	}
	add("notice", page.Notice)
	return lines
}

// What `ur fetch` prints for page (§22.3's terminal, §7.11): the header, a blank line and the text, every line made
// printable, ending in a newline.
func FetchRenderTerminal(page *FetchedPage) string {
	var builder strings.Builder
	for _, line := range FetchRenderHeader(page) {
		builder.WriteString(HarnessSanitizeLine(line))
		builder.WriteByte('\n')
	}
	if page.Text != "" {
		builder.WriteByte('\n')
		for _, line := range strings.Split(strings.TrimRight(page.Text, "\n"), "\n") {
			builder.WriteString(HarnessSanitizeLine(line))
			builder.WriteByte('\n')
		}
	}
	return builder.String()
}
