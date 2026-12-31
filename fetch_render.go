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
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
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

// What `ur fetch --json` prints for page: the whole of it as one line of JSON, made terminal-safe.
func FetchRenderJson(page *FetchedPage) (string, error) {
	encoded, err := json.Marshal(page)
	if err != nil {
		return "", err
	}
	return string(HarnessJsonTerminalSafe(encoded)) + "\n", nil
}

// What a call asked to read of a page (§22.3's parts, start and max_chars).
type FetchRenderArgs struct {
	// text, outline, links, tables and data, in any order; the model reads them in that one.
	Parts []string
	// The text's window: from character Start, at most MaxChars characters.
	Start    int
	MaxChars int
}

// The sender the untrusted-data markers name for a page, and the details' kind: identifiers.
const (
	fetchUntrustedSenderPrefix = "the web page at "
	webFetchDetailsKind        = "web_fetch"
)

// text's window of at most maxChars characters from start, and where the next window starts, 0 where the window
// reaches the end; a start past the end is an empty window.
func fetchTextWindow(text string, start int, maxChars int) (string, int) {
	if start < 0 {
		start = 0
	}
	count := 0
	startByte, endByte := len(text), len(text)
	end := start + maxChars
	for index := range text {
		if count == start {
			startByte = index
		}
		if count == end {
			endByte = index
			break
		}
		count += 1
	}
	if len(text) <= startByte {
		return "", 0
	}
	if endByte == len(text) {
		return text[startByte:], 0
	}
	return text[startByte:endByte], end
}

// text with every control character dropped but newlines and tabs, for the model.
func fetchCleanText(text string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r == 0x2028 || r == 0x2029:
			return '\n'
		case unicode.IsControl(r):
			return -1
		}
		return r
	}, text)
}

// text on one line, its control characters and line breaks spaces.
func fetchCleanLine(text string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, text))
}

// What the model reads of page (§22.3's To the model): between the untrusted-data markers naming the page's host,
// the header, then each part asked for in the order outline, text (its window, with total_chars and next_start),
// links, tables and data, as compact markdown and JSON.
func FetchRenderModel(page *FetchedPage, args *FetchRenderArgs) string {
	var builder strings.Builder
	for _, line := range FetchRenderHeader(page) {
		builder.WriteString(fetchCleanLine(line))
		builder.WriteByte('\n')
	}
	asked := func(part string) bool {
		return slices.Contains(args.Parts, part)
	}
	if asked(WebFetchPartOutline) && 0 < len(page.Outline) {
		builder.WriteString("\n## Outline\n")
		for _, heading := range page.Outline {
			indent := strings.Repeat("  ", max(heading.Level-1, 0))
			fmt.Fprintf(&builder, "%s- %s (at %d)\n", indent, fetchCleanLine(heading.Text), heading.Offset)
		}
	}
	if asked(WebFetchPartText) {
		total := utf8.RuneCountInString(page.Text)
		window, nextStart := fetchTextWindow(page.Text, args.Start, args.MaxChars)
		end := min(args.Start+utf8.RuneCountInString(window), total)
		fmt.Fprintf(&builder, "\n## Text\ncharacters %d to %d of total_chars %d", min(args.Start, total), end, total)
		if 0 < nextStart {
			fmt.Fprintf(&builder, "; next_start %d", nextStart)
		}
		builder.WriteString("\n\n")
		builder.WriteString(fetchCleanText(window))
		builder.WriteByte('\n')
	}
	if asked(WebFetchPartLinks) && 0 < len(page.Links) {
		builder.WriteString("\n## Links\n")
		for _, link := range page.Links {
			fmt.Fprintf(&builder, "- [%s](%s)", fetchCleanLine(link.Text), fetchCleanLine(link.Url))
			if link.Date != "" {
				fmt.Fprintf(&builder, " %s", fetchCleanLine(link.Date))
			}
			builder.WriteByte('\n')
		}
	}
	if asked(WebFetchPartTables) && 0 < len(page.Tables) {
		builder.WriteString("\n## Tables\n")
		cell := func(text string) string {
			return strings.ReplaceAll(fetchCleanLine(text), "|", `\|`)
		}
		for i, table := range page.Tables {
			fmt.Fprintf(&builder, "\n### Table %d", i+1)
			if table.Caption != "" {
				fmt.Fprintf(&builder, ": %s", fetchCleanLine(table.Caption))
			}
			builder.WriteByte('\n')
			columns := len(table.Header)
			for _, row := range table.Rows {
				columns = max(columns, len(row))
			}
			if columns == 0 {
				continue
			}
			writeRow := func(cells []string) {
				builder.WriteByte('|')
				for column := 0; column < columns; column += 1 {
					text := ""
					if column < len(cells) {
						text = cell(cells[column])
					}
					builder.WriteString(" " + text + " |")
				}
				builder.WriteByte('\n')
			}
			writeRow(table.Header)
			builder.WriteString("|" + strings.Repeat(" --- |", columns) + "\n")
			for _, row := range table.Rows {
				writeRow(row)
			}
		}
	}
	if asked(WebFetchPartData) && page.Data != nil {
		if encoded, err := json.Marshal(page.Data); err == nil {
			builder.WriteString("\n## Data\n")
			builder.WriteString(fetchCleanText(string(encoded)))
			builder.WriteByte('\n')
		}
	}
	sender := fetchUntrustedSenderPrefix + "an unnamed host"
	if parsed, err := url.Parse(page.FinalUrl); err == nil && parsed.Hostname() != "" {
		sender = fetchUntrustedSenderPrefix + parsed.Hostname()
	}
	return HarnessUntrustedText(sender, strings.TrimRight(builder.String(), "\n"))
}

// What the UI reads of a call (§22.3's To the UI): kind web_fetch, the whole page, which HARN records whole in the
// run, every part, and the window the model read.
type WebFetchDetails struct {
	Kind string       `json:"kind"`
	Page *FetchedPage `json:"page"`
	// What the call asked for, and where the next window starts, 0 for none.
	Parts     []string `json:"parts"`
	Start     int      `json:"start"`
	MaxChars  int      `json:"max_chars"`
	NextStart int      `json:"next_start,omitempty"`
	// The page came from the run cache: nothing was fetched.
	Cached bool `json:"cached,omitempty"`
}

// The details of a call that read page as args asked, from the run cache where cached.
func NewWebFetchDetails(page *FetchedPage, args *FetchRenderArgs, cached bool) *WebFetchDetails {
	_, nextStart := fetchTextWindow(page.Text, args.Start, args.MaxChars)
	return &WebFetchDetails{
		Kind:      webFetchDetailsKind,
		Page:      page,
		Parts:     append([]string{}, args.Parts...),
		Start:     args.Start,
		MaxChars:  args.MaxChars,
		NextStart: nextStart,
		Cached:    cached,
	}
}
