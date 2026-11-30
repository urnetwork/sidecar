//go:build !ios_extension && !sidecar_http

// The extractor (DESIGN-COMPUTE §22.3's structure and other media types, §22.6's static rendering; R-FETCH-2, R-FETCH-7,
// D-FETCH-1; Q-FETCH-7; FETCH-M13-02): FetchExtract turns one fetched body into a FetchedPage, deterministically, on
// every leg that runs compute, with no model and nothing run or loaded: no script, no style, no frame, no image, no
// network and no clock. The same bytes give the same page, byte for byte, on every leg and run.
//
//	html      decoded by its declared and sniffed charset (x/net/html/charset), parsed by x/net/html with scripting
//	          off, so what a browser without script shows is what is read (fetch_extract_html.go); then the metadata,
//	          first found wins among <title>, <meta>, OpenGraph, Twitter cards and JSON-LD; the main text as markdown
//	          by a Readability-style scorer that drops navigation, ads, cookie banners, footers, scripts and hidden
//	          elements (fetch_extract_main.go, fetch_extract_markdown.go); the outline from h1-h3; links, tables and
//	          media; the structured data (fetch_extract_data.go); and a page with little text and many scripts says so
//	other     text/plain and text/markdown become text; JSON becomes data with a pretty-printed text; RSS and Atom
//	          become links with dates in the feed's order (fetch_extract_feed.go); a PDF or any other type is refused
//	          unsupported_content, naming the type (Q-FETCH-6, Later)
//	bounds    every cap is FetchExtractSettings': the input's bytes, the nodes walked and the depth read, attribute
//	          sizes, the text, the outline, links, tables, rows, columns and cells, media, data's bytes, items and
//	          depth, feed entries; a hostile document's depth and size stop at them, and a cap that cuts sets truncated
//	failure   a body that does not parse gives its raw text, truncated
//
// Package functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html/charset"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/unicode"
)

// The extractor's caps (QD-702), which FETCH-M13-03 adds to FetchSettings.
type FetchExtractSettings struct {
	// The body's bytes read at most: 20 MiB, §22.4's decoded cap. Positive.
	InputMaxByteCount int
	// The bytes the media type is sniffed from (WHATWG MIME sniffing reads 512). Positive.
	SniffByteCount int
	// The document's nodes walked at most, and the depth below the root read; nodes past either are dropped. 2,000,000
	// and 256. Positive.
	NodeMaxCount int
	DepthMax     int
	// An attribute value's bytes at most; a longer one reads as absent. 8 KiB. Positive.
	AttributeMaxByteCount int
	// The text's characters at most: 2,000,000. Positive.
	TextMaxChars int
	// A metadata field's characters at most (title, description, byline and the rest): 2,000. Positive.
	MetaMaxChars int
	// The outline's headings at most, the deepest level it takes (h1-h3) and a heading's characters: 500, 3 and 300.
	OutlineMaxCount int
	OutlineLevelMax int
	HeadingMaxChars int
	// Links at most and a link's text in characters: 200 and 300. Positive.
	LinkMaxCount     int
	LinkTextMaxChars int
	// Tables at most, rows of one, columns of one and a cell's characters: 20, 200, 64 and 1,000. Positive.
	TableMaxCount       int
	TableRowMaxCount    int
	TableColumnMaxCount int
	CellMaxChars        int
	// Media at most: 200. Positive.
	MediaMaxCount int
	// The structured data's bytes at most, its items (JSON-LD objects and microdata items), the depth of any value, and
	// the OpenGraph and Twitter fields: 1 MiB, 100, 32 and 100. Positive.
	DataMaxByteCount  int
	DataItemMaxCount  int
	DataDepthMax      int
	MetaFieldMaxCount int
	// A JSON page's bytes parsed at most, past which it is text alone: 8 MiB. Positive.
	JsonMaxByteCount int
	// A feed's entries at most: 200. Positive.
	FeedEntryMaxCount int
	// The raw text a body that does not parse gives, in characters: 100,000. Positive.
	RawTextMaxChars int
	// §22.6's page built by script: one whose main text is under ScriptBuiltTextMaxChars with at least
	// ScriptBuiltScriptMinCount scripts. 200 characters and 3 scripts.
	ScriptBuiltTextMaxChars   int
	ScriptBuiltScriptMinCount int
	// The scorer's: the characters a paragraph needs to score, the characters a candidate needs to stand as the main
	// text (else the body's whole readable text is), and the link density past which a candidate or a sibling is a list
	// of links. 25, 140 and 0.5.
	ParagraphMinChars int
	CandidateMinChars int
	LinkDensityMax    float64
	// A paragraph's score past its commas: a point for each ParagraphCharsPerPoint characters, at most
	// ParagraphLengthPointsMax. 100 and 3, Readability's. Positive.
	ParagraphCharsPerPoint   int
	ParagraphLengthPointsMax int
	// The weight a content-like class or id adds to a candidate, and a negative one takes away: 25, Readability's.
	ClassWeight float64
	// A sibling of the best candidate joins it at SiblingScoreRatio of its score, at least SiblingScoreMin, or as a
	// paragraph of more than SiblingParagraphMinChars characters with little link text: 0.2, 10 and 80, Readability's.
	SiblingScoreRatio        float64
	SiblingScoreMin          float64
	SiblingParagraphMinChars int
	// The largest start an ordered list's numbering takes from its start attribute: 1,000,000.
	ListStartMax int
	// The nodes the scorer's text reads may visit in all, across every paragraph and candidate it reads, past which it
	// stops and the body's whole readable text stands as the main text: 4,000,000, so a page nested to make each
	// paragraph's text hold the rest costs no more than a few passes over the page. Positive.
	ScoreVisitMaxCount int
}

// The defaults, the only place one is set.
func DefaultFetchExtractSettings() *FetchExtractSettings {
	return &FetchExtractSettings{
		InputMaxByteCount:         20 * 1024 * 1024,
		SniffByteCount:            512,
		NodeMaxCount:              2000000,
		DepthMax:                  256,
		AttributeMaxByteCount:     8 * 1024,
		TextMaxChars:              2000000,
		MetaMaxChars:              2000,
		OutlineMaxCount:           500,
		OutlineLevelMax:           3,
		HeadingMaxChars:           300,
		LinkMaxCount:              200,
		LinkTextMaxChars:          300,
		TableMaxCount:             20,
		TableRowMaxCount:          200,
		TableColumnMaxCount:       64,
		CellMaxChars:              1000,
		MediaMaxCount:             200,
		DataMaxByteCount:          1024 * 1024,
		DataItemMaxCount:          100,
		DataDepthMax:              32,
		MetaFieldMaxCount:         100,
		JsonMaxByteCount:          8 * 1024 * 1024,
		FeedEntryMaxCount:         200,
		RawTextMaxChars:           100000,
		ScriptBuiltTextMaxChars:   200,
		ScriptBuiltScriptMinCount: 3,
		ParagraphMinChars:         25,
		CandidateMinChars:         140,
		LinkDensityMax:            0.5,
		ParagraphCharsPerPoint:    100,
		ParagraphLengthPointsMax:  3,
		ClassWeight:               25,
		SiblingScoreRatio:         0.2,
		SiblingScoreMin:           10,
		SiblingParagraphMinChars:  80,
		ListStartMax:              1000000,
		ScoreVisitMaxCount:        4000000,
	}
}

// Whether every cap is set.
func (self *FetchExtractSettings) valid() bool {
	return self != nil && 0 < self.InputMaxByteCount && 0 < self.SniffByteCount && 0 < self.NodeMaxCount &&
		0 < self.DepthMax && 0 < self.AttributeMaxByteCount && 0 < self.TextMaxChars && 0 < self.MetaMaxChars &&
		0 <= self.OutlineMaxCount && 0 <= self.OutlineLevelMax && 0 < self.HeadingMaxChars && 0 <= self.LinkMaxCount &&
		0 < self.LinkTextMaxChars && 0 <= self.TableMaxCount && 0 <= self.TableRowMaxCount &&
		0 < self.TableColumnMaxCount && 0 < self.CellMaxChars && 0 <= self.MediaMaxCount &&
		0 < self.DataMaxByteCount && 0 <= self.DataItemMaxCount && 0 < self.DataDepthMax &&
		0 <= self.MetaFieldMaxCount && 0 < self.JsonMaxByteCount && 0 <= self.FeedEntryMaxCount &&
		0 < self.RawTextMaxChars && 0 <= self.ScriptBuiltTextMaxChars && 0 <= self.ScriptBuiltScriptMinCount &&
		0 < self.ParagraphMinChars && 0 <= self.CandidateMinChars && 0 < self.LinkDensityMax &&
		0 < self.ParagraphCharsPerPoint && 0 <= self.ParagraphLengthPointsMax && 0 <= self.SiblingScoreRatio &&
		0 <= self.SiblingParagraphMinChars && 0 <= self.ListStartMax && 0 < self.ScoreVisitMaxCount
}

// The extractor's refusals: identifiers.
const (
	// A media type the extractor does not read: a PDF (Q-FETCH-6, Later) or anything but HTML, text, markdown, JSON and
	// RSS or Atom.
	FetchExtractCodeUnsupportedContent = "unsupported_content"
	// Settings with a cap unset.
	FetchExtractCodeInvalidSettings = "invalid_settings"
)

// A refusal of the extractor.
type FetchExtractError struct {
	Code string
	// The media type refused, for unsupported_content.
	ContentType string
}

// The code and the type.
func (self *FetchExtractError) Error() string {
	if self.ContentType != "" {
		return fmt.Sprintf("fetch extract: %s: %s", self.Code, self.ContentType)
	}
	return "fetch extract: " + self.Code
}

// The page body gives: the media type declared by contentType (a Content-Type header's value) or, where it declares
// none or only application/octet-stream, the one sniffed; links resolve against finalUrl, the URL after redirects, or
// the page's <base>. A refusal is a *FetchExtractError. Deterministic, with no clock, network or script.
func FetchExtract(body []byte, contentType string, finalUrl string, settings *FetchExtractSettings) (*FetchedPage, error) {
	if settings == nil {
		settings = DefaultFetchExtractSettings()
	}
	if !settings.valid() {
		return nil, &FetchExtractError{Code: FetchExtractCodeInvalidSettings}
	}
	page := &FetchedPage{FinalUrl: finalUrl, Render: FetchRenderStatic}
	if settings.InputMaxByteCount < len(body) {
		body = body[:settings.InputMaxByteCount]
		page.Truncated = true
	}
	declared, params := fetchMediaType(contentType)
	sniffed, _ := fetchMediaType(http.DetectContentType(body[:min(len(body), settings.SniffByteCount)]))
	page.ContentType, page.SniffedType = declared, sniffed
	kind := declared
	if kind == "" || kind == "application/octet-stream" {
		kind = sniffed
	}
	base, err := url.Parse(finalUrl)
	if err != nil || !base.IsAbs() {
		base = nil
	}
	switch {
	case kind == "text/html" || kind == "application/xhtml+xml":
		fetchExtractHtml(page, body, contentType, base, settings)
	case kind == "text/plain" || kind == "text/markdown" || kind == "text/x-markdown":
		fetchExtractPlain(page, fetchDecodeText(body, params["charset"]), settings)
	case fetchJsonType(kind):
		fetchExtractJson(page, fetchDecodeText(body, params["charset"]), settings)
	case fetchXmlType(kind):
		if !fetchExtractFeed(page, body, base, settings) {
			return nil, &FetchExtractError{Code: FetchExtractCodeUnsupportedContent, ContentType: kind}
		}
	default:
		return nil, &FetchExtractError{Code: FetchExtractCodeUnsupportedContent, ContentType: kind}
	}
	page.Text, page.TotalChars = fetchCutChars(page.Text, settings.TextMaxChars, &page.Truncated)
	return page, nil
}

// A Content-Type value's media type, lowercase, and its parameters; empty for one that does not read.
func fetchMediaType(contentType string) (string, map[string]string) {
	if strings.TrimSpace(contentType) == "" {
		return "", map[string]string{}
	}
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		// a value with a parameter that does not read still names its type
		mediaType, _, _ = strings.Cut(contentType, ";")
		return strings.ToLower(strings.TrimSpace(mediaType)), map[string]string{}
	}
	return strings.ToLower(mediaType), params
}

// Whether a media type is JSON's.
func fetchJsonType(mediaType string) bool {
	return mediaType == "application/json" || mediaType == "text/json" || strings.HasSuffix(mediaType, "+json")
}

// Whether a media type is XML's, which a feed may come as.
func fetchXmlType(mediaType string) bool {
	return mediaType == "application/xml" || mediaType == "text/xml" || strings.HasSuffix(mediaType, "+xml")
}

// body as text: by its byte order mark, else the declared charset, else UTF-8; anything that does not decode, and any
// invalid UTF-8, becomes U+FFFD.
func fetchDecodeText(body []byte, declared string) string {
	var decoder encoding.Encoding
	switch {
	case bytes.HasPrefix(body, []byte{0xef, 0xbb, 0xbf}):
		body = body[3:]
	case bytes.HasPrefix(body, []byte{0xfe, 0xff}):
		decoder = unicode.UTF16(unicode.BigEndian, unicode.ExpectBOM)
	case bytes.HasPrefix(body, []byte{0xff, 0xfe}):
		decoder = unicode.UTF16(unicode.LittleEndian, unicode.ExpectBOM)
	case declared != "":
		if labeled, _ := charset.Lookup(declared); labeled != nil {
			decoder = labeled
		}
	}
	if decoder != nil {
		if decoded, err := decoder.NewDecoder().Bytes(body); err == nil {
			body = decoded
		}
	}
	return strings.ToValidUTF8(string(body), "�")
}

// text/plain and text/markdown: the text itself, its line endings made \n.
func fetchExtractPlain(page *FetchedPage, text string, settings *FetchExtractSettings) {
	page.Text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
}

// text cut to at most maxChars characters, on a character's boundary, setting truncated where it cuts; and the
// characters it holds.
func fetchCutChars(text string, maxChars int, truncated *bool) (string, int) {
	count := 0
	for index := range text {
		if count == maxChars {
			*truncated = true
			return text[:index], count
		}
		count += 1
	}
	return text, count
}

// text with every run of whitespace one space, trimmed, cut to maxChars characters.
func fetchCollapse(text string, maxChars int) string {
	var builder strings.Builder
	space := false
	count := 0
	for _, r := range text {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\f' || r == '\v' || r == ' ' {
			space = builder.Len() != 0
			continue
		}
		if count == maxChars {
			break
		}
		if space {
			builder.WriteByte(' ')
			count += 1
			space = false
			if count == maxChars {
				break
			}
		}
		builder.WriteRune(r)
		count += 1
	}
	return builder.String()
}

// The characters of text.
func fetchChars(text string) int {
	return utf8.RuneCountInString(text)
}

// href resolved against base, absolute, http or https alone; empty for anything else, javascript:, data: and mailto:
// among them, and for one past maxBytes.
func fetchAbsoluteUrl(base *url.URL, href string, maxBytes int) string {
	href = strings.TrimSpace(href)
	if href == "" || maxBytes < len(href) {
		return ""
	}
	parsed, err := url.Parse(href)
	if err != nil {
		return ""
	}
	if base != nil {
		parsed = base.ResolveReference(parsed)
	}
	if !parsed.IsAbs() || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return ""
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	parsed.Host = strings.ToLower(parsed.Host)
	return parsed.String()
}
