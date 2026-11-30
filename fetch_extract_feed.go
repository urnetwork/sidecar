//go:build !ios_extension && !sidecar_http

// The extractor's feeds (fetch_extract.go's other row; DESIGN-COMPUTE §22.3's other media types): RSS 2.0, RSS 1.0 and
// Atom become links with dates, the feed's entries in its order, at most FeedEntryMaxCount; the feed's title,
// description, language and link fill the page's metadata, and its text lists the entries. XML is decoded with no DTD
// and no external entity, only XML's and HTML's named entities, so nothing is fetched or expanded past the body.

package sidecar

import (
	"bytes"
	"encoding/xml"
	"io"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/html/charset"
)

// The date forms feeds write, tried in order: identifiers of their formats.
var fetchFeedDateLayouts = []string{
	time.RFC1123Z,
	time.RFC1123,
	time.RFC3339,
	time.RFC3339Nano,
	"Mon, 2 Jan 2006 15:04:05 -0700",
	"Mon, 2 Jan 2006 15:04:05 MST",
	"2 Jan 2006 15:04:05 -0700",
	time.RFC822Z,
	time.RFC822,
	"2006-01-02T15:04:05",
	"2006-01-02",
}

// One feed's parts, RSS's and Atom's fields together: an element neither writes stays empty.
type fetchFeedXml struct {
	XMLName xml.Name
	// RSS 2.0's channel; RSS 1.0 (RDF) keeps its items beside its channel
	Channel *fetchFeedChannel `xml:"channel"`
	Items   []*fetchFeedEntry `xml:"item"`
	// Atom's feed
	Title    string            `xml:"title"`
	Subtitle string            `xml:"subtitle"`
	Links    []*fetchFeedLink  `xml:"link"`
	Entries  []*fetchFeedEntry `xml:"entry"`
	Language string            `xml:"http://www.w3.org/XML/1998/namespace lang,attr"`
}

// An RSS channel: its title, links, description, language and, in RSS 2.0, its items.
type fetchFeedChannel struct {
	Title       string            `xml:"title"`
	Links       []*fetchFeedLink  `xml:"link"`
	Description string            `xml:"description"`
	Language    string            `xml:"language"`
	Items       []*fetchFeedEntry `xml:"item"`
}

// One RSS item or Atom entry: its title, links, id and dates, each form's.
type fetchFeedEntry struct {
	Title     string           `xml:"title"`
	Links     []*fetchFeedLink `xml:"link"`
	Guid      string           `xml:"guid"`
	PubDate   string           `xml:"pubDate"`
	DcDate    string           `xml:"http://purl.org/dc/elements/1.1/ date"`
	Published string           `xml:"published"`
	Updated   string           `xml:"updated"`
}

// A link element: Atom's by its rel and href, RSS's by its text.
type fetchFeedLink struct {
	Rel  string `xml:"rel,attr"`
	Href string `xml:"href,attr"`
	Text string `xml:",chardata"`
}

// page from a feed's body, or false for a body that is no RSS or Atom feed.
func fetchExtractFeed(page *FetchedPage, body []byte, base *url.URL, settings *FetchExtractSettings) bool {
	decoder := xml.NewDecoder(bytes.NewReader(body))
	decoder.CharsetReader = func(label string, input io.Reader) (io.Reader, error) {
		return charset.NewReaderLabel(label, input)
	}
	decoder.Entity = xml.HTMLEntity
	feed := &fetchFeedXml{}
	if err := decoder.Decode(feed); err != nil {
		return false
	}
	root := strings.ToLower(feed.XMLName.Local)
	maxChars := settings.MetaMaxChars
	var entries []*fetchFeedEntry
	switch {
	case root == "rss" && feed.Channel != nil:
		page.Title = fetchCollapse(feed.Channel.Title, maxChars)
		page.Description = fetchCollapse(feed.Channel.Description, maxChars)
		page.Language = fetchCollapse(feed.Channel.Language, maxChars)
		page.Canonical = fetchAbsoluteUrl(base, fetchFeedRssLink(feed.Channel.Links), settings.AttributeMaxByteCount)
		entries = feed.Channel.Items
	case root == "rdf" && feed.Channel != nil:
		page.Title = fetchCollapse(feed.Channel.Title, maxChars)
		page.Description = fetchCollapse(feed.Channel.Description, maxChars)
		page.Canonical = fetchAbsoluteUrl(base, fetchFeedRssLink(feed.Channel.Links), settings.AttributeMaxByteCount)
		entries = feed.Items
	case root == "feed":
		page.Title = fetchCollapse(feed.Title, maxChars)
		page.Description = fetchCollapse(feed.Subtitle, maxChars)
		page.Language = fetchCollapse(feed.Language, maxChars)
		page.Canonical = fetchAbsoluteUrl(base, fetchFeedAlternate(feed.Links), settings.AttributeMaxByteCount)
		entries = feed.Entries
	default:
		return false
	}
	if settings.FeedEntryMaxCount < len(entries) {
		entries = entries[:settings.FeedEntryMaxCount]
		page.Truncated = true
	}
	lines := []string{}
	if page.Title != "" {
		lines = append(lines, "# "+page.Title, "")
	}
	for _, entry := range entries {
		href := fetchFeedAlternate(entry.Links)
		if strings.TrimSpace(href) == "" && strings.HasPrefix(strings.TrimSpace(entry.Guid), "http") {
			href = entry.Guid
		}
		link := &FetchLink{
			Text: fetchCollapse(entry.Title, settings.LinkTextMaxChars),
			Url:  fetchAbsoluteUrl(base, href, settings.AttributeMaxByteCount),
			Date: fetchFeedDate(entry, maxChars),
		}
		line := "- " + link.Text
		if link.Url != "" {
			page.Links = append(page.Links, link)
			if link.Text == "" {
				line = "- " + link.Url
			} else {
				line = "- [" + link.Text + "](" + link.Url + ")"
			}
		}
		if link.Date != "" {
			line += " (" + link.Date + ")"
		}
		if strings.TrimSpace(line) != "-" {
			lines = append(lines, line)
		}
	}
	page.Text = strings.TrimSpace(strings.Join(lines, "\n"))
	return true
}

// The link an element names: an Atom link's alternate, else its first, by href; an RSS link by its text.
func fetchFeedAlternate(links []*fetchFeedLink) string {
	for _, link := range links {
		if link != nil && (link.Rel == "" || link.Rel == "alternate") && link.Href != "" {
			return link.Href
		}
	}
	for _, link := range links {
		if link != nil && link.Href != "" {
			return link.Href
		}
	}
	for _, link := range links {
		if link != nil && strings.TrimSpace(link.Text) != "" {
			return strings.TrimSpace(link.Text)
		}
	}
	return ""
}

// An RSS channel's link: its link element's text, else an Atom link of it that is not its own feed's.
func fetchFeedRssLink(links []*fetchFeedLink) string {
	for _, link := range links {
		if link != nil && strings.TrimSpace(link.Text) != "" {
			return strings.TrimSpace(link.Text)
		}
	}
	for _, link := range links {
		if link != nil && link.Href != "" && link.Rel != "self" {
			return link.Href
		}
	}
	return ""
}

// An entry's date: its RSS pubDate, Dublin Core date, Atom published or updated, the first it writes, as RFC 3339
// where it reads as a date, else as written.
func fetchFeedDate(entry *fetchFeedEntry, maxChars int) string {
	for _, written := range []string{entry.PubDate, entry.DcDate, entry.Published, entry.Updated} {
		written = strings.TrimSpace(written)
		if written == "" {
			continue
		}
		for _, layout := range fetchFeedDateLayouts {
			if parsed, err := time.Parse(layout, written); err == nil {
				return parsed.Format(time.RFC3339)
			}
		}
		return fetchCollapse(written, maxChars)
	}
	return ""
}
