//go:build !ios_extension && !sidecar_http

// One fetched page in its structured form (DESIGN-COMPUTE §22.3's structure; R-FETCH-2, D-FETCH-1; FETCH-M13-02): what
// every fetch yields, whole, the model getting the parts it asked for and the UI all of them (§22.3, §22.7). The
// extractor (fetch_extract.go) fills what the body gives; the fetcher (FETCH-M13-03) fills what the request gives:
// the URL as asked, the status, when, the bytes on the wire and whether it came over plain http.
//
// Counts and offsets in text are in characters, Unicode code points, as total_chars and the tool's start and max_chars
// count them. Every URL is absolute. Nothing here is a link to load: media are listed, never fetched.

package sidecar

// What render a page's extraction took (§22.6): identifiers.
const (
	// No script ran: what a fetch on a device always is.
	FetchRenderStatic = "static"
)

// What a media entry is: identifiers.
const (
	FetchMediaImage = "image"
	FetchMediaVideo = "video"
)

// See the file header. JSON field names are §22.3's.
type FetchedPage struct {
	// As asked, and after redirects. The fetcher sets Url; the extractor sets FinalUrl, the URL links resolve against.
	Url      string `json:"url,omitempty"`
	FinalUrl string `json:"final_url"`
	// The HTTP status, the fetcher's.
	Status int `json:"status,omitempty"`
	// The media type the page declared, and the one sniffed from its first bytes, each without parameters.
	ContentType string `json:"content_type"`
	SniffedType string `json:"sniffed_type"`
	// When it was fetched, unix milliseconds, and the bytes that came over the wire: the fetcher's.
	FetchedAtMs int64 `json:"fetched_at_ms,omitempty"`
	Bytes       int64 `json:"bytes,omitempty"`
	// Whether it came over plain http (§22.4's Plain http row), which the result and the UI mark: the fetcher's.
	Insecure bool `json:"insecure,omitempty"`

	// From <title>, <meta>, OpenGraph, Twitter cards and JSON-LD, first found wins in that order.
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	SiteName    string `json:"site_name,omitempty"`
	Byline      string `json:"byline,omitempty"`
	Published   string `json:"published,omitempty"`
	Modified    string `json:"modified,omitempty"`
	Language    string `json:"language,omitempty"`
	Canonical   string `json:"canonical,omitempty"`

	// Headings h1-h3 of the text, in order, each with its offset in Text.
	Outline []*FetchHeading `json:"outline,omitempty"`
	// The main content as markdown, whole: the tool reads its window from start, at most max_chars.
	Text string `json:"text"`
	// Text's length in characters.
	TotalChars int `json:"total_chars"`
	// Absolute, deduplicated, in page order; a feed's entries in its order.
	Links []*FetchLink `json:"links,omitempty"`
	// The page's tables, in page order.
	Tables []*FetchTable `json:"tables,omitempty"`
	// JSON-LD and microdata objects (schema.org), OpenGraph and Twitter card fields; a JSON page's value.
	Data *FetchData `json:"data,omitempty"`
	// Images and video, listed, never fetched.
	Media []*FetchMedia `json:"media,omitempty"`
	// "static": no script ran (§22.6).
	Render string `json:"render"`
	// A page that builds its content with script: little text and many scripts, with Notice saying so and suggesting
	// web_search with an objective naming the site (§22.6).
	ScriptBuilt bool   `json:"script_built,omitempty"`
	Notice      string `json:"notice,omitempty"`
	// Whether a cap cut the page: the fetcher's wire or decoded cap, or one of the extractor's.
	Truncated bool `json:"truncated,omitempty"`
}

// One heading of the outline.
type FetchHeading struct {
	// 1 to 3.
	Level int    `json:"level"`
	Text  string `json:"text"`
	// Where the heading starts in the page's text, in characters.
	Offset int `json:"offset"`
}

// One link: its text, absolute URL and, for a feed's entry, its date.
type FetchLink struct {
	Text string `json:"text,omitempty"`
	Url  string `json:"url"`
	// A feed entry's date: RFC 3339 where it reads as a date, else as the feed wrote it.
	Date string `json:"date,omitempty"`
}

// One table: its caption, its header's cells and its rows' cells, as text.
type FetchTable struct {
	Caption string     `json:"caption,omitempty"`
	Header  []string   `json:"header,omitempty"`
	Rows    [][]string `json:"rows"`
}

// One image or video: never fetched, its alt text standing in for it.
type FetchMedia struct {
	Kind string `json:"kind"`
	Alt  string `json:"alt,omitempty"`
	Url  string `json:"url"`
}

// The page's structured data, parsed as data and never evaluated.
type FetchData struct {
	// Each JSON-LD object, a @graph's members one by one.
	JsonLd []any `json:"json_ld,omitempty"`
	// Each top-level microdata item.
	Microdata []*FetchMicrodataItem `json:"microdata,omitempty"`
	// OpenGraph's fields (og:*, and its article:* namespace) and Twitter card fields (twitter:*), by property, the first
	// of each.
	OpenGraph map[string]string `json:"open_graph,omitempty"`
	Twitter   map[string]string `json:"twitter,omitempty"`
	// A JSON page's value.
	Json any `json:"json,omitempty"`
}

// One microdata item (WHATWG HTML's microdata): its types, its id and its properties, each value a string or a nested
// item.
type FetchMicrodataItem struct {
	Type       []string         `json:"type,omitempty"`
	Id         string           `json:"id,omitempty"`
	Properties map[string][]any `json:"properties,omitempty"`
}
