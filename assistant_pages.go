//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// The browser pages on which a person connects an assistant to their own computer (assistant_oauth.go). They are this
// computer's: no script, no font and no picture from anywhere, and nothing in them that could say yes for the person.

package sidecar

import (
	"io"
	"net/http"
	"strconv"
)

const (
	assistantPageAsk     = "ask"
	assistantPageWait    = "wait"
	assistantPageClosed  = "closed"
	assistantPageBusy    = "busy"
	assistantPageFull    = "full"
	assistantPageLate    = "late"
	assistantPageUnknown = "unknown"
)

// The page may post to this computer alone. A browser holds a redirect after a form to the same rule, so the way back to
// the assistant is a load of its own, from the page that waits.
const assistantPagePolicy = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// What one of the sign-in pages shows: the assistant that asks, the code to compare, and how many days it may stay.
type assistantPageData struct {
	Page       string
	Name       string
	Site       string
	Form       string
	Code       string
	Days       []int
	DefaultDay int
	Change     bool
	NoArea     bool
}

// What every sign-in page begins with.
const assistantPageHead = htmlMarkup(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Connect an assistant - URnetwork</title>
<style>
body { font: 17px/1.5 system-ui, sans-serif; max-width: 32rem; margin: 0 auto; padding: 2rem 1rem; }
h1 { font-size: 1.5rem; line-height: 1.25; }
fieldset { border: 0; margin: 1.5rem 0; padding: 0; }
legend { font-weight: 600; padding: 0; }
label { display: block; padding: .5rem 0; min-height: 1.75rem; }
input { width: 1.25rem; height: 1.25rem; margin: 0 .5rem 0 0; vertical-align: -.2rem; }
button { font: inherit; min-height: 2.75rem; padding: .5rem 1.25rem; margin: 0 .5rem .5rem 0; }
.code { font-size: 2.5rem; font-variant-numeric: tabular-nums; letter-spacing: .15em; margin: 1rem 0; }
.name { overflow-wrap: anywhere; }
</style>
</head>
<body>
<main>
`)

// What the pages say on which there is nothing to choose, by page; a page that isn't here says assistantPageUnknown's.
var assistantPageNotices = map[string]htmlMarkup{
	assistantPageClosed: `<h1>This computer isn't taking new assistants now</h1>
<p>In URnetwork on that computer, choose <strong>Connect an assistant</strong>. Then load this page again.</p>
`,
	assistantPageBusy: `<h1>Other requests are waiting</h1>
<p>Answer them in URnetwork first. Then start again from your assistant.</p>
`,
	assistantPageFull: `<h1>This computer has no room for another assistant</h1>
<p>Remove one in URnetwork, under Assistants. Then start again from your assistant.</p>
`,
	assistantPageLate: `<h1>This request is over</h1>
<p>Nothing was connected. Start again from your assistant.</p>
`,
	assistantPageUnknown: `<h1>This link doesn't work</h1>
<p>Nothing was connected. Start again from your assistant.</p>
`,
}

// The whole page that data names.
func assistantPageOf(data *assistantPageData) string {
	page := &htmlPage{}
	page.markup(assistantPageHead)
	switch data.Page {
	case assistantPageAsk:
		page.assistantAsk(data)
	case assistantPageWait:
		page.markup("<h1>Approve in URnetwork</h1>\n<p>Open URnetwork on one of your devices and look for this code:</p>\n<p class=\"code\">")
		page.text(data.Code)
		page.markup("</p>\n<p class=\"name\">Approve only if the request shows the same code, and names <strong>")
		page.text(data.Name)
		page.markup("</strong>, returning to <strong>")
		page.text(data.Site)
		page.markup("</strong>.</p>\n<p role=\"status\">Waiting for your answer. This page goes on by itself.</p>\n")
	default:
		notice, ok := assistantPageNotices[data.Page]
		if !ok {
			notice = assistantPageNotices[assistantPageUnknown]
		}
		page.markup(notice)
	}
	page.markup("</main>\n</body>\n</html>\n")
	return page.String()
}

// The page that asks what the assistant may read and change, and until when.
func (self *htmlPage) assistantAsk(data *assistantPageData) {
	self.markup("<h1>Connect an assistant to this computer</h1>\n<p class=\"name\">It calls itself <strong>")
	self.text(data.Name)
	self.markup("</strong> and returns to <strong>")
	self.text(data.Site)
	self.markup(`</strong>. URnetwork hasn't checked the name.</p>
<p>What it reads here goes to the company that runs it.</p>
<form method="post" action="/authorize">
<input type="hidden" name="form" value="`)
	self.text(data.Form)
	self.markup("\">\n<fieldset>\n<legend>It may read</legend>\n")
	if data.NoArea {
		self.markup("<p role=\"alert\">Choose at least one.</p>\n")
	}
	self.markup(`<label><input type="checkbox" name="area" value="files"`)
	self.checked(!data.NoArea)
	self.markup(`>Files and repositories</label>
<label><input type="checkbox" name="area" value="mail">Mail and calendar</label>
<label><input type="checkbox" name="area" value="sessions">Sessions and agents</label>
<label><input type="checkbox" name="area" value="network">Devices and network</label>
</fieldset>
<fieldset>
<legend>Changes</legend>
<label><input type="checkbox" name="change" value="yes"`)
	self.checked(data.Change)
	self.markup(`>It may also change things there</label>
<p>What reaches other people still asks you each time. It can't spend your money or open this computer to the internet.</p>
</fieldset>
<fieldset>
<legend>Until</legend>
`)
	for _, days := range data.Days {
		self.markup(`<label><input type="radio" name="days" value="`)
		self.text(strconv.Itoa(days))
		self.markup(`"`)
		self.checked(days == data.DefaultDay)
		self.markup(">")
		self.text(strconv.Itoa(days))
		if days == 1 {
			self.markup(" day")
		} else {
			self.markup(" days")
		}
		self.markup(" from now</label>\n")
	}
	self.markup(`</fieldset>
<p>Next, you approve this in URnetwork on one of your devices. You can remove the assistant there at any time.</p>
<button type="submit" name="act" value="yes">Continue</button>
<button type="submit" name="act" value="no">Cancel</button>
</form>
`)
}

// Marks a box or a choice as taken from the start, where it is.
func (self *htmlPage) checked(checked bool) {
	if checked {
		self.markup(" checked")
	}
}

// Writes one page.
func (self *AssistantServer) page(w http.ResponseWriter, status int, page string, data *assistantPageData) {
	if data == nil {
		data = &assistantPageData{}
	}
	data.Page = page
	header := w.Header()
	header.Set("Content-Type", "text/html; charset=utf-8")
	header.Set("Content-Security-Policy", assistantPagePolicy)
	header.Set("X-Frame-Options", "DENY")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, assistantPageOf(data))
}
