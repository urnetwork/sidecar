//go:build !ios_extension && !sidecar_http

// ur fetch in an agent's script (DESIGN-COMPUTE §22.14, §61.4; CO-291): a page's text, for an agent whose model isn't
// offered web_fetch too, as one on this device. It is a call of web_fetch, so its rules, counts, taint and card are that
// tool's. Only what the script gets differs:
//
//	text     the page whole, as ur fetch prints it in a terminal, so that a pipe can search all of it. The tool's own
//	         answer is a window of it, for a model to read on from
//	parts    --parts, --start and --max-chars give what the tool gives for them, whole where no --max-chars is said
//	json     --json gives the whole page, as in a terminal
//	refused  in one line that says what works instead
//
// The one ur tool of a weak run hasn't got it: web_fetch is a typed tool beside that one (§42.7).

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const harnessFetchCommand = "fetch"

// curl's line in the help that lists ur fetch.
const harnessCurlHelp = "curl [options] <url> (a site's bytes and headers, files and APIs. For a page's text, ur fetch)"

const harnessFetchNoWeb = "you have no way to the web in this session, with curl neither. Go on with what is under /evs, and say what you would need from there"

// What a script gets of the page that a call of web_fetch with args answered, and what is said beside it. Not ok where the
// answer holds no page.
func harnessFetchText(args []byte, result *HarnessToolResult, isJson bool) (text string, note string, ok bool) {
	details, asked := &WebFetchDetails{}, struct {
		Parts    []string `json:"parts"`
		Start    *int     `json:"start"`
		MaxChars *int     `json:"max_chars"`
	}{}
	if json.Unmarshal(result.Details, details) != nil || details.Page == nil || json.Unmarshal(args, &asked) != nil {
		return "", "", false
	}
	// what the tool says itself stands before the marks around the page
	note, _, isFenced := strings.Cut(result.Text, HarnessUntrustedBegin)
	if !isFenced {
		note = ""
	}
	page := details.Page
	switch {
	case isJson:
		text, err := FetchRenderJson(page)
		return text, note, err == nil
	case asked.Parts == nil && asked.Start == nil && asked.MaxChars == nil:
		return FetchRenderTerminal(page), note, true
	}
	render := &FetchRenderArgs{Parts: details.Parts, Start: details.Start, MaxChars: details.MaxChars}
	if asked.MaxChars == nil {
		render.MaxChars = max(1, utf8.RuneCountInString(page.Text))
	}
	return harnessWithoutMarks(FetchRenderModel(page, render)) + "\n", note, true
}

// Why a script got no page, in words that say what works instead.
func harnessFetchRefusal(err error) string {
	err = harnessWebRefusal(err)
	refusal := (*FetchError)(nil)
	if !errors.As(err, &refusal) {
		return err.Error()
	}
	switch {
	case refusal.Code == FetchCodeRobotsDisallowed:
		return "the site asks programs not to read this page (robots.txt). Look for another source"
	case refusal.Code == FetchCodeRobotsUnavailable:
		return "the site's robots.txt can't be read now, so nobody can tell whether this page may be. Try again in a few minutes"
	case 0 < refusal.RetryAfter:
		return fmt.Sprintf("too many requests at once. Try again in %s, or put sleep between them", refusal.RetryAfter.Round(time.Second/10))
	case refusal.Code == FetchCodeRateLimited && refusal.Message != "":
		// a run's own count, which no waiting gives back
		return "this run has made as many requests as one may, fetch's and curl's together. Go on with what you have"
	case refusal.Message != "":
		return refusal.Message
	}
	return err.Error()
}
