//go:build !ios_extension

// The sentence before the yes that says which browsers letting one in signs out (identity_signs_out.go): with the one's name
// and last use, or how many there are, whose names and last uses then stand on lines of their own. One of another member
// goes by the start of its id, so the sentence says whose it is.

package sidecar

import (
	"strconv"
	"strings"
	"time"
)

// The ids of the sentence, each with its words in localizations' approval_note_<id>.
const (
	// One browser of the reader's own, with the values device and day; several, with count and days.
	ApprovalNoteSignsOutBrowser  = "signs_out_browser"
	ApprovalNoteSignsOutBrowsers = "signs_out_browsers"
	// The same of another member's.
	ApprovalNoteSignsOutTheirBrowser  = "signs_out_their_browser"
	ApprovalNoteSignsOutTheirBrowsers = "signs_out_their_browsers"
)

// The id of the line that each of several stands on, with the values device and day.
const ApprovalLineSignsOut = "signs_out"

// The English sentences by id.
var approvalSignsOutSentences = map[string]string{
	ApprovalNoteSignsOutBrowser:       "This also signs out {device}, last used on {day}.",
	ApprovalNoteSignsOutBrowsers:      "This also signs out {count} browsers you haven't used for {days} days.",
	ApprovalNoteSignsOutTheirBrowser:  "This also signs out their browser {device}, last used on {day}.",
	ApprovalNoteSignsOutTheirBrowsers: "This also signs out {count} browsers they haven't used for {days} days.",
}

// The sentence, nil for nobody.
func (self *SidecarSignsOut) Note() *ApprovalNote {
	if self == nil || len(self.Browsers) == 0 {
		return nil
	}
	id, values := ApprovalNoteSignsOutBrowser, []*ApprovalNoteValue{}
	texts := []string{}
	if len(self.Browsers) == 1 {
		if !self.Mine {
			id = ApprovalNoteSignsOutTheirBrowser
		}
		values = self.Browsers[0].Values()
		texts = append(texts, "{device}", self.Browsers[0].Text(), "{day}", approvalDayText(self.Browsers[0].LastUseMs))
	} else {
		id = ApprovalNoteSignsOutBrowsers
		if !self.Mine {
			id = ApprovalNoteSignsOutTheirBrowsers
		}
		count := int64(len(self.Browsers))
		values = append(values, &ApprovalNoteValue{Id: "count", Kind: ApprovalValueCount, Number: count},
			&ApprovalNoteValue{Id: "days", Kind: ApprovalValueCount, Number: self.Days})
		texts = append(texts, "{count}", strconv.FormatInt(count, 10), "{days}", strconv.FormatInt(self.Days, 10))
	}
	return approvalNoteSaying(id, strings.NewReplacer(texts...).Replace(approvalSignsOutSentences[id]), values...)
}

// The lines below it, one for each of several browsers in English, none where the sentence names the only one.
func (self *SidecarSignsOut) Lines() []string {
	lines := []string{}
	if self != nil && 1 < len(self.Browsers) {
		for _, browser := range self.Browsers {
			lines = append(lines, browser.Text()+", last used on "+approvalDayText(browser.LastUseMs))
		}
	}
	return lines
}

// Which browser it is and the day of its last use, as a page writes them in the reader's language.
func (self *SidecarSignedOutBrowser) Values() []*ApprovalNoteValue {
	return []*ApprovalNoteValue{
		{Id: "device", Kind: ApprovalValueDevice, Text: self.SidecarId.String()},
		{Id: "day", Kind: ApprovalValueDay, Number: self.LastUseMs, Text: approvalDayText(self.LastUseMs)},
	}
}

// Its name in English text, or the start of its id.
func (self *SidecarSignedOutBrowser) Text() string {
	if name := strings.Join(strings.Fields(ApprovalPrintable(self.Name)), " "); name != "" {
		return name
	}
	return self.SidecarId.String()[:8]
}

// A day in English, where this device is.
func approvalDayText(ms int64) string {
	return time.UnixMilli(ms).Format("2 January 2006")
}
