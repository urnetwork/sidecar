//go:build !ios_extension && !sidecar_http

// What a person is shown of a request that an agent sends with curl (harness_web.go; approval_web_send.go): the method, the
// whole address, each header and the beginning of the body. The card is kept in the record, so a value that looks like a
// secret isn't on it: one that the run's own check finds (DESIGN-COMPUTE §37.8) is a marker there, and one that stands under
// a secret's name, as a password does, is said by its length.

package sidecar

import (
	"bytes"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/url"
	"strings"
	"unicode/utf8"
)

const (
	// How much of a body is looked at for its beginning, and how many parts of a form.
	harnessWebLookedByteCount = 64 * 1024
	harnessWebPartCount       = 40
	// The longest that a secret usually is, in characters: a long signed token.
	harnessWebSecretCount = 2 * 1024
	// What a card holds of one header, of all of them, and of the body in lines.
	harnessWebHeaderByteCount  = 1024
	harnessWebHeadersByteCount = 8 * 1024
	harnessWebLineCount        = 100
)

// A name whose value is secret, whole or as a word of it, once its capitals are set apart.
var harnessWebSecretName = &lazyRegexp{expression: `(?i)(^|[^a-z])(authorization|auth|cookie|key|sig|signature|session|sessionid|sid|credentials?|jwt|bearer|pass|pwd|pin|otp)([^a-z]|$)|token|secret|passw|apikey`}

var harnessWebCapital = &lazyRegexp{expression: `([a-z])([A-Z])`}

func harnessWebIsSecret(name string) bool {
	return harnessWebSecretName.MatchString(harnessWebCapital.ReplaceAllString(name, "${1}-${2}"))
}

// What stands for value. A longer one than a secret has may be other text under a secret's name, which its person should
// know before they allow it.
func harnessWebHidden(value string) string {
	count := utf8.RuneCountInString(value)
	if harnessWebSecretCount < count {
		return fmt.Sprintf("[%d characters, not shown. That is more than a secret usually has]", count)
	}
	return fmt.Sprintf("[%d characters, not shown]", count)
}

// The values under secret names in a query or a form are said by their length.
func harnessWebQuery(query string) string {
	pairs := strings.Split(query, "&")
	for i, pair := range pairs {
		name, value, _ := strings.Cut(pair, "=")
		plain, err := url.QueryUnescape(name)
		if value != "" && (err != nil || harnessWebIsSecret(plain)) {
			pairs[i] = name + "=" + harnessWebHidden(value)
		}
	}
	return strings.Join(pairs, "&")
}

// The same for a header, whose name stays, with the scheme of a sign-in and the names of cookies.
func harnessWebHeader(line string) string {
	name, value, _ := strings.Cut(line, ":")
	value = strings.TrimSpace(value)
	switch lower := strings.ToLower(name); {
	case value == "":
	case lower == "authorization" || lower == "proxy-authorization":
		scheme, secret, isTwo := strings.Cut(value, " ")
		if !isTwo {
			scheme, secret = "", value
		}
		value = strings.TrimSpace(scheme + " " + harnessWebHidden(secret))
	case lower == "cookie":
		pairs := strings.Split(value, ";")
		for i, pair := range pairs {
			cookie, secret, _ := strings.Cut(strings.TrimSpace(pair), "=")
			pairs[i] = cookie + "=" + harnessWebHidden(secret)
		}
		value = strings.Join(pairs, "; ")
	case harnessWebIsSecret(name):
		value = harnessWebHidden(value)
	}
	return name + ": " + value
}

// A member of a JSON object whose value is text, which a cut may end.
var harnessWebJsonText = &lazyRegexp{expression: `"((?:[^"\\]|\\.)*)"(\s*:\s*)"((?:[^"\\]|\\.)*)("|$)`}

func harnessWebJson(text string) string {
	return harnessWebJsonText.ReplaceAllStringFunc(text, func(member string) string {
		parts := harnessWebJsonText.FindStringSubmatch(member)
		if !harnessWebIsSecret(parts[1]) {
			return member
		}
		return `"` + parts[1] + `"` + parts[2] + `"` + harnessWebHidden(parts[3]) + `"`
	})
}

// The request as its call names it, which a record may keep.
type harnessWebSaid struct {
	Method        string `json:"method"`
	Address       string `json:"address"`
	BodyByteCount int64  `json:"body_bytes,omitempty"`
}

func (self *harnessWebTool) said(run *HarnessRun) *harnessWebSaid {
	address, query, isQuery := strings.Cut(self.request.Address(), "?")
	if isQuery {
		address += "?" + harnessWebQuery(query)
	}
	return &harnessWebSaid{Method: self.request.Method, Address: run.checkedText(address), BodyByteCount: self.request.BodyByteCount}
}

// The request as its person is asked about it.
func (self *harnessWebTool) card(run *HarnessRun, asked harnessWebSend) (*WebSend, error) {
	said := self.said(run)
	refuse := func(format string, args ...any) (*WebSend, error) {
		return nil, fetchRefusal(FetchCodeDenied, nil, format, args...)
	}
	switch {
	case webSendAddressByteCount < len(said.Address):
		return refuse("an address of %d characters is more than your person can look over. Send what is long as a body, with -d", len(said.Address))
	case webSendHeaderCount < len(self.request.Headers):
		return refuse("%d headers are more than your person can look over. Leave out those that the site doesn't need", len(self.request.Headers))
	case webSendMethodByteCount < len(said.Method):
		return refuse("a method of %d characters is none that a site knows", len(said.Method))
	}
	send := &WebSend{RequestId: asked.id, Method: said.Method, Address: said.Address, IsRead: !self.request.Sends(), BodyByteCount: said.BodyByteCount, IsRepeat: asked.isRepeat}
	send.Host, _ = ApprovalUntrustedUrlHost(said.Address)
	headersByteCount := 0
	for _, line := range self.request.Headers {
		shown := strings.ToValidUTF8(run.checkedText(harnessWebHeader(line)), "�")
		if harnessWebHeaderByteCount < len(shown) {
			shown = strings.ToValidUTF8(shown[:harnessWebHeaderByteCount], "") + fmt.Sprintf("... (%d characters in all)", utf8.RuneCountInString(line))
		}
		send.Headers, headersByteCount = append(send.Headers, shown), headersByteCount+len(shown)
	}
	if harnessWebHeadersByteCount < headersByteCount {
		return refuse("headers of %d characters are more than your person can look over. Leave out those that the site doesn't need", headersByteCount)
	}
	send.BodyText, send.IsBodyCut = self.shownBody(run)
	for {
		// signs that take several bytes in a record may leave less room for the body
		device, err := send.deviceAction()
		if err != nil || len(device.GetBody()) <= DefaultCanonicalActionSettings().DeviceActionBodyMaxByteCount || send.BodyText == "" {
			return send, nil
		}
		send.BodyText, send.IsBodyCut = strings.ToValidUTF8(send.BodyText[:len(send.BodyText)/2], ""), true
	}
}

// The body's beginning as text, and whether there is more of it than that shows.
func (self *harnessWebTool) shownBody(run *HarnessRun) (text string, isCut bool) {
	if len(self.body) == 0 {
		return "", false
	}
	contentType := ""
	for _, line := range self.request.Headers {
		if name, value := webHeader(line); name == "content-type" {
			contentType = value
		}
	}
	kind, params, _ := mime.ParseMediaType(contentType)
	if strings.HasPrefix(kind, "multipart/") && params["boundary"] != "" {
		if text, isCut = shownWebForm(run, self.body, params["boundary"]); text == "" {
			return "", true
		}
	} else if text, isCut = shownWebText(run, self.body); kind == "application/x-www-form-urlencoded" {
		text = harnessWebQuery(text)
	} else {
		text = harnessWebJson(text)
	}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if lines := strings.SplitAfterN(text, "\n", harnessWebLineCount+1); harnessWebLineCount < len(lines) {
		text, isCut = strings.Join(lines[:harnessWebLineCount], ""), true
	}
	if webSendTextByteCount < len(text) {
		text, isCut = strings.ToValidUTF8(text[:webSendTextByteCount], ""), true
	}
	return text, isCut
}

// The beginning of content where it is text, checked for secrets, and whether there is more.
func shownWebText(run *HarnessRun, content []byte) (text string, isCut bool) {
	isCut = harnessWebLookedByteCount < len(content)
	if isCut {
		content = content[:harnessWebLookedByteCount]
		for count := 0; count < utf8.UTFMax && !utf8.Valid(content); count += 1 {
			content = content[:len(content)-1]
		}
	}
	switch {
	case !utf8.Valid(content) || bytes.IndexByte(content, 0) != -1:
		return "", true
	case isCut:
		return run.checkedStart(string(content)), true
	}
	return run.checkedText(string(content)), false
}

// A form's fields and files, a line for each, with the beginning of what is in it. "" where it doesn't read as a form.
func shownWebForm(run *HarnessRun, body []byte, boundary string) (text string, isCut bool) {
	reader, lines := multipart.NewReader(bytes.NewReader(body), boundary), []string{}
	for {
		part, err := reader.NextRawPart()
		if err == io.EOF && len(lines) != 0 {
			return strings.Join(lines, "\n"), isCut
		} else if err != nil {
			return "", true
		} else if harnessWebPartCount <= len(lines) {
			return strings.Join(lines, "\n"), true
		}
		content, err := io.ReadAll(part)
		if err != nil {
			return "", true
		}
		name, line := part.FormName(), ""
		shown, isPartCut := shownWebText(run, content)
		if file := part.FileName(); file != "" {
			line = fmt.Sprintf("%s: the file %q, %d bytes", name, file, len(content))
			if shown == "" && isPartCut {
				line += " that aren't text"
			} else {
				line += "\n" + harnessWebJson(shown)
			}
		} else if harnessWebIsSecret(name) {
			line = name + ": " + harnessWebHidden(string(content))
		} else {
			line = name + ": " + harnessWebJson(shown)
		}
		// its further lines are set in, so that none passes for another field
		line = strings.ReplaceAll(strings.ToValidUTF8(run.checkedText(line), "�"), "\n", "\n  ")
		lines, isCut = append(lines, line), isCut || isPartCut
	}
}
