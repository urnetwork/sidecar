//go:build !ios_extension && !sidecar_http

// What a service_call's answer becomes (DESIGN-COMPUTE §25.9's To the model, Never returned and To the UI, §25.11's
// Records; R-CONN-5, IC-20, I-7; CONN-M13-08):
//
//	model    between the untrusted-data markers: the status, the content type, the etag, last-modified, retry-after and
//	         link headers, each at most ResponseHeaderValueMaxByteCount, and the body, JSON pretty-printed or text, its
//	         first ModelBodyMaxCharacterCount characters with the total
//	body     JSON, or UTF-8 text, by its content type, and by what it holds where it names none; a JSON type that does
//	         not parse, or is nested past ResponseMaxDepth, an encoded body, another charset, and anything else are
//	         unsupported_content
//	masked   each of the definition's masked members, at any depth and in any case, its whole value, as [credential
//	         removed]; and in every string, member name and header the daemon's credentials in any form they match, the
//	         call's own token among them, and whatever the record's redaction patterns take for a token. A string that
//	         holds one of the credentials only once it is percent-decoded, however often it was encoded and whatever else
//	         stands in it, goes whole: one that holds a % of its own is looked for after each decoding, up to
//	         ResponsePercentMaxDepth of them, since decoding all of it would decode the credential too. A body that is not
//	         JSON loses the masked members it writes as JSON does
//	never    any other header, so no token, Authorization, WWW-Authenticate or Set-Cookie; a redirect's path or query
//	write    its status, ETag and the body's top-level id and etag alone, each a printable token with no space of at most
//	         WriteValueMaxByteCount, else left out; the body past its bound or unreadable gives its status alone
//	details  kind service_call, for the UI and the record (§25.11): the call, the status, the headers above and the body
//	         whole, as a tree where it is JSON, masked as the model's is. A write's holds no body: its result does not
//	         taint, so nothing of the service's text may ride it (a reading of §25.11)
//
// Pure functions: safe for concurrent use.

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// What a masked value reads as (§25.9).
const ServiceCredentialRemoved = "[credential removed]"

// The headers a result carries (§25.9), in the order a model reads them: identifiers.
var serviceResultHeaders = []string{"etag", "last-modified", "retry-after", "link"}

// What a token endpoint's and Google's 403s say of a scope the token lacks (RFC 6750 section 3.1, Google's ErrorInfo
// and its older reason): identifiers.
const (
	serviceInsufficientScope       = "insufficient_scope"
	serviceGoogleInsufficientScope = `"ACCESS_TOKEN_SCOPE_INSUFFICIENT"`
	serviceGoogleInsufficientOlder = `"insufficientPermissions"`
)

// A body this build reads as neither JSON nor text.
var errServiceContent = errors.New("service: a body that is neither JSON nor text")

// What a call's answer may not carry: see the file header.
type serviceMask struct {
	settings *OauthSettings
	// the definition's masked members, lowercase
	members map[string]bool
	// a masked member as JSON writes it, for a body that is not JSON; nil for none
	memberPattern *regexp.Regexp
	// each form the daemon's credentials and the call's own tokens take, the longest first, so one inside another goes
	// with it
	forms [][]byte
}

// A mask of members and what the two matchers hold.
func newServiceMask(members []string, daemon *SecretMatcher, call *SecretMatcher, settings *OauthSettings) *serviceMask {
	mask := &serviceMask{settings: settings, members: map[string]bool{}}
	for _, matcher := range []*SecretMatcher{daemon, call} {
		if matcher != nil {
			mask.forms = append(mask.forms, matcher.forms...)
		}
	}
	slices.SortStableFunc(mask.forms, func(a []byte, b []byte) int { return len(b) - len(a) })
	quoted := []string{}
	for _, member := range members {
		if member == "" {
			continue
		}
		mask.members[strings.ToLower(member)] = true
		quoted = append(quoted, regexp.QuoteMeta(member))
	}
	if 0 < len(quoted) {
		mask.memberPattern = regexp.MustCompile(`(?i)("(?:` + strings.Join(quoted, "|") + `)"\s*:\s*)"(?:[^"\\]|\\.)*"`)
	}
	return mask
}

// Whether text holds a credential in any form, as it is.
func (self *serviceMask) holds(text []byte) bool {
	for _, form := range self.forms {
		if bytes.Contains(text, form) {
			return true
		}
	}
	return false
}

// text with each percent-encoded byte decoded once, and each % that encodes nothing left as it stands.
func servicePercentDecodedOnce(text []byte) []byte {
	decoded := make([]byte, 0, len(text))
	for i := 0; i < len(text); i += 1 {
		if text[i] == '%' && i+2 < len(text) {
			if value, err := strconv.ParseUint(string(text[i+1:i+3]), 16, 8); err == nil {
				decoded = append(decoded, byte(value))
				i += 2
				continue
			}
		}
		decoded = append(decoded, text[i])
	}
	return decoded
}

// Whether text holds a credential once it is percent-decoded, a number of times or altogether.
func (self *serviceMask) holdsEncoded(text []byte) bool {
	if bytes.IndexByte(text, '%') == -1 {
		return false
	}
	if self.holds(servicePercentDecoded(text)) {
		return true
	}
	for range self.settings.ResponsePercentMaxDepth {
		decoded := servicePercentDecodedOnce(text)
		if len(decoded) == len(text) {
			// nothing in it was encoded
			return false
		}
		if self.holds(decoded) {
			return true
		}
		text = decoded
	}
	return false
}

// text with every percent-encoded byte decoded, one whose decoding makes another among them, and each % that encodes
// nothing left as it stands.
func servicePercentDecoded(text []byte) []byte {
	decoded := make([]byte, 0, len(text))
	for _, b := range text {
		decoded = append(decoded, b)
		for 3 <= len(decoded) && decoded[len(decoded)-3] == '%' {
			value, err := strconv.ParseUint(string(decoded[len(decoded)-2:]), 16, 8)
			if err != nil {
				break
			}
			decoded = append(decoded[:len(decoded)-3], byte(value))
		}
	}
	return decoded
}

// Masks every credential and token form in text: all of it where a credential shows only once it is percent-decoded.
func (self *serviceMask) text(text string) string {
	masked := []byte(text)
	for _, form := range self.forms {
		if bytes.Contains(masked, form) {
			masked = bytes.ReplaceAll(masked, form, []byte(ServiceCredentialRemoved))
		}
	}
	if self.holdsEncoded(masked) {
		return ServiceCredentialRemoved
	}
	matches, _ := findRedactMatches(masked, false)
	if len(matches) == 0 {
		return string(masked)
	}
	var out bytes.Buffer
	at := 0
	for _, match := range matches {
		if match.Start < at {
			continue
		}
		out.Write(masked[at:match.Start])
		out.WriteString(ServiceCredentialRemoved)
		at = match.End
	}
	out.Write(masked[at:])
	return out.String()
}

// A body that is not JSON, masked: the members it writes as JSON does, then as any text.
func (self *serviceMask) plain(text string) string {
	if self.memberPattern != nil {
		text = self.memberPattern.ReplaceAllString(text, `${1}"`+ServiceCredentialRemoved+`"`)
	}
	return self.text(text)
}

// raw's one JSON value, masked: the masked members' whole values replaced, every string and member name masked, and all
// else, the order and the numbers among it, as written. errServiceContent for what is not one JSON value within the
// depth.
func (self *serviceMask) json(raw []byte) (json.RawMessage, error) {
	if !utf8.Valid(raw) {
		return nil, errServiceContent
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	out := &bytes.Buffer{}
	if err := self.jsonValue(decoder, out, self.settings.ResponseMaxDepth); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errServiceContent
	}
	return out.Bytes(), nil
}

// The decoder's next value, masked into out, at most depth deeper.
func (self *serviceMask) jsonValue(decoder *json.Decoder, out *bytes.Buffer, depth int) error {
	token, err := decoder.Token()
	if err != nil {
		return errServiceContent
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return self.jsonScalar(token, out)
	}
	if depth <= 0 {
		return errServiceContent
	}
	out.WriteString(delim.String())
	for first := true; decoder.More(); first = false {
		if !first {
			out.WriteByte(',')
		}
		if delim == '{' {
			name, err := decoder.Token()
			if err != nil {
				return errServiceContent
			}
			text, ok := name.(string)
			if !ok {
				return errServiceContent
			}
			if err := serviceJsonString(out, self.text(text)); err != nil {
				return err
			}
			out.WriteByte(':')
			if self.members[strings.ToLower(text)] {
				// the value goes whole, whatever it is
				if err := self.jsonValue(decoder, &bytes.Buffer{}, depth-1); err != nil {
					return err
				}
				if err := serviceJsonString(out, ServiceCredentialRemoved); err != nil {
					return err
				}
				continue
			}
		}
		if err := self.jsonValue(decoder, out, depth-1); err != nil {
			return err
		}
	}
	end, err := decoder.Token()
	if err != nil {
		return errServiceContent
	}
	closing, ok := end.(json.Delim)
	if !ok {
		return errServiceContent
	}
	out.WriteString(closing.String())
	return nil
}

// A string, number, boolean or null into out, a string masked.
func (self *serviceMask) jsonScalar(token json.Token, out *bytes.Buffer) error {
	switch value := token.(type) {
	case string:
		return serviceJsonString(out, self.text(value))
	case json.Number:
		out.WriteString(value.String())
	case bool:
		if value {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
	case nil:
		out.WriteString("null")
	default:
		return errServiceContent
	}
	return nil
}

// text as a JSON string into out, no character escaped for HTML.
func serviceJsonString(out *bytes.Buffer, text string) error {
	encoder := json.NewEncoder(out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(text); err != nil {
		return err
	}
	out.Truncate(out.Len() - 1)
	return nil
}

// What a body may be read as.
type serviceContent int

const (
	serviceContentUnsupported serviceContent = iota
	serviceContentJson
	serviceContentText
	// No content type names it: JSON where it parses, else text.
	serviceContentUnnamed
)

// What header says the body is, and its media type alone, lowercase, empty for none that reads.
func serviceContentOf(header http.Header) (serviceContent, string) {
	if encoding := strings.TrimSpace(strings.ToLower(header.Get("Content-Encoding"))); encoding != "" && encoding != "identity" {
		// the request asked for none
		return serviceContentUnsupported, ""
	}
	named := header.Get("Content-Type")
	if strings.TrimSpace(named) == "" {
		return serviceContentUnnamed, ""
	}
	mediaType, params, err := mime.ParseMediaType(named)
	if err != nil {
		return serviceContentUnsupported, ""
	}
	switch strings.ToLower(params["charset"]) {
	case "", "utf-8", "utf8", "us-ascii", "ascii":
	default:
		return serviceContentUnsupported, mediaType
	}
	switch {
	case mediaType == "application/json", mediaType == "text/json", strings.HasSuffix(mediaType, "+json"):
		return serviceContentJson, mediaType
	case strings.HasPrefix(mediaType, "text/"), strings.HasSuffix(mediaType, "+xml"), strings.HasSuffix(mediaType, "+yaml"):
		return serviceContentText, mediaType
	}
	switch mediaType {
	case "application/xml", "application/yaml", "application/javascript", "application/x-javascript", "application/graphql",
		"application/x-www-form-urlencoded", "application/x-ndjson", "application/ndjson", "application/jsonl", "application/json-seq":
		return serviceContentText, mediaType
	}
	return serviceContentUnsupported, mediaType
}

// Whether body is text: UTF-8 with no NUL.
func serviceText(body []byte) bool {
	return utf8.Valid(body) && bytes.IndexByte(body, 0) < 0
}

// A body as read and masked: its JSON, or its text, or neither for an empty one.
func serviceBody(answer *serviceAnswer, mask *serviceMask) (json.RawMessage, string, string, error) {
	content, mediaType := serviceContentOf(answer.header)
	if len(bytes.TrimSpace(answer.body)) == 0 {
		return nil, "", mediaType, nil
	}
	switch content {
	case serviceContentJson:
		tree, err := mask.json(answer.body)
		return tree, "", mediaType, err
	case serviceContentText, serviceContentUnnamed:
		if !serviceText(answer.body) {
			return nil, "", mediaType, errServiceContent
		}
		// JSON under another type is masked as JSON
		if tree, err := mask.json(answer.body); err == nil {
			return tree, "", mediaType, nil
		}
		return nil, mask.plain(string(answer.body)), mediaType, nil
	}
	return nil, "", mediaType, errServiceContent
}

// The headers a result carries, masked, each on one line within its bound.
func serviceHeaders(header http.Header, mask *serviceMask, settings *OauthSettings) map[string]string {
	headers := map[string]string{}
	for _, name := range serviceResultHeaders {
		value := strings.Join(header.Values(name), ", ")
		if value == "" || settings.ResponseHeaderValueMaxByteCount < len(value) || !connectionTextValid(value, settings.ResponseHeaderValueMaxByteCount) {
			continue
		}
		headers[name] = mask.text(value)
	}
	return headers
}

// What a service_call's result says for the UI and the record (§25.9, §25.11): see the file header.
type ServiceCallDetails struct {
	// service_call.
	Kind string `json:"kind"`
	// The connection's label, and its repo, service and the call's class.
	Connection string           `json:"connection"`
	RepoId     Id               `json:"repo_id"`
	Service    string           `json:"service"`
	Class      ServiceRuleClass `json:"class"`
	Method     string           `json:"method"`
	Host       string           `json:"host"`
	Path       string           `json:"path"`
	Query      string           `json:"query,omitempty"`
	// The body as sent.
	Request     json.RawMessage   `json:"request,omitempty"`
	Status      int               `json:"status"`
	ContentType string            `json:"content_type,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	// A read's body, as a tree where it is JSON and text otherwise, whole and masked.
	Body json.RawMessage `json:"body,omitempty"`
	Text string          `json:"text,omitempty"`
	// A write's ETag, and its body's top-level id and etag.
	Etag     string `json:"etag,omitempty"`
	Id       string `json:"id,omitempty"`
	BodyEtag string `json:"body_etag,omitempty"`
}

// A read's result (see the file header): untrusted, its run already tainted.
func serviceReadResult(call *ServiceCall, answer *serviceAnswer, mask *serviceMask, check func(text string) string, settings *OauthSettings) (*HarnessToolResult, error) {
	tree, text, mediaType, err := serviceBody(answer, mask)
	if err != nil {
		return nil, serviceRefusal(ServiceCodeUnsupportedContent, err, "a body that is neither JSON nor text")
	}
	details := &ServiceCallDetails{
		Kind:        ServiceToolCall,
		Connection:  call.Label,
		RepoId:      call.RepoId,
		Service:     call.Service,
		Class:       call.Class,
		Method:      call.Method,
		Host:        call.Host,
		Path:        call.Path,
		Query:       call.Query,
		Request:     call.requestJson(),
		Status:      answer.status,
		ContentType: mediaType,
		Headers:     serviceHeaders(answer.header, mask, settings),
		Body:        tree,
		Text:        text,
	}
	data, err := json.Marshal(details)
	if err != nil {
		return nil, err
	}
	shown := text
	if tree != nil {
		pretty := &bytes.Buffer{}
		if err := json.Indent(pretty, tree, "", "  "); err != nil {
			return nil, err
		}
		shown = pretty.String()
	}
	var told strings.Builder
	fmt.Fprintf(&told, "status: %d\n", answer.status)
	if mediaType != "" {
		fmt.Fprintf(&told, "content-type: %s\n", mediaType)
	}
	for _, name := range serviceResultHeaders {
		if value, ok := details.Headers[name]; ok {
			fmt.Fprintf(&told, "%s: %s\n", name, value)
		}
	}
	if shown != "" {
		count := utf8.RuneCountInString(shown)
		if settings.ModelBodyMaxCharacterCount < count {
			// the live check of the finished text could not tell the beginning of a value the person hid
			shown = check(shown)
			count = utf8.RuneCountInString(shown)
		}
		if maxCount := settings.ModelBodyMaxCharacterCount; maxCount < count {
			fmt.Fprintf(&told, "body: the first %d of %d characters\n", maxCount, count)
			shown = string([]rune(shown)[:maxCount])
		} else {
			fmt.Fprintf(&told, "body: %d characters\n", count)
		}
		told.WriteString("\n")
		told.WriteString(shown)
	}
	return &HarnessToolResult{
		Text:    HarnessUntrustedText("the service "+call.Service+", connection "+call.Label, told.String()),
		Details: data,
		Trust:   HarnessToolUntrusted,
	}, nil
}

// What a write was answered, as its run's model reads it (§25.9): the status, the ETag header and the body's top-level
// id and etag, nothing else of the answer.
type ServiceWriteResult struct {
	Status int `json:"status"`
	// The ETag header.
	Etag string `json:"etag,omitempty"`
	// The body's top-level id and etag.
	Id       string `json:"id,omitempty"`
	BodyEtag string `json:"body_etag,omitempty"`
	// The API answered a redirect, its target's host alone where it reads: the refusal redirected.
	Redirected   bool   `json:"redirected,omitempty"`
	RedirectHost string `json:"redirect_host,omitempty"`
	// The service refused the call for a scope: the refusal scope_refused.
	ScopeRefused bool `json:"scope_refused,omitempty"`
	// This call is one the run already had approved and sent, whose answer this is: nothing was sent again.
	SentBefore bool `json:"sent_before,omitempty"`
	// When it was sent, RFC 3339, where the approval's use says it.
	SentTime string `json:"sent_time,omitempty"`
}

// The result of a write answered answer, its values masked and bounded (see the file header).
func newServiceWriteResult(answer *serviceAnswer, mask *serviceMask, settings *OauthSettings) *ServiceWriteResult {
	result := &ServiceWriteResult{
		Status:       answer.status,
		Redirected:   answer.redirected(),
		RedirectHost: answer.redirectHost,
		ScopeRefused: serviceScopeRefused(answer),
	}
	if result.Redirected {
		return result
	}
	value := func(text string) string {
		if !serviceWriteValue(text, settings) || mask.text(text) != text {
			return ""
		}
		return text
	}
	result.Etag = value(answer.header.Get("Etag"))
	if answer.tooLarge || answer.bodyErr != nil {
		return result
	}
	if content, _ := serviceContentOf(answer.header); content == serviceContentUnsupported {
		return result
	}
	members := map[string]json.RawMessage{}
	if err := json.Unmarshal(answer.body, &members); err != nil {
		return result
	}
	member := func(name string) string {
		raw, ok := members[name]
		if !ok || mask.members[name] {
			return ""
		}
		text := ""
		if err := json.Unmarshal(raw, &text); err == nil {
			return value(text)
		}
		// an id an API writes as a number
		number := json.Number("")
		if err := json.Unmarshal(raw, &number); err == nil {
			return value(number.String())
		}
		return ""
	}
	result.Id = member("id")
	result.BodyEtag = member("etag")
	return result
}

// Whether text is a value a write's result may carry: printable ASCII with no space, within the bound, so it is a token
// and never a sentence.
func serviceWriteValue(text string, settings *OauthSettings) bool {
	if text == "" || settings.WriteValueMaxByteCount < len(text) {
		return false
	}
	for i := 0; i < len(text); i += 1 {
		if text[i] <= 0x20 || 0x7f <= text[i] {
			return false
		}
	}
	return true
}

// Whether the service refused the call for a scope the token lacks (§25.11's scope_refused): a 403 that says so as RFC
// 6750 does, or as Google's APIs do.
func serviceScopeRefused(answer *serviceAnswer) bool {
	if answer.status != http.StatusForbidden {
		return false
	}
	for _, challenge := range answer.header.Values("Www-Authenticate") {
		if strings.Contains(strings.ToLower(challenge), serviceInsufficientScope) {
			return true
		}
	}
	return bytes.Contains(answer.body, []byte(serviceGoogleInsufficientScope)) || bytes.Contains(answer.body, []byte(serviceGoogleInsufficientOlder))
}
