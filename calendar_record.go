//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Bytes per optional provider field in a new receipt, before JSON and a batch's effect reference encode it.
// The response allowance can lower this cap.
const calendarRecordFieldMaxByteCount = 4 * 1024

// Locates each HTTP scheme marker independently, including one inside another candidate's authority.
var calendarRecordSchemePattern = regexp.MustCompile(`(?i)https?://`)

// A root link's origin after the calendar transport's normal host and port parsing.
type calendarRecordOrigin struct {
	scheme string
	host   string
	port   uint16
}

// Optional provider values that can be recorded after a dispatch has settled the write.
type calendarRecordedResponse struct {
	ref      string
	revision string
}

// Projects a successful response while its CalDAV link is still in custody, for the receipt and its effect reference.
func calendarRecordedResponseOf(opened *CalendarLinkOpened, written *CalendarWritten, responseMaxByteCount int) *calendarRecordedResponse {
	if opened == nil || opened.Link == nil || opened.Link.Form != CalendarLinkFormCaldav || written == nil {
		return nil
	}
	fieldLimit := min(calendarRecordFieldMaxByteCount, responseMaxByteCount)
	refPath := ""
	if calendarRecordField(written.Ref, fieldLimit) {
		if parsed, err := url.Parse(written.Ref); err == nil && parsed.EscapedPath() == written.Ref &&
			calendarRecordField(parsed.Path, fieldLimit) && parsed.Path != "." && parsed.Path != ".." &&
			!strings.ContainsAny(parsed.Path, "/\\?#") {
			if decodedUrl, err := url.Parse(parsed.Path); err != nil || !decodedUrl.IsAbs() {
				refPath = parsed.Path
			}
		}
	}
	hasRevision := calendarRecordField(written.Revision, fieldLimit)
	if refPath == "" && !hasRevision {
		return nil
	}

	link := opened.Link
	privateTexts := []string{link.Username}
	var rootOrigins []calendarRecordOrigin
	for _, address := range []string{link.Url, link.Account} {
		if parsed, err := url.Parse(address); err == nil {
			path := strings.TrimSuffix(parsed.Path, "/")
			if path == "" {
				if host, port, ok := calendarHttpHostPort(parsed); ok {
					rootOrigins = append(rootOrigins, calendarRecordOrigin{scheme: parsed.Scheme, host: host, port: port})
					continue
				}
			}
			privateTexts = append(privateTexts, path, strings.TrimSuffix(parsed.EscapedPath(), "/"))
		}
		privateTexts = append(privateTexts, strings.TrimSuffix(address, "/"))
	}
	password := opened.Secret()
	matcher := NewSecretMatcher([][]byte{password}, nil)
	defer func() {
		for _, form := range matcher.forms {
			clear(form)
		}
	}()
	var basic []byte
	if link.Username != "" && password != nil {
		credential := make([]byte, 0, len(link.Username)+1+len(password))
		credential = append(credential, link.Username...)
		credential = append(credential, ':')
		credential = append(credential, password...)
		basic = base64.StdEncoding.AppendEncode(nil, credential)
		clear(credential)
		defer clear(basic)
	}
	bareBasic := bytes.TrimRight(basic, "=")
	privateValue := func(value string) bool {
		valueBytes := []byte(value)
		return slices.ContainsFunc(privateTexts, func(private string) bool {
			return private != "" && strings.Contains(value, private)
		}) || (len(password) != 0 && bytes.Contains(valueBytes, password)) ||
			(len(bareBasic) != 0 && bytes.Contains(valueBytes, bareBasic)) ||
			calendarRecordContainsRootOrigin(value, rootOrigins) || matcher.Matches(valueBytes)
	}

	response := &calendarRecordedResponse{}
	if refPath != "" && !privateValue(written.Ref) && (refPath == written.Ref || !privateValue(refPath)) {
		response.ref = written.Ref
	}
	if hasRevision && !privateValue(written.Revision) {
		decoded := calendarRecordPercentView(written.Revision)
		if decoded == written.Revision || !privateValue(decoded) {
			response.revision = written.Revision
		}
	}
	if *response == (calendarRecordedResponse{}) {
		return nil
	}
	return response
}

// Compares complete scheme, host and port for links whose address has no private path.
func calendarRecordContainsRootOrigin(value string, roots []calendarRecordOrigin) bool {
	if len(roots) == 0 {
		return false
	}
	for _, marker := range calendarRecordSchemePattern.FindAllStringIndex(value, -1) {
		authority := value[marker[1]:]
		authorityLength := strings.IndexFunc(authority, func(char rune) bool {
			return unicode.IsSpace(char) || unicode.IsControl(char) || strings.ContainsRune(`/\?#"'<>(),;[]{}`, char)
		})
		if authorityLength < 0 {
			authorityLength = len(authority)
		}
		parsed, err := url.Parse(value[marker[0] : marker[1]+authorityLength])
		if err != nil {
			continue
		}
		parsed.User = nil
		host, port, ok := calendarHttpHostPort(parsed)
		if ok && slices.Contains(roots, calendarRecordOrigin{scheme: parsed.Scheme, host: host, port: port}) {
			return true
		}
	}
	return false
}

// Allows small UTF-8 values without control characters before any further parsing or matching.
func calendarRecordField(value string, limit int) bool {
	return value != "" && len(value) <= limit && utf8.ValidString(value) && strings.IndexFunc(value, unicode.IsControl) < 0
}

// Decodes well-formed escapes in an opaque ETag for matching and keeps other percent signs literal.
func calendarRecordPercentView(value string) string {
	if !strings.Contains(value, "%") {
		return value
	}
	var decoded strings.Builder
	decoded.Grow(len(value))
	var octet [1]byte
	for index := 0; index < len(value); index += 1 {
		if value[index] == '%' && index+2 < len(value) {
			if _, err := hex.Decode(octet[:], []byte(value[index+1:index+3])); err == nil {
				decoded.WriteByte(octet[0])
				index += 2
				continue
			}
		}
		decoded.WriteByte(value[index])
	}
	return decoded.String()
}
