//go:build !ios_extension && !sidecar_http

// service_call's canonical path (DESIGN-COMPUTE §25.9, §25.4; CONN-M13-03): the one form a definition's rules match
// and a request then sends, so what was judged is exactly what goes out.
//
//	decoded once  every percent-encoding decoded, once; a % not followed by two hex digits is invalid
//	refused       as invalid_path: an encoded /, \ or NUL; a . or .. segment; an empty segment, so // and a
//	              trailing / too; a ;, ( or ); a control character or DEL; a character that is not ASCII; and a raw ?
//	              or #, which end a path rather than belong to one (the query is the daemon's to encode, §25.9). A %
//	              that decodes ahead of two hex digits, a double encoding, is refused as well, so a server that decodes
//	              twice can see no / or \ the rules did not
//	re-encoded    by RFC 3986's rules: unreserved characters, the sub-delims left (! $ & ' * + , =), : and @ written
//	              as themselves, everything else percent-encoded in uppercase hex
//
// The result starts with / and holds one or more segments; ServiceCanonicalPath of a canonical path is that path
// (FuzzServiceCanonicalPath). ServiceRequestUrl builds the URL a request sends it in, whose escaped path is the
// canonical path byte for byte.

package sidecar

import (
	"net/url"
	"strings"
)

// The path a rule matches and a request sends, or invalid_path (see the file header).
func ServiceCanonicalPath(path string) (string, error) {
	if path == "" || path[0] != '/' {
		return "", serviceRefusal(ServiceCodeInvalidPath, nil, "a path that does not start with /")
	}
	var canonical strings.Builder
	canonical.Grow(len(path))
	for _, segment := range strings.Split(path[1:], "/") {
		decoded, err := serviceDecodeSegment(segment)
		if err != nil {
			return "", err
		}
		if decoded == "" {
			return "", serviceRefusal(ServiceCodeInvalidPath, nil, "an empty segment")
		}
		if decoded == "." || decoded == ".." {
			return "", serviceRefusal(ServiceCodeInvalidPath, nil, "a dot segment")
		}
		canonical.WriteByte('/')
		serviceEncodeSegment(&canonical, decoded)
	}
	return canonical.String(), nil
}

// One segment decoded once, refusing what the file header refuses.
func serviceDecodeSegment(segment string) (string, error) {
	var decoded strings.Builder
	decoded.Grow(len(segment))
	for i := 0; i < len(segment); i += 1 {
		b := segment[i]
		encoded := false
		if b == '%' {
			if len(segment) < i+3 || !serviceHexDigit(segment[i+1]) || !serviceHexDigit(segment[i+2]) {
				return "", serviceRefusal(ServiceCodeInvalidPath, nil, "a %% that is no percent-encoding")
			}
			b = serviceHexValue(segment[i+1])<<4 | serviceHexValue(segment[i+2])
			i += 2
			encoded = true
		}
		switch {
		case encoded && (b == '/' || b == '\\' || b == 0):
			return "", serviceRefusal(ServiceCodeInvalidPath, nil, "an encoded /, \\ or NUL")
		case !encoded && (b == '?' || b == '#'):
			return "", serviceRefusal(ServiceCodeInvalidPath, nil, "a ? or # in a path")
		case b == '\\' || b == ';' || b == '(' || b == ')':
			return "", serviceRefusal(ServiceCodeInvalidPath, nil, "a \\, ;, ( or )")
		case b < 0x20 || b == 0x7f:
			return "", serviceRefusal(ServiceCodeInvalidPath, nil, "a control character")
		case 0x80 <= b:
			return "", serviceRefusal(ServiceCodeInvalidPath, nil, "a character that is not ASCII")
		}
		decoded.WriteByte(b)
	}
	// what a second decoding would read: a % ahead of two hex digits, however each was written
	text := decoded.String()
	for i := 0; i+2 < len(text); i += 1 {
		if text[i] == '%' && serviceHexDigit(text[i+1]) && serviceHexDigit(text[i+2]) {
			return "", serviceRefusal(ServiceCodeInvalidPath, nil, "a double percent-encoding")
		}
	}
	return text, nil
}

// Writes a decoded segment into canonical by RFC 3986's rules: pchar's characters as themselves (but the refused
// sub-delims, which never reach here), every other byte percent-encoded in uppercase hex.
func serviceEncodeSegment(canonical *strings.Builder, decoded string) {
	const hex = "0123456789ABCDEF"
	for i := 0; i < len(decoded); i += 1 {
		b := decoded[i]
		if servicePathCharacter(b) {
			canonical.WriteByte(b)
			continue
		}
		canonical.WriteByte('%')
		canonical.WriteByte(hex[b>>4])
		canonical.WriteByte(hex[b&0x0f])
	}
}

// Whether b stands for itself in a canonical segment: RFC 3986's unreserved characters, the sub-delims a path keeps
// (; ( and ) are refused before), : and @.
func servicePathCharacter(b byte) bool {
	switch {
	case 'a' <= b && b <= 'z', 'A' <= b && b <= 'Z', '0' <= b && b <= '9':
		return true
	}
	switch b {
	case '-', '.', '_', '~', '!', '$', '&', '\'', '*', '+', ',', '=', ':', '@':
		return true
	}
	return false
}

// Whether b is a hexadecimal digit, in either case (RFC 3986's HEXDIG).
func serviceHexDigit(b byte) bool {
	return ('0' <= b && b <= '9') || ('a' <= b && b <= 'f') || ('A' <= b && b <= 'F')
}

// The value of the hexadecimal digit b, which serviceHexDigit passed.
func serviceHexValue(b byte) byte {
	switch {
	case '0' <= b && b <= '9':
		return b - '0'
	case 'a' <= b && b <= 'f':
		return b - 'a' + 10
	}
	return b - 'A' + 10
}

// The URL a request to host sends canonicalPath in, with query, which the daemon encodes, appended where it holds any:
// its escaped path is canonicalPath byte for byte, so the request line carries exactly what the rules matched. An
// invalid_path for a path that is not canonical.
func ServiceRequestUrl(host string, canonicalPath string, query url.Values) (*url.URL, error) {
	again, err := ServiceCanonicalPath(canonicalPath)
	if err != nil {
		return nil, err
	}
	if again != canonicalPath {
		return nil, serviceRefusal(ServiceCodeInvalidPath, nil, "a path that is not canonical")
	}
	decoded, err := url.PathUnescape(canonicalPath)
	if err != nil {
		return nil, serviceRefusal(ServiceCodeInvalidPath, err, "a path that does not decode")
	}
	target := &url.URL{Scheme: "https", Host: host, Path: decoded, RawPath: canonicalPath}
	if 0 < len(query) {
		target.RawQuery = query.Encode()
	}
	if target.EscapedPath() != canonicalPath {
		return nil, serviceRefusal(ServiceCodeInvalidPath, nil, "a path the request line would not carry as matched")
	}
	return target, nil
}
