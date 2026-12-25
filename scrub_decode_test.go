//go:build !ios_extension && !sidecar_http

// The decoder's own ground (scrub_decode.go): the runs it scans are the ones its patterns name, each decoded byte
// points at the encoded bytes it was read from in every form and nested, and a long text costs its decodings' bytes
// and little more.

package sidecar

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	mathrand "math/rand/v2"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// Texts of the bytes the scanners tell apart, close together.
func testScrubDenseTexts(seed uint64, count int) [][]byte {
	random := mathrand.New(mathrand.NewPCG(seed, 0x5c2b))
	pieces := []string{"a", "F", "9", "g", "Z", "+", "/", "-", "_", "=", "==", "===", "%", "%4", "%41", "%zz", "%C3%A9", " ", "\n", "\f", "\v", "\"", "'", "<", ">", "&amp;",
		"&#65;", "&#x1F600;", "&#99999999;", "&#x110000;", "\\n", "\\\"", "\\u0041", "\\ud83d\\ude00", "\\ud83d", "\\x41", "\\xg", "\\", "\x00", "\xff", "é", "deadbeefcafe0123456789", "c2VjcmV0LXZhbHVlLTEyMw"}
	texts := make([][]byte, 0, count)
	for range count {
		text := []byte{}
		for range 1 + random.IntN(40) {
			text = append(text, pieces[random.IntN(len(pieces))]...)
		}
		texts = append(texts, text)
	}
	return texts
}

// The runs the scanners give are the matches of the patterns that say what each decoder reads.
func TestScrubRunsAreTheirPatterns(t *testing.T) {
	percent := func(text []byte) [][]int {
		runs := [][]int{}
		for start, end := range scrubRuns(text, scrubIsPercentText, 0) {
			if scrubPercentSpelling.isIn(text[start:end]) {
				runs = append(runs, []int{start, end})
			}
		}
		return runs
	}
	runs := func(is func(b byte) bool, tailCount int) func(text []byte) [][]int {
		return func(text []byte) [][]int {
			runs := [][]int{}
			for start, end := range scrubRuns(text, is, tailCount) {
				runs = append(runs, []int{start, end})
			}
			return runs
		}
	}
	for _, c := range []struct {
		pattern *regexp.Regexp
		runs    func(text []byte) [][]int
	}{
		{pattern: regexp.MustCompile(`[A-Za-z0-9+/_-]+={0,2}`), runs: runs(scrubIsBase64, 2)},
		{pattern: regexp.MustCompile(`[0-9A-Fa-f]+`), runs: runs(scrubIsHex, 0)},
		{pattern: regexp.MustCompile(`[^\s"'<>]*%[0-9A-Fa-f]{2}[^\s"'<>]*`), runs: percent},
	} {
		for _, text := range testScrubDenseTexts(1, 4000) {
			want := c.pattern.FindAllIndex(text, -1)
			if got := c.runs(text); !slices.EqualFunc(got, want, slices.Equal) {
				t.Fatalf("%s in %q: %v, want %v", c.pattern, text, got, want)
			}
		}
	}
}

// Every decoded byte's span, decoded again by itself, holds that byte, through each form and each nesting.
func TestScrubDecodedBytesPointAtTheirText(t *testing.T) {
	secret := "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	utf16Text := func(text string, littleEndian bool) string {
		out := []byte{}
		for i := range len(text) {
			if littleEndian {
				out = append(out, text[i], 0)
			} else {
				out = append(out, 0, text[i])
			}
		}
		return string(out)
	}
	percent := func(text string) string {
		out := strings.Builder{}
		for i := range len(text) {
			if i%3 == 0 {
				fmt.Fprintf(&out, "%%%02x", text[i])
			} else {
				out.WriteByte(text[i])
			}
		}
		return out.String()
	}
	escapes := func(text string) string {
		return strings.ReplaceAll(strings.ReplaceAll(text, "/", `\/`), "M", `\u004d`)
	}
	html := func(text string) string {
		return strings.ReplaceAll(strings.ReplaceAll(text, "/", "&#47;"), "+", "&#x2B;")
	}
	for name, encode := range map[string]func(text string) string{
		"base64":  func(text string) string { return base64.StdEncoding.EncodeToString([]byte(text)) },
		"url":     func(text string) string { return base64.RawURLEncoding.EncodeToString([]byte(text)) },
		"hex":     func(text string) string { return hex.EncodeToString([]byte(text)) },
		"percent": percent, "escape": escapes, "html": html,
		"utf16le": func(text string) string { return utf16Text(text, true) },
		"utf16be": func(text string) string { return utf16Text(text, false) },
		"nested":  func(text string) string { return percent(base64.RawStdEncoding.EncodeToString([]byte(escapes(text)))) },
		"deeper":  func(text string) string { return hex.EncodeToString([]byte(html(utf16Text(text, true)))) },
	} {
		before, encoded := `{"note": "é `, encode(secret)
		text := []byte(before + encoded + ` ", "more": 1}`)
		found := false
		for _, decoded := range scrubDecodeAll(text, DefaultScrubSettings()) {
			at := bytes.Index(decoded.data, []byte(secret))
			if at < 0 {
				continue
			}
			found = true
			start, end := decoded.sourceSpan(at, at+len(secret))
			// base64 and the like share a character between two bytes, so a span may only reach past the secret by one
			if start != len(before) || end < len(before)+len(strings.TrimRight(encoded, "="))-1 || len(before)+len(encoded) < end {
				t.Errorf("%s by %v: %d to %d, the secret stands from %d to %d", name, decoded.forms, start, end, len(before), len(before)+len(encoded))
			}
			last := start
			for i := range len(secret) {
				first, next := decoded.sourceSpan(at+i, at+i+1)
				if first < last || next <= first || end < next {
					t.Errorf("%s: byte %d stands from %d to %d, the one before from %d", name, i, first, next, last)
				}
				last = first
			}
		}
		if !found {
			t.Errorf("%s: the secret is not decoded", name)
		}
	}
}

// Decoding a long text allocates its decodings and a small share more. A session part can hold 64 MiB, and is checked on
// a phone and in a page, where a few bytes of note for each byte of text are more than there is.
func TestScrubDecodeKeepsNoNotePerByte(t *testing.T) {
	const byteCount = 4 * 1024 * 1024
	settings := DefaultScrubSettings()
	for name, piece := range map[string]string{
		// one run of base64's alphabet, whose four readings are full of runs too short to decode
		"one long run": "x", "words": "the quick brown fox ", "numbers": "1234, ", "json": `{\"a\": 1, \"b\": \"two\"}, `,
	} {
		text := bytes.Repeat([]byte(piece), byteCount/len(piece))
		before, after := &runtime.MemStats{}, &runtime.MemStats{}
		runtime.ReadMemStats(before)
		decoded := scrubDecodeAll(text, settings)
		runtime.ReadMemStats(after)
		decodedByteCount := 0
		for _, form := range decoded {
			decodedByteCount += len(form.data)
		}
		allocated := int(after.TotalAlloc - before.TotalAlloc)
		if limit := decodedByteCount*9/8 + len(text)/4; limit < allocated {
			t.Errorf("%s: %d bytes for %d of text and %d decoded", name, allocated, len(text), decodedByteCount)
		}
		runtime.KeepAlive(decoded)
	}
}
