package sidecar

// The encoded runs the scrub finds, held to their patterns.

import (
	"bytes"
	"math/rand/v2"
	"regexp"
	"slices"
	"testing"
)

// The runs the decoders try, as patterns: what scrubLongRuns finds without listing a text's every word.
var (
	testScrubBase64RunPattern = regexp.MustCompile(`[A-Za-z0-9+/_-]+={0,2}`)
	testScrubHexRunPattern    = regexp.MustCompile(`[0-9A-Fa-f]+`)
)

// Texts of the decoders' own characters and others, every form among them, the same at each run of the test.
func testScrubDecodeTexts() [][]byte {
	texts := [][]byte{nil, []byte("="), []byte("===="), []byte("a==="), []byte("deadbeefdeadbeef"), []byte("QUtJQUlPU0ZPRE5ON0VYQU1QTEU=="),
		[]byte("caf\xc3\xa9 \xff\xfe 0123456789abcdef0123456789abcdef="), []byte("a\\u0041b\\n%41%42&amp;&#x41;")}
	source := rand.New(rand.NewPCG(37, 5))
	pieces := []string{"=", "==", "a", "F", "9", "+", "/", "_", "-", " ", "\n", "%41", "%zz", "\\u0041", "\\x41", "\\n", "&amp;", "&#65;", "\x00", "A\x00B\x00",
		"\xff", "\u00e9", "deadbeef", "0123456789abcdef", "QUtJQUlPU0ZPRE5ON0VYQU1QTEU=", "word", "\"", "<"}
	for range 3000 {
		var text []byte
		for range source.IntN(24) {
			text = append(text, pieces[source.IntN(len(pieces))]...)
		}
		texts = append(texts, text)
	}
	return texts
}

// Every run is the pattern's own, less those too short to try.
func TestScrubRunsAreThePatterns(t *testing.T) {
	for _, text := range testScrubDecodeTexts() {
		for _, minRun := range []int{1, 2, 16} {
			for _, testCase := range []struct {
				pattern  *regexp.Regexp
				member   func(b byte) bool
				padCount int
			}{{pattern: testScrubBase64RunPattern, member: scrubIsBase64, padCount: 2}, {pattern: testScrubHexRunPattern, member: scrubIsHex, padCount: 0}} {
				wanted := [][2]int{}
				for _, span := range testCase.pattern.FindAllIndex(text, -1) {
					if minRun <= span[1]-span[0] {
						wanted = append(wanted, [2]int{span[0], span[1]})
					}
				}
				if got := scrubLongRuns(text, testCase.member, testCase.padCount, minRun); !slices.Equal(got, wanted) {
					t.Fatalf("%q in runs of %d by %s: %v, want %v", text, minRun, testCase.pattern, got, wanted)
				}
			}
		}
	}
}

// The text as written decodes to the same forms, each byte from the same place, as with every byte's place listed.
func TestScrubDecodeReadsTheTextsOwnPlaces(t *testing.T) {
	settings := DefaultScrubSettings()
	settings.DecodeMinRunByteCount = 4
	for _, text := range testScrubDecodeTexts() {
		if len(text) == 0 {
			if got := scrubDecodeOnce(&scrubDecoded{data: text}, settings, &scrubDecodeBudget{}); len(got) != 0 {
				t.Fatalf("nothing decodes to %d forms", len(got))
			}
			continue
		}
		runs := make([][2]int, len(text))
		for i := range text {
			runs[i] = [2]int{i, i + 1}
		}
		listed := (&scrubDecoded{data: text}).unwrap(runs)
		budget := settings.DecodeByteMultiple * len(text)
		wanted := scrubDecodeOnce(listed, settings, &scrubDecodeBudget{remaining: budget})
		got := scrubDecodeOnce(&scrubDecoded{data: text}, settings, &scrubDecodeBudget{remaining: budget})
		if !slices.EqualFunc(got, wanted, func(a *scrubDecoded, b *scrubDecoded) bool {
			if !bytes.Equal(a.data, b.data) || !slices.Equal(a.forms, b.forms) {
				return false
			}
			for i := range a.data {
				start, end := a.sourceSpan(i, i+1)
				if wantStart, wantEnd := b.sourceSpan(i, i+1); start != wantStart || end != wantEnd {
					return false
				}
			}
			return true
		}) {
			t.Fatalf("%q decodes to %d forms, not the %d of the listed places", text, len(got), len(wanted))
		}
	}
}

// Reading a large text of plain words takes less than the text's own bytes: a file saved in a browser is read twice for
// its record, in a Worker whose whole heap has 64 MiB (DESIGN 18.4).
func TestScrubDecodeOfPlainTextHoldsNoMap(t *testing.T) {
	text := bytes.Repeat([]byte("Paid the ferry, one crossing.\n"), 30000)
	result := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if decoded := scrubDecodeAll(text, DefaultScrubSettings()); len(decoded) != 0 {
				b.Fatalf("%d forms", len(decoded))
			}
		}
	})
	if got := result.AllocedBytesPerOp(); int64(len(text)) < got {
		t.Errorf("reading %d bytes took %d", len(text), got)
	}
}
