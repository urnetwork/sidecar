//go:build !ios_extension && !sidecar_http

package sidecar

// Hidden values across the lines of a wrapped encoding, whole and streamed (DESIGN-COMPUTE §37.5 and §37.8).

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// text in lines of width characters, as base64 and xxd print it.
func testScrubWrap(text string, width int, lineBreak string) string {
	lines := []string{}
	for ; width < len(text); text = text[width:] {
		lines = append(lines, text[:width])
	}
	return strings.Join(append(lines, text), lineBreak)
}

// The spellings of plain that a program prints over many lines, and in each the characters that hold value alone.
func testScrubWrapped(t *testing.T, plain string, value string) map[string][2]string {
	t.Helper()
	at := strings.Index(plain, value)
	spellings := map[string][2]string{}
	add := func(name string, encoded string, bits int, width int, lineBreak string) {
		first, last := (at*8+bits-1)/bits, (at+len(value))*8/bits
		spellings[name] = [2]string{testScrubWrap(encoded, width, lineBreak), encoded[first:last]}
	}
	add("base64", base64.StdEncoding.EncodeToString([]byte(plain)), 6, 76, "\n")
	add("base64 of another width", base64.StdEncoding.EncodeToString([]byte(plain)), 6, 57, "\n")
	add("base64 indented", base64.StdEncoding.EncodeToString([]byte(plain)), 6, 64, "\r\n    ")
	add("hex", hex.EncodeToString([]byte(plain)), 4, 60, "\n")
	inJson, err := json.Marshal(map[string]string{"stdout": spellings["base64"][0]})
	if err != nil {
		t.Fatal(err)
	}
	spellings["base64 in JSON"] = [2]string{string(inJson), spellings["base64"][1]}
	return spellings
}

// A value stays hidden wherever the line breaks of an encoding that is printed over many lines cut it: a listed one, and
// a token a rule knows (DESIGN-COMPUTE 37.5's decodes row).
func TestScrubFindsAValueAcrossTheLinesOfItsEncoding(t *testing.T) {
	listed := "orchard gate seven nine"
	list := newTestRedactionList(t, nil, 71)
	if _, err := list.Redact([]byte(listed)); err != nil {
		t.Fatal(err)
	}
	redactor := newTestRedactor(t)
	for name, scrub := range map[string]struct {
		value  string
		redact func(text string) string
	}{
		"a listed value": {value: listed, redact: func(text string) string {
			out, _, err := list.redactText([]byte(text), false, nil, false, nil)
			if err != nil {
				t.Fatal(err)
			}
			return string(out)
		}},
		"a token": {value: testScrubToken("ghp_", testScrubAlnum, 36, 72), redact: func(text string) string {
			out, _ := redactor.Redact([]byte(text))
			return string(out)
		}},
	} {
		for lead := 1; lead <= 58; lead += 1 {
			plain := strings.Repeat("a b ", 15)[:lead-1] + " " + scrub.value + strings.Repeat(" c d", 40)
			for spelling, form := range testScrubWrapped(t, plain, scrub.value) {
				out := scrub.redact("the file:\n" + form[0] + "\nend\n")
				if strings.Count(out, "[REDACTED:") != 1 || !strings.HasSuffix(out, "\nend\n") {
					t.Fatalf("%s in %s after %d bytes: %q", name, spelling, lead, out)
				}
				marker := redactMarkerPattern().FindString(out)
				shown := strings.NewReplacer(marker, " ", "\\n", "", "\r", "", "\n", "").Replace(out)
				if part := testScrubPartOf(shown, form[1], 8); part != "" {
					t.Fatalf("%s in %s after %d bytes shows %q of itself: %q", name, spelling, lead, part, out)
				}
			}
		}
	}
}

// A part of value, byteCount long, that text shows; empty for none.
func testScrubPartOf(text string, value string, byteCount int) string {
	for start := 0; start+byteCount <= len(value); start += 1 {
		if part := value[start : start+byteCount]; strings.Contains(text, part) {
			return part
		}
	}
	return ""
}

// The lines of a value are read as one only where they can be: a word at a line's end joins no paragraph, and a longer
// line ends what came before it.
func TestScrubWrapsAreTheLinesOfOneValue(t *testing.T) {
	long, short := strings.Repeat("Ab3d", 5), "Zz9"
	for text, want := range map[string]int{
		"":                                0,
		long:                              0,
		long + "\n":                       0,
		long + "\n" + long:                2,
		long + "\n" + long + "\n" + short: 3,
		long + "\n" + short + "\n" + long: 2,
		long + "\r\n\t" + long + "\r\n\t" + short:      3,
		long + "\n\n" + long:                           0,
		long + " \n" + long:                            0,
		long + "=\n" + long:                            0,
		"key: " + long + "\n  " + long + "==\n" + long: 2,
		"one two three\nfour five six\n":               0,
	} {
		lines := 0
		for _, wrap := range scrubWraps([]byte(text), scrubLongRuns([]byte(text), scrubIsBase64, 2, 16), scrubIsBase64, 2) {
			lines += len(wrap)
		}
		if lines != want {
			t.Errorf("%q has %d lines of a value, want %d", text, lines, want)
		}
	}
}

// A listed value with spaces is hidden where a form or a query writes them as plus signs.
func TestScrubFindsAListedValueWithPlusSigns(t *testing.T) {
	value := "orchard gate: seven"
	list := newTestRedactionList(t, nil, 73)
	if _, err := list.Redact([]byte(value)); err != nil {
		t.Fatal(err)
	}
	for _, form := range []string{"orchard+gate:+seven", "orchard+gate%3A+seven", "orchard%20gate%3A%20seven"} {
		out, matches, err := list.redactText([]byte("GET https://gate.example/open?phrase="+form+"&day=3"), false, nil, false, nil)
		if err != nil || strings.Contains(string(out), form) || len(matches) != 1 || !strings.HasSuffix(string(out), "&day=3") {
			t.Errorf("%s: %q, %+v, %v", form, out, matches, err)
		}
	}
	if out, _, _ := list.redactText([]byte("sum=1+1 and orchard gate"), false, nil, false, nil); string(out) != "sum=1+1 and orchard gate" {
		t.Errorf("a sum became %q", out)
	}
}

// Of a value across two lines of an encoding a streamed answer shows no part, wherever its deltas end: what a line of it
// waits for is the next one, and prose waits for nothing (DESIGN-COMPUTE 37.8's stream row).
func TestScrubStreamHoldsAWrappedEncoding(t *testing.T) {
	value := "orchard gate seven nine"
	list := newTestRedactionList(t, nil, 74)
	if _, err := list.Redact([]byte(value)); err != nil {
		t.Fatal(err)
	}
	check, err := NewScrubLiveCheck(func() *RedactionList { return list }, nil, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	form := testScrubWrapped(t, strings.Repeat("a", 45)+" "+value+strings.Repeat(" c d", 40), value)
	text := "It says\n" + form["base64"][0] + "\nand no more."
	want := check.RedactText(text, nil, nil, nil)
	if strings.Count(want, "[REDACTED:") != 1 {
		t.Fatalf("the whole text reads %q", want)
	}
	for size := 1; size < len(text); size += 1 {
		var out strings.Builder
		stream := &harnessScrubStream{check: check, receive: func(event *InferEvent) { out.WriteString(event.Text) }}
		for rest := text; rest != ""; {
			delta := rest[:min(size, len(rest))]
			stream.accept(&InferEvent{Kind: InferEventText, Text: delta})
			rest = rest[len(delta):]
		}
		stream.accept(&InferEvent{Kind: InferEventEnd})
		if out.String() != want {
			t.Fatalf("deltas of %d bytes read %q, want %q", size, out.String(), want)
		}
	}
	shown := 0
	stream := &harnessScrubStream{check: check, receive: func(event *InferEvent) { shown += len(event.Text) }}
	prose := strings.Repeat("a plain line of words\n", 20)
	stream.accept(&InferEvent{Kind: InferEventText, Text: prose})
	if shown < len(prose)-len(value) {
		t.Errorf("%d of %d bytes of prose showed at once", shown, len(prose))
	}
}

// The text a stream shows of these deltas.
func testScrubStreamShown(check *ScrubLiveCheck, deltas []string) string {
	var out strings.Builder
	stream := &harnessScrubStream{check: check, receive: func(event *InferEvent) { out.WriteString(event.Text) }}
	for _, delta := range deltas {
		stream.accept(&InferEvent{Kind: InferEventText, Text: delta})
	}
	stream.accept(&InferEvent{Kind: InferEventEnd})
	return out.String()
}

// text in deltas of size bytes.
func testScrubDeltas(text string, size int) []string {
	deltas := []string{}
	for ; size < len(text); text = text[size:] {
		deltas = append(deltas, text[:size])
	}
	return append(deltas, text)
}

// A stream shows no part of a value across two lines of an encoding also where a delta ends between a line's "\r" and its
// "\n", where the value is one of ur's own tokens and no list applies, and where a short value has the check read shorter
// lines than it would.
func TestScrubStreamHoldsEveryWrappedEncoding(t *testing.T) {
	listed, short := "orchard gate seven nine", "kq7-zt"
	token := testScrubToken("ur_sk_", testScrubAlnum, 43, 90)
	for name, test := range map[string]struct {
		value string
		// what stands before the value, and the form its encoding is printed in
		before    string
		width     int
		lineBreak string
		// how much of its encoding is a part of the value
		partByteCount int
	}{
		"a listed value":           {value: listed, before: strings.Repeat("a", 28) + " ", width: 64, lineBreak: "\r\n    ", partByteCount: 8},
		"a token":                  {value: token, before: strings.Repeat("a", 28) + " ", width: 64, lineBreak: "\r\n    ", partByteCount: 8},
		"a token at the beginning": {value: token, width: 57, lineBreak: "\n", partByteCount: 8},
		"a short listed value":     {value: short, before: "a b c ", width: 12, lineBreak: "\n", partByteCount: 6},
	} {
		var list *RedactionList
		if test.value != token {
			list = newTestRedactionList(t, nil, 76)
			if _, err := list.Redact([]byte(test.value)); err != nil {
				t.Fatal(err)
			}
		}
		check, err := NewScrubLiveCheck(func() *RedactionList { return list }, nil, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		encoded := base64.StdEncoding.EncodeToString([]byte(test.before + test.value + " c d"))
		first, last := (len(test.before)*8+5)/6, (len(test.before)+len(test.value))*8/6
		text := "It says\n" + testScrubWrap(encoded, test.width, test.lineBreak) + "\nand no more."
		if whole := check.RedactText(text, nil, nil, nil); strings.Count(whole, "[REDACTED:") != 1 {
			t.Fatalf("%s: the whole text reads %q", name, whole)
		}
		for size := 1; size < len(text); size += 1 {
			out := testScrubStreamShown(check, testScrubDeltas(text, size))
			shown := strings.NewReplacer("\r", "", "\n", "", " ", "").Replace(out)
			if part := testScrubPartOf(shown, encoded[first:last], test.partByteCount); part != "" || !strings.HasSuffix(out, "\nand no more.") {
				t.Fatalf("%s in deltas of %d bytes shows %q of itself: %q", name, size, part, out)
			}
		}
	}
}

// A line whose first word went ahead of the rest is as long as the two together: the stream holds it for the next.
func TestScrubStreamCountsTheWordThatWentAhead(t *testing.T) {
	check, err := NewScrubLiveCheck(nil, nil, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token := testScrubToken("ur_sk_", testScrubAlnum, 43, 91)
	ahead := "zxcvbnmqwert"
	encoded := ahead + base64.StdEncoding.EncodeToString([]byte(" "+token+" c d"))
	lines := strings.SplitAfter(testScrubWrap(encoded, 20, "\n"), "\n")
	rest, _ := strings.CutPrefix(lines[0], ahead)
	out := testScrubStreamShown(check, slices.Concat([]string{"It says\n" + ahead, rest}, lines[1:], []string{"\nand no more."}))
	if part := testScrubPartOf(strings.ReplaceAll(out, "\n", ""), encoded[len(ahead)+2:len(ahead)+(1+len(token))*8/6], 8); part != "" {
		t.Fatalf("it shows %q of the token: %q", part, out)
	}
}

// A listed value written with HTML's entities is longer than itself: a stream keeps back as much as it takes.
func TestScrubStreamHoldsAValueInEntities(t *testing.T) {
	value := `<one & two "three" & four>`
	list := newTestRedactionList(t, nil, 75)
	if _, err := list.Redact([]byte(value)); err != nil {
		t.Fatal(err)
	}
	check, err := NewScrubLiveCheck(func() *RedactionList { return list }, nil, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	text := "the phrase is " + strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(value) + " and that is all"
	want := check.RedactText(text, nil, nil, nil)
	if strings.Count(want, "[REDACTED:") != 1 {
		t.Fatalf("the whole text reads %q", want)
	}
	var out strings.Builder
	stream := &harnessScrubStream{check: check, receive: func(event *InferEvent) { out.WriteString(event.Text) }}
	for _, word := range strings.SplitAfter(text, " ") {
		stream.accept(&InferEvent{Kind: InferEventText, Text: word})
	}
	stream.accept(&InferEvent{Kind: InferEventEnd})
	if out.String() != want {
		t.Fatalf("the stream reads %q, want %q", out.String(), want)
	}
}
